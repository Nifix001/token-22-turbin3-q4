//! Remittance stablecoin integration tests (LiteSVM).

use anchor_lang::{
    prelude::Pubkey,
    solana_program::{instruction::Instruction, system_program},
    InstructionData, ToAccountMetas,
};
use litesvm::LiteSVM;
use proofext::instruction::ProofLocation;
use proofgen::{
    transfer_with_fee::transfer_with_fee_split_proof_data, withdraw::withdraw_proof_data,
};
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::num::NonZeroI8;
use t22::{accounts, instruction, ID};
use t22new::{
    extension::{
        confidential_transfer::ConfidentialTransferMint,
        confidential_transfer::{instruction as ct_ix, ConfidentialTransferAccount},
        confidential_transfer_fee::{
            instruction::{disable_harvest_to_mint, enable_harvest_to_mint},
            ConfidentialTransferFeeAmount, ConfidentialTransferFeeConfig,
        },
        default_account_state::DefaultAccountState,
        metadata_pointer::MetadataPointer,
        mint_close_authority::MintCloseAuthority,
        permanent_delegate::PermanentDelegate,
        transfer_fee::{TransferFeeAmount, TransferFeeConfig},
        BaseStateWithExtensions, ExtensionType, StateWithExtensions,
    },
    instruction::{initialize_account3, mint_to},
    state::{Account as TokenAccountState, AccountState, Mint as MintState},
};
use zk::{
    encryption::{
        auth_encryption::{AeCiphertext, AeKey},
        derivation::derive_confidential_keys,
        elgamal::{ElGamalCiphertext, ElGamalKeypair, ElGamalPubkey},
    },
    zk_elgamal_proof_program::pubkey_validity::build_pubkey_validity_proof_data,
};
use zkif::{
    instruction::{close_context_state, ContextStateInfo, ProofInstruction},
    proof_data::ZkProofData,
    state::ProofContextState,
};

const ZK_PROGRAM_ID: Pubkey = zkif::ID;

const TOKEN_2022_PROGRAM_ID: Pubkey = anchor_spl::token_interface::spl_token_2022::ID;
const DECIMALS: u8 = 2;
const FEE_BASIS_POINTS: u16 = 250;
const MAXIMUM_FEE: u64 = 5_000;

fn setup() -> (LiteSVM, Keypair) {
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/t22.so");
    svm.add_program_from_file(ID, path).unwrap();
    (svm, payer)
}

fn send(svm: &mut LiteSVM, payer: &Keypair, ixs: &[Instruction], extra: &[&Keypair]) {
    let mut signers: Vec<&Keypair> = vec![payer];
    for signer in extra {
        if !signers.iter().any(|s| s.pubkey() == signer.pubkey()) {
            signers.push(*signer);
        }
    }
    svm.expire_blockhash();
    let bh = svm.latest_blockhash();
    let mut tx = Transaction::new_unsigned(Message::new(ixs, Some(&payer.pubkey())));
    tx.try_sign(&signers, bh).unwrap();
    if let Err(e) = svm.send_transaction(tx) {
        panic!(
            "Transaction failed:\nError: {:#?}\nLogs: {:#?}",
            e.err, e.meta.logs
        );
    }
}
struct Holder {
    account: Pubkey,
    elgamal: ElGamalKeypair,
    aes: AeKey,
}
/// Read the confidential extension off a token account.
fn read_ct(svm: &LiteSVM, account: &Pubkey) -> ConfidentialTransferAccount {
    let acct = svm.get_account(account).unwrap();
    let state = StateWithExtensions::<TokenAccountState>::unpack(&acct.data).unwrap();
    *state
        .get_extension::<ConfidentialTransferAccount>()
        .unwrap()
}

/// Decrypt the available balance. Only the owner can do this, which is the
/// whole point of the extension.
fn available_balance(ct: &ConfidentialTransferAccount, elgamal: &ElGamalKeypair) -> u64 {
    let ciphertext: ElGamalCiphertext = ct.available_balance.try_into().unwrap();
    elgamal.secret().decrypt_u32(&ciphertext).unwrap()
}

/// Decrypt the pending balance, which is stored as a low and a high component
/// because ElGamal decryption is a discrete log search and has to stay cheap.
fn pending_balance(ct: &ConfidentialTransferAccount, elgamal: &ElGamalKeypair) -> u64 {
    let lo: ElGamalCiphertext = ct.pending_balance_lo.try_into().unwrap();
    let hi: ElGamalCiphertext = ct.pending_balance_hi.try_into().unwrap();
    let lo = elgamal.secret().decrypt_u32(&lo).unwrap();
    let hi = elgamal.secret().decrypt_u32(&hi).unwrap();
    lo + (hi << 16)
}

/// Move pending into available.
///
/// The program cannot compute the new decryptable balance, because it has no
/// access to the owner's AES key. The client decrypts, adds, re-encrypts, and
/// hands the ciphertext in as an instruction argument.
fn apply_pending(svm: &mut LiteSVM, payer: &Keypair, holder: &Holder, owner: &Keypair) {
    let ct = read_ct(svm, &holder.account);
    let counter: u64 = ct.pending_balance_credit_counter.into();
    let new_available =
        available_balance(&ct, &holder.elgamal) + pending_balance(&ct, &holder.elgamal);
    let ciphertext: [u8; 36] = holder.aes.encrypt(new_available).to_bytes();

    let ix = Instruction {
        program_id: ID,
        accounts: accounts::ApplyPendingBalance {
            token_account: holder.account,
            authority: owner.pubkey(),
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::ApplyPendingBalance {
            expected_pending_balance_credit_counter: counter,
            new_decryptable_available_balance: ciphertext,
        }
        .data(),
    };
    send(svm, payer, &[ix], &[owner]);
}

/// Verify a proof into its own context state account, so the token instruction
/// can reference it instead of carrying it inline. A confidential transfer's
/// three proofs do not fit in one 1232 byte transaction, which is why the
/// lifecycle needs several dependent transactions.
fn stage_proof<T, U>(
    svm: &mut LiteSVM,
    payer: &Keypair,
    instruction_kind: ProofInstruction,
    proof: &T,
) -> Pubkey
where
    T: bytemuck::Pod + ZkProofData<U>,
    U: bytemuck::Pod,
{
    // Size comes from the proof's own context type rather than a magic
    // number: authority, proof type tag, then the context data itself.
    let context_len = std::mem::size_of::<ProofContextState<U>>();
    let context = Keypair::new();
    let lamports = svm.minimum_balance_for_rent_exemption(context_len);
    send(
        svm,
        payer,
        &[solana_system_interface::instruction::create_account(
            &payer.pubkey(),
            &context.pubkey(),
            lamports,
            context_len as u64,
            &ZK_PROGRAM_ID,
        )],
        &[&context],
    );
    let ix = instruction_kind.encode_verify_proof(
        Some(ContextStateInfo {
            context_state_account: &context.pubkey(),
            context_state_authority: &payer.pubkey(),
        }),
        proof,
    );
    send(
        svm,
        payer,
        &[
            ComputeBudgetInstruction::set_compute_unit_limit(400_000),
            ix,
        ],
        &[],
    );
    context.pubkey()
}

/// Close proof context accounts and return their rent to the payer.
///
/// Each context account holds real lamports. Leaving them open leaks rent on
/// every confidential transfer, which adds up fast for an active account.
/// Closing is part of the flow, not an optimization.
fn close_contexts(svm: &mut LiteSVM, payer: &Keypair, contexts: &[Pubkey]) -> u64 {
    let before = svm.get_balance(&payer.pubkey()).unwrap();
    let ixs: Vec<Instruction> = contexts
        .iter()
        .map(|c| {
            close_context_state(
                ContextStateInfo {
                    context_state_account: c,
                    context_state_authority: &payer.pubkey(),
                },
                &payer.pubkey(),
            )
        })
        .collect();
    send(svm, payer, &ixs, &[]);
    for c in contexts {
        assert!(svm
            .get_account(c)
            .map(|a| a.data.is_empty())
            .unwrap_or(true));
    }
    svm.get_balance(&payer.pubkey())
        .unwrap()
        .saturating_sub(before)
}

#[test]
fn a_tampered_proof_is_rejected() {
    let (mut svm, payer) = setup();
    let (elgamal, _aes) = derive_confidential_keys(&payer, b"").unwrap();

    let good = build_pubkey_validity_proof_data(&elgamal).unwrap();
    let mut tampered = good;

    // The struct is Pod, so it can be viewed as raw bytes. The context sits
    // first and the proof after it; flipping a bit in the tail corrupts the
    // proof while leaving the claimed public key intact.
    let bytes = bytemuck::bytes_of_mut(&mut tampered);
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;

    let ok_ix = ProofInstruction::VerifyPubkeyValidity.encode_verify_proof(None, &good);
    let bad_ix = ProofInstruction::VerifyPubkeyValidity.encode_verify_proof(None, &tampered);

    // The untouched proof verifies.
    send(&mut svm, &payer, &[ok_ix], &[]);

    // One flipped bit does not.
    let bh = svm.latest_blockhash();
    let mut tx = Transaction::new_unsigned(Message::new(&[bad_ix], Some(&payer.pubkey())));
    tx.try_sign(&[&payer], bh).unwrap();
    match svm.send_transaction(tx) {
        Ok(_) => panic!("a tampered proof was accepted"),
        Err(e) => {
            let logs = e.meta.logs.join("\n");
            println!("tampered proof rejected:\n{logs}");
            assert!(logs.contains("proof verification failed"));
        }
    }
}
fn create_fee_mint(svm: &mut LiteSVM, payer: &Keypair) -> (Keypair, ElGamalKeypair) {
    let mint = Keypair::new();
    let (fee_authority_elgamal, _) = derive_confidential_keys(payer, b"").unwrap();
    let pubkey: [u8; 32] = fee_authority_elgamal.pubkey().into();

    send(
        svm,
        payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::CreateConfidentialFeeMint {
                payer: payer.pubkey(),
                mint: mint.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
                system_program: system_program::ID,
            }
            .to_account_metas(None),
            data: instruction::CreateConfidentialFeeMint {
                decimals: DECIMALS,
                basis_points: 250,
                maximum_fee: 5_000,
                withdraw_withheld_authority_elgamal_pubkey: pubkey,
            }
            .data(),
        }],
        &[&mint],
    );
    (mint, fee_authority_elgamal)
}

fn harvest_enabled(svm: &LiteSVM, mint: &Pubkey) -> bool {
    let acct = svm.get_account(mint).unwrap();
    let state = StateWithExtensions::<MintState>::unpack(&acct.data).unwrap();
    bool::from(
        state
            .get_extension::<ConfidentialTransferFeeConfig>()
            .unwrap()
            .harvest_to_mint_enabled,
    )
}

#[test]
fn the_mint_authority_controls_whether_accounts_may_harvest() {
    let (mut svm, payer) = setup();
    let (mint, _) = create_fee_mint(&mut svm, &payer);

    // Harvesting is permissionless by default, so anyone can push an account's
    // withheld fees to the mint. The mint authority can switch that off.
    assert!(harvest_enabled(&svm, &mint.pubkey()));

    send(
        &mut svm,
        &payer,
        &[
            disable_harvest_to_mint(&TOKEN_2022_PROGRAM_ID, &mint.pubkey(), &payer.pubkey(), &[])
                .unwrap(),
        ],
        &[],
    );
    assert!(!harvest_enabled(&svm, &mint.pubkey()));

    send(
        &mut svm,
        &payer,
        &[
            enable_harvest_to_mint(&TOKEN_2022_PROGRAM_ID, &mint.pubkey(), &payer.pubkey(), &[])
                .unwrap(),
        ],
        &[],
    );
    assert!(harvest_enabled(&svm, &mint.pubkey()));
}
/// Create a fee bearing confidential holder: a token account sized for all
/// three account extensions, initialized, and configured.
fn configure_fee_holder(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: &Pubkey,
    owner: &Keypair,
) -> Holder {
    let space = ExtensionType::try_calculate_account_len::<TokenAccountState>(&[
        ExtensionType::TransferFeeAmount,
        ExtensionType::ConfidentialTransferAccount,
        ExtensionType::ConfidentialTransferFeeAmount,
    ])
    .unwrap();
    let ta = Keypair::new();
    let lamports = svm.minimum_balance_for_rent_exemption(space);
    send(
        svm,
        payer,
        &[
            solana_system_interface::instruction::create_account(
                &payer.pubkey(),
                &ta.pubkey(),
                lamports,
                space as u64,
                &TOKEN_2022_PROGRAM_ID,
            ),
            initialize_account3(&TOKEN_2022_PROGRAM_ID, &ta.pubkey(), mint, &owner.pubkey())
                .unwrap(),
        ],
        &[&ta],
    );

    assert_eq!(read_public(svm, &ta.pubkey()).state, AccountState::Frozen);
    thaw(svm, payer, mint, &ta.pubkey());
    let (elgamal, aes) = derive_confidential_keys(owner, b"").unwrap();
    let proof = build_pubkey_validity_proof_data(&elgamal).unwrap();
    let ixs = ct_ix::configure_account(
        &TOKEN_2022_PROGRAM_ID,
        &ta.pubkey(),
        mint,
        &aes.encrypt(0).into(),
        65536,
        &owner.pubkey(),
        &[],
        ProofLocation::InstructionOffset(NonZeroI8::new(1).unwrap(), &proof),
    )
    .unwrap();
    send(svm, payer, &ixs, &[owner]);
    assert!(!bool::from(read_ct(svm, &ta.pubkey()).approved));
    approve_ct(svm, payer, mint, &ta.pubkey());
    assert!(bool::from(read_ct(svm, &ta.pubkey()).approved));

    Holder {
        account: ta.pubkey(),
        elgamal,
        aes,
    }
}

/// Read the withheld fee sitting on a token account. Encrypted under the fee
/// authority's key, so only that key can read it, not the holder's.
fn withheld_on_account(svm: &LiteSVM, account: &Pubkey, fee_authority: &ElGamalKeypair) -> u64 {
    let acct = svm.get_account(account).unwrap();
    let state = StateWithExtensions::<TokenAccountState>::unpack(&acct.data).unwrap();
    let ext = state
        .get_extension::<ConfidentialTransferFeeAmount>()
        .unwrap();
    let ciphertext: ElGamalCiphertext = ext.withheld_amount.try_into().unwrap();
    fee_authority.secret().decrypt_u32(&ciphertext).unwrap()
}

#[test]
fn a_confidential_transfer_with_fee_withholds_an_encrypted_fee() {
    let (mut svm, payer) = setup();
    let (mint, fee_authority) = create_fee_mint(&mut svm, &payer);

    let alice_owner = payer.insecure_clone();
    let bob_owner = Keypair::new();
    svm.airdrop(&bob_owner.pubkey(), 10_000_000_000).unwrap();

    let alice = configure_fee_holder(&mut svm, &payer, &mint.pubkey(), &alice_owner);
    let bob = configure_fee_holder(&mut svm, &payer, &mint.pubkey(), &bob_owner);

    // Fund alice and move it into her confidential available balance.
    send(
        &mut svm,
        &payer,
        &[mint_to(
            &TOKEN_2022_PROGRAM_ID,
            &mint.pubkey(),
            &alice.account,
            &payer.pubkey(),
            &[],
            100_000,
        )
        .unwrap()],
        &[],
    );
    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::DepositConfidential {
                token_account: alice.account,
                mint: mint.pubkey(),
                authority: payer.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
            }
            .to_account_metas(None),
            data: instruction::DepositConfidential {
                amount: 100_000,
                decimals: DECIMALS,
            }
            .data(),
        }],
        &[],
    );
    apply_pending(&mut svm, &payer, &alice, &alice_owner);

    let alice_available = available_balance(&read_ct(&svm, &alice.account), &alice.elgamal);
    assert_eq!(alice_available, 100_000);
    assert_eq!(withheld_on_account(&svm, &bob.account, &fee_authority), 0);

    // ---- the fee bearing transfer ----------------------------------------
    let transfer_amount = 10_000u64;
    let ct = read_ct(&svm, &alice.account);
    let current_available: ElGamalCiphertext = ct.available_balance.try_into().unwrap();
    let current_decryptable: AeCiphertext = ct.decryptable_available_balance.try_into().unwrap();
    let bob_pubkey: ElGamalPubkey = read_ct(&svm, &bob.account)
        .elgamal_pubkey
        .try_into()
        .unwrap();

    // Five proofs now. The two extra ones exist because the fee is
    // a percentage of an amount nobody can see:
    //
    //   percentage_with_cap  proves the fee was computed correctly from the
    //                        hidden transfer amount, at the mint's rate and
    //                        capped at the mint's maximum
    //   fee_ciphertext_validity
    //                        proves the withheld fee ciphertext is well formed
    //                        under both the destination and the fee authority
    //                        keys
    //
    // The range proof also widens from U128 to U256, because there are more
    // committed values to bound.
    let (bps, max_fee, expected_fee) = live_fee(&svm, &mint.pubkey(), transfer_amount);
    let proofs = transfer_with_fee_split_proof_data(
        &current_available,
        &current_decryptable,
        transfer_amount,
        &alice.elgamal,
        &alice.aes,
        &bob_pubkey,
        None,
        fee_authority.pubkey(),
        bps,
        max_fee,
    )
    .unwrap();

    let eq_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyCiphertextCommitmentEquality,
        &proofs.equality_proof_data,
    );
    let val_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyBatchedGroupedCiphertext3HandlesValidity,
        &proofs
            .transfer_amount_ciphertext_validity_proof_data_with_ciphertext
            .proof_data,
    );
    let pct_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyPercentageWithCap,
        &proofs.percentage_with_cap_proof_data,
    );
    let fee_val_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyBatchedGroupedCiphertext2HandlesValidity,
        &proofs.fee_ciphertext_validity_proof_data,
    );
    let range_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyBatchedRangeProofU256,
        &proofs.range_proof_data,
    );

    let new_alice_decryptable = alice.aes.encrypt(alice_available - transfer_amount);
    let ixs = ct_ix::transfer_with_fee(
        &TOKEN_2022_PROGRAM_ID,
        &alice.account,
        &mint.pubkey(),
        &bob.account,
        &new_alice_decryptable.into(),
        &proofs
            .transfer_amount_ciphertext_validity_proof_data_with_ciphertext
            .ciphertext_lo,
        &proofs
            .transfer_amount_ciphertext_validity_proof_data_with_ciphertext
            .ciphertext_hi,
        &alice_owner.pubkey(),
        &[],
        ProofLocation::ContextStateAccount(&eq_ctx),
        ProofLocation::ContextStateAccount(&val_ctx),
        ProofLocation::ContextStateAccount(&pct_ctx),
        ProofLocation::ContextStateAccount(&fee_val_ctx),
        ProofLocation::ContextStateAccount(&range_ctx),
    )
    .unwrap();
    send(&mut svm, &payer, &ixs, &[&alice_owner]);

    close_contexts(
        &mut svm,
        &payer,
        &[eq_ctx, val_ctx, pct_ctx, fee_val_ctx, range_ctx],
    );

    // ---- what the fee did -------------------------------------------------

    // The fee is withheld on the recipient's account, not deducted from the
    // sender. Alice is debited the full amount.
    let alice_after = available_balance(&read_ct(&svm, &alice.account), &alice.elgamal);
    assert_eq!(alice_after, alice_available - transfer_amount);

    // Bob receives the amount minus the fee, still in pending.
    let bob_pending = pending_balance(&read_ct(&svm, &bob.account), &bob.elgamal);
    println!("transfer={transfer_amount} fee={expected_fee} bob_pending={bob_pending}");
    assert_eq!(bob_pending, transfer_amount - expected_fee);

    // And the fee sits on bob's account, readable only by the fee authority.
    let withheld = withheld_on_account(&svm, &bob.account, &fee_authority);
    println!("withheld on bob's account = {withheld}");
    assert_eq!(withheld, expected_fee);

    // Bob cannot read it. The ciphertext is under the fee authority's key.
    let acct = svm.get_account(&bob.account).unwrap();
    let state = StateWithExtensions::<TokenAccountState>::unpack(&acct.data).unwrap();
    let raw: ElGamalCiphertext = state
        .get_extension::<ConfidentialTransferFeeAmount>()
        .unwrap()
        .withheld_amount
        .try_into()
        .unwrap();
    assert_ne!(bob.elgamal.secret().decrypt_u32(&raw), Some(expected_fee));

    apply_pending(&mut svm, &payer, &bob, &bob_owner);
    let bob_ct = read_ct(&svm, &bob.account);
    assert_eq!(
        available_balance(&bob_ct, &bob.elgamal),
        transfer_amount - expected_fee
    );
    println!(
        "bob after apply: available={}",
        transfer_amount - expected_fee
    );

    // ---- withdraw back to the public balance ------------------------------
    let withdraw_amount = 1_000u64;
    let bob_ct = read_ct(&svm, &bob.account);
    let bob_available = available_balance(&bob_ct, &bob.elgamal);
    let bob_current: ElGamalCiphertext = bob_ct.available_balance.try_into().unwrap();

    let wproofs =
        withdraw_proof_data(&bob_current, bob_available, withdraw_amount, &bob.elgamal).unwrap();

    let weq_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyCiphertextCommitmentEquality,
        &wproofs.equality_proof_data,
    );
    let wrange_ctx = stage_proof(
        &mut svm,
        &payer,
        ProofInstruction::VerifyBatchedRangeProofU64,
        &wproofs.range_proof_data,
    );

    let new_bob_decryptable = bob.aes.encrypt(bob_available - withdraw_amount);
    let ixs = ct_ix::withdraw(
        &TOKEN_2022_PROGRAM_ID,
        &bob.account,
        &mint.pubkey(),
        withdraw_amount,
        DECIMALS,
        &new_bob_decryptable.into(),
        &bob_owner.pubkey(),
        &[],
        ProofLocation::ContextStateAccount(&weq_ctx),
        ProofLocation::ContextStateAccount(&wrange_ctx),
    )
    .unwrap();
    send(&mut svm, &payer, &ixs, &[&bob_owner]);

    let recovered = close_contexts(&mut svm, &payer, &[weq_ctx, wrange_ctx]);
    println!("rent recovered from withdraw proofs = {recovered} lamports");

    let acct = svm.get_account(&bob.account).unwrap();
    let state = StateWithExtensions::<TokenAccountState>::unpack(&acct.data).unwrap();
    println!("bob public balance = {}", state.base.amount);
    assert_eq!(state.base.amount, withdraw_amount);

    let bob_ct = read_ct(&svm, &bob.account);
    assert_eq!(
        available_balance(&bob_ct, &bob.elgamal),
        transfer_amount - expected_fee - withdraw_amount
    );
    println!(
        "bob confidential available = {}",
        transfer_amount - expected_fee - withdraw_amount
    );
}

fn read_public(svm: &LiteSVM, account: &Pubkey) -> TokenAccountState {
    let acct = svm.get_account(account).unwrap();
    StateWithExtensions::<TokenAccountState>::unpack(&acct.data)
        .unwrap()
        .base
}

fn live_fee(svm: &LiteSVM, mint: &Pubkey, amount: u64) -> (u16, u64, u64) {
    let acct = svm.get_account(mint).unwrap();
    let state = StateWithExtensions::<MintState>::unpack(&acct.data).unwrap();
    let config = state.get_extension::<TransferFeeConfig>().unwrap();
    let epoch = svm.get_sysvar::<anchor_lang::prelude::Clock>().epoch;
    let fee = config.get_epoch_fee(epoch);
    (
        fee.transfer_fee_basis_points.into(),
        fee.maximum_fee.into(),
        config.calculate_epoch_fee(epoch, amount).unwrap(),
    )
}

fn thaw_ix(mint: &Pubkey, account: &Pubkey, authority: &Pubkey) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: accounts::ThawAfterKyc {
            token_account: *account,
            mint: *mint,
            freeze_authority: *authority,
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::ThawAfterKyc {}.data(),
    }
}
fn thaw(svm: &mut LiteSVM, payer: &Keypair, mint: &Pubkey, account: &Pubkey) {
    send(svm, payer, &[thaw_ix(mint, account, &payer.pubkey())], &[]);
}
fn approve_ct(svm: &mut LiteSVM, payer: &Keypair, mint: &Pubkey, account: &Pubkey) {
    let ix = Instruction {
        program_id: ID,
        accounts: accounts::ApproveConfidentialAccount {
            token_account: *account,
            mint: *mint,
            confidential_authority: payer.pubkey(),
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::ApproveConfidentialAccount {}.data(),
    };
    send(svm, payer, &[ix], &[]);
}
fn reject(svm: &mut LiteSVM, payer: &Keypair, ixs: &[Instruction], extra: &[&Keypair]) {
    let mut signers = vec![payer];
    for signer in extra {
        if !signers.iter().any(|s| s.pubkey() == signer.pubkey()) {
            signers.push(*signer);
        }
    }
    let mut tx = Transaction::new_unsigned(Message::new(ixs, Some(&payer.pubkey())));
    tx.try_sign(&signers, svm.latest_blockhash()).unwrap();
    assert!(svm.send_transaction(tx).is_err(), "unexpected success");
}
fn public_account(svm: &mut LiteSVM, payer: &Keypair, mint: &Pubkey, owner: &Pubkey) -> Pubkey {
    let account = Keypair::new();
    let space = ExtensionType::try_calculate_account_len::<TokenAccountState>(&[
        ExtensionType::TransferFeeAmount,
    ])
    .unwrap();
    let rent = svm.minimum_balance_for_rent_exemption(space);
    send(
        svm,
        payer,
        &[
            solana_system_interface::instruction::create_account(
                &payer.pubkey(),
                &account.pubkey(),
                rent,
                space as u64,
                &TOKEN_2022_PROGRAM_ID,
            ),
            initialize_account3(&TOKEN_2022_PROGRAM_ID, &account.pubkey(), mint, owner).unwrap(),
        ],
        &[&account],
    );
    account.pubkey()
}
fn assert_mint(svm: &LiteSVM, mint: &Pubkey, payer: &Pubkey, confidential: bool) {
    let acct = svm.get_account(mint).unwrap();
    let state = StateWithExtensions::<MintState>::unpack(&acct.data).unwrap();
    let mut expected = vec![
        ExtensionType::TransferFeeConfig,
        ExtensionType::MetadataPointer,
        ExtensionType::DefaultAccountState,
        ExtensionType::MintCloseAuthority,
    ];
    if confidential {
        expected.extend([
            ExtensionType::PermanentDelegate,
            ExtensionType::ConfidentialTransferMint,
            ExtensionType::ConfidentialTransferFeeConfig,
        ]);
    }
    let actual = state.get_extension_types().unwrap();
    assert_eq!(actual.len(), expected.len());
    for ext in &expected {
        assert!(actual.contains(ext));
    }
    assert_eq!(
        acct.data.len(),
        ExtensionType::try_calculate_account_len::<MintState>(&expected).unwrap()
    );
    assert_eq!(state.base.freeze_authority, Some(*payer).into());
    assert_eq!(
        state.get_extension::<DefaultAccountState>().unwrap().state,
        AccountState::Frozen as u8
    );
    assert_eq!(
        Option::<Pubkey>::from(
            state
                .get_extension::<MetadataPointer>()
                .unwrap()
                .metadata_address
        ),
        Some(*mint)
    );
    assert_eq!(
        Option::<Pubkey>::from(
            state
                .get_extension::<MintCloseAuthority>()
                .unwrap()
                .close_authority
        ),
        Some(*payer)
    );
    if confidential {
        assert!(!bool::from(
            state
                .get_extension::<ConfidentialTransferMint>()
                .unwrap()
                .auto_approve_new_accounts
        ));
        assert_eq!(
            Option::<Pubkey>::from(state.get_extension::<PermanentDelegate>().unwrap().delegate),
            Some(*payer)
        );
    }
}

#[test]
fn original_mint_kyc_and_public_fee() {
    let (mut svm, payer) = setup();
    let mint = Keypair::new();
    send(
        &mut svm,
        &payer,
        &[Instruction {
            program_id: ID,
            accounts: accounts::CreateMintWithFee {
                payer: payer.pubkey(),
                mint: mint.pubkey(),
                token_program: TOKEN_2022_PROGRAM_ID,
                system_program: system_program::ID,
            }
            .to_account_metas(None),
            data: instruction::CreateMintWithFee {
                decimals: DECIMALS,
                basis_points: FEE_BASIS_POINTS,
                maximum_fee: MAXIMUM_FEE,
            }
            .data(),
        }],
        &[&mint],
    );
    assert_mint(&svm, &mint.pubkey(), &payer.pubkey(), false);
    let alice = Keypair::new();
    let source = public_account(&mut svm, &payer, &mint.pubkey(), &alice.pubkey());
    let dest = public_account(&mut svm, &payer, &mint.pubkey(), &payer.pubkey());
    assert_eq!(read_public(&svm, &source).state, AccountState::Frozen);
    reject(
        &mut svm,
        &payer,
        &[thaw_ix(&mint.pubkey(), &source, &alice.pubkey())],
        &[&alice],
    );
    thaw(&mut svm, &payer, &mint.pubkey(), &source);
    assert_eq!(read_public(&svm, &dest).state, AccountState::Frozen);
    send(
        &mut svm,
        &payer,
        &[mint_to(
            &TOKEN_2022_PROGRAM_ID,
            &mint.pubkey(),
            &source,
            &payer.pubkey(),
            &[],
            100_000,
        )
        .unwrap()],
        &[],
    );
    let amount = 10_001;
    let transfer = Instruction {
        program_id: ID,
        accounts: accounts::TransferWithFee {
            source,
            mint: mint.pubkey(),
            destination: dest,
            authority: alice.pubkey(),
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::TransferWithFee { amount }.data(),
    };
    reject(&mut svm, &payer, &[transfer.clone()], &[&alice]);
    thaw(&mut svm, &payer, &mint.pubkey(), &dest);
    let (_, _, fee) = live_fee(&svm, &mint.pubkey(), amount);
    assert_eq!(fee, 251); // rounds up, not down
    send(&mut svm, &payer, &[transfer], &[&alice]);
    assert_eq!(read_public(&svm, &source).amount, 100_000 - amount);
    assert_eq!(read_public(&svm, &dest).amount, amount - fee);
    let acct = svm.get_account(&dest).unwrap();
    let state = StateWithExtensions::<TokenAccountState>::unpack(&acct.data).unwrap();
    assert_eq!(
        u64::from(
            state
                .get_extension::<TransferFeeAmount>()
                .unwrap()
                .withheld_amount
        ),
        fee
    );
    assert_mint(&svm, &mint.pubkey(), &payer.pubkey(), false);
}

#[test]
fn reissued_mint_and_seizure_gap() {
    let (mut svm, payer) = setup();
    let (mint, _) = create_fee_mint(&mut svm, &payer);
    assert_mint(&svm, &mint.pubkey(), &payer.pubkey(), true);
    let owner = Keypair::new();
    let holder = configure_fee_holder(&mut svm, &payer, &mint.pubkey(), &owner);
    let dest = public_account(&mut svm, &payer, &mint.pubkey(), &payer.pubkey());
    thaw(&mut svm, &payer, &mint.pubkey(), &dest);
    send(
        &mut svm,
        &payer,
        &[mint_to(
            &TOKEN_2022_PROGRAM_ID,
            &mint.pubkey(),
            &holder.account,
            &payer.pubkey(),
            &[],
            10_000,
        )
        .unwrap()],
        &[],
    );
    let deposit = Instruction {
        program_id: ID,
        accounts: accounts::DepositConfidential {
            token_account: holder.account,
            mint: mint.pubkey(),
            authority: owner.pubkey(),
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::DepositConfidential {
            amount: 8_000,
            decimals: DECIMALS,
        }
        .data(),
    };
    send(&mut svm, &payer, &[deposit], &[&owner]);
    apply_pending(&mut svm, &payer, &holder, &owner);
    let seize = |amount| Instruction {
        program_id: ID,
        accounts: accounts::PermanentDelegateSeize {
            source: holder.account,
            mint: mint.pubkey(),
            destination: dest,
            permanent_delegate: payer.pubkey(),
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::PermanentDelegateSeize {
            amount,
            decimals: DECIMALS,
        }
        .data(),
    };
    send(&mut svm, &payer, &[seize(2_000)], &[]); // no holder signature
    assert_eq!(read_public(&svm, &holder.account).amount, 0);
    assert_eq!(read_public(&svm, &dest).amount, 1_950);
    reject(&mut svm, &payer, &[seize(1)], &[]);
    assert_eq!(
        available_balance(&read_ct(&svm, &holder.account), &holder.elgamal),
        8_000
    );
}
