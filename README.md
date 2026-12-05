# RemitUSD — Token-2022 Remittance Stablecoin

**Turbin3 Builders Cohort | Q4 2026**  
Solana · Rust · Anchor · Token-2022 · LiteSVM

## Overview

RemitUSD is an educational stablecoin issuance prototype that explores how protocol-level fees, account-level compliance controls and confidential payments can coexist on Solana. It uses native Token-2022 extensions rather than implementing a custom token ledger. The project does not implement fiat reserves, redemption, real KYC or production regulatory compliance.

## Extension architecture

| Extension | Original mint | Reissued mint | Purpose |
| --- | --- | --- | --- |
| TransferFeeConfig | Yes | Yes | Protocol-level transfer fees |
| MetadataPointer | Yes | Yes | Points to the mint itself |
| DefaultAccountState | Yes | Yes | New token accounts start frozen |
| MintCloseAuthority | Yes | Yes | Close eligible zero-supply mints |
| PermanentDelegate | No | Yes | Seizure of eligible public balances |
| ConfidentialTransferMint | No | Yes | Encrypted balances and transfers; manual approval |
| ConfidentialTransferFeeConfig | No | Yes | Encrypted withheld fees |

Both mint creation instructions calculate fixed-size allocation with `ExtensionType::try_calculate_account_len::<MintState>` and initialize extensions before `InitializeMint2`. The issuer is the mint, freeze, fee and close authority in this demonstration. Production deployments should separate these roles.

**Metadata limitation:** the current `lib.rs` initializes a self-referencing MetadataPointer, not the actual variable-length TokenMetadata record. Initializing the name, symbol and URI after `InitializeMint2` with adequate rent funding is outstanding. The pointer alone does not satisfy the full on-chain metadata objective.

## Public transfers and KYC

`transfer_with_fee` reads the mint using `StateWithExtensions`, retrieves the current epoch and calculates the expected fee with `calculate_epoch_fee(epoch, amount)`. It invokes `transfer_checked_with_fee`, which verifies the expected fee against the active configuration. Fees round up in base units and are capped by the configured maximum.

The test configuration uses two decimals, 250 basis points (2.5%) and a maximum fee of 5,000 base units (50 tokens). For a transfer of 100.01 tokens, the fee is 2.51 tokens and the recipient receives 97.50 tokens.

New token accounts are frozen. After simulated off-chain KYC, the freeze authority invokes `thaw_after_kyc` for an individual account. This does not change the mint's default state or thaw other accounts.

## Confidential lifecycle

The reissued mint is a new mint address, not an in-place upgrade or automatic migration of the original supply. Confidential accounts require manual approval.

1. Create token accounts with sufficient space for the required account extensions.
2. Thaw each account after simulated KYC.
3. Derive owner-controlled ElGamal and authenticated-encryption keys off-chain.
4. Configure each account using its owner's signature and a public-key validity proof.
5. Obtain explicit approval from the confidential transfer authority.
6. Mint public tokens and deposit into the confidential pending balance.
7. Apply pending balance to make funds available for confidential spending.
8. Generate five proofs for a confidential transfer with fees and verify them in proof context accounts.
9. Execute the confidential transfer. The recipient receives the net amount in pending balance; the withheld fee is encrypted.
10. Apply the recipient's pending balance before generating withdrawal proofs and withdrawing to the public balance.
11. Close temporary proof context accounts to recover rent.

Proof generation and secret-key operations happen in the Rust client, not in the Anchor program. The Token-2022 and ZK ElGamal Proof programs enforce the cryptographic rules. Deposit and withdrawal amounts remain public; confidential transfers conceal amounts, not necessarily participant addresses.

## Regulatory seizure versus privacy

PermanentDelegate can transfer eligible public balances without the holder signing. It cannot use an ordinary transfer to spend encrypted confidential balances. For example, a wallet with 20 public tokens and 80 confidential tokens permits seizure of the 20 public tokens (subject to account restrictions), but the remaining 80 are not accessible through that mechanism. Freezing can restrict activity but is not equivalent to confiscation. Manual approval controls entry into the confidential system, not recovery of encrypted funds. An optional auditor key provides transfer-amount visibility, not spending authority; this prototype does not configure one.

This is the central compliance gap: native confidentiality and permanent delegation can coexist, but they do not provide universal issuer seizure of confidential funds.

## Project structure

```text
programs/t22/
  Cargo.toml
  src/lib.rs
  tests/confidential.rs
Anchor.toml
Cargo.toml
README.md
```

The test path assumes the existing integration test belongs to the `t22` program crate, as indicated by its compiled-program path. Retain your existing dependency aliases (`t22new`, `zk`, `zkif`, `proofgen`, `proofext`) and compatible LiteSVM version.

## Build and test

From the workspace root:

```bash
anchor build
cargo test -p t22 --test remittance_tests -- --nocapture
```

The test suite loads `target/deploy/t22.so`. LiteSVM must provide compatible Token-2022 and ZK ElGamal Proof programs with confidential functionality enabled. If your installed version does not, configure compatible program binaries or a supported test environment. Do not deploy this educational prototype with real funds.

## Test screenshot
![Test passing](./token-22%20tests%20screenshot.png)

## Test coverage

| Test | Intended verification |
| --- | --- |
| `original_mint_kyc_and_public_fee` | Four extensions, correct size and authorities, frozen accounts, unauthorized thaw rejection, individual thaw, rounded live fee and withheld balance |
| `reissued_mint_and_seizure_gap` | Seven extensions, manual approval, public seizure without holder signature, encrypted balance unaffected |
| `a_confidential_transfer_with_fee_withholds_an_encrypted_fee` | Configure, approve, deposit, apply, confidential transfer with fee, recipient apply, withdrawal and proof cleanup |
| `a_tampered_proof_is_rejected` | Invalid cryptographic proof rejected |
| `the_mint_authority_controls_whether_accounts_may_harvest` | Issuer controls confidential fee harvesting policy |

The tests use `StateWithExtensions` for mint and token account state. They are not a complete security audit. Additional coverage is needed for actual ATA creation by a third party, unauthorized confidential configuration and approval, epoch transitions, maximum fee caps, metadata initialization, fee collection and mint closure.

## Submission evidence

Test execution status: **not yet verified**. Run the commands above locally and capture the actual terminal output after all tests pass. Save the screenshot as `screenshots/tests-passing.png` and add it here before submission. No passing result is claimed in advance.

## References

- [Solana Token Extensions](https://solana.com/developers/docs/tokens/extensions)
- [Token-2022 source](https://github.com/solana-program/token-2022)
- [LiteSVM](https://github.com/LiteSVM/litesvm)
- [Anchor](https://www.anchor-lang.com/)
