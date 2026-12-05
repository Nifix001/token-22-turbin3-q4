
use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;

use anchor_spl::token_interface::{
    initialize_mint2,
    mint_close_authority_initialize,
    spl_token_2022,
    transfer_fee_initialize,
    InitializeMint2,
    MintCloseAuthorityInitialize,
    TransferFeeInitialize,
};

use spl_token_2022::{
    extension::{
        confidential_transfer::{
            instruction as confidential_instruction,
            DecryptableBalance,
            ConfidentialTransferMint,
            ConfidentialTransferAccount,
        },
        confidential_transfer_fee::instruction
            as confidential_fee_instruction,
        default_account_state::{
            instruction as default_state_instruction,
            DefaultAccountState,
        },
        metadata_pointer::instruction
            as metadata_pointer_instruction,
        transfer_fee::{
            instruction as transfer_fee_instruction,
            TransferFeeConfig,
        },
        BaseStateWithExtensions,
        ExtensionType,
        StateWithExtensions,
    },
    state::{
        Mint as MintState,
        Account as TokenAccountState,
        AccountState,
    },
};

declare_id!("B5qHVTeUwPPooSnQn51Sx66tM2fNqpS4ziDeB1Na6MKC");

pub const AE_CIPHERTEXT_LEN: usize = 36;

// ============================================================
// EXTENSION CONFIGURATIONS
// ============================================================

// Task 1: Original remittance stablecoin.
pub const ORIGINAL_EXTENSIONS: &[ExtensionType] = &[
    ExtensionType::TransferFeeConfig,
    ExtensionType::MetadataPointer,
    ExtensionType::DefaultAccountState,
    ExtensionType::MintCloseAuthority,
];

// Task 5: Reissued confidential and seizable stablecoin.
pub const CONFIDENTIAL_EXTENSIONS: &[ExtensionType] = &[
    ExtensionType::TransferFeeConfig,
    ExtensionType::MetadataPointer,
    ExtensionType::DefaultAccountState,
    ExtensionType::MintCloseAuthority,
    ExtensionType::PermanentDelegate,
    ExtensionType::ConfidentialTransferMint,
    ExtensionType::ConfidentialTransferFeeConfig,
];

// ============================================================
// PROGRAM INSTRUCTIONS
// ============================================================

#[program]
pub mod t22 {
    use super::*;

    // ========================================================
    // TASK 1: CREATE THE ORIGINAL REMITTANCE STABLECOIN
    // ========================================================

    pub fn create_mint_with_fee(
        ctx: Context<CreateMintWithFee>,
        decimals: u8,
        basis_points: u16,
        maximum_fee: u64,
    ) -> Result<()> {
        require!(
            basis_points <= 10_000,
            MintError::InvalidBasisPoints
        );

        let mint_info = ctx.accounts.mint.to_account_info();
        let payer_info = ctx.accounts.payer.to_account_info();
        let token_program_info =
            ctx.accounts.token_program.to_account_info();

        // Calculate the space required by all four extensions.
        let space =
            ExtensionType::try_calculate_account_len::<MintState>(
                ORIGINAL_EXTENSIONS,
            )?;

        // Allocate the mint account.
        allocate_mint(
            &payer_info,
            &mint_info,
            ctx.accounts.system_program.key(),
            ctx.accounts.token_program.key(),
            space,
        )?;

        // Initialize all four extensions BEFORE InitializeMint2.
        initialize_base_extensions(
            &mint_info,
            &token_program_info,
            &ctx.accounts.payer.key(),
            basis_points,
            maximum_fee,
        )?;

        // Initialize the base mint.
        // The payer is both mint authority and freeze authority.
        initialize_mint2(
            CpiContext::new(
                ctx.accounts.token_program.key(),
                InitializeMint2 {
                    mint: mint_info,
                },
            ),
            decimals,
            &ctx.accounts.payer.key(),
            Some(&ctx.accounts.payer.key()),
        )?;

        msg!("Original remittance stablecoin created");
        msg!("Mint: {}", ctx.accounts.mint.key());
        msg!("Mint space: {} bytes", space);
        msg!("Transfer fee: {} basis points", basis_points);
        msg!("Maximum fee: {}", maximum_fee);
        msg!("Default account state: Frozen");

        Ok(())
    }

    // ========================================================
    // TASK 2: TRANSFER WITH EPOCH-BASED FEE
    // ========================================================

    pub fn transfer_with_fee(
        ctx: Context<TransferWithFee>,
        amount: u64,
    ) -> Result<()> {
        let expected_fee = execute_transfer_with_fee(
            &ctx.accounts.source.to_account_info(),
            &ctx.accounts.mint.to_account_info(),
            &ctx.accounts.destination.to_account_info(),
            &ctx.accounts.authority.to_account_info(),
            &ctx.accounts.token_program.to_account_info(),
            amount,
            None,
        )?;

        msg!("Transferred amount: {}", amount);
        msg!("Expected fee: {}", expected_fee);
        msg!(
            "Recipient receives: {}",
            amount
                .checked_sub(expected_fee)
                .ok_or(MintError::ArithmeticError)?
        );

        Ok(())
    }

    // ========================================================
    // TASK 3: READ MINT STATE THROUGH STATEWITHEXTENSIONS
    // ========================================================

    pub fn assert_supported_mint(
        ctx: Context<AssertSupportedMint>,
    ) -> Result<()> {
        let mint_info = ctx.accounts.mint.to_account_info();
        let data = mint_info.try_borrow_data()?;

        let state =
            StateWithExtensions::<MintState>::unpack(&data)?;

        let extensions = state.get_extension_types()?;

        // Determine whether this is the original or reissued mint.
        let is_confidential = extensions.contains(
            &ExtensionType::ConfidentialTransferMint,
        );

        let required_extensions = if is_confidential {
            CONFIDENTIAL_EXTENSIONS
        } else {
            ORIGINAL_EXTENSIONS
        };

        // Ensure every required extension exists.
        for extension in required_extensions {
            require!(
                extensions.contains(extension),
                MintError::MissingRequiredExtension
            );
        }

        // Reject unexpected extensions.
        // TokenMetadata is permitted because it is initialized
        // separately after the base mint.
        for extension in &extensions {
            require!(
                required_extensions.contains(extension)
                    || *extension == ExtensionType::TokenMetadata,
                MintError::UnsupportedExtension
            );
        }

        let fee_config =
            state.get_extension::<TransferFeeConfig>()?;

        let current_epoch = Clock::get()?.epoch;
        let active_fee = fee_config.get_epoch_fee(current_epoch);

        let basis_points =
            u16::from(active_fee.transfer_fee_basis_points);

        let maximum_fee = u64::from(active_fee.maximum_fee);

        let default_state =
            state.get_extension::<DefaultAccountState>()?;

        msg!("Mint: {}", ctx.accounts.mint.key());
        msg!("Decimals: {}", state.base.decimals);
        msg!("Supply: {}", state.base.supply);
        msg!("Current epoch: {}", current_epoch);
        msg!("Active fee: {} basis points", basis_points);
        msg!("Maximum fee: {}", maximum_fee);
        msg!("Default account state: {}", default_state.state);
        msg!("Extensions: {:?}", extensions);

        if is_confidential {
            let confidential_config =
                state.get_extension::<ConfidentialTransferMint>()?;

            msg!(
                "Auto approve: {}",
                bool::from(
                    confidential_config.auto_approve_new_accounts
                )
            );
        }

        Ok(())
    }

    // Read token account state without using raw unpack.

    pub fn read_token_account(
        ctx: Context<ReadTokenAccount>,
    ) -> Result<()> {
        let account_info =
            ctx.accounts.token_account.to_account_info();

        let data = account_info.try_borrow_data()?;

        let state =
            StateWithExtensions::<TokenAccountState>::unpack(
                &data,
            )?;

        msg!("Token account: {}", account_info.key());
        msg!("Mint: {}", state.base.mint);
        msg!("Owner: {}", state.base.owner);
        msg!("Public balance: {}", state.base.amount);
        msg!("Account state: {:?}", state.base.state);
        msg!("Extensions: {:?}", state.get_extension_types()?);

        if let Ok(confidential) =
            state.get_extension::<ConfidentialTransferAccount>()
        {
            msg!(
                "Confidential account approved: {}",
                bool::from(confidential.approved)
            );

            msg!(
                "Pending credit counter: {}",
                u64::from(
                    confidential.pending_balance_credit_counter
                )
            );
        }

        Ok(())
    }

    // ========================================================
    // TASK 4: THAW AN INDIVIDUAL ACCOUNT AFTER KYC
    // ========================================================

    pub fn thaw_after_kyc(
        ctx: Context<ThawAfterKyc>,
    ) -> Result<()> {
        let token_program_id = ctx.accounts.token_program.key();

        let ix = spl_token_2022::instruction::thaw_account(
            &token_program_id,
            &ctx.accounts.token_account.key(),
            &ctx.accounts.mint.key(),
            &ctx.accounts.freeze_authority.key(),
            &[],
        )?;

        invoke(
            &ix,
            &[
                ctx.accounts.token_account.to_account_info(),
                ctx.accounts.mint.to_account_info(),
                ctx.accounts.freeze_authority.to_account_info(),
                ctx.accounts.token_program.to_account_info(),
            ],
        )?;

        msg!("KYC approval successful");
        msg!(
            "Token account thawed: {}",
            ctx.accounts.token_account.key()
        );

        // The mint's default account state remains Frozen.

        Ok(())
    }

    // ========================================================
    // TASK 5: REISSUE CONFIDENTIAL AND SEIZABLE MINT
    // ========================================================

    pub fn create_confidential_fee_mint(
        ctx: Context<CreateConfidentialFeeMint>,
        decimals: u8,
        basis_points: u16,
        maximum_fee: u64,
        withdraw_withheld_authority_elgamal_pubkey: [u8; 32],
    ) -> Result<()> {
        require!(
            basis_points <= 10_000,
            MintError::InvalidBasisPoints
        );

        let mint_info = ctx.accounts.mint.to_account_info();
        let payer_info = ctx.accounts.payer.to_account_info();
        let program_info =
            ctx.accounts.token_program.to_account_info();

        let mint_key = ctx.accounts.mint.key();
        let payer_key = ctx.accounts.payer.key();
        let token_program_id = ctx.accounts.token_program.key();

        // Calculate space for ALL seven fixed-size extensions.
        let space =
            ExtensionType::try_calculate_account_len::<MintState>(
                CONFIDENTIAL_EXTENSIONS,
            )?;

        allocate_mint(
            &payer_info,
            &mint_info,
            ctx.accounts.system_program.key(),
            token_program_id,
            space,
        )?;

        // Carry forward all four original extensions.
        initialize_base_extensions(
            &mint_info,
            &program_info,
            &payer_key,
            basis_points,
            maximum_fee,
        )?;

        let infos = [
            mint_info.clone(),
            program_info.clone(),
        ];

        // Extension 5: PermanentDelegate.
        //
        // The payer becomes the regulatory seizure authority.

        let permanent_delegate_ix =
            spl_token_2022::instruction::initialize_permanent_delegate(
                &token_program_id,
                &mint_key,
                &payer_key,
            )?;

        invoke(&permanent_delegate_ix, &infos)?;

        // Extension 6: ConfidentialTransferMint.
        //
        // false means MANUAL approval.
        // None means no auditor ElGamal public key.

        let confidential_ix =
            confidential_instruction::initialize_mint(
                &token_program_id,
                &mint_key,
                Some(payer_key),
                false,
                None,
            )?;

        invoke(&confidential_ix, &infos)?;

        // Extension 7: ConfidentialTransferFeeConfig.
        //
        // Required to preserve transfer fees on confidential
        // transfers.

        let confidential_fee_ix =
            confidential_fee_instruction::
                initialize_confidential_transfer_fee_config(
                    &token_program_id,
                    &mint_key,
                    Some(payer_key),
                    &withdraw_withheld_authority_elgamal_pubkey
                        .into(),
                )?;

        invoke(&confidential_fee_ix, &infos)?;

        // Initialize the base mint LAST.
        initialize_mint2(
            CpiContext::new(
                token_program_id,
                InitializeMint2 {
                    mint: mint_info,
                },
            ),
            decimals,
            &payer_key,
            Some(&payer_key),
        )?;

        msg!("Reissued confidential stablecoin created");
        msg!("Mint: {}", mint_key);
        msg!("Mint space: {} bytes", space);
        msg!("Permanent delegate: {}", payer_key);
        msg!("Confidential approval policy: Manual");
        msg!("Default account state: Frozen");

        Ok(())
    }

    // ========================================================
    // TASK 5: PERMANENT DELEGATE SEIZURE
    // ========================================================

    pub fn permanent_delegate_seize(
        ctx: Context<PermanentDelegateSeize>,
        amount: u64,
        decimals: u8,
    ) -> Result<()> {
        // Verify that the signer really is the permanent delegate.
        {
            let mint_info = ctx.accounts.mint.to_account_info();
            let data = mint_info.try_borrow_data()?;

            let state =
                StateWithExtensions::<MintState>::unpack(&data)?;

            let delegate = state.get_extension::<
                spl_token_2022::extension::permanent_delegate::
                    PermanentDelegate,
            >()?;

            let configured_delegate: Option<Pubkey> =
                delegate.delegate.into();

            require!(
                configured_delegate
                    == Some(ctx.accounts.permanent_delegate.key()),
                MintError::InvalidPermanentDelegate
            );
        }

        // Uses the same epoch-aware transfer fee logic.
        //
        // The holder is not required to sign.
        // This only accesses the ordinary public balance.

        let fee = execute_transfer_with_fee(
            &ctx.accounts.source.to_account_info(),
            &ctx.accounts.mint.to_account_info(),
            &ctx.accounts.destination.to_account_info(),
            &ctx.accounts.permanent_delegate.to_account_info(),
            &ctx.accounts.token_program.to_account_info(),
            amount,
            Some(decimals),
        )?;

        msg!("Public tokens seized: {}", amount);
        msg!("Transfer fee: {}", fee);

        Ok(())
    }

    // ========================================================
    // TASK 6: MANUALLY APPROVE CONFIDENTIAL ACCOUNT
    // ========================================================

    pub fn approve_confidential_account(
        ctx: Context<ApproveConfidentialAccount>,
    ) -> Result<()> {
        let ix = confidential_instruction::approve_account(
            &ctx.accounts.token_program.key(),
            &ctx.accounts.token_account.key(),
            &ctx.accounts.mint.key(),
            &ctx.accounts.confidential_authority.key(),
            &[],
        )?;

        invoke(
            &ix,
            &[
                ctx.accounts.token_account.to_account_info(),
                ctx.accounts.mint.to_account_info(),
                ctx.accounts.confidential_authority.to_account_info(),
                ctx.accounts.token_program.to_account_info(),
            ],
        )?;

        msg!(
            "Confidential account approved: {}",
            ctx.accounts.token_account.key()
        );

        Ok(())
    }

    // ========================================================
    // TASK 6: DEPOSIT CONFIDENTIAL TOKENS
    // ========================================================

    pub fn deposit_confidential(
        ctx: Context<DepositConfidential>,
        amount: u64,
        decimals: u8,
    ) -> Result<()> {
        let ix = confidential_instruction::deposit(
            &ctx.accounts.token_program.key(),
            &ctx.accounts.token_account.key(),
            &ctx.accounts.mint.key(),
            amount,
            decimals,
            &ctx.accounts.authority.key(),
            &[],
        )?;

        invoke(
            &ix,
            &[
                ctx.accounts.token_account.to_account_info(),
                ctx.accounts.mint.to_account_info(),
                ctx.accounts.authority.to_account_info(),
                ctx.accounts.token_program.to_account_info(),
            ],
        )?;

        msg!("Deposited {} into confidential pending balance", amount);

        Ok(())
    }

    // ========================================================
    // TASK 6: APPLY PENDING BALANCE
    // ========================================================

    pub fn apply_pending_balance(
        ctx: Context<ApplyPendingBalance>,
        expected_pending_balance_credit_counter: u64,
        new_decryptable_available_balance: [u8; AE_CIPHERTEXT_LEN],
    ) -> Result<()> {
        let balance = DecryptableBalance::from(
            new_decryptable_available_balance,
        );

        let ix = confidential_instruction::apply_pending_balance(
            &ctx.accounts.token_program.key(),
            &ctx.accounts.token_account.key(),
            expected_pending_balance_credit_counter,
            &balance,
            &ctx.accounts.authority.key(),
            &[],
        )?;

        invoke(
            &ix,
            &[
                ctx.accounts.token_account.to_account_info(),
                ctx.accounts.authority.to_account_info(),
                ctx.accounts.token_program.to_account_info(),
            ],
        )?;

        msg!("Pending confidential balance applied");

        Ok(())
    }

    // ========================================================
    // OPTIONAL: CLOSE A DECOMMISSIONED MINT
    // ========================================================

    pub fn close_mint(
        ctx: Context<CloseMint>,
    ) -> Result<()> {
        {
            let mint_info = ctx.accounts.mint.to_account_info();
            let data = mint_info.try_borrow_data()?;

            let state =
                StateWithExtensions::<MintState>::unpack(&data)?;

            require!(
                state.base.supply == 0,
                MintError::NonZeroSupply
            );
        }

        let ix = spl_token_2022::instruction::close_account(
            &ctx.accounts.token_program.key(),
            &ctx.accounts.mint.key(),
            &ctx.accounts.destination.key(),
            &ctx.accounts.close_authority.key(),
            &[],
        )?;

        invoke(
            &ix,
            &[
                ctx.accounts.mint.to_account_info(),
                ctx.accounts.destination.to_account_info(),
                ctx.accounts.close_authority.to_account_info(),
                ctx.accounts.token_program.to_account_info(),
            ],
        )?;

        msg!("Decommissioned mint closed");

        Ok(())
    }
}

// ============================================================
// INTERNAL HELPER FUNCTIONS
// ============================================================

// Allocate a new account owned by Token-2022.

fn allocate_mint<'info>(
    payer: &AccountInfo<'info>,
    mint: &AccountInfo<'info>,
    system_program_id: Pubkey,
    token_program_id: Pubkey,
    space: usize,
) -> Result<()> {
    let lamports = Rent::get()?.minimum_balance(space);

    anchor_lang::system_program::create_account(
        CpiContext::new(
            system_program_id,
            anchor_lang::system_program::CreateAccount {
                from: payer.clone(),
                to: mint.clone(),
            },
        ),
        lamports,
        space as u64,
        &token_program_id,
    )?;

    Ok(())
}

// Initialize the four extensions shared by both stablecoins.

fn initialize_base_extensions<'info>(
    mint: &AccountInfo<'info>,
    token_program: &AccountInfo<'info>,
    authority: &Pubkey,
    basis_points: u16,
    maximum_fee: u64,
) -> Result<()> {
    let token_program_id = *token_program.key;
    let mint_key = *mint.key;

    let infos = [
        mint.clone(),
        token_program.clone(),
    ];

    // --------------------------------------------------------
    // Extension 1: TransferFeeConfig
    // --------------------------------------------------------

    transfer_fee_initialize(
        CpiContext::new(
            token_program_id,
            TransferFeeInitialize {
                token_program_id: token_program.clone(),
                mint: mint.clone(),
            },
        ),
        Some(authority),
        Some(authority),
        basis_points,
        maximum_fee,
    )?;

    // --------------------------------------------------------
    // Extension 2: MetadataPointer
    // --------------------------------------------------------

    let metadata_ix = metadata_pointer_instruction::initialize(
        &token_program_id,
        &mint_key,
        Some(*authority),
        Some(mint_key),
    )?;

    invoke(&metadata_ix, &infos)?;

    // --------------------------------------------------------
    // Extension 3: DefaultAccountState
    // --------------------------------------------------------

    let default_state_ix =
        default_state_instruction::initialize_default_account_state(
            &token_program_id,
            &mint_key,
            &AccountState::Frozen,
        )?;

    invoke(&default_state_ix, &infos)?;

    // --------------------------------------------------------
    // Extension 4: MintCloseAuthority
    // --------------------------------------------------------

    mint_close_authority_initialize(
        CpiContext::new(
            token_program_id,
            MintCloseAuthorityInitialize {
                token_program_id: token_program.clone(),
                mint: mint.clone(),
            },
        ),
        Some(authority),
    )?;

    Ok(())
}

// Shared transfer implementation for ordinary transfers
// and permanent delegate seizures.

fn execute_transfer_with_fee<'info>(
    source: &AccountInfo<'info>,
    mint: &AccountInfo<'info>,
    destination: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    token_program: &AccountInfo<'info>,
    amount: u64,
    supplied_decimals: Option<u8>,
) -> Result<u64> {
    let current_epoch = Clock::get()?.epoch;

    // The borrow ends before the CPI is executed.
    let (decimals, expected_fee) = {
        let data = mint.try_borrow_data()?;

        let state =
            StateWithExtensions::<MintState>::unpack(&data)?;

        let fee_config =
            state.get_extension::<TransferFeeConfig>()?;

        let expected_fee = fee_config
            .calculate_epoch_fee(current_epoch, amount)
            .ok_or(MintError::FeeCalculationFailed)?;

        (state.base.decimals, expected_fee)
    };

    if let Some(value) = supplied_decimals {
        require!(
            value == decimals,
            MintError::InvalidDecimals
        );
    }

    let ix =
        transfer_fee_instruction::transfer_checked_with_fee(
            token_program.key,
            source.key,
            mint.key,
            destination.key,
            authority.key,
            &[],
            amount,
            decimals,
            expected_fee,
        )?;

    invoke(
        &ix,
        &[
            source.clone(),
            mint.clone(),
            destination.clone(),
            authority.clone(),
            token_program.clone(),
        ],
    )?;

    Ok(expected_fee)
}

// ============================================================
// ACCOUNT CONTEXTS
// ============================================================

#[derive(Accounts)]
pub struct CreateMintWithFee<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,

    /// CHECK: Allocated and initialized in the instruction.
    #[account(mut, signer)]
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Restricted exclusively to Token-2022.
    #[account(address = spl_token_2022::ID)]
    pub token_program: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct CreateConfidentialFeeMint<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,

    /// CHECK: Allocated and initialized in the instruction.
    #[account(mut, signer)]
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Restricted exclusively to Token-2022.
    #[account(address = spl_token_2022::ID)]
    pub token_program: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct TransferWithFee<'info> {
    /// CHECK: Validated by Token-2022 during the transfer.
    #[account(mut, owner = token_program.key())]
    pub source: UncheckedAccount<'info>,

    /// CHECK: Parsed using StateWithExtensions.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Validated by Token-2022 during the transfer.
    #[account(mut, owner = token_program.key())]
    pub destination: UncheckedAccount<'info>,

    pub authority: Signer<'info>,

    /// CHECK: Restricted exclusively to Token-2022.
    #[account(address = spl_token_2022::ID)]
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct AssertSupportedMint<'info> {
    /// CHECK: Parsed and validated using StateWithExtensions.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Restricted exclusively to Token-2022.
    #[account(address = spl_token_2022::ID)]
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct ReadTokenAccount<'info> {
    /// CHECK: Parsed using StateWithExtensions.
    #[account(owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,

    /// CHECK: Restricted exclusively to Token-2022.
    #[account(address = spl_token_2022::ID)]
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct ThawAfterKyc<'info> {
    /// CHECK: Validated by Token-2022.
    #[account(mut, owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,

    /// CHECK: Validated by Token-2022.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,

    pub freeze_authority: Signer<'info>,

    /// CHECK: Restricted exclusively to Token-2022.
    #[account(address = spl_token_2022::ID)]
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct PermanentDelegateSeize<'info> {
    /// CHECK: Validated by Token-2022.
    #[account(mut, owner = token_program.key())]
    pub source: UncheckedAccount<'info>,

    /// CHECK: Parsed using StateWithExtensions.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Validated by Token-2022.
    #[account(mut, owner = token_program.key())]
    pub destination: UncheckedAccount<'info>,

    pub permanent_delegate: Signer<'info>,

    /// CHECK: Restricted exclusively to Token-2022.
    #[account(address = spl_token_2022::ID)]
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct ApproveConfidentialAccount<'info> {
    /// CHECK: Validated by Token-2022.
    #[account(mut, owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,

    /// CHECK: Validated by Token-2022.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,

    pub confidential_authority: Signer<'info>,

    /// CHECK: Restricted exclusively to Token-2022.
    #[account(address = spl_token_2022::ID)]
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct DepositConfidential<'info> {
    /// CHECK: Validated by Token-2022.
    #[account(mut, owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,

    /// CHECK: Validated by Token-2022.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,

    pub authority: Signer<'info>,

    /// CHECK: Restricted exclusively to Token-2022.
    #[account(address = spl_token_2022::ID)]
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct ApplyPendingBalance<'info> {
    /// CHECK: Validated by Token-2022.
    #[account(mut, owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,

    pub authority: Signer<'info>,

    /// CHECK: Restricted exclusively to Token-2022.
    #[account(address = spl_token_2022::ID)]
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct CloseMint<'info> {
    /// CHECK: Parsed and validated before closing.
    #[account(mut, owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,

    /// CHECK: Receives the recovered rent.
    #[account(mut)]
    pub destination: UncheckedAccount<'info>,

    pub close_authority: Signer<'info>,

    /// CHECK: Restricted exclusively to Token-2022.
    #[account(address = spl_token_2022::ID)]
    pub token_program: UncheckedAccount<'info>,
}

// ============================================================
// CUSTOM ERRORS
// ============================================================

#[error_code]
pub enum MintError {
    #[msg("Mint contains an unsupported extension")]
    UnsupportedExtension,

    #[msg("Mint is missing a required extension")]
    MissingRequiredExtension,

    #[msg("Unable to calculate the current epoch transfer fee")]
    FeeCalculationFailed,

    #[msg("Basis points must not exceed 10000")]
    InvalidBasisPoints,

    #[msg("Arithmetic operation failed")]
    ArithmeticError,

    #[msg("Signer is not the configured permanent delegate")]
    InvalidPermanentDelegate,

    #[msg("Provided decimals do not match the mint decimals")]
    InvalidDecimals,

    #[msg("Mint cannot be closed while its supply is nonzero")]
    NonZeroSupply,
}
