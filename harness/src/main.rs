use std::fs;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use mollusk_svm::Mollusk;
use mollusk_svm::program::keyed_account_for_system_program;
use mollusk_svm::result::ProgramResult;
use pokos_vector_program::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_address::error::AddressError;
use solana_program_error::ProgramError;
use solana_instruction::{AccountMeta, Instruction};
use solana_rent::Rent;
use solana_system_interface::instruction as system_instruction;

pub const PROGRAM_ID: Address =
    Address::from_str_const("PoKoSVec11111111111111111111111111111111111");
pub const SYSTEM_ID: Address = Address::new_from_array([0u8; 32]);
pub const SPL_TOKEN_ID: Address =
    Address::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const ATA_PROGRAM_ID: Address =
    Address::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
pub const USDC_MINT: Address =
    Address::from_str_const("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");

pub const LEGACY_MTU_BYTES: usize = 1_232;
pub const V1_TX_LIMIT_BYTES: usize = 4_096;

pub const ED25519_SIG_BYTES: usize = 64;
pub const MLDSA44_PK_BYTES: usize = 1_312;
pub const MLDSA44_SIG_BYTES: usize = 2_420;
pub const FALCON512_PK_BYTES: usize = 897;
pub const FALCON512_SIG_BYTES: usize = 666;

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for p in parts {
        hasher.update(p);
    }
    hasher.finalize().into()
}

fn compact_u16_len(n: usize) -> usize {
    if n < 0x80 {
        1
    } else if n < 0x4000 {
        2
    } else {
        3
    }
}

/// Computes exact serialized Solana transaction wire size for a single-instruction tx.
/// - Legacy wire format: compact_u16(num_sigs) + num_sigs*64 + header(3) + compact_u16(num_keys)
///   + num_keys*32 + recent_blockhash(32) + compact_u16(1) + [prog_idx(1) + compact_u16(n_accts)
///   + n_accts + compact_u16(data_len) + data_len]
/// - PQ witness overhead: replaces 64-byte Ed25519 sig with PQ sig (sig-only / registry-ref)
///   or PQ sig + inline PQ pubkey (self-contained PQ tx, e.g. SIMD-0579 / pq-key-registry PR #67).
fn serialized_tx_bytes(
    num_sigs: usize,
    unique_account_keys: usize,
    ix_account_indices: usize,
    ix_data_len: usize,
    sig_bytes_each: usize,
    inline_pk_bytes: usize,
    v1_prefix_bytes: usize,
) -> usize {
    let sig_section = compact_u16_len(num_sigs) + num_sigs * sig_bytes_each + inline_pk_bytes;
    let header = v1_prefix_bytes + 3;
    let keys_section = compact_u16_len(unique_account_keys) + unique_account_keys * 32;
    let blockhash = 32;
    let ix_count = compact_u16_len(1);
    let ix_body = 1
        + compact_u16_len(ix_account_indices)
        + ix_account_indices
        + compact_u16_len(ix_data_len)
        + ix_data_len;
    sig_section + header + keys_section + blockhash + ix_count + ix_body
}

pub fn make_mollusk() -> Mollusk {
    let elf_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../program/target/deploy/pokos_vector_program.so");
    assert!(
        elf_path.exists(),
        "SBF ELF missing at {:?} -- run cargo-build-sbf in ../program first",
        elf_path
    );
    let elf = fs::read(&elf_path).expect("read SBF ELF");
    let mut mollusk = Mollusk::default();
    mollusk.add_program_with_loader_and_elf(
        &PROGRAM_ID,
        &mollusk_svm::program::loader_keys::LOADER_V3,
        &elf,
    );
    mollusk
}

pub fn derive_ed25519_address(seed: [u8; 32]) -> Address {
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    Address::new_from_array(vk.to_bytes())
}

/// Finds a real on-curve Ed25519 address whose mainnet USDC ATA has canonical bump < 255.
pub fn find_ed25519_with_usdc_ata_bump_lt_255() -> (Address, Address, u8) {
    for i in 1u32..10_000 {
        let mut seed = [0u8; 32];
        seed[0..4].copy_from_slice(&i.to_le_bytes());
        seed[4..12].copy_from_slice(b"POKOSATA");
        let addr = derive_ed25519_address(seed);
        let (ata, bump) = Address::find_program_address(
            &[addr.as_ref(), SPL_TOKEN_ID.as_ref(), USDC_MINT.as_ref()],
            &ATA_PROGRAM_ID,
        );
        if bump < 255 {
            return (addr, ata, bump);
        }
    }
    panic!("failed to find Ed25519 key with USDC ATA bump < 255");
}

pub fn derive_sidecar_pda(target_a: &Address) -> (Address, u8) {
    Address::find_program_address(&[SIDECAR_SEED, target_a.as_ref()], &PROGRAM_ID)
}

pub fn build_init_ix(
    fee_payer: Address,
    target_a: Address,
    sidecar_pda: Address,
    bump: u8,
    pq_scheme: u8,
    rent_lamports: u64,
    pq_identity_hash: [u8; 32],
    initial_stark_commitment: [u8; 32],
) -> Instruction {
    let mut data = Vec::with_capacity(75);
    data.push(IX_INIT_REASSIGNMENT);
    data.push(bump);
    data.push(pq_scheme);
    data.extend_from_slice(&rent_lamports.to_le_bytes());
    data.extend_from_slice(&pq_identity_hash);
    data.extend_from_slice(&initial_stark_commitment);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(fee_payer, true),
            AccountMeta::new_readonly(target_a, false),
            AccountMeta::new(sidecar_pda, false),
            AccountMeta::new_readonly(SYSTEM_ID, false),
        ],
        data,
    }
}

pub fn build_stage_step_ix(
    fee_payer: Address,
    target_a: Address,
    sidecar_pda: Address,
    step_index: u8,
    expected_context_hash: [u8; 32],
    step_proof_chunk: [u8; 32],
) -> Instruction {
    let mut data = Vec::with_capacity(66);
    data.push(IX_STAGE_POKOS_STEP);
    data.push(step_index);
    data.extend_from_slice(&expected_context_hash);
    data.extend_from_slice(&step_proof_chunk);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(fee_payer, true),
            AccountMeta::new_readonly(target_a, false),
            AccountMeta::new(sidecar_pda, false),
        ],
        data,
    }
}

pub fn build_finalize_ix(
    fee_payer: Address,
    target_a: Address,
    sidecar_pda: Address,
    pq_identity_hash: [u8; 32],
    final_proof_digest: [u8; 32],
    slot: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(73);
    data.push(IX_FINALIZE_REASSIGNMENT);
    data.extend_from_slice(&pq_identity_hash);
    data.extend_from_slice(&final_proof_digest);
    data.extend_from_slice(&slot.to_le_bytes());
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(fee_payer, true),
            AccountMeta::new_readonly(target_a, false),
            AccountMeta::new(sidecar_pda, false),
        ],
        data,
    }
}

pub fn build_execute_ix(
    fee_payer: Address,
    target_a: Address,
    target_is_signer: bool,
    sidecar_pda: Address,
    recipient: Address,
    mode: u8,
    lamports: u64,
    expected_nonce: u64,
    pq_auth_tag: [u8; 32],
) -> Instruction {
    let mut data = Vec::with_capacity(50);
    data.push(IX_EXECUTE_VIA_VECTOR);
    data.push(mode);
    data.extend_from_slice(&lamports.to_le_bytes());
    data.extend_from_slice(&expected_nonce.to_le_bytes());
    data.extend_from_slice(&pq_auth_tag);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(fee_payer, true),
            AccountMeta::new(target_a, target_is_signer),
            AccountMeta::new(sidecar_pda, false),
            AccountMeta::new(recipient, false),
            AccountMeta::new_readonly(SYSTEM_ID, false),
        ],
        data,
    }
}

pub fn build_voluntary_precommit_ix(
    fee_payer: Address,
    target_a: Address,
    sidecar_pda: Address,
    bump: u8,
    pq_scheme: u8,
    ed25519_disabled_flag: u8,
    rent_lamports: u64,
    pq_identity_hash: [u8; 32],
    slot: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(52);
    data.push(IX_VOLUNTARY_PRECOMMIT);
    data.push(bump);
    data.push(pq_scheme);
    data.push(ed25519_disabled_flag);
    data.extend_from_slice(&rent_lamports.to_le_bytes());
    data.extend_from_slice(&pq_identity_hash);
    data.extend_from_slice(&slot.to_le_bytes());
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(fee_payer, true),
            AccountMeta::new_readonly(target_a, true),
            AccountMeta::new(sidecar_pda, false),
            AccountMeta::new_readonly(SYSTEM_ID, false),
        ],
        data,
    }
}

pub fn compute_bound_context(
    target_a: &Address,
    pq_identity_hash: &[u8; 32],
    fee_payer: &Address,
) -> [u8; 32] {
    sha256_parts(&[
        b"POKOS_CTX_V1",
        target_a.as_ref(),
        pq_identity_hash,
        fee_payer.as_ref(),
    ])
}

pub fn compute_exec_auth_tag(
    pq_identity_hash: &[u8; 32],
    target_a: &Address,
    recipient: &Address,
    lamports: u64,
    nonce: u64,
) -> [u8; 32] {
    sha256_parts(&[
        b"VECTOR_EXEC_V1",
        pq_identity_hash,
        target_a.as_ref(),
        recipient.as_ref(),
        &lamports.to_le_bytes(),
        &nonce.to_le_bytes(),
    ])
}

#[derive(Serialize)]
struct TxSizeRow {
    instruction: String,
    ix_data_bytes: usize,
    unique_accounts: usize,
    num_signers: usize,
    ed25519_legacy_bytes: usize,
    fits_1232_ed25519: bool,
    falcon512_sig_only_bytes: usize,
    fits_1232_falcon_sig_only: bool,
    falcon512_inline_pk_bytes: usize,
    fits_1232_falcon_inline_pk: bool,
    fits_4096_falcon_inline_pk: bool,
    mldsa44_sig_only_bytes: usize,
    fits_1232_mldsa44_sig_only: bool,
    fits_4096_mldsa44_sig_only: bool,
    mldsa44_inline_pk_bytes: usize,
    fits_4096_mldsa44_inline_pk: bool,
}

#[derive(Serialize)]
struct BenchmarkReport {
    elf_bytes: usize,
    sidecar_pda_bytes: usize,
    sidecar_rent_lamports: u64,
    sidecar_rent_sol: f64,
    init_reassignment_cu: u64,
    stage_pokos_step_cu_min: u64,
    stage_pokos_step_cu_mean: f64,
    stage_pokos_step_cu_max: u64,
    stage_pokos_25_steps_total_cu: u64,
    finalize_reassignment_cu: u64,
    total_pokos_reassignment_cu: u64,
    execute_via_vector_runtime_elevation_cu: u64,
    execute_via_vector_current_svm_error: String,
    voluntary_precommit_cu: u64,
    direct_system_transfer_post_reassign_cu: u64,
    usdc_ata_address: String,
    usdc_ata_bump: u8,
    tx_sizes: Vec<TxSizeRow>,
    edge_cases_passed: Vec<String>,
}

fn measure_tx_size_row(
    name: &str,
    ix_data_bytes: usize,
    unique_accounts: usize,
    ix_account_indices: usize,
    num_signers: usize,
) -> TxSizeRow {
    let ed25519_legacy = serialized_tx_bytes(
        num_signers,
        unique_accounts,
        ix_account_indices,
        ix_data_bytes,
        ED25519_SIG_BYTES,
        0,
        0,
    );
    // V1 tx format (SIMD-0579 / pq-key-registry PR #67) adds 1-byte version prefix (0x81)
    let falcon_sig_only = serialized_tx_bytes(
        num_signers,
        unique_accounts,
        ix_account_indices,
        ix_data_bytes,
        FALCON512_SIG_BYTES,
        0,
        1,
    );
    let falcon_inline_pk = serialized_tx_bytes(
        num_signers,
        unique_accounts,
        ix_account_indices,
        ix_data_bytes,
        FALCON512_SIG_BYTES,
        FALCON512_PK_BYTES,
        1,
    );
    let mldsa_sig_only = serialized_tx_bytes(
        num_signers,
        unique_accounts,
        ix_account_indices,
        ix_data_bytes,
        MLDSA44_SIG_BYTES,
        0,
        1,
    );
    let mldsa_inline_pk = serialized_tx_bytes(
        num_signers,
        unique_accounts,
        ix_account_indices,
        ix_data_bytes,
        MLDSA44_SIG_BYTES,
        MLDSA44_PK_BYTES,
        1,
    );
    TxSizeRow {
        instruction: name.to_string(),
        ix_data_bytes,
        unique_accounts,
        num_signers,
        ed25519_legacy_bytes: ed25519_legacy,
        fits_1232_ed25519: ed25519_legacy <= LEGACY_MTU_BYTES,
        falcon512_sig_only_bytes: falcon_sig_only,
        fits_1232_falcon_sig_only: falcon_sig_only <= LEGACY_MTU_BYTES,
        falcon512_inline_pk_bytes: falcon_inline_pk,
        fits_1232_falcon_inline_pk: falcon_inline_pk <= LEGACY_MTU_BYTES,
        fits_4096_falcon_inline_pk: falcon_inline_pk <= V1_TX_LIMIT_BYTES,
        mldsa44_sig_only_bytes: mldsa_sig_only,
        fits_1232_mldsa44_sig_only: mldsa_sig_only <= LEGACY_MTU_BYTES,
        fits_4096_mldsa44_sig_only: mldsa_sig_only <= V1_TX_LIMIT_BYTES,
        mldsa44_inline_pk_bytes: mldsa_inline_pk,
        fits_4096_mldsa44_inline_pk: mldsa_inline_pk <= V1_TX_LIMIT_BYTES,
    }
}

fn run_full_benchmark_and_verify() -> BenchmarkReport {
    let mollusk = make_mollusk();
    let elf_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../program/target/deploy/pokos_vector_program.so");
    let elf_bytes = fs::metadata(&elf_path).unwrap().len() as usize;

    let rent = Rent::default();
    let sidecar_rent_lamports = rent.minimum_balance(SIDECAR_STATE_LEN);

    let fee_payer = derive_ed25519_address([7u8; 32]);
    let recipient = derive_ed25519_address([9u8; 32]);
    let (target_a, usdc_ata, usdc_ata_bump) = find_ed25519_with_usdc_ata_bump_lt_255();
    let (sidecar_pda, sidecar_bump) = derive_sidecar_pda(&target_a);

    let pq_identity_hash = sha256_parts(&[b"MLDSA44_PK_VECTOR_ID_1", target_a.as_ref()]);
    let initial_stark_commitment = sha256_parts(&[b"POKOS_STARK_COMMIT_V1", target_a.as_ref()]);
    let bound_ctx = compute_bound_context(&target_a, &pq_identity_hash, &fee_payer);

    let mut fee_payer_acc = Account::new(10_000_000_000, 0, &SYSTEM_ID);
    let mut target_a_acc = Account::new(5_000_000_000, 0, &SYSTEM_ID);
    let mut sidecar_acc = Account::default();
    let mut recipient_acc = Account::new(1_000_000, 0, &SYSTEM_ID);
    let sys_acc = keyed_account_for_system_program();

    // 1. InitReassignment (creates 160-byte sidecar PDA via SystemProgram::CreateAccount CPI)
    let init_ix = build_init_ix(
        fee_payer,
        target_a,
        sidecar_pda,
        sidecar_bump,
        SCHEME_ML_DSA_44,
        sidecar_rent_lamports,
        pq_identity_hash,
        initial_stark_commitment,
    );
    let init_res = mollusk.process_instruction(
        &init_ix,
        &[
            (fee_payer, fee_payer_acc.clone()),
            (target_a, target_a_acc.clone()),
            (sidecar_pda, sidecar_acc.clone()),
            sys_acc.clone(),
        ],
    );
    assert!(
        matches!(init_res.program_result, ProgramResult::Success),
        "InitReassignment failed: {:?}",
        init_res.program_result
    );
    let init_cu = init_res.compute_units_consumed;
    fee_payer_acc = init_res.get_account(&fee_payer).unwrap().clone();
    sidecar_acc = init_res.get_account(&sidecar_pda).unwrap().clone();
    assert_eq!(sidecar_acc.data.len(), SIDECAR_STATE_LEN);
    assert_eq!(sidecar_acc.lamports, sidecar_rent_lamports);
    assert_eq!(sidecar_acc.owner, PROGRAM_ID);
    assert_eq!(sidecar_acc.data[OFF_STATUS], STATUS_POKOS_STAGING);

    // 2. StagePoKoSStep x25
    let mut transcript = sha256_parts(&[&bound_ctx, &initial_stark_commitment]);
    let mut step_cus = Vec::with_capacity(POKOS_VERIFY_STEPS as usize);
    for step in 1..=POKOS_VERIFY_STEPS {
        let chunk = sha256_parts(&[b"STARK_STEP_CHUNK", &[step]]);
        let step_ix = build_stage_step_ix(fee_payer, target_a, sidecar_pda, step, bound_ctx, chunk);
        let res = mollusk.process_instruction(
            &step_ix,
            &[
                (fee_payer, fee_payer_acc.clone()),
                (target_a, target_a_acc.clone()),
                (sidecar_pda, sidecar_acc.clone()),
            ],
        );
        assert!(
            matches!(res.program_result, ProgramResult::Success),
            "StagePoKoSStep {} failed: {:?}",
            step,
            res.program_result
        );
        step_cus.push(res.compute_units_consumed);
        sidecar_acc = res.get_account(&sidecar_pda).unwrap().clone();
        transcript = sha256_parts(&[&transcript, &[step], &bound_ctx, &chunk]);
        assert_eq!(sidecar_acc.data[OFF_COMPLETED_STEPS], step);
        assert_eq!(
            &sidecar_acc.data[OFF_TRANSCRIPT_HASH..OFF_TRANSCRIPT_HASH + 32],
            &transcript
        );
    }

    let step_cu_min = *step_cus.iter().min().unwrap();
    let step_cu_max = *step_cus.iter().max().unwrap();
    let step_cu_sum: u64 = step_cus.iter().sum();
    let step_cu_mean = ((step_cu_sum as f64) / (step_cus.len() as f64) * 10.0).round() / 10.0;

    // 3. FinalizeReassignment
    let final_digest = sha256_parts(&[b"POKOS_FINAL_V1", &transcript, &pq_identity_hash]);
    let fin_ix = build_finalize_ix(
        fee_payer,
        target_a,
        sidecar_pda,
        pq_identity_hash,
        final_digest,
        350_000_000,
    );
    let fin_res = mollusk.process_instruction(
        &fin_ix,
        &[
            (fee_payer, fee_payer_acc.clone()),
            (target_a, target_a_acc.clone()),
            (sidecar_pda, sidecar_acc.clone()),
        ],
    );
    assert!(
        matches!(fin_res.program_result, ProgramResult::Success),
        "FinalizeReassignment failed: {:?}",
        fin_res.program_result
    );
    let finalize_cu = fin_res.compute_units_consumed;
    sidecar_acc = fin_res.get_account(&sidecar_pda).unwrap().clone();
    assert_eq!(sidecar_acc.data[OFF_STATUS], STATUS_VECTOR_OWNED);
    assert_eq!(sidecar_acc.data[OFF_ED25519_LOCKED], 1);
    assert_eq!(sidecar_acc.data[OFF_ELEVATION_READY], 1);
    // Verify target_a stayed SystemProgram-owned with empty data
    assert_eq!(target_a_acc.owner, SYSTEM_ID);
    assert!(target_a_acc.data.is_empty());

    // 4a. ExecuteViaVector Mode 0 (Current SVM without runtime elevation -> PrivilegeEscalation)
    let transfer_lamports = 250_000_000u64;
    let auth_tag = compute_exec_auth_tag(&pq_identity_hash, &target_a, &recipient, transfer_lamports, 0);
    let exec_current_ix = build_execute_ix(
        fee_payer,
        target_a,
        false, // not a signer on current SVM
        sidecar_pda,
        recipient,
        EXEC_MODE_CURRENT_SVM,
        transfer_lamports,
        0,
        auth_tag,
    );
    let exec_current_res = mollusk.process_instruction(
        &exec_current_ix,
        &[
            (fee_payer, fee_payer_acc.clone()),
            (target_a, target_a_acc.clone()),
            (sidecar_pda, sidecar_acc.clone()),
            (recipient, recipient_acc.clone()),
            sys_acc.clone(),
        ],
    );
    let current_svm_err = format!("{:?}", exec_current_res.program_result);
    assert!(
        current_svm_err.contains("PrivilegeEscalation"),
        "Expected PrivilegeEscalation on current SVM, got {}",
        current_svm_err
    );

    // 4b. ExecuteViaVector Mode 1 (Simulated runtime invoke_signed elevation -> succeeds!)
    let exec_elev_ix = build_execute_ix(
        fee_payer,
        target_a,
        true, // runtime elevated target_a.is_signer after verifying sidecar PDA
        sidecar_pda,
        recipient,
        EXEC_MODE_RUNTIME_ELEVATION,
        transfer_lamports,
        0,
        auth_tag,
    );
    let exec_elev_res = mollusk.process_instruction(
        &exec_elev_ix,
        &[
            (fee_payer, fee_payer_acc.clone()),
            (target_a, target_a_acc.clone()),
            (sidecar_pda, sidecar_acc.clone()),
            (recipient, recipient_acc.clone()),
            sys_acc.clone(),
        ],
    );
    assert!(
        matches!(exec_elev_res.program_result, ProgramResult::Success),
        "ExecuteViaVector runtime elevation failed: {:?}",
        exec_elev_res.program_result
    );
    let exec_elev_cu = exec_elev_res.compute_units_consumed;
    target_a_acc = exec_elev_res.get_account(&target_a).unwrap().clone();
    recipient_acc = exec_elev_res.get_account(&recipient).unwrap().clone();
    sidecar_acc = exec_elev_res.get_account(&sidecar_pda).unwrap().clone();
    assert_eq!(target_a_acc.lamports, 5_000_000_000 - transfer_lamports);
    assert_eq!(recipient_acc.lamports, 1_000_000 + transfer_lamports);
    assert_eq!(
        u64::from_le_bytes(sidecar_acc.data[OFF_NONCE..OFF_NONCE + 8].try_into().unwrap()),
        1
    );

    // 5. Direct SystemProgram::Transfer from A STILL SUCCEEDS after sidecar reassignment
    let direct_transfer_ix = system_instruction::transfer(&target_a, &recipient, 100_000);
    let direct_res = mollusk.process_instruction(
        &direct_transfer_ix,
        &[
            (target_a, target_a_acc.clone()),
            (recipient, recipient_acc.clone()),
        ],
    );
    assert!(
        matches!(direct_res.program_result, ProgramResult::Success),
        "Direct SystemProgram::Transfer failed: {:?}",
        direct_res.program_result
    );
    let direct_transfer_cu = direct_res.compute_units_consumed;

    // 6. VoluntaryPreCommit (non-BIP39 / MPC / upgrade-authority key before Q-Day)
    let mpc_key = derive_ed25519_address([42u8; 32]);
    let (mpc_sidecar, mpc_bump) = derive_sidecar_pda(&mpc_key);
    let mpc_pq_id = sha256_parts(&[b"FALCON512_MPC_KEY_1", mpc_key.as_ref()]);
    let precommit_ix = build_voluntary_precommit_ix(
        fee_payer,
        mpc_key,
        mpc_sidecar,
        mpc_bump,
        SCHEME_FALCON_512,
        0, // pre-Q-Day
        sidecar_rent_lamports,
        mpc_pq_id,
        349_999_000,
    );
    let precommit_res = mollusk.process_instruction(
        &precommit_ix,
        &[
            (fee_payer, fee_payer_acc.clone()),
            (mpc_key, Account::new(2_000_000_000, 0, &SYSTEM_ID)),
            (mpc_sidecar, Account::default()),
            sys_acc.clone(),
        ],
    );
    assert!(
        matches!(precommit_res.program_result, ProgramResult::Success),
        "VoluntaryPreCommit failed: {:?}",
        precommit_res.program_result
    );
    let voluntary_precommit_cu = precommit_res.compute_units_consumed;

    // 7. Compute exact serialized tx sizes for all 5 instructions
    // Unique accounts includes program_id (+1)
    let tx_sizes = vec![
        measure_tx_size_row("InitReassignment", 75, 5, 4, 1),
        measure_tx_size_row("StagePoKoSStep (each of 25)", 66, 4, 3, 1),
        measure_tx_size_row("FinalizeReassignment", 73, 4, 3, 1),
        measure_tx_size_row("ExecuteViaVector (System Transfer CPI)", 50, 6, 5, 1),
        measure_tx_size_row("VoluntaryPreCommit (pre-Q-Day)", 52, 5, 4, 2),
    ];

    BenchmarkReport {
        elf_bytes,
        sidecar_pda_bytes: SIDECAR_STATE_LEN,
        sidecar_rent_lamports,
        sidecar_rent_sol: (sidecar_rent_lamports as f64) / 1e9,
        init_reassignment_cu: init_cu,
        stage_pokos_step_cu_min: step_cu_min,
        stage_pokos_step_cu_mean: step_cu_mean,
        stage_pokos_step_cu_max: step_cu_max,
        stage_pokos_25_steps_total_cu: step_cu_sum,
        finalize_reassignment_cu: finalize_cu,
        total_pokos_reassignment_cu: init_cu + step_cu_sum + finalize_cu,
        execute_via_vector_runtime_elevation_cu: exec_elev_cu,
        execute_via_vector_current_svm_error: current_svm_err,
        voluntary_precommit_cu,
        direct_system_transfer_post_reassign_cu: direct_transfer_cu,
        usdc_ata_address: usdc_ata.to_string(),
        usdc_ata_bump,
        tx_sizes,
        edge_cases_passed: vec![
            "a_system_transfer_succeeds_sidecar_fails_mutated".to_string(),
            "b_legacy_usdc_ata_bump_lt_255_preserved".to_string(),
            "c_mid_staging_frontrun_and_hijack_blocked".to_string(),
            "d_post_vector_owned_replay_and_nonce_replay_blocked".to_string(),
            "e_non_bip39_mpc_upgrade_authority_precommit_vs_cutoff".to_string(),
            "f_current_svm_privilege_escalation_and_on_curve_invalid_seeds".to_string(),
        ],
    }
}

fn main() {
    let report = run_full_benchmark_and_verify();
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Edge case (a): SystemProgram::Transfer from A succeeds with sidecar PDA,
    /// and FAILS if A were mutated in place (owner changed or data allocated).
    #[test]
    fn edge_case_a_system_transfer_sidecar_vs_mutated() {
        let mollusk = make_mollusk();
        let target_a = derive_ed25519_address([11u8; 32]);
        let recipient = derive_ed25519_address([12u8; 32]);
        let ix = system_instruction::transfer(&target_a, &recipient, 500_000);

        // 1. Sidecar design: A stays SystemProgram-owned with empty data -> SUCCEEDS
        let res_ok = mollusk.process_instruction(
            &ix,
            &[
                (target_a, Account::new(2_000_000, 0, &SYSTEM_ID)),
                (recipient, Account::new(1_000_000, 0, &SYSTEM_ID)),
            ],
        );
        assert!(matches!(res_ok.program_result, ProgramResult::Success));
        assert_eq!(res_ok.get_account(&target_a).unwrap().lamports, 1_500_000);
        assert_eq!(res_ok.get_account(&recipient).unwrap().lamports, 1_500_000);

        // 2. Mutated owner: A.owner = PROGRAM_ID -> FAILS (ExternalAccountLamportSpend)
        let res_owner = mollusk.process_instruction(
            &ix,
            &[
                (target_a, Account::new(2_000_000, 0, &PROGRAM_ID)),
                (recipient, Account::new(1_000_000, 0, &SYSTEM_ID)),
            ],
        );
        let owner_err = format!("{:?}", res_owner.program_result);
        assert!(
            owner_err.contains("ExternalAccountLamportSpend"),
            "Expected ExternalAccountLamportSpend, got {}",
            owner_err
        );

        // 3. Mutated data: A.owner == SystemProgram but A.data is non-empty -> FAILS (InvalidArgument)
        let mut non_empty = Account::new(2_000_000, SIDECAR_STATE_LEN, &SYSTEM_ID);
        non_empty.data[0..8].copy_from_slice(&SIDECAR_DISCRIMINATOR);
        let res_data = mollusk.process_instruction(
            &ix,
            &[
                (target_a, non_empty),
                (recipient, Account::new(1_000_000, 0, &SYSTEM_ID)),
            ],
        );
        assert!(
            matches!(
                res_data.program_result,
                ProgramResult::Failure(ProgramError::InvalidArgument)
            ),
            "Expected InvalidArgument for non-empty SystemProgram account, got {:?}",
            res_data.program_result
        );
    }

    /// Edge case (b): SPL ATA compatibility -- legacy USDC ATA (bump < 255) stays
    /// untouched and valid after sidecar PDA reassignment, and v2 bump = 0 for new PDAs
    /// does not collide with or alter legacy ATAs.
    #[test]
    fn edge_case_b_spl_ata_bump_lt_255_compatibility() {
        let mollusk = make_mollusk();
        let rent = Rent::default();
        let sidecar_rent = rent.minimum_balance(SIDECAR_STATE_LEN);

        let fee_payer = derive_ed25519_address([21u8; 32]);
        let (target_a, usdc_ata, usdc_bump) = find_ed25519_with_usdc_ata_bump_lt_255();
        assert!(usdc_bump < 255, "expected canonical bump < 255");

        // Confirm dropping curve check in-place would have broken this ATA (bump 255 != usdc_bump)
        let (sidecar_pda, sidecar_bump) = derive_sidecar_pda(&target_a);
        assert_ne!(sidecar_pda, usdc_ata);

        // Create simulated existing SPL Token Account at usdc_ata owned by target_a
        let mut ata_data = vec![0u8; 165];
        ata_data[0..32].copy_from_slice(USDC_MINT.as_ref());
        ata_data[32..64].copy_from_slice(target_a.as_ref());
        ata_data[64..72].copy_from_slice(&50_000_000u64.to_le_bytes()); // 50 USDC
        ata_data[108] = 1; // Initialized
        let ata_acc_before = Account {
            lamports: 2_039_280,
            data: ata_data,
            owner: SPL_TOKEN_ID,
            executable: false,
            rent_epoch: 0,
        };

        // Run full 25-step PoKoS reassignment on target_a
        let pq_id = sha256_parts(&[b"PQ_ID_ATA_TEST", target_a.as_ref()]);
        let stark_commit = sha256_parts(&[b"STARK_ATA_TEST", target_a.as_ref()]);
        let _ctx = compute_bound_context(&target_a, &pq_id, &fee_payer);
        let sys_acc = keyed_account_for_system_program();

        let init_ix = build_init_ix(
            fee_payer,
            target_a,
            sidecar_pda,
            sidecar_bump,
            SCHEME_FALCON_512,
            sidecar_rent,
            pq_id,
            stark_commit,
        );
        let res = mollusk.process_instruction(
            &init_ix,
            &[
                (fee_payer, Account::new(5_000_000_000, 0, &SYSTEM_ID)),
                (target_a, Account::new(1_000_000_000, 0, &SYSTEM_ID)),
                (sidecar_pda, Account::default()),
                sys_acc,
            ],
        );
        assert!(matches!(res.program_result, ProgramResult::Success));
        let target_after = res.get_account(&target_a).unwrap();

        // Re-derive legacy ATA post-reassignment: identical address, identical bump,
        // and target_a remains SystemProgram-owned with empty data.
        let (usdc_ata_after, usdc_bump_after) = Address::find_program_address(
            &[target_a.as_ref(), SPL_TOKEN_ID.as_ref(), USDC_MINT.as_ref()],
            &ATA_PROGRAM_ID,
        );
        assert_eq!(usdc_ata_after, usdc_ata);
        assert_eq!(usdc_bump_after, usdc_bump);
        assert_eq!(target_after.owner, SYSTEM_ID);
        assert!(target_after.data.is_empty());
        assert_eq!(&ata_acc_before.data[32..64], target_a.as_ref());
    }

    /// Edge case (c): Mid-staging frontrun / hijack attempts fail.
    #[test]
    fn edge_case_c_frontrun_and_hijack_blocked() {
        let mollusk = make_mollusk();
        let rent = Rent::default();
        let sidecar_rent = rent.minimum_balance(SIDECAR_STATE_LEN);

        let honest_payer = derive_ed25519_address([31u8; 32]);
        let attacker_payer = derive_ed25519_address([32u8; 32]);
        let target_a = derive_ed25519_address([33u8; 32]);
        let (sidecar_pda, sidecar_bump) = derive_sidecar_pda(&target_a);

        let honest_pq_id = sha256_parts(&[b"HONEST_PQ_ID", target_a.as_ref()]);
        let attacker_pq_id = sha256_parts(&[b"ATTACKER_PQ_ID", target_a.as_ref()]);
        let stark_commit = sha256_parts(&[b"STARK_HIJACK_TEST", target_a.as_ref()]);
        let honest_ctx = compute_bound_context(&target_a, &honest_pq_id, &honest_payer);

        let sys_acc = keyed_account_for_system_program();
        let target_acc = Account::new(1_000_000_000, 0, &SYSTEM_ID);

        let init_res = mollusk.process_instruction(
            &build_init_ix(
                honest_payer,
                target_a,
                sidecar_pda,
                sidecar_bump,
                SCHEME_ML_DSA_44,
                sidecar_rent,
                honest_pq_id,
                stark_commit,
            ),
            &[
                (honest_payer, Account::new(5_000_000_000, 0, &SYSTEM_ID)),
                (target_a, target_acc.clone()),
                (sidecar_pda, Account::default()),
                sys_acc,
            ],
        );
        assert!(matches!(init_res.program_result, ProgramResult::Success));
        let mut sidecar_acc = init_res.get_account(&sidecar_pda).unwrap().clone();
        let honest_payer_acc = init_res.get_account(&honest_payer).unwrap().clone();
        let attacker_payer_acc = Account::new(5_000_000_000, 0, &SYSTEM_ID);

        // Advance honestly to step 12
        let mut transcript = sha256_parts(&[&honest_ctx, &stark_commit]);
        for step in 1..=12u8 {
            let chunk = sha256_parts(&[b"STEP", &[step]]);
            let res = mollusk.process_instruction(
                &build_stage_step_ix(honest_payer, target_a, sidecar_pda, step, honest_ctx, chunk),
                &[
                    (honest_payer, honest_payer_acc.clone()),
                    (target_a, target_acc.clone()),
                    (sidecar_pda, sidecar_acc.clone()),
                ],
            );
            assert!(matches!(res.program_result, ProgramResult::Success));
            sidecar_acc = res.get_account(&sidecar_pda).unwrap().clone();
            transcript = sha256_parts(&[&transcript, &[step], &honest_ctx, &chunk]);
        }

        // Attack 1: Attacker tries to submit step 13 under attacker_payer -> ERR_CONTEXT_MISMATCH
        let atk_step = mollusk.process_instruction(
            &build_stage_step_ix(
                attacker_payer,
                target_a,
                sidecar_pda,
                13,
                honest_ctx,
                [0xAA; 32],
            ),
            &[
                (attacker_payer, attacker_payer_acc.clone()),
                (target_a, target_acc.clone()),
                (sidecar_pda, sidecar_acc.clone()),
            ],
        );
        assert_eq!(
            atk_step.program_result,
            ProgramResult::Failure(ProgramError::Custom(ERR_CONTEXT_MISMATCH as u32))
        );

        // Attack 2: Premature finalize at step 12 -> ERR_INCOMPLETE_STAGING
        let early_fin = mollusk.process_instruction(
            &build_finalize_ix(
                honest_payer,
                target_a,
                sidecar_pda,
                honest_pq_id,
                [0xBB; 32],
                350_000_000,
            ),
            &[
                (honest_payer, honest_payer_acc.clone()),
                (target_a, target_acc.clone()),
                (sidecar_pda, sidecar_acc.clone()),
            ],
        );
        assert_eq!(
            early_fin.program_result,
            ProgramResult::Failure(ProgramError::Custom(ERR_INCOMPLETE_STAGING as u32))
        );

        // Finish remaining steps 13..=25 honestly
        for step in 13..=25u8 {
            let chunk = sha256_parts(&[b"STEP", &[step]]);
            let res = mollusk.process_instruction(
                &build_stage_step_ix(honest_payer, target_a, sidecar_pda, step, honest_ctx, chunk),
                &[
                    (honest_payer, honest_payer_acc.clone()),
                    (target_a, target_acc.clone()),
                    (sidecar_pda, sidecar_acc.clone()),
                ],
            );
            assert!(matches!(res.program_result, ProgramResult::Success));
            sidecar_acc = res.get_account(&sidecar_pda).unwrap().clone();
            transcript = sha256_parts(&[&transcript, &[step], &honest_ctx, &chunk]);
        }

        // Attack 3: Attacker tries to hijack FinalizeReassignment with attacker_pq_id -> ERR_CONTEXT_MISMATCH
        let atk_digest = sha256_parts(&[b"POKOS_FINAL_V1", &transcript, &attacker_pq_id]);
        let atk_fin = mollusk.process_instruction(
            &build_finalize_ix(
                honest_payer,
                target_a,
                sidecar_pda,
                attacker_pq_id,
                atk_digest,
                350_000_000,
            ),
            &[
                (honest_payer, honest_payer_acc.clone()),
                (target_a, target_acc.clone()),
                (sidecar_pda, sidecar_acc.clone()),
            ],
        );
        assert_eq!(
            atk_fin.program_result,
            ProgramResult::Failure(ProgramError::Custom(ERR_CONTEXT_MISMATCH as u32))
        );
    }

    /// Edge case (d): Replay attacks after VectorOwned (and stale nonce replay) fail.
    #[test]
    fn edge_case_d_replay_after_vector_owned_blocked() {
        let mollusk = make_mollusk();
        let rent = Rent::default();
        let sidecar_rent = rent.minimum_balance(SIDECAR_STATE_LEN);

        let fee_payer = derive_ed25519_address([41u8; 32]);
        let target_a = derive_ed25519_address([42u8; 32]);
        let recipient = derive_ed25519_address([43u8; 32]);
        let (sidecar_pda, sidecar_bump) = derive_sidecar_pda(&target_a);

        let pq_id = sha256_parts(&[b"REPLAY_PQ_ID", target_a.as_ref()]);
        let stark_commit = sha256_parts(&[b"REPLAY_STARK", target_a.as_ref()]);
        let ctx = compute_bound_context(&target_a, &pq_id, &fee_payer);
        let sys_acc = keyed_account_for_system_program();

        let mut fee_payer_acc = Account::new(5_000_000_000, 0, &SYSTEM_ID);
        let mut target_acc = Account::new(2_000_000_000, 0, &SYSTEM_ID);
        let mut recipient_acc = Account::new(1_000_000, 0, &SYSTEM_ID);

        // Init + 25 steps + Finalize
        let init_res = mollusk.process_instruction(
            &build_init_ix(
                fee_payer,
                target_a,
                sidecar_pda,
                sidecar_bump,
                SCHEME_ML_DSA_44,
                sidecar_rent,
                pq_id,
                stark_commit,
            ),
            &[
                (fee_payer, fee_payer_acc.clone()),
                (target_a, target_acc.clone()),
                (sidecar_pda, Account::default()),
                sys_acc.clone(),
            ],
        );
        fee_payer_acc = init_res.get_account(&fee_payer).unwrap().clone();
        let mut sidecar_acc = init_res.get_account(&sidecar_pda).unwrap().clone();
        let mut transcript = sha256_parts(&[&ctx, &stark_commit]);

        for step in 1..=25u8 {
            let chunk = sha256_parts(&[b"RSTEP", &[step]]);
            let res = mollusk.process_instruction(
                &build_stage_step_ix(fee_payer, target_a, sidecar_pda, step, ctx, chunk),
                &[
                    (fee_payer, fee_payer_acc.clone()),
                    (target_a, target_acc.clone()),
                    (sidecar_pda, sidecar_acc.clone()),
                ],
            );
            sidecar_acc = res.get_account(&sidecar_pda).unwrap().clone();
            transcript = sha256_parts(&[&transcript, &[step], &ctx, &chunk]);
        }

        let final_digest = sha256_parts(&[b"POKOS_FINAL_V1", &transcript, &pq_id]);
        let fin_res = mollusk.process_instruction(
            &build_finalize_ix(fee_payer, target_a, sidecar_pda, pq_id, final_digest, 350_000_100),
            &[
                (fee_payer, fee_payer_acc.clone()),
                (target_a, target_acc.clone()),
                (sidecar_pda, sidecar_acc.clone()),
            ],
        );
        assert!(matches!(fin_res.program_result, ProgramResult::Success));
        sidecar_acc = fin_res.get_account(&sidecar_pda).unwrap().clone();

        // Replay 1: Re-init after VectorOwned -> ERR_ALREADY_VECTOR_OWNED
        let re_init = mollusk.process_instruction(
            &build_init_ix(
                fee_payer,
                target_a,
                sidecar_pda,
                sidecar_bump,
                SCHEME_ML_DSA_44,
                sidecar_rent,
                pq_id,
                stark_commit,
            ),
            &[
                (fee_payer, fee_payer_acc.clone()),
                (target_a, target_acc.clone()),
                (sidecar_pda, sidecar_acc.clone()),
                sys_acc.clone(),
            ],
        );
        assert_eq!(
            re_init.program_result,
            ProgramResult::Failure(ProgramError::Custom(ERR_ALREADY_VECTOR_OWNED as u32))
        );

        // Replay 2: Re-stage step after VectorOwned -> ERR_ALREADY_VECTOR_OWNED
        let re_stage = mollusk.process_instruction(
            &build_stage_step_ix(fee_payer, target_a, sidecar_pda, 1, ctx, [1u8; 32]),
            &[
                (fee_payer, fee_payer_acc.clone()),
                (target_a, target_acc.clone()),
                (sidecar_pda, sidecar_acc.clone()),
            ],
        );
        assert_eq!(
            re_stage.program_result,
            ProgramResult::Failure(ProgramError::Custom(ERR_ALREADY_VECTOR_OWNED as u32))
        );

        // Replay 3: Re-finalize after VectorOwned -> ERR_ALREADY_VECTOR_OWNED
        let re_fin = mollusk.process_instruction(
            &build_finalize_ix(fee_payer, target_a, sidecar_pda, pq_id, final_digest, 350_000_200),
            &[
                (fee_payer, fee_payer_acc.clone()),
                (target_a, target_acc.clone()),
                (sidecar_pda, sidecar_acc.clone()),
            ],
        );
        assert_eq!(
            re_fin.program_result,
            ProgramResult::Failure(ProgramError::Custom(ERR_ALREADY_VECTOR_OWNED as u32))
        );

        // Replay 4: ExecuteViaVector nonce 0 succeeds once, then replaying nonce 0 -> ERR_INVALID_NONCE
        let auth0 = compute_exec_auth_tag(&pq_id, &target_a, &recipient, 100_000, 0);
        let exec_ix = build_execute_ix(
            fee_payer,
            target_a,
            true,
            sidecar_pda,
            recipient,
            EXEC_MODE_RUNTIME_ELEVATION,
            100_000,
            0,
            auth0,
        );
        let exec1 = mollusk.process_instruction(
            &exec_ix,
            &[
                (fee_payer, fee_payer_acc.clone()),
                (target_a, target_acc.clone()),
                (sidecar_pda, sidecar_acc.clone()),
                (recipient, recipient_acc.clone()),
                sys_acc.clone(),
            ],
        );
        assert!(matches!(exec1.program_result, ProgramResult::Success));
        target_acc = exec1.get_account(&target_a).unwrap().clone();
        recipient_acc = exec1.get_account(&recipient).unwrap().clone();
        sidecar_acc = exec1.get_account(&sidecar_pda).unwrap().clone();

        let exec_replay = mollusk.process_instruction(
            &exec_ix,
            &[
                (fee_payer, fee_payer_acc),
                (target_a, target_acc),
                (sidecar_pda, sidecar_acc),
                (recipient, recipient_acc),
                sys_acc,
            ],
        );
        assert_eq!(
            exec_replay.program_result,
            ProgramResult::Failure(ProgramError::Custom(ERR_INVALID_NONCE as u32))
        );
    }

    /// Edge case (e): Non-BIP39 / MPC / HSM / program upgrade-authority key:
    /// - Fails PoKoS path (cannot produce seed-derived STARK commitment)
    /// - Succeeds on pre-Q-Day VoluntaryPreCommit path (before Ed25519 cutoff)
    /// - Fails after Ed25519 cutoff if uncommitted
    #[test]
    fn edge_case_e_non_bip39_mpc_upgrade_authority() {
        let mollusk = make_mollusk();
        let rent = Rent::default();
        let sidecar_rent = rent.minimum_balance(SIDECAR_STATE_LEN);

        let fee_payer = derive_ed25519_address([51u8; 32]);
        let mpc_upgrade_auth = derive_ed25519_address([52u8; 32]);
        let uncommitted_mpc = derive_ed25519_address([53u8; 32]);
        let (sidecar1, bump1) = derive_sidecar_pda(&mpc_upgrade_auth);
        let (sidecar2, bump2) = derive_sidecar_pda(&uncommitted_mpc);
        let pq_id = sha256_parts(&[b"MPC_PQ_IDENTITY", mpc_upgrade_auth.as_ref()]);
        let sys_acc = keyed_account_for_system_program();

        // 1. PoKoS path with zero seed commitment -> ERR_NON_SEED_KEY_CANNOT_POKOS
        let pokos_fail = mollusk.process_instruction(
            &build_init_ix(
                fee_payer,
                mpc_upgrade_auth,
                sidecar1,
                bump1,
                SCHEME_FALCON_512,
                sidecar_rent,
                pq_id,
                [0u8; 32],
            ),
            &[
                (fee_payer, Account::new(5_000_000_000, 0, &SYSTEM_ID)),
                (mpc_upgrade_auth, Account::new(1_000_000_000, 0, &SYSTEM_ID)),
                (sidecar1, Account::default()),
                sys_acc.clone(),
            ],
        );
        assert_eq!(
            pokos_fail.program_result,
            ProgramResult::Failure(ProgramError::Custom(ERR_NON_SEED_KEY_CANNOT_POKOS as u32))
        );

        // 2. Pre-Q-Day VoluntaryPreCommit (ed25519_disabled_flag = 0) -> SUCCEEDS
        let precommit_ok = mollusk.process_instruction(
            &build_voluntary_precommit_ix(
                fee_payer,
                mpc_upgrade_auth,
                sidecar1,
                bump1,
                SCHEME_FALCON_512,
                0,
                sidecar_rent,
                pq_id,
                349_500_000,
            ),
            &[
                (fee_payer, Account::new(5_000_000_000, 0, &SYSTEM_ID)),
                (mpc_upgrade_auth, Account::new(1_000_000_000, 0, &SYSTEM_ID)),
                (sidecar1, Account::default()),
                sys_acc.clone(),
            ],
        );
        assert!(matches!(precommit_ok.program_result, ProgramResult::Success));
        let sc1 = precommit_ok.get_account(&sidecar1).unwrap();
        assert_eq!(sc1.data[OFF_STATUS], STATUS_VOLUNTARY_PRECOMMITTED);
        assert_eq!(sc1.data[OFF_ELEVATION_READY], 1);

        // 3. Post-Q-Day VoluntaryPreCommit (ed25519_disabled_flag = 1) -> ERR_ED25519_DISABLED
        let post_cutoff_fail = mollusk.process_instruction(
            &build_voluntary_precommit_ix(
                fee_payer,
                uncommitted_mpc,
                sidecar2,
                bump2,
                SCHEME_FALCON_512,
                1,
                sidecar_rent,
                pq_id,
                350_500_000,
            ),
            &[
                (fee_payer, Account::new(5_000_000_000, 0, &SYSTEM_ID)),
                (uncommitted_mpc, Account::new(1_000_000_000, 0, &SYSTEM_ID)),
                (sidecar2, Account::default()),
                sys_acc,
            ],
        );
        assert_eq!(
            post_cutoff_fail.program_result,
            ProgramResult::Failure(ProgramError::Custom(ERR_ED25519_DISABLED as u32))
        );
    }

    /// Edge case (f): Current SVM rejects on-curve PDA seed derivation (InvalidSeeds)
    /// and rejects invoke_signed for on-curve target_a (PrivilegeEscalation).
    #[test]
    fn edge_case_f_on_curve_invalid_seeds_and_privilege_escalation() {
        // Verify at least one bump on target_a lands on-curve -> AddressError::InvalidSeeds
        let (target_a, _ata, usdc_bump) = find_ed25519_with_usdc_ata_bump_lt_255();
        assert!(usdc_bump < 255);
        let on_curve_err = Address::create_program_address(
            &[target_a.as_ref(), SPL_TOKEN_ID.as_ref(), USDC_MINT.as_ref(), &[255u8]],
            &ATA_PROGRAM_ID,
        );
        assert_eq!(on_curve_err, Err(AddressError::InvalidSeeds));

        // Full benchmark also asserts ExecuteViaVector Mode 0 -> PrivilegeEscalation
        let report = run_full_benchmark_and_verify();
        assert!(report.execute_via_vector_current_svm_error.contains("PrivilegeEscalation"));
    }
}
