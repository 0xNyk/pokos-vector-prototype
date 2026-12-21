#![cfg_attr(target_os = "solana", no_std)]

pub const SIDECAR_SEED: &[u8] = b"pokos_vector";
pub const SIDECAR_DISCRIMINATOR: [u8; 8] = *b"POKOSVEC";
pub const SIDECAR_VERSION: u8 = 1;
pub const SIDECAR_STATE_LEN: usize = 160;
pub const POKOS_VERIFY_STEPS: u8 = 25;

pub const STATUS_UNINITIALIZED: u8 = 0;
pub const STATUS_POKOS_STAGING: u8 = 1;
pub const STATUS_VECTOR_OWNED: u8 = 2;
pub const STATUS_VOLUNTARY_PRECOMMITTED: u8 = 3;

pub const SCHEME_ML_DSA_44: u8 = 1;
pub const SCHEME_FALCON_512: u8 = 2;

pub const IX_INIT_REASSIGNMENT: u8 = 0;
pub const IX_STAGE_POKOS_STEP: u8 = 1;
pub const IX_FINALIZE_REASSIGNMENT: u8 = 2;
pub const IX_EXECUTE_VIA_VECTOR: u8 = 3;
pub const IX_VOLUNTARY_PRECOMMIT: u8 = 4;

pub const EXEC_MODE_CURRENT_SVM: u8 = 0;
pub const EXEC_MODE_RUNTIME_ELEVATION: u8 = 1;

// Custom error codes (returned as u64 in SBF entrypoint)
pub const ERR_INVALID_INSTRUCTION: u64 = 0x1001;
pub const ERR_MISSING_REQUIRED_SIGNER: u64 = 0x1002;
pub const ERR_INVALID_ACCOUNT_DATA: u64 = 0x1003;
pub const ERR_TARGET_NOT_SYSTEM_EMPTY: u64 = 0x1004;
pub const ERR_INVALID_PDA: u64 = 0x1005;
pub const ERR_ALREADY_INITIALIZED: u64 = 0x1006;
pub const ERR_ALREADY_VECTOR_OWNED: u64 = 0x1007;
pub const ERR_INVALID_STATE: u64 = 0x1008;
pub const ERR_INVALID_STEP_ORDER: u64 = 0x1009;
pub const ERR_CONTEXT_MISMATCH: u64 = 0x100A;
pub const ERR_NON_SEED_KEY_CANNOT_POKOS: u64 = 0x100B;
pub const ERR_INCOMPLETE_STAGING: u64 = 0x100C;
pub const ERR_FINAL_PROOF_MISMATCH: u64 = 0x100D;
pub const ERR_ED25519_DISABLED: u64 = 0x100E;
pub const ERR_INVALID_PQ_AUTH: u64 = 0x100F;
pub const ERR_INVALID_NONCE: u64 = 0x1010;
pub const ERR_INVALID_SCHEME: u64 = 0x1011;
pub const ERR_CPI_FAILED: u64 = 0x1012;

pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];

// Byte offsets inside the 160-byte SidecarState account
pub const OFF_DISCRIMINATOR: usize = 0;      // 8 B
pub const OFF_VERSION: usize = 8;            // 1 B
pub const OFF_STATUS: usize = 9;             // 1 B
pub const OFF_BUMP: usize = 10;              // 1 B
pub const OFF_PQ_SCHEME: usize = 11;         // 1 B
pub const OFF_COMPLETED_STEPS: usize = 12;   // 1 B
pub const OFF_ED25519_LOCKED: usize = 13;    // 1 B
pub const OFF_ELEVATION_READY: usize = 14;   // 1 B
pub const OFF_PAD: usize = 15;               // 1 B
pub const OFF_TARGET_ADDRESS: usize = 16;    // 32 B
pub const OFF_BOUND_CONTEXT: usize = 48;     // 32 B
pub const OFF_PQ_IDENTITY_HASH: usize = 80;  // 32 B
pub const OFF_TRANSCRIPT_HASH: usize = 112;  // 32 B
pub const OFF_NONCE: usize = 144;            // 8 B
pub const OFF_REASSIGNED_SLOT: usize = 152;  // 8 B

#[cfg(target_os = "solana")]
mod sbpf {
    use super::*;
    use solana_define_syscall::definitions::{
        sol_create_program_address, sol_invoke_signed_c, sol_sha256,
    };

    #[panic_handler]
    fn panic(_info: &core::panic::PanicInfo) -> ! {
        loop {}
    }

    const MAX_PERMITTED_DATA_INCREASE: usize = 10 * 1024;
    const MAX_ACCOUNTS: usize = 8;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct SolBytes {
        addr: *const u8,
        len: u64,
    }

    #[repr(C)]
    struct SolAccountMeta {
        pubkey: *const [u8; 32],
        is_writable: bool,
        is_signer: bool,
    }

    #[repr(C)]
    struct SolInstruction {
        program_id: *const [u8; 32],
        accounts: *const SolAccountMeta,
        account_len: u64,
        data: *const u8,
        data_len: u64,
    }

    #[repr(C)]
    struct SolAccountInfo {
        key: *const [u8; 32],
        lamports: *mut u64,
        data_len: u64,
        data: *mut u8,
        owner: *const [u8; 32],
        rent_epoch: u64,
        is_signer: bool,
        is_writable: bool,
        executable: bool,
    }

    #[repr(C)]
    struct SolSignerSeed {
        addr: *const u8,
        len: u64,
    }

    #[repr(C)]
    struct SolSignerSeeds {
        addr: *const SolSignerSeed,
        len: u64,
    }

    #[derive(Copy, Clone)]
    struct AccView {
        is_signer: bool,
        is_writable: bool,
        executable: bool,
        key: *const [u8; 32],
        owner: *const [u8; 32],
        lamports: *mut u64,
        data_len: usize,
        data: *mut u8,
        rent_epoch: u64,
    }

    impl AccView {
        #[inline(always)]
        unsafe fn as_sol_account_info(&self) -> SolAccountInfo {
            SolAccountInfo {
                key: self.key,
                lamports: self.lamports,
                data_len: self.data_len as u64,
                data: self.data,
                owner: self.owner,
                rent_epoch: self.rent_epoch,
                is_signer: self.is_signer,
                is_writable: self.is_writable,
                executable: self.executable,
            }
        }

        #[inline(always)]
        unsafe fn key_bytes(&self) -> &[u8; 32] {
            unsafe { &*self.key }
        }

        #[inline(always)]
        unsafe fn owner_bytes(&self) -> &[u8; 32] {
            unsafe { &*self.owner }
        }

        #[inline(always)]
        unsafe fn data_slice(&self) -> &[u8] {
            unsafe { core::slice::from_raw_parts(self.data, self.data_len) }
        }

        #[inline(always)]
        unsafe fn data_slice_mut(&self) -> &mut [u8] {
            unsafe { core::slice::from_raw_parts_mut(self.data, self.data_len) }
        }
    }

    #[inline(always)]
    unsafe fn sha256_slices(slices: &[&[u8]]) -> [u8; 32] {
        let mut sol_slices = [SolBytes {
            addr: core::ptr::null(),
            len: 0,
        }; 8];
        let count = slices.len();
        let mut i = 0;
        while i < count {
            sol_slices[i] = SolBytes {
                addr: slices[i].as_ptr(),
                len: slices[i].len() as u64,
            };
            i += 1;
        }
        let mut out = [0u8; 32];
        unsafe {
            sol_sha256(sol_slices.as_ptr() as *const u8, count as u64, out.as_mut_ptr());
        }
        out
    }

    #[inline(always)]
    unsafe fn verify_sidecar_pda(
        target_a: &[u8; 32],
        bump: u8,
        program_id: &[u8; 32],
        expected_pda: &[u8; 32],
    ) -> Result<(), u64> {
        let bump_arr = [bump];
        let seeds = [
            SolSignerSeed {
                addr: SIDECAR_SEED.as_ptr(),
                len: SIDECAR_SEED.len() as u64,
            },
            SolSignerSeed {
                addr: target_a.as_ptr(),
                len: 32,
            },
            SolSignerSeed {
                addr: bump_arr.as_ptr(),
                len: 1,
            },
        ];
        let mut derived = [0u8; 32];
        let rc = unsafe {
            sol_create_program_address(
                seeds.as_ptr() as *const u8,
                seeds.len() as u64,
                program_id.as_ptr(),
                derived.as_mut_ptr(),
            )
        };
        if rc != 0 || derived != *expected_pda {
            return Err(ERR_INVALID_PDA);
        }
        Ok(())
    }

    #[inline(always)]
    unsafe fn create_sidecar_account_cpi(
        fee_payer: &AccView,
        sidecar: &AccView,
        system_program: &AccView,
        target_a: &[u8; 32],
        bump: u8,
        lamports: u64,
        program_id: &[u8; 32],
    ) -> Result<(), u64> {
        let mut ix_data = [0u8; 52];
        ix_data[0..4].copy_from_slice(&0u32.to_le_bytes()); // SystemInstruction::CreateAccount
        ix_data[4..12].copy_from_slice(&lamports.to_le_bytes());
        ix_data[12..20].copy_from_slice(&(SIDECAR_STATE_LEN as u64).to_le_bytes());
        ix_data[20..52].copy_from_slice(program_id);

        let metas = [
            SolAccountMeta {
                pubkey: fee_payer.key,
                is_writable: true,
                is_signer: true,
            },
            SolAccountMeta {
                pubkey: sidecar.key,
                is_writable: true,
                is_signer: true,
            },
        ];
        let ix = SolInstruction {
            program_id: system_program.key,
            accounts: metas.as_ptr(),
            account_len: metas.len() as u64,
            data: ix_data.as_ptr(),
            data_len: ix_data.len() as u64,
        };
        let infos = unsafe {
            [
                fee_payer.as_sol_account_info(),
                sidecar.as_sol_account_info(),
                system_program.as_sol_account_info(),
            ]
        };
        let bump_arr = [bump];
        let pda_seeds = [
            SolSignerSeed {
                addr: SIDECAR_SEED.as_ptr(),
                len: SIDECAR_SEED.len() as u64,
            },
            SolSignerSeed {
                addr: target_a.as_ptr(),
                len: 32,
            },
            SolSignerSeed {
                addr: bump_arr.as_ptr(),
                len: 1,
            },
        ];
        let signers = [SolSignerSeeds {
            addr: pda_seeds.as_ptr(),
            len: pda_seeds.len() as u64,
        }];
        let rc = unsafe {
            sol_invoke_signed_c(
                &ix as *const SolInstruction as *const u8,
                infos.as_ptr() as *const u8,
                infos.len() as u64,
                signers.as_ptr() as *const u8,
                signers.len() as u64,
            )
        };
        if rc != 0 {
            return Err(ERR_CPI_FAILED);
        }
        Ok(())
    }

    #[inline(always)]
    unsafe fn parse_input(
        input: *mut u8,
        accounts: &mut [AccView; MAX_ACCOUNTS],
    ) -> Result<(usize, &'static [u8], &'static [u8; 32]), u64> {
        let mut offset = 0usize;
        let num_accounts = unsafe { *(input.add(offset) as *const u64) } as usize;
        offset += 8;

        let mut i = 0usize;
        while i < num_accounts {
            let dup_info = unsafe { *input.add(offset) };
            offset += 1;
            if dup_info == 0xFF {
                let is_signer = unsafe { *input.add(offset) } != 0;
                offset += 1;
                let is_writable = unsafe { *input.add(offset) } != 0;
                offset += 1;
                let executable = unsafe { *input.add(offset) } != 0;
                offset += 1;
                offset += 4; // original_data_len / padding
                let key = unsafe { input.add(offset) as *const [u8; 32] };
                offset += 32;
                let owner = unsafe { input.add(offset) as *const [u8; 32] };
                offset += 32;
                let lamports = unsafe { input.add(offset) as *mut u64 };
                offset += 8;
                let data_len = unsafe { *(input.add(offset) as *const u64) } as usize;
                offset += 8;
                let data = unsafe { input.add(offset) };
                offset += data_len + MAX_PERMITTED_DATA_INCREASE;
                // Align to 8 bytes
                let rem = offset & 7;
                if rem != 0 {
                    offset += 8 - rem;
                }
                let rent_epoch = unsafe { *(input.add(offset) as *const u64) };
                offset += 8;

                if i < MAX_ACCOUNTS {
                    accounts[i] = AccView {
                        is_signer,
                        is_writable,
                        executable,
                        key,
                        owner,
                        lamports,
                        data_len,
                        data,
                        rent_epoch,
                    };
                }
            } else {
                offset += 7;
                if i < MAX_ACCOUNTS && (dup_info as usize) < i {
                    accounts[i] = accounts[dup_info as usize];
                }
            }
            i += 1;
        }

        let ix_len = unsafe { *(input.add(offset) as *const u64) } as usize;
        offset += 8;
        let ix_data = unsafe { core::slice::from_raw_parts(input.add(offset), ix_len) };
        offset += ix_len;
        let program_id = unsafe { &*(input.add(offset) as *const [u8; 32]) };

        Ok((num_accounts.min(MAX_ACCOUNTS), ix_data, program_id))
    }

    #[inline(always)]
    unsafe fn check_target_system_empty(target_a: &AccView) -> Result<(), u64> {
        if unsafe { *target_a.owner_bytes() } != SYSTEM_PROGRAM_ID || target_a.data_len != 0 {
            return Err(ERR_TARGET_NOT_SYSTEM_EMPTY);
        }
        Ok(())
    }

    unsafe fn process_init_reassignment(
        accounts: &[AccView],
        ix_data: &[u8],
        program_id: &[u8; 32],
    ) -> Result<(), u64> {
        // Layout: [0]=tag, [1]=bump, [2]=pq_scheme, [3..11]=rent_lamports,
        //         [11..43]=pq_identity_hash, [43..75]=initial_stark_commitment
        if accounts.len() < 4 || ix_data.len() != 75 {
            return Err(ERR_INVALID_INSTRUCTION);
        }
        let fee_payer = &accounts[0];
        let target_a = &accounts[1];
        let sidecar = &accounts[2];
        let system_program = &accounts[3];

        if !fee_payer.is_signer {
            return Err(ERR_MISSING_REQUIRED_SIGNER);
        }
        unsafe { check_target_system_empty(target_a)? };

        let bump = ix_data[1];
        let pq_scheme = ix_data[2];
        if pq_scheme != SCHEME_ML_DSA_44 && pq_scheme != SCHEME_FALCON_512 {
            return Err(ERR_INVALID_SCHEME);
        }
        let rent_lamports = u64::from_le_bytes(ix_data[3..11].try_into().unwrap());
        let pq_identity_hash: [u8; 32] = ix_data[11..43].try_into().unwrap();
        let initial_stark_commitment: [u8; 32] = ix_data[43..75].try_into().unwrap();

        // Non-seed keys (MPC/TSS, HSM, raw Ed25519) cannot produce a PoKoS STARK commitment
        if initial_stark_commitment == [0u8; 32] {
            return Err(ERR_NON_SEED_KEY_CANNOT_POKOS);
        }

        let target_key = unsafe { target_a.key_bytes() };
        let sidecar_key = unsafe { sidecar.key_bytes() };
        unsafe { verify_sidecar_pda(target_key, bump, program_id, sidecar_key)? };

        // Reject if already initialized or VectorOwned
        if sidecar.data_len >= SIDECAR_STATE_LEN {
            let existing = unsafe { sidecar.data_slice() };
            if existing[OFF_DISCRIMINATOR..OFF_DISCRIMINATOR + 8] == SIDECAR_DISCRIMINATOR {
                let st = existing[OFF_STATUS];
                if st == STATUS_VECTOR_OWNED || st == STATUS_VOLUNTARY_PRECOMMITTED {
                    return Err(ERR_ALREADY_VECTOR_OWNED);
                }
                return Err(ERR_ALREADY_INITIALIZED);
            }
        }

        // Create sidecar PDA via SystemProgram::CreateAccount CPI if not yet owned by program
        if unsafe { *sidecar.owner_bytes() } != *program_id {
            unsafe {
                create_sidecar_account_cpi(
                    fee_payer,
                    sidecar,
                    system_program,
                    target_key,
                    bump,
                    rent_lamports,
                    program_id,
                )?;
            }
        }

        let bound_context = unsafe {
            sha256_slices(&[
                b"POKOS_CTX_V1",
                target_key,
                &pq_identity_hash,
                fee_payer.key_bytes(),
            ])
        };
        let transcript = unsafe { sha256_slices(&[&bound_context, &initial_stark_commitment]) };

        let out = unsafe { core::slice::from_raw_parts_mut(sidecar.data, SIDECAR_STATE_LEN) };
        out[OFF_DISCRIMINATOR..OFF_DISCRIMINATOR + 8].copy_from_slice(&SIDECAR_DISCRIMINATOR);
        out[OFF_VERSION] = SIDECAR_VERSION;
        out[OFF_STATUS] = STATUS_POKOS_STAGING;
        out[OFF_BUMP] = bump;
        out[OFF_PQ_SCHEME] = pq_scheme;
        out[OFF_COMPLETED_STEPS] = 0;
        out[OFF_ED25519_LOCKED] = 0;
        out[OFF_ELEVATION_READY] = 0;
        out[OFF_PAD] = 0;
        out[OFF_TARGET_ADDRESS..OFF_TARGET_ADDRESS + 32].copy_from_slice(target_key);
        out[OFF_BOUND_CONTEXT..OFF_BOUND_CONTEXT + 32].copy_from_slice(&bound_context);
        out[OFF_PQ_IDENTITY_HASH..OFF_PQ_IDENTITY_HASH + 32].copy_from_slice(&pq_identity_hash);
        out[OFF_TRANSCRIPT_HASH..OFF_TRANSCRIPT_HASH + 32].copy_from_slice(&transcript);
        out[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&0u64.to_le_bytes());
        out[OFF_REASSIGNED_SLOT..OFF_REASSIGNED_SLOT + 8].copy_from_slice(&0u64.to_le_bytes());

        Ok(())
    }

    unsafe fn process_stage_pokos_step(
        accounts: &[AccView],
        ix_data: &[u8],
        program_id: &[u8; 32],
    ) -> Result<(), u64> {
        // Layout: [0]=tag, [1]=step_index (1..=25), [2..34]=expected_context_hash, [34..66]=step_proof_chunk
        if accounts.len() < 3 || ix_data.len() != 66 {
            return Err(ERR_INVALID_INSTRUCTION);
        }
        let fee_payer = &accounts[0];
        let target_a = &accounts[1];
        let sidecar = &accounts[2];

        if !fee_payer.is_signer {
            return Err(ERR_MISSING_REQUIRED_SIGNER);
        }
        if unsafe { *sidecar.owner_bytes() } != *program_id || sidecar.data_len < SIDECAR_STATE_LEN {
            return Err(ERR_INVALID_ACCOUNT_DATA);
        }

        let state = unsafe { sidecar.data_slice_mut() };
        if state[OFF_DISCRIMINATOR..OFF_DISCRIMINATOR + 8] != SIDECAR_DISCRIMINATOR {
            return Err(ERR_INVALID_ACCOUNT_DATA);
        }
        let status = state[OFF_STATUS];
        if status == STATUS_VECTOR_OWNED || status == STATUS_VOLUNTARY_PRECOMMITTED {
            return Err(ERR_ALREADY_VECTOR_OWNED);
        }
        if status != STATUS_POKOS_STAGING {
            return Err(ERR_INVALID_STATE);
        }

        let target_key = unsafe { target_a.key_bytes() };
        if state[OFF_TARGET_ADDRESS..OFF_TARGET_ADDRESS + 32] != *target_key {
            return Err(ERR_INVALID_PDA);
        }

        let step_index = ix_data[1];
        let completed = state[OFF_COMPLETED_STEPS];
        if step_index == 0 || step_index > POKOS_VERIFY_STEPS || step_index != completed + 1 {
            return Err(ERR_INVALID_STEP_ORDER);
        }

        let expected_ctx = &ix_data[2..34];
        let stored_ctx: [u8; 32] = state[OFF_BOUND_CONTEXT..OFF_BOUND_CONTEXT + 32]
            .try_into()
            .unwrap();
        let stored_pq_id: [u8; 32] = state[OFF_PQ_IDENTITY_HASH..OFF_PQ_IDENTITY_HASH + 32]
            .try_into()
            .unwrap();

        // Recompute context hash with current fee_payer to block mid-staging hijack
        let recomputed_ctx = unsafe {
            sha256_slices(&[
                b"POKOS_CTX_V1",
                target_key,
                &stored_pq_id,
                fee_payer.key_bytes(),
            ])
        };
        if expected_ctx != stored_ctx || recomputed_ctx != stored_ctx {
            return Err(ERR_CONTEXT_MISMATCH);
        }

        let prev_transcript: [u8; 32] = state[OFF_TRANSCRIPT_HASH..OFF_TRANSCRIPT_HASH + 32]
            .try_into()
            .unwrap();
        let step_arr = [step_index];
        let step_chunk = &ix_data[34..66];
        let next_transcript = unsafe {
            sha256_slices(&[&prev_transcript, &step_arr, &stored_ctx, step_chunk])
        };

        state[OFF_TRANSCRIPT_HASH..OFF_TRANSCRIPT_HASH + 32].copy_from_slice(&next_transcript);
        state[OFF_COMPLETED_STEPS] = step_index;
        Ok(())
    }

    unsafe fn process_finalize_reassignment(
        accounts: &[AccView],
        ix_data: &[u8],
        program_id: &[u8; 32],
    ) -> Result<(), u64> {
        // Layout: [0]=tag, [1..33]=pq_identity_hash, [33..65]=final_proof_digest, [65..73]=slot
        if accounts.len() < 3 || ix_data.len() != 73 {
            return Err(ERR_INVALID_INSTRUCTION);
        }
        let fee_payer = &accounts[0];
        let target_a = &accounts[1];
        let sidecar = &accounts[2];

        if !fee_payer.is_signer {
            return Err(ERR_MISSING_REQUIRED_SIGNER);
        }
        unsafe { check_target_system_empty(target_a)? };
        if unsafe { *sidecar.owner_bytes() } != *program_id || sidecar.data_len < SIDECAR_STATE_LEN {
            return Err(ERR_INVALID_ACCOUNT_DATA);
        }

        let state = unsafe { sidecar.data_slice_mut() };
        if state[OFF_DISCRIMINATOR..OFF_DISCRIMINATOR + 8] != SIDECAR_DISCRIMINATOR {
            return Err(ERR_INVALID_ACCOUNT_DATA);
        }
        let status = state[OFF_STATUS];
        if status == STATUS_VECTOR_OWNED || status == STATUS_VOLUNTARY_PRECOMMITTED {
            return Err(ERR_ALREADY_VECTOR_OWNED);
        }
        if status != STATUS_POKOS_STAGING {
            return Err(ERR_INVALID_STATE);
        }
        if state[OFF_COMPLETED_STEPS] != POKOS_VERIFY_STEPS {
            return Err(ERR_INCOMPLETE_STAGING);
        }

        let target_key = unsafe { target_a.key_bytes() };
        if state[OFF_TARGET_ADDRESS..OFF_TARGET_ADDRESS + 32] != *target_key {
            return Err(ERR_INVALID_PDA);
        }

        let pq_identity_hash = &ix_data[1..33];
        let final_proof_digest = &ix_data[33..65];
        let slot = &ix_data[65..73];

        let stored_ctx: [u8; 32] = state[OFF_BOUND_CONTEXT..OFF_BOUND_CONTEXT + 32]
            .try_into()
            .unwrap();
        let stored_pq_id: [u8; 32] = state[OFF_PQ_IDENTITY_HASH..OFF_PQ_IDENTITY_HASH + 32]
            .try_into()
            .unwrap();

        let recomputed_ctx = unsafe {
            sha256_slices(&[
                b"POKOS_CTX_V1",
                target_key,
                pq_identity_hash,
                fee_payer.key_bytes(),
            ])
        };
        if pq_identity_hash != stored_pq_id || recomputed_ctx != stored_ctx {
            return Err(ERR_CONTEXT_MISMATCH);
        }

        let transcript: [u8; 32] = state[OFF_TRANSCRIPT_HASH..OFF_TRANSCRIPT_HASH + 32]
            .try_into()
            .unwrap();
        let expected_final = unsafe {
            sha256_slices(&[b"POKOS_FINAL_V1", &transcript, pq_identity_hash])
        };
        if final_proof_digest != expected_final {
            return Err(ERR_FINAL_PROOF_MISMATCH);
        }

        state[OFF_STATUS] = STATUS_VECTOR_OWNED;
        state[OFF_ED25519_LOCKED] = 1;
        state[OFF_ELEVATION_READY] = 1;
        state[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&0u64.to_le_bytes());
        state[OFF_REASSIGNED_SLOT..OFF_REASSIGNED_SLOT + 8].copy_from_slice(slot);
        Ok(())
    }

    unsafe fn process_execute_via_vector(
        accounts: &[AccView],
        ix_data: &[u8],
        program_id: &[u8; 32],
    ) -> Result<(), u64> {
        // Layout: [0]=tag, [1]=mode (0=current SVM, 1=runtime elevation),
        //         [2..10]=lamports, [10..18]=expected_nonce, [18..50]=pq_auth_tag
        if accounts.len() < 5 || ix_data.len() != 50 {
            return Err(ERR_INVALID_INSTRUCTION);
        }
        let fee_payer = &accounts[0];
        let target_a = &accounts[1];
        let sidecar = &accounts[2];
        let recipient = &accounts[3];
        let system_program = &accounts[4];

        if !fee_payer.is_signer {
            return Err(ERR_MISSING_REQUIRED_SIGNER);
        }
        unsafe { check_target_system_empty(target_a)? };
        if unsafe { *sidecar.owner_bytes() } != *program_id || sidecar.data_len < SIDECAR_STATE_LEN {
            return Err(ERR_INVALID_ACCOUNT_DATA);
        }

        let state = unsafe { sidecar.data_slice_mut() };
        if state[OFF_DISCRIMINATOR..OFF_DISCRIMINATOR + 8] != SIDECAR_DISCRIMINATOR {
            return Err(ERR_INVALID_ACCOUNT_DATA);
        }
        let status = state[OFF_STATUS];
        if status != STATUS_VECTOR_OWNED && status != STATUS_VOLUNTARY_PRECOMMITTED {
            return Err(ERR_INVALID_STATE);
        }

        let target_key = unsafe { target_a.key_bytes() };
        if state[OFF_TARGET_ADDRESS..OFF_TARGET_ADDRESS + 32] != *target_key {
            return Err(ERR_INVALID_PDA);
        }

        let mode = ix_data[1];
        let lamports = u64::from_le_bytes(ix_data[2..10].try_into().unwrap());
        let expected_nonce = u64::from_le_bytes(ix_data[10..18].try_into().unwrap());
        let pq_auth_tag = &ix_data[18..50];

        let stored_nonce = u64::from_le_bytes(state[OFF_NONCE..OFF_NONCE + 8].try_into().unwrap());
        if expected_nonce != stored_nonce {
            return Err(ERR_INVALID_NONCE);
        }

        let stored_pq_id: [u8; 32] = state[OFF_PQ_IDENTITY_HASH..OFF_PQ_IDENTITY_HASH + 32]
            .try_into()
            .unwrap();
        let expected_auth = unsafe {
            sha256_slices(&[
                b"VECTOR_EXEC_V1",
                &stored_pq_id,
                target_key,
                recipient.key_bytes(),
                &ix_data[2..10],
                &ix_data[10..18],
            ])
        };
        if pq_auth_tag != expected_auth {
            return Err(ERR_INVALID_PQ_AUTH);
        }

        // Build SystemProgram::Transfer(target_a -> recipient, lamports)
        let mut transfer_data = [0u8; 12];
        transfer_data[0..4].copy_from_slice(&2u32.to_le_bytes()); // Transfer = 2
        transfer_data[4..12].copy_from_slice(&lamports.to_le_bytes());

        let metas = [
            SolAccountMeta {
                pubkey: target_a.key,
                is_writable: true,
                is_signer: true,
            },
            SolAccountMeta {
                pubkey: recipient.key,
                is_writable: true,
                is_signer: false,
            },
        ];
        let ix = SolInstruction {
            program_id: system_program.key,
            accounts: metas.as_ptr(),
            account_len: metas.len() as u64,
            data: transfer_data.as_ptr(),
            data_len: transfer_data.len() as u64,
        };
        let infos = unsafe {
            [
                target_a.as_sol_account_info(),
                recipient.as_sol_account_info(),
                system_program.as_sol_account_info(),
            ]
        };

        let bump = state[OFF_BUMP];
        let bump_arr = [bump];
        let pda_seeds = [
            SolSignerSeed {
                addr: SIDECAR_SEED.as_ptr(),
                len: SIDECAR_SEED.len() as u64,
            },
            SolSignerSeed {
                addr: target_key.as_ptr(),
                len: 32,
            },
            SolSignerSeed {
                addr: bump_arr.as_ptr(),
                len: 1,
            },
        ];
        let signers = [SolSignerSeeds {
            addr: pda_seeds.as_ptr(),
            len: pda_seeds.len() as u64,
        }];

        let rc = if mode == EXEC_MODE_CURRENT_SVM {
            // Current SVM: target_a is NOT a signer, and sidecar seeds derive sidecar_pda, NOT on-curve target_a.
            // Runtime rejects with PrivilegeEscalation.
            unsafe {
                sol_invoke_signed_c(
                    &ix as *const SolInstruction as *const u8,
                    infos.as_ptr() as *const u8,
                    infos.len() as u64,
                    signers.as_ptr() as *const u8,
                    signers.len() as u64,
                )
            }
        } else if mode == EXEC_MODE_RUNTIME_ELEVATION {
            // Simulated runtime invoke_signed elevation: runtime has validated the canonical
            // sidecar PDA and elevated target_a.is_signer = true for this authorized program.
            unsafe {
                sol_invoke_signed_c(
                    &ix as *const SolInstruction as *const u8,
                    infos.as_ptr() as *const u8,
                    infos.len() as u64,
                    core::ptr::null(),
                    0,
                )
            }
        } else {
            return Err(ERR_INVALID_INSTRUCTION);
        };

        if rc != 0 {
            return Err(ERR_CPI_FAILED);
        }

        let next_nonce = stored_nonce.wrapping_add(1);
        state[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&next_nonce.to_le_bytes());
        Ok(())
    }

    unsafe fn process_voluntary_precommit(
        accounts: &[AccView],
        ix_data: &[u8],
        program_id: &[u8; 32],
    ) -> Result<(), u64> {
        // Layout: [0]=tag, [1]=bump, [2]=pq_scheme, [3]=ed25519_disabled_flag,
        //         [4..12]=rent_lamports, [12..44]=pq_identity_hash, [44..52]=slot
        if accounts.len() < 4 || ix_data.len() != 52 {
            return Err(ERR_INVALID_INSTRUCTION);
        }
        let fee_payer = &accounts[0];
        let target_a = &accounts[1];
        let sidecar = &accounts[2];
        let system_program = &accounts[3];

        let ed25519_disabled = ix_data[3] != 0;
        if ed25519_disabled {
            return Err(ERR_ED25519_DISABLED);
        }
        if !fee_payer.is_signer || !target_a.is_signer {
            return Err(ERR_MISSING_REQUIRED_SIGNER);
        }

        let bump = ix_data[1];
        let pq_scheme = ix_data[2];
        if pq_scheme != SCHEME_ML_DSA_44 && pq_scheme != SCHEME_FALCON_512 {
            return Err(ERR_INVALID_SCHEME);
        }
        let rent_lamports = u64::from_le_bytes(ix_data[4..12].try_into().unwrap());
        let pq_identity_hash: [u8; 32] = ix_data[12..44].try_into().unwrap();
        let slot = &ix_data[44..52];

        let target_key = unsafe { target_a.key_bytes() };
        let sidecar_key = unsafe { sidecar.key_bytes() };
        unsafe { verify_sidecar_pda(target_key, bump, program_id, sidecar_key)? };

        if sidecar.data_len >= SIDECAR_STATE_LEN {
            let existing = unsafe { sidecar.data_slice() };
            if existing[OFF_DISCRIMINATOR..OFF_DISCRIMINATOR + 8] == SIDECAR_DISCRIMINATOR {
                return Err(ERR_ALREADY_VECTOR_OWNED);
            }
        }

        if unsafe { *sidecar.owner_bytes() } != *program_id {
            unsafe {
                create_sidecar_account_cpi(
                    fee_payer,
                    sidecar,
                    system_program,
                    target_key,
                    bump,
                    rent_lamports,
                    program_id,
                )?;
            }
        }

        let bound_context = unsafe {
            sha256_slices(&[
                b"VOLUNTARY_PRECOMMIT_V1",
                target_key,
                &pq_identity_hash,
                fee_payer.key_bytes(),
            ])
        };

        let out = unsafe { core::slice::from_raw_parts_mut(sidecar.data, SIDECAR_STATE_LEN) };
        out[OFF_DISCRIMINATOR..OFF_DISCRIMINATOR + 8].copy_from_slice(&SIDECAR_DISCRIMINATOR);
        out[OFF_VERSION] = SIDECAR_VERSION;
        out[OFF_STATUS] = STATUS_VOLUNTARY_PRECOMMITTED;
        out[OFF_BUMP] = bump;
        out[OFF_PQ_SCHEME] = pq_scheme;
        out[OFF_COMPLETED_STEPS] = 0;
        out[OFF_ED25519_LOCKED] = 0; // Active until cluster Q-Day cutoff
        out[OFF_ELEVATION_READY] = 1;
        out[OFF_PAD] = 0;
        out[OFF_TARGET_ADDRESS..OFF_TARGET_ADDRESS + 32].copy_from_slice(target_key);
        out[OFF_BOUND_CONTEXT..OFF_BOUND_CONTEXT + 32].copy_from_slice(&bound_context);
        out[OFF_PQ_IDENTITY_HASH..OFF_PQ_IDENTITY_HASH + 32].copy_from_slice(&pq_identity_hash);
        out[OFF_TRANSCRIPT_HASH..OFF_TRANSCRIPT_HASH + 32].copy_from_slice(&[0u8; 32]);
        out[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&0u64.to_le_bytes());
        out[OFF_REASSIGNED_SLOT..OFF_REASSIGNED_SLOT + 8].copy_from_slice(slot);

        Ok(())
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn entrypoint(input: *mut u8) -> u64 {
        let mut accounts = [AccView {
            is_signer: false,
            is_writable: false,
            executable: false,
            key: core::ptr::null(),
            owner: core::ptr::null(),
            lamports: core::ptr::null_mut(),
            data_len: 0,
            data: core::ptr::null_mut(),
            rent_epoch: 0,
        }; MAX_ACCOUNTS];

        let (num_accounts, ix_data, program_id) = match unsafe { parse_input(input, &mut accounts) } {
            Ok(v) => v,
            Err(e) => return e,
        };
        if ix_data.is_empty() {
            return ERR_INVALID_INSTRUCTION;
        }
        let accs = &accounts[..num_accounts];
        let res = match ix_data[0] {
            IX_INIT_REASSIGNMENT => unsafe { process_init_reassignment(accs, ix_data, program_id) },
            IX_STAGE_POKOS_STEP => unsafe { process_stage_pokos_step(accs, ix_data, program_id) },
            IX_FINALIZE_REASSIGNMENT => unsafe {
                process_finalize_reassignment(accs, ix_data, program_id)
            },
            IX_EXECUTE_VIA_VECTOR => unsafe {
                process_execute_via_vector(accs, ix_data, program_id)
            },
            IX_VOLUNTARY_PRECOMMIT => unsafe {
                process_voluntary_precommit(accs, ix_data, program_id)
            },
            _ => Err(ERR_INVALID_INSTRUCTION),
        };
        match res {
            Ok(()) => 0,
            Err(e) => e,
        }
    }
}
