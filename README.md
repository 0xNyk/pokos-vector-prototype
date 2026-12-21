# pokos-vector-prototype

Local Solana SBF + Mollusk end-to-end prototype benchmarking the **Vector + PoKoS sidecar-PDA reassignment** architecture formalized in `pokos-vector-lean` (`PokosVector/RuntimeInvokeSigned.lean`).

## Architecture

- **Sidecar PDA invariant:** Existing Ed25519 address `A` stays `SystemProgram`-owned with empty `data` so `SystemProgram::Transfer` and `validate_fee_payer` never break. Reassignment state lives in PDA `["pokos_vector", A]` (**160 bytes**, **2,004,480 lamports** / **0.00200448 SOL** rent-exempt minimum).
- **On-chain SBF program (`program/`):** `no_std` Solana BPF program compiled via `cargo-build-sbf 4.2.0` (`pokos_vector_program.so`, **13,856 bytes**).
  - `InitReassignment` (`0x00`): verifies `A.owner == SystemProgram && A.data.is_empty()`, creates the 160-byte sidecar PDA via `SystemProgram::CreateAccount` CPI, binds `SHA-256("POKOS_CTX_V1" || A || pq_identity_hash || fee_payer)`, rejects non-seed keys (`initial_stark_commitment == 0`).
  - `StagePoKoSStep` (`0x01`): runs 25 strict sequential context-bound staging steps (`1..=25`), updating the running SHA-256 transcript and rejecting any mid-staging frontrun/hijack.
  - `FinalizeReassignment` (`0x02`): verifies `completed_steps == 25`, context binding, and final transcript digest, transitions to `VectorOwned`, locks out Ed25519, and blocks replay.
  - `ExecuteViaVector` (`0x03`): compares (a) Mode 0 current SVM (`sol_invoke_signed_c` on on-curve `A` -> `UnknownError(PrivilegeEscalation)`) vs (b) Mode 1 simulated runtime `invoke_signed` elevation (executes `SystemProgram::Transfer` CPI cleanly while incrementing replay nonce).
  - `VoluntaryPreCommit` (`0x04`): pre-Q-Day voluntary PQ commitment for non-BIP39 / MPC / HSM / raw Ed25519 / program upgrade-authority keys; fails once `ed25519_disabled_flag = 1`.

## Measured Receipts (Mollusk SVM 0.15.1, SBF ELF 13,856 B)

### Compute Units (CU)
- `InitReassignment` (incl. `SystemProgram::CreateAccount` CPI): **3,496 CU**
- `StagePoKoSStep` (each of 25 steps): **703 CU** (min/mean/max: 703 / 703.0 / 703)
- `StagePoKoSStep` x25 total: **17,575 CU**
- `FinalizeReassignment`: **695 CU**
- **Total 27-tx PoKoS reassignment state-machine CU:** **21,766 CU** (excludes Plonky3 STARK field-arithmetic proving/verifying inside `ed25519-pokos-program`, isolating exact sidecar-PDA orchestration + CPI + SHA-256 transcript overhead)
- `ExecuteViaVector` (Mode 1 simulated runtime elevation + `SystemProgram::Transfer` CPI): **1,847 CU**
- `ExecuteViaVector` (Mode 0 current SVM): **failed with `UnknownError(PrivilegeEscalation)`**
- `VoluntaryPreCommit` (incl. `SystemProgram::CreateAccount` CPI): **3,316 CU**
- Direct `SystemProgram::Transfer` from `A` post-reassignment: **150 CU** (succeeds)

### Serialized Transaction Sizes (Bytes vs 1,232 B Legacy MTU & 4,096 B v1 Limit)
- `InitReassignment` (75 B ix, 5 accts, 1 signer): Ed25519 **344 B** | Falcon-512 sig-only **947 B** (<=1232) / inline-pk **1,844 B** (<=4096) | ML-DSA-44 sig-only **2,701 B** (<=4096) / inline-pk **4,013 B** (<=4096, only 83 B headroom!)
- `StagePoKoSStep` (66 B ix, 4 accts, 1 signer): Ed25519 **302 B** | Falcon-512 sig-only **905 B** (<=1232) / inline-pk **1,802 B** (<=4096) | ML-DSA-44 sig-only **2,659 B** (<=4096) / inline-pk **3,971 B** (<=4096)
- `FinalizeReassignment` (73 B ix, 4 accts, 1 signer): Ed25519 **309 B** | Falcon-512 sig-only **912 B** (<=1232) / inline-pk **1,809 B** (<=4096) | ML-DSA-44 sig-only **2,666 B** (<=4096) / inline-pk **3,978 B** (<=4096)
- `ExecuteViaVector` (50 B ix, 6 accts, 1 signer): Ed25519 **352 B** | Falcon-512 sig-only **955 B** (<=1232) / inline-pk **1,852 B** (<=4096) | ML-DSA-44 sig-only **2,709 B** (<=4096) / inline-pk **4,021 B** (<=4096, only 75 B headroom!)
- `VoluntaryPreCommit` (52 B ix, 5 accts, 2 signers): Ed25519 **385 B** | 2x Falcon-512 sig-only **1,590 B** / inline-pk **2,487 B** (<=4096) | 2x ML-DSA-44 sig-only **5,098 B** (>4096!) / inline-pk **6,410 B** (>4096!)

## Reproduce

```bash
export RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu
cd /workspace/pokos-vector-prototype/program && cargo-build-sbf
cd /workspace/pokos-vector-prototype/harness && cargo test --release && cargo run --release --quiet
```
