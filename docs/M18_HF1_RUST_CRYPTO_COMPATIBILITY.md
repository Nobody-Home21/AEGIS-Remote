# M18 v3.6.0 — ML-KEM 0.3.7 Cargo hotfix HF1

This hotfix addresses the Windows `E0599` error in `aegis-crypto/src/lib.rs:145`.

- Replace removed `EncapsulationKey1024::try_from_bytes` with the checked
  `EncapsulationKey1024::new` available in `ml-kem 0.3.7`.
- Retain `InvalidPeerKey` on invalid/corrupt ML-KEM-1024 public key encoding.
- Remove unused `TryKeyInit` import.
- Replace deprecated `GenericArray::as_slice` and `Nonce::from_slice` methods
  with byte-slice indexing and a stack nonce filled via `copy_from_slice`.
- Add Rust regression test rejecting noncanonical ML-KEM-1024 public keys.
- Add two Python static checks for constructor and deprecation regressions.

No protocol, KEM, curve, key size, cipher, grant or consent policy is modified.

## Verify on your Windows developer machine

Open PowerShell in the unpacked project root with the approved MSVC toolchain:

```powershell
cargo check -p aegis-crypto --all-targets
cargo test -p aegis-crypto
cargo check --workspace --exclude aegis-web --all-targets
cargo fmt --all -- --check
cargo clippy --workspace --exclude aegis-web --all-targets -- -D warnings
```

Only after a **reviewed** Cargo.lock is committed, invoke the standard
Windows gate script (with `-RequireWasm` if the WASM target is installed):

```powershell
.\installer\Invoke-M18-EngineeringGates.ps1 -RequireWasm
```

**Release status:** Crypto API compatibility fixed in source, not compiled in
this environment. This hotfix is not G0-G7 production certification and does
not include an MSI/EXE installer.
