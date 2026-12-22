# AEGIS M18 G0 R4 - WASM cryptographic adapter compiler remediation

## Confirmed from Windows Cargo output

`cargo check --target wasm32-unknown-unknown` failed in
`crates/aegis-browser-session/src/lib.rs:188` with `E0308`: the native
`SessionKeys::seal(&[u8])` signature received a borrowed
`Zeroizing<[u8; 48]>` wrapper instead of a byte slice. The error is in
WASM-only code behind `#[cfg(target_arch = "wasm32")]`; native tests cannot
exercise this compilation branch.

## Correction and scope

The pairing HMAC remains a `Zeroizing<[u8; 48]>` local, so the secret proof is
erased on drop, including error paths. The code now binds
`let proof_bytes: &[u8] = &proof[..]` and calls `keys.seal(proof_bytes)`.
The single-use pairing code is still zeroized after successful record writing.
No wire format, cipher parameters, authorization policy, Cargo dependencies,
or runtime switches changed.

The WASM G0 gate now compiles `--all-targets` and runs strict WASM Clippy with
`-D warnings`. CI has the corresponding WASM Clippy job. An additional
WASM-only Rust test and six Python source-contract checks guard this exact
cross-target type mismatch. These tests do **not** establish that browser
network transport or remote-control features work.

## Windows verification (from project root)

Copy a previously reviewed matching `Cargo.lock`, or use the consolidated
quality runner's `-GenerateDevelopmentLockfile` for *development only*.
Install the WASM target if necessary:

```powershell
rustup target add wasm32-unknown-unknown
cargo fmt --all
cargo check --locked --target wasm32-unknown-unknown -p aegis-browser-session -p aegis-web --all-targets
cargo clippy --keep-going --locked --target wasm32-unknown-unknown -p aegis-browser-session -p aegis-web --all-targets -- -D warnings
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -RequireWasm
```

Do not use R3 files previously modified by Clippy autofix. Extract this
cumulative R4 source package fresh. The quality runner defaults to nonmutating
validation; `-ApplyFormatting` is explicit.

## Acceptance boundary

This packaging environment has no Cargo/rustc/rustup and cannot resolve the
Rust distribution host. Native/WASM Rust compilation and Windows deployment
are **not executed** here. This artifact is a development source replacement,
**not a production-ready build**. G0–G7 remain NO-GO until independent
executed acceptance evidence passes.
