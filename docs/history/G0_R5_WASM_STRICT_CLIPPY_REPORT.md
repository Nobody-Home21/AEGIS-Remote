# AEGIS Remote Access M18 v3.6.0 — G0 R5 WASM strict-Clippy stabilization

## Failure reproduced from Windows log

`cargo clippy --target wasm32-unknown-unknown -p aegis-browser-session -p aegis-web --all-targets -- -D warnings` stopped at `aegis-browser-session/src/lib.rs` because the input-counter `if` was nested directly inside a `match` arm (`clippy::collapsible_match`).

## Complete-source correction

- Extracted the outbound browser command policy into a private `check_outbound_scope` function, with direct guarded match arms; no nested `if` remains in that match.
- Preserved the **original rejection precedence**: unauthorised control before staleness, server-only operations rejected, zero/stale frame and incorrect input counter denied. Safe `Ping`, `ViewFrame`, and `Stop` requests remain permitted only after the `seal_command` handshake/consent checks.
- Retained encrypted pairing proof zeroization, signed grant binding, and one-use input counters from R4. The authenticated host remains authoritative.
- Added two WASM-target Rust regression tests for the control/sequence matrix and forbidden server-originated commands. They are compiled with WASM `--all-targets`, but executing them requires a configured WASM test runner.
- Added source-contract tests and an exhaustive reference-policy truth table; these are structural evidence, not compiler proof.
- Did not suppress Clippy lints or alter dependency versions.

## Independent verification required

On a Windows workstation with reviewed `Cargo.lock` and `wasm32-unknown-unknown` installed:

```powershell
cargo fmt --all -- --check
cargo check --keep-going --locked --target wasm32-unknown-unknown -p aegis-browser-session -p aegis-web --all-targets
cargo clippy --keep-going --locked --target wasm32-unknown-unknown -p aegis-browser-session -p aegis-web --all-targets -- -D warnings
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -RequireWasm
```

For development when the archive has no `Cargo.lock`, run `-GenerateDevelopmentLockfile` with the consolidated quality script and review the generated lockfile. The quality script is read-only by default; `-ApplyFormatting` is an explicit source-change option.

**Status: G0 PENDING, G1–G7 PRODUCTION NO-GO.** Native and WASM Cargo/Clippy cannot be run in the source-packaging environment, which has no Rust toolchain and no network access to retrieve one. The browser crate remains a cryptographic/session codec, **not a production WebRTC or WSS remote-control viewer**.
