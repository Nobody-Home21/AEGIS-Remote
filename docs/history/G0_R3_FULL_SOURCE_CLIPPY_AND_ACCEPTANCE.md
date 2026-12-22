# AEGIS M18 v3.6.0 — G0 full-source strict-Clippy R3

**Development source only. Production NO-GO. G0–G7 not certified.**

## Windows error and exact changes

The R2 Windows log reports two strict-Clippy failures in `crates/aegis-ui/src/bin/viewer_lab.rs`:

1. `clippy::collapsible_if` while reporting a rejected pointer/click. R3 keeps a single `ControlRejected` message, sends none on success, and fails closed on a full/disconnected GUI event queue. A small helper makes the early-disconnect semantics independently testable.
2. `clippy::manual_clamp` for the PNG display scale. R3 uses `ratio.clamp(0.05, 1.0)`, explicitly returning `0.05` when the computed ratio is NaN to preserve the old fallback and avoid handing NaN to egui.

Rust unit tests added to the viewer laboratory binary cover rejection event delivery, full queues, successful control, image scaling, and unexpected NaN dimensions. No UI authorization or transport policy was relaxed.

## Baseline and integrity

R3 is rebuilt from the complete published R2 source archive, preserving all prior HF1–HF7 and G0 security and API fixes. Full-source ZIP and TAR.GZ are independently re-extracted and file hashes checked. Python source-contract tests must run in a fresh extraction. These checks do **not** prove `cargo clippy`, `cargo test`, or two-PC operations pass.

## Windows execution

1. Extract the R3 archive in a NEW folder. Do not apply old patches or reuse source mutated by `cargo clippy --fix`.
2. Copy a reviewed `Cargo.lock` from an equivalent workspace (if available). Otherwise generate one for development using `-GenerateDevelopmentLockfile`, then review it before release.
3. Open PowerShell in the folder containing `Cargo.toml`.
4. Run `cargo fmt --all` once to generate rustfmt-exact formatting with your installed toolchain, since rustfmt is not available in the packaging environment.
5. Run the strict, non-mutating consolidated gate.

```powershell
cargo fmt --all
if ($LASTEXITCODE -ne 0) { throw 'Rustfmt did not complete' }
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -RequireWasm
```

Or use `-ApplyFormatting` on the gate for explicit normalization. For a missing development lockfile add `-GenerateDevelopmentLockfile`.

The gate uses `cargo check --keep-going --locked --workspace --exclude aegis-web --all-targets`, `cargo clippy --keep-going --locked --workspace --exclude aegis-web --all-targets -- -D warnings`, `cargo fmt --all -- --check`, tests, signed-grant integration, encrypted loopback smoke, and optional WASM validation.

## Remaining independent acceptance

A successful local workspace G0 run is insufficient for production. Two-Windows-PC interoperability, real browser transport and view/control, unattended-session brokerage, coordinator/relay security and HA, signed installers, and the three production hosting modes require independent implementation and acceptance.
