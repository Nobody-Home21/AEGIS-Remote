# AEGIS M18 v3.6.0 — G0 Rustfmt Normalization (2026-12-10)

## Diagnosis

The complete Windows execution output ended with `rustfmt verification failed (exit code 1)` in `Invoke-M18-EngineeringGates.ps1`. It was a `cargo fmt --all -- --check` failure and **not** a compiler or unit-test failure. The check correctly detects unformatted source and does not rewrite it.

## Full-source remediation

The source was recovered from the previous consolidated ZIP and all **109** emitted Rustfmt diff hunks were matched against original source lines, then replayed exactly. No hunk was unmatched or ambiguous. Five Rust files changed:

- `crates/aegis-attended/src/coordinator_api.rs` — 6 hunks
- `crates/aegis-attended/src/lib.rs` — 68 hunks
- `crates/aegis-attended/src/main.rs` — 11 hunks
- `crates/aegis-authorization/src/lib.rs` — 23 hunks
- `crates/aegis-tray/src/main.rs` — 1 hunk

The patch application was checked against the precise source entries in the prior published archive and recorded in `quality/windows-rustfmt-diff-replay.json`. This is a **complete source rebuild**; do not apply any older HF1–HF7 patch to it.

## One-pass Windows validation

Run from the root containing `Cargo.toml`:

```powershell
# Run strict native and WASM validation with automatic source backup and Clippy fixes
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -RequireWasm -RunExistingEngineeringGate
```

If the source tree lacks a reviewed `Cargo.lock`, the development-only `-GenerateDevelopmentLockfile` switch is available. Review, approve and commit that lockfile before release builds. Keep the source backup and `quality/consolidated-runs` evidence from the runner.

The direct engineering script has a separate explicit formatting option:

```powershell
.\installer\Invoke-M18-EngineeringGates.ps1 -ApplyFormatting -RequireWasm
```

The explicit formatting switch is intended for development repair; CI and signed-release builds should use a preformatted source tree and the read-only check.

## Evidence boundary

- Source-contract regression suite was executed in the package authoring environment.
- The 109 supplied formatting hunks applied without ambiguity.
- Rustfmt/Cargo/Clippy are **not installed in the package authoring environment**, so an independent `cargo fmt --check` and executable native/WASM suite **have not** run here.
- Windows two-computer remote control, HTML5 live control, Session-0 broker, production IdP/relays/HA, signed installers and three hosting modes remain **NOT ACCEPTED**.

Production verdict: **NO-GO** until independent executable evidence and security acceptance exist.
