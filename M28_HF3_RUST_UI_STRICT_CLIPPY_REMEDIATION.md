# AEGIS M28 HF3 — strict-Clippy GUI remediation and engineering audit

**Failure reproduced in M28 HF2 source:** `clippy::collapsible_if` reported by Windows Cargo in `crates/aegis-ui/src/hub_ui.rs` after `cargo fmt`; the Git source snapshot placed the same nested `if` at original line 512, but rustfmt expanded it to roughly line 764.

## Root cause

The `HostApprovedTransportOnly` Full-client branch guarded the **Connect encrypted desktop** button with:

```rust
if viewer.is_none() && self.ready_port.is_none() && !self.viewer_started {
    if ui.add_enabled(
        self.fingerprint_verified && aegis_lan::pairing_secret(code).is_ok(),
        egui::Button::new("Connect encrypted desktop"),
    ).clicked() {
        self.send(Command::BeginRelay(id));
    }
}
```

Rust accepts the code but Clippy's `collapsible_if` lint is an error under the release gate `-D warnings`. The corrected code has **one condition**. The UI widget still runs only when the three outer conditions are satisfied; the fingerprint/code check is unchanged; the relay command still occurs only after a click.

## What changed

- `crates/aegis-ui/src/hub_ui.rs`: combine only the two nested conditions, preserving short-circuit order and side effects. **No change to the Hub, cryptography, authorization, relay, Windows service, or display protocol.**
- `quality/rust_m28_integration_preflight.py`: add source regression checks for the old nested pattern, flat short-circuit click condition, independently verified Host fingerprint, valid one-time pairing code and lack of lint suppressions.
- `quality/tests/test_m28_hf3_ui_collapsible_if.py`: add real-source regression tests, negative source-mutation checks, idempotent fail-closed in-place repair tests (including Windows line endings), preserve-backup tests, and UI decision truth table checks.
- `Repair-M28-HF3-UI-Clippy.py`, `Repair-M28-HF3-UI-Clippy.cmd`: source-only one-shot repair for an existing HF2 checkout. Backs up only `hub_ui.rs`, does not touch `Cargo.lock` or `target` and refuses unknown source layouts.
- CI and Windows `Build-Editions.ps1` already run the `quality.rust_m28_integration_preflight` guard **before** the expensive native UI Clippy step.

## Windows: preferred complete HF2-to-HF3 upgrade

To run `Build-All-Engineering.cmd`, apply the **HF3 patch ZIP** to the existing HF2 project root; it includes the corrected `SOURCE_MANIFEST.json`, the GUI fix, regression tests, and source guard. The one-file repair script is useful to clear the immediate Clippy error, but **alone it leaves the signed-by-distribution SHA-256 source manifest stale**, so the full-product verifier will intentionally reject the modified tree. Do not bypass or regenerate that integrity manifest without reviewing the exact distribution contents.

After applying the HF3 patch, run:

```powershell
.\Verify-Full-Product.ps1
cargo fmt --all
cargo clippy --locked -p aegis-ui --all-targets -- -D warnings
.\Build-All-Engineering.cmd
```

## Windows: alternative one-file repair (for local Clippy only)

Place `Repair-M28-HF3-UI-Clippy.py` and `.cmd` next to `Cargo.toml` in your existing M28 HF2 source directory and run:

```powershell
.\Repair-M28-HF3-UI-Clippy.cmd --dry-run
.\Repair-M28-HF3-UI-Clippy.cmd
py -3 -B -m quality.rust_m28_integration_preflight --root .
cargo fmt --all
cargo check --locked -p aegis-ui --all-targets
cargo clippy --locked -p aegis-ui --all-targets -- -D warnings
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
cargo test --locked --workspace --exclude aegis-web
.\Build-All-Engineering.cmd
```

The source repair is idempotent and creates `crates/aegis-ui/src/hub_ui.rs.m28-hf3.bak`. The repair script can also run with `py -3 .\Repair-M28-HF3-UI-Clippy.py`.

## Full-source option

Extract the complete HF3 ZIP into a **fresh directory** and copy in a separately reviewed **M28-compatible** `Cargo.lock` (the engineering source distribution does not include an approved lockfile). A fresh directory avoids compiling the wrong checkout or reusing mismatched output directories. Run `Verify-Full-Product.ps1` before running the build.

## Verification and release gates

Executed in the source-generation container: all Python source tests, including the negative and in-place repair fixtures; all available independent source preflights; exact HF2-to-HF3 source/patch archive comparison and manifest checks. These tests **do not execute Rust code**.

Not executed here: native `rustc`, Rustfmt, Cargo Clippy/test/release build, signed installer generation, or real two-machine Windows remote desktop capture/input/WAN tests. The build may reveal further compiler warnings. It is **not** correct to infer that all 41 Rust files have been proved warning-free or production-safe from Python source checks. **Commercial release: NO-GO.**

Remaining acceptance requires a two-Windows-machine Host/Full trial with real pixels, pointer permission tests, host STOP and cross-network revocation; enterprise IdP/MFA; unattended-broker safety design; independently reviewed dependencies, vulnerability scans, signed builds and recoverability tests. The Web edition remains a preview.
