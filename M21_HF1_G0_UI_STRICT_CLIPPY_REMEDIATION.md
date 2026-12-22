# AEGIS M21 HF1 — native UI strict-Clippy regression remediation

**Classification:** engineering source fix. **Release decision:** NO-GO for commercial SaaS and G0-G7 production acceptance.

## Observed Windows error

```
crates/aegis-ui/src/lib.rs:229:8
error: method `readiness_text` is never used
-D dead-code implied by -D warnings
AEGIS UI strict Clippy preflight failed.
```

## Root cause and implementation

The M20→M21 desktop redesign retained `AegisApp::readiness_text()` but the status footer drew a separate hardcoded string. Under strict Clippy, the orphaned private method is an error. This was an integration regression, not a reason to weaken the lint gate.

- `crates/aegis-ui/src/lib.rs`: The actual shared footer now invokes `self.readiness_text()` and displays the result as the caution message across Full, Host and portable Quick Support.
- The helper now matches the edition: Full warns that Host/controller integration is incomplete; Host warns that the secure unattended session broker is incomplete; Quick Support warns that attended consent/encrypted transport is incomplete. Each remains explicitly **disabled**. There is no `#[allow(dead_code)]`, placeholder approval or fake control action.
- `tools/release_sanity.py`: Introduces a *conservative source check* for accidentally unreferenced private methods within the concrete `AegisApp` implementation, before expensive Cargo checks. This is a source check, **not a Rust compiler or Clippy substitute**.
- `quality/tests/test_m21_hf1_ui_strict_clippy.py`: Seven positive/negative regression checks confirm that the footer renders the helper, all three editions retain honest readiness states, removing the call is detected, no dead-code warnings are suppressed, and Windows strict Clippy remains required.

## Build on Windows

Extract this complete HF1 source ZIP into a fresh directory, then copy the **same reviewed** `Cargo.lock` from the original validated M21 workspace. From the project root run:

```powershell
cargo fmt --all -- --check
cargo check --locked -p aegis-ui --all-targets
cargo clippy --locked -p aegis-ui --all-targets -- -D warnings
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
```

**Only after the checks pass**, run `Build-Installer.cmd` to create separate Full/Host NSIS editions and Quick Support portable outputs. For the remaining required native, WASM, and independent signed-evidence checks, run `Run-M21-G0-G7.cmd` and inspect its actual outputs; it is expected to return NO-GO for missing G1-G7 production evidence.

## Verification and limitations

- Python source regression tests: **315 passed, 1 skipped** (the existing Rustfmt-dependent test was skipped because Cargo is unavailable here).
- Go signaling: `go vet ./...` and `go test -race -count=1 ./...` **PASS**, but the available Go version is 1.23.2 and is **not** the required patched runtime for commercial deployment.
- Complete source SHA-256 manifest, ZIP/TAR readback, and clean-extraction regression verification are performed for this cumulative package.
- **Not executed here:** Windows Rust compiler, native strict Clippy, WebAssembly build, actual UI rendering, NSIS compilation, two-PC remote control, and Windows install/upgrade/uninstall acceptance. Do not infer gate acceptance from source checks.

## Production safeguards retained

No remote session is presented as available. This fix does not bypass enrollment, user consent, cryptographic authorization, service broker checks, or product edition separation. All G0–G7 commercial acceptance requirements remain independently mandatory.
