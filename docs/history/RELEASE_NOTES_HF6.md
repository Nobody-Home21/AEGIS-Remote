# AEGIS M18 v3.6.0 - Build HF6: strict Clippy remediation

Based on **M18 v3.6.0 HF5**, cumulative with HF1-HF5. Version remains v3.6.0.

## Addressed from real Windows `cargo clippy -- -D warnings` output

- `aegis-wire`: Replace the final `Command::Text` nested `if` with a guarded match arm. The exact validation conditions are retained (256 UTF-8 bytes maximum, no control characters, nonzero frame, input and generation counters).
- `aegis-common`: Derive `Default` for `DeploymentMode` and mark `SelfHosted` as `#[default]`, preserving serde JSON values and the default hosting mode.
- `aegis-common`: Explicitly use `.truncate(false)` when opening the persistent per-user lock file. The file is a stable lock inode; do not truncate it.
- `aegis-common` test: Construct `UserSettings` with a `dark_theme` field override instead of reassigning a `Default` instance.
- Proactive equivalent correction in `aegis-coordinator`: Its persistent single-writer session lock also uses `.truncate(false)`.
- Add source-contract regressions and two Rust unit tests: text-command validation and persistent lock-file retention.

This is a **source-only hotfix**, not a Clippy or Cargo pass certificate. Python source-contract tests passed here. Cargo, Rustfmt, and Clippy are unavailable in the authoring environment; the user must run them on Windows. **G0-G7 production release still NO-GO.**

## Recommended application: patch your existing HF5 folder

In PowerShell from the root containing `Cargo.toml`, preserving your existing local `Cargo.lock` and `target`:

```powershell
$patch = "$env:USERPROFILE\Downloads\AEGIS_Remote_Rust_M18_v3.6.0_BUILD_HF6_FROM_HF5.patch"
git apply --check $patch
if ($LASTEXITCODE -ne 0) { throw "HF6 patch does not match HF5 source" }
git apply $patch
if ($LASTEXITCODE -ne 0) { throw "HF6 patch application failed" }

cargo fmt --all
if ($LASTEXITCODE -ne 0) { throw "Formatting failed" }
cargo fmt --all -- --check
if ($LASTEXITCODE -ne 0) { throw "Formatting verification failed" }
cargo test --locked -p aegis-wire -p aegis-common
if ($LASTEXITCODE -ne 0) { throw "Targeted unit tests failed" }
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw "Strict Clippy still has failures; save all diagnostics" }
```

If applying to HF5 with local source edits, Git may reject the patch. Make a separate backup and reconcile against the HF5 baseline. Do not overwrite working modifications blindly.

### Alternate: replace source package

The complete ZIP/TAR includes every HF1-HF6 file but not a generated `Cargo.lock`. If using a fresh folder, copy the reviewed lockfile from the prior HF5 build (if unchanged dependency manifests), or generate and review a lockfile deliberately before using `--locked`.

### Acceptance boundary

This repair addresses the four diagnostics in the supplied log and one identical coordinator lock opening. Other Rust/Clippy lint failures may remain undiscovered until the full Windows gate runs; do not silently disable `-D warnings`. Real remote access, HTML5, unattended access, coordinator HA/relay, MSI/EXE signed deployment, and G0-G7 require independent runtime acceptance.
