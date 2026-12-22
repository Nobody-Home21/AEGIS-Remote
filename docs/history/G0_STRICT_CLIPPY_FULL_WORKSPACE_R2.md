# AEGIS M18 v3.6.0 — G0 strict-Clippy full-workspace stabilization R2

**Release classification: DEVELOPMENT SOURCE ONLY. G0–G7 NOT APPROVED.**

## Actual Windows finding

`cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings` stopped on `clippy::manual_div_ceil` in `crates/aegis-attended/src/lib.rs` at the Base64 frame capacity constant.

Old: `((MAX_PNG_BYTES + 2) / 3) * 4`
New: `MAX_PNG_BYTES.div_ceil(3) * 4`

The 4 MiB PNG cap remains, producing a padded Base64 limit of 5,592,408 bytes. The replacement avoids `len + 2` arithmetic and uses the stable Rust 1.73+ const API.

## Further corrective engineering

- Added executable Rust Base64 equivalence unit test across the 0–64 byte boundary, with actual `STANDARD` engine encoding. The test is **not** asserted as run locally.
- Confirmed no second manual ceil-division pattern among the 26 Rust source files by targeted source inspection.
- Added Cargo `--keep-going` to the native all-targets check and strict Clippy commands in the Windows quality runner and CI. This asks Cargo to collect as many independent diagnostics as possible per run; it **does not permit passing with failures**.
- Retained previously integrated HF1–HF7 and G0 remediation code, the non-mutating default quality runner, original manifests and security boundaries.

## Run on Windows from a new extraction

Copy an existing *reviewed* `Cargo.lock` into the project root, or generate a disposable development lockfile first. Do not use old hotfix patches on this distribution.

```powershell
.\installer\Invoke-M18-ConsolidatedQuality.ps1 -RequireWasm
```

If the lockfile is absent, use `-GenerateDevelopmentLockfile` and review the lockfile before a release. Normal invocation is read-only with respect to source. The run stores logs and the JSON verdict under `quality\consolidated-runs`.

For direct diagnostics:

```powershell
cargo check --keep-going --locked --workspace --exclude aegis-web --all-targets
cargo clippy --keep-going --locked --workspace --exclude aegis-web --all-targets -- -D warnings
cargo fmt --all -- --check
cargo test --locked --workspace --exclude aegis-web
```

Do not run these against a source folder that Clippy `--fix` has already altered without independently reviewing it.

## Evidence boundary

Python source-contract tests, format parsing, manifest hashing, ZIP/TAR verification and static lint scans are distinct from executable Rust/Windows tests. Without successful Cargo/Clippy outputs, **G0 remains not passed**. All other production gates require additional independent evidence, including two physical Windows devices, real browser/view control, unattended Host session broker, production coordinator/relay/HA, signed installers and all three hosting modes. No compile or deployment status should be inferred from this source package.
