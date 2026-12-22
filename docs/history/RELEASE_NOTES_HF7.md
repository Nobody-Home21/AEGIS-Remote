# AEGIS Remote Rust M18 v3.6.0 - Build HF7: Strict Clippy tray and service corrections

**Base:** HF6, cumulative HF1-HF7. The version remains v3.6.0 and no production remote-access features are enabled by this hotfix.

## Errors corrected from actual Windows Clippy output

- `aegis-tray`: Change 5 manual range tests to `Range::contains` / `RangeInclusive::contains` without changing the 32x32 pixel mask, icon colors or bounds.
- `aegis-tray`: Remove unnecessary `&` from three menu ID comparisons. Menu routing remains Open Desktop, Settings, Exit.
- `aegis-service`: Move the constant `MAX_INFLIGHT_HEALTH <= 16` invariant to a build-time const assertion, retain the existing runtime `assert_eq!(MAX_INFLIGHT_HEALTH, 8)` test and keep the fail-closed worker cap at eight.
- `quality/tests/test_m18_hf7_tray_and_service_clippy.py`: Add 5 source regressions, including exhaustive comparison over all 1024 icon pixel positions to show the range rewrite is equivalent.

No `#[allow(clippy::...)]` directives were added; the engineering gate still uses `-D warnings`.

## Apply if your project folder is still HF5 (as shown in your latest Windows output)

Download **HF5_TO_HF7.patch** and run from the existing directory containing `Cargo.toml`:

```powershell
$patch = "$env:USERPROFILE\Downloads\AEGIS_Remote_Rust_M18_v3.6.0_BUILD_HF7_FROM_HF5.patch"
git apply --check $patch
if ($LASTEXITCODE -ne 0) { throw "Base differs from HF5; do not force-apply" }
git apply $patch
if ($LASTEXITCODE -ne 0) { throw "Patch failed" }
cargo fmt --all
if ($LASTEXITCODE -ne 0) { throw "Rustfmt failed" }
cargo fmt --all -- --check
if ($LASTEXITCODE -ne 0) { throw "Rustfmt check failed" }
cargo test --locked -p aegis-service -p aegis-tray
if ($LASTEXITCODE -ne 0) { throw "Targeted tests failed" }
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw "Clippy has additional issues; retain full output" }
.\installer\Invoke-M18-EngineeringGates.ps1 -RequireWasm
```

If the folder is already HF6, use the **HF6_TO_HF7.patch** instead. Do **not** stack both HF7 patches. They are alternative starting points.

**Preserve your existing Cargo.lock**, `target/`, and locally generated machine evidence. The complete replacement ZIP is another option but does not contain the lockfile. Avoid running laboratory remote desktop on production endpoints.

## Verification / release boundaries

- Python source contracts: **190 passed** in authoring environment, including the 5 new HF7 regressions.
- Source patch and ZIP/TAR checksums: verified against extracted baselines.
- Cargo, Rustfmt, Clippy, Windows two-PC acceptance and signed installer lifecycle: **NOT RUN** in authoring environment (Rust toolchain and Windows hosts unavailable). Windows Cargo output is authoritative.
- G0-G7 production release remains **NO-GO**; an HF7 source package is not production acceptance.
