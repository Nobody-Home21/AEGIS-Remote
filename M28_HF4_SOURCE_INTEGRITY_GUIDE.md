# AEGIS M28 HF4: immutable distribution, isolated Windows builds, and forensic restore

## Confirmed cause of the reported error

The M28 HF3 distribution ZIP was independently verified: the original `SOURCE_MANIFEST.json` hashes match all **328** included source files, including `crates/aegis-attended/src/lib.rs`. Its canonical SHA-256 is:

```
0bf56366731f7732d6ec11ca64cc5510d5d7020976109eff50b89f7099e6c073
```

The checkout triggering the user's exception is different from the original archive. The source of the difference on that Windows PC has not been inspected. A confirmed **workflow defect** is that the original `Build-All-Engineering.ps1` first verifies source hashes but then invokes the Hub and edition builders, both of which run `cargo fmt --all` on the **same** source tree. After an auto-formatting step, repeating source verification can reject the modified tree. Manually running `cargo fmt --all` has the same potential effect.

Do not delete or bypass `SOURCE_MANIFEST.json`, and **do not regenerate it to silence a mismatch**. Such an operation would hide actual edits or tampering.

## Option A: safest recovery: extract M28 HF4 to a new directory

1. Save a copy of the existing HF3 checkout and its `Cargo.lock` (which is not in source ZIPs).
2. Extract `AEGIS_M28_HF4_IMMUTABLE_SOURCE_COMPLETE.zip` into a **new directory**.
3. Open PowerShell 7 in the extracted `AEGIS_Remote_Rust_M18_v3.6.0` directory and run:

```powershell
.\Verify-Full-Product.ps1
.\Build-All-Engineering.cmd
.\Verify-Full-Product.ps1
```

M28 HF4 `Build-All-Engineering.cmd` and `Build-Hub.cmd`, `Build-Full.cmd`, `Build-Host.cmd`, `Build-QuickSupport.cmd`, and `Build-Web.cmd` all use `Build-Verified-Isolated.ps1`. The wrapper copies **only manifest-approved files** to a temporary isolated staging tree under `dist`, runs formatting/tests/compilation there, and re-verifies the original tree before publishing any engineering output. Your source checkout should remain hash-identical before and after the build.

If a build fails, the `dist/BUILD_NOT_VALIDATED.txt` marker remains and the staging directory is preserved for inspection. Successful engineering builds remove the marker and promote build outputs to `dist`. This is not production acceptance, signed-binary attestation, or proof of functioning WAN remote control.

### Do not mix generated and immutable files

`Cargo.lock` is excluded from the source manifest and must be generated and reviewed separately for a reproducible release. `target/` and `dist/` are not part of the immutable source inventory. Do not use `cargo fmt --all` directly in the verified source tree; use `cargo fmt --all -- --check` for a non-mutating format check, or format a development copy.

## Option B: inspect and recover your existing HF3 checkout

Use the standalone `Repair-Verified-Source.py` tool (included in HF4 or supplied separately) **against your original HF3 ZIP**. These commands are run from the HF3 project's `Cargo.toml` directory:

```powershell
# Use the real full path to your downloaded HF3 ZIP.
$archive = 'C:\Users\Yunior\Downloads\AEGIS_M28_HF3_FULL_HOST_HUB_GUI_STRICT_CLIPPY_COMPLETE_SOURCE.zip'
$repair = 'C:\Tools\Repair-Verified-Source.py'

# Default: read-only. Verifies the ZIP's contents against its own manifest,
# then reports every modified or missing project file.
py -3 $repair --project . --zip $archive

# After reviewing differences, explicitly restore the affected attended file.
# Existing bytes are backed up outside the project before any replacement.
py -3 $repair --project . --zip $archive --restore --only crates/aegis-attended/src/lib.rs

# If more files differ, review and decide whether to restore all from the ZIP:
py -3 $repair --project . --zip $archive --restore

# Verify complete source integrity; this does not change files.
.\Verify-Full-Product.ps1
```

The repair tool refuses if the checkout's manifest does not match the selected ZIP, refuses unsafe ZIP paths and symlinks, verifies **every** ZIP manifest hash before any restore, backs up existing modified files outside the checkout, and writes exact distribution bytes atomically. It never modifies `Cargo.lock`, `target`, or the trusted ZIP. Restore only the files you intend to discard; a formatting-only edit and a valuable development change both appear as a hash mismatch.

For repeatable builds after the HF3 recovery, move to the fresh HF4 distribution rather than running the old in-place HF3 build scripts again.

## Required remaining native validation

On Windows (PowerShell 7, Rust MSVC toolchain, Windows SDK, NSIS and the required Web toolchain):

```powershell
.\Verify-Full-Product.ps1
cargo fmt --all -- --check
cargo test --locked --workspace --exclude aegis-web
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
.\Build-All-Engineering.cmd
.\Verify-Full-Product.ps1
```

Cargo's `--locked` checks require an appropriate reviewed `Cargo.lock`. The browser/WASM target has its own Cargo checks in `Build-Web.ps1`.

The source-level regression tests and archive integrity checks were executed in the packaging environment. **Windows PowerShell and native Rust compilation could not be executed there.** Two real Windows machines must still demonstrate pixels, keyboard/mouse controls, approval, revocation and WAN relay before any production-readiness statement.
