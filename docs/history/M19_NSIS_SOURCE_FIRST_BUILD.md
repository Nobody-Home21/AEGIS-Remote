# AEGIS M19 NSIS-only source-first engineering build

## Why the previous build stopped

The previous `Build-Installer.cmd` incorrectly ran `-PackageOnly` by default. A freshly extracted **source-only** package does not include Windows executables. `-PackageOnly` is a noncompiling operation; it cannot produce an installer without five already-compiled x64 binaries. The old automatic search of previous source folders was unreliable and did not make a new extraction buildable.

## Clean extraction: one click

1. Extract the **entire** new source ZIP into an empty directory; do not merge older source or installer files.
2. Install [NSIS 3] (e.g., `winget install --id NSIS.NSIS --exact`) and ensure Rust, Cargo, the `x86_64-pc-windows-msvc` target, and Visual Studio C++ Build Tools are installed.
3. From the extracted root, double-click **`Build-Installer.cmd`**. This is a full Rust source build, not `-PackageOnly`.

Equivalent PowerShell command from the root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\installer\Build-Windows.ps1 -Strict -GenerateDevelopmentLockfile -ApplyFormatting
```

The runner first checks for `makensis.exe`, then if `Cargo.lock` is missing it explicitly generates a **development-only**, unreviewed `Cargo.lock` in this extraction. The builder normalizes formatting, runs strict native Clippy and tests, compiles Rust using `cargo build --release --locked --target x86_64-pc-windows-msvc --workspace --exclude aegis-web`, checks that the five Windows PE32+ x64 executables exist, stages a hash-verified payload, and invokes NSIS. The output on success is:

`dist\AEGISRemote-3.6.0-Engineering-NSIS-Setup.exe`

`dist\NSIS_ENGINEERING_BUILD_EVIDENCE.json` and `dist\SHA256SUMS.txt` contain evidence and installer checksum. An unreviewed generated lockfile **must be audited and committed** before an eventual release pipeline can use it. A strict engineering build is not authorization for production.

### Advanced mode: package already-built binaries ONLY

Only use this when all five release EXEs already exist:

```powershell
.\installer\Build-Windows.ps1 -PackageOnly -Strict -BinaryDirectory 'C:\path\to\target\x86_64-pc-windows-msvc\release'
```

The `-PackageOnly` flag *never* runs Cargo or generates missing executables. Omit it on a clean source extraction.

## Verification and release status

The source package can be checked structurally on Linux, but the Rust/MSVC compilation, NSIS compiler execution, service registration, install/uninstall/repair behavior, and end-to-end functionality **must run on a Windows machine**. Use the included `installer/Test-NSIS-OnWindows.ps1 -ConfirmDisposableVm` only on a disposable administrator-controlled VM. AEGIS is still pre-production: the installer deploys previews and a status-only service, not a production remote-desktop broker, unattended control or complete commercial SaaS. Production distribution is blocked by the existing `-Production` guard.
