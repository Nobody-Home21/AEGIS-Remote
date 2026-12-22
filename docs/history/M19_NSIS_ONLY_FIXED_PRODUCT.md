> **SUPERSEDED FOR FIRST BUILD:** Use `M19_NSIS_SOURCE_FIRST_BUILD.md`. The previous one-click launcher accidentally ran `-PackageOnly` and could not build a clean source extraction. Existing-binary packaging below is an advanced option.

# AEGIS M19 - NSIS-only Windows installer engineering build

**This package replaces ALL current WiX/MSI packaging paths.** The active
`installer/Build-Windows.ps1` calls NSIS only. Older .wxs sources and MSI smoke
scripts were removed. Historical M11-M18 installer gates reject their retired
`-BuildInstallers` and `-RunInstallerAcceptance` options before reaching any
obsolete MSI logic. CI builds the NSIS Setup EXE and exercises an installation
on an ephemeral Windows runner.

## One-click build using your already-compiled M19 binaries

1. Extract the new full-source ZIP to a **new folder**.
2. Install NSIS 3, if not installed: `winget install --id NSIS.NSIS --exact --source winget`.
3. Double-click `Build-Installer.cmd`, or from a PowerShell prompt within the
   extracted project directory:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\installer\Build-Windows.ps1 -PackageOnly -Strict
   ```

**No Cargo.lock is required in -PackageOnly mode.** No Rust compilation runs.
The script looks for the five original M19 binaries in its own release output
and then, if absent, in your previously downloaded original M19 source folder:

`%USERPROFILE%\Downloads\AEGIS_M19_COMMERCIAL_ENGINEERING_COMPLETE_SOURCE\AEGIS_Remote_Rust_M18_v3.6.0`

If several candidate M19 builds are found, it deliberately refuses to choose
one implicitly. Choose your validated source explicitly:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\installer\Build-Windows.ps1 -PackageOnly -Strict `
  -ExistingBuildRoot 'C:\Users\Yunior\Downloads\AEGIS_M19_COMMERCIAL_ENGINEERING_COMPLETE_SOURCE\AEGIS_Remote_Rust_M18_v3.6.0'
```

You may alternatively specify `-BinaryDirectory` pointing to the folder with
those five x64 executable files. The preflight checks PE architecture (x64),
file size, individual SHA-256 hashes and their staged copies. It records a
source-byte match when an original project root is available; source matching
is *not* a substitute for a reproducible signed build attestation.

**Expected engineering installer (after Windows NSIS build succeeds):**
`dist\AEGISRemote-3.6.0-Engineering-NSIS-Setup.exe`

The builder also produces `dist\SHA256SUMS.txt` and
`dist\NSIS_ENGINEERING_BUILD_EVIDENCE.json`. An existing installer is retained
if preflight, compilation or signing fails; successful replacement uses
same-volume File.Replace with a temporary backup.

## Full source build (without previously compiled binaries)

Copy the *reviewed* `Cargo.lock` from the working original project into this
new source tree. Then run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\installer\Build-Windows.ps1 -Strict
```

Only a **development** build can opt into lockfile generation using
`-GenerateDevelopmentLockfile`; do not label an unreviewed lockfile released.
Rust toolchain and Windows x64 MSVC dependencies are required for full builds.

## Mandatory disposable VM acceptance

Run from an **elevated PowerShell** on a disposable Windows VM with no
pre-existing AEGIS installation:

```powershell
.\installer\Test-NSIS-OnWindows.ps1 -ConfirmDisposableVm `
  -InstallerPath '.\dist\AEGISRemote-3.6.0-Engineering-NSIS-Setup.exe'
```

This **destructively installs and uninstalls** the engineering service. It
checks registry ownership, LocalService identity, automatic startup, configured
recovery, loopback health, refusal to overwrite an existing installation,
service deletion and file cleanup. Failures preserve evidence in `result.json`.

## Scope and honest release status

- **Not a precompiled Setup EXE.** Windows Rust binaries are private to the
  workstation where you compiled them. They are *not available* in this source
  package or in this build environment. NSIS and Windows SCM cannot be executed
  here; their acceptance remains **UNVERIFIED**.
- The bundled Windows service only reports local status; it is **not** an
  unattended desktop-control broker. UI previews do not provide TeamViewer-like
  production remote support.
- No in-place upgrade is supported. Existing services/installation directories
  are rejected; use disposable VMs for all installation lifecycle testing.
- `-Production` is intentionally blocked. Independent Windows attended, browser,
  remote WAN, relay, tenant isolation, durability, signed distribution, updates,
  and commercial SaaS security/SRE acceptance remain release **NO-GO**.
