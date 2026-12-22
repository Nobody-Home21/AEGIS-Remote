# AEGIS M19 - NSIS 9100 language-1033 resource correction

**Engineering only. Not a production remote-access/SaaS release.**

## Root cause

NSIS supports multiple localized string-file-info resources. In the previous
installer, `VIAddVersionKey` entries (including `LegalCopyright`) were not
qualified with `/LANG=1033` even though the MUI installer declared English
(1033). An unqualified key may populate a different language block. With
`makensis /WX`, NSIS warning 9100 then correctly stops compilation when the
English-1033 version block lacks the standard key.

All **eight** version strings are now explicitly written as
`VIAddVersionKey /LANG=1033 ...`. That includes ProductVersion, CompanyName,
FileVersion, FileDescription, and LegalCopyright. Numeric `VIProductVersion`
and `VIFileVersion` remain at `3.6.0.0`. NSIS `/WX` stays mandatory.

## Verify before Rust compilation

1. Extract the latest **complete** distribution to a *new and uniquely named*
   directory. Do **not** reuse `Downloads\AEGIS_Remote_Rust_M18_v3.6.0` from an
   older build. Do not merge old files.
2. From that project's root, execute `Verify-Installer-Metadata.cmd`. This
   invokes the *real* installed `makensis.exe /WX` against disposable payload
   placeholders, then inspects the resulting Windows PE version resource for
   the expected `LegalCopyright`, `FileDescription`, and `FileVersion` values.
   The throwaway executable is deleted; it must **never** be installed.
3. If the preflight passes, run `Build-Installer.cmd` (source compile) or
   `installer/Build-Windows.ps1 -PackageOnly -Strict -ExistingBuildRoot ...`
   with known previously compiled x64 executables.
4. Run `installer/Test-NSIS-OnWindows.ps1 -ConfirmDisposableVm` on a disposable
   Windows VM after a successful engineering installer build.

**PowerShell standalone preflight** (does not require Cargo, Cargo.lock, or
compiled Rust executables):

```powershell
.\installer\Build-Windows.ps1 -PreflightOnly -Strict
```

On startup the new script prints:
`AEGIS NSIS language-1033 metadata revision: V2`.
If that message does not appear, STOP: you are running the older builder.

## Verification boundary

Source-contract tests and ZIP/TAR integrity are not NSIS compilation or
Windows install/uninstall acceptance. The strict preflight must run on a
Windows host with NSIS 3.x. Runtime and commercial acceptance remain NO-GO.
