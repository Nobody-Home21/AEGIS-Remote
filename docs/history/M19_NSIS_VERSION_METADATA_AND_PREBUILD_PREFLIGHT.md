# M19 NSIS compiler warning 9100 correction

**Engineering distribution, not commercial production approval.**

## Root cause

An earlier NSIS revision lacked `LegalCopyright`. The next revision added it
without an explicit `/LANG=1033` qualifier, which may write the key to a
different language resource from the English-1033 UI. The resulting compiler
warning 9100 can therefore persist. The current revision uses `/LANG=1033`
on **all** version strings and verifies the actual compiled Windows version
resource before running Cargo.

## Permanent correction

The NSIS script now supplies the three required standard version-information
keys: `FileVersion`, `FileDescription`, and `LegalCopyright`. It also declares
numeric `VIProductVersion` and `VIFileVersion`, together with a consistent
`ProductVersion` display string and installation executable identity.

`/WX` remains mandatory. It must **never** be disabled simply to make the
package appear to build successfully. Review publisher and copyright identity
before a commercial, signed release.

## Additional defense against slow failed builds

`installer/Test-NSIS-Compiler.ps1` compiles the actual installer NSIS script
under `/WX`, but with five short **NON-EXECUTABLE placeholder files**. The
throwaway test EXE and its input folder are deleted in `finally` and must
never be installed, published, or signed. This detects NSIS syntax and warning
failures before any Cargo compilation begins. It is also an early CI step.

The real build still compiles or selects x64 Rust binaries, checks PE headers,
verifies staging hashes, strictly compiles the real installer and publishes
it atomically. Source-only checks cannot substitute for actual Windows NSIS
execution, real installer installation, or commercial acceptance.

## On Windows

1. Extract the new complete ZIP into a new folder. Do not merge it with the old source.
2. Install NSIS 3 if needed, and open PowerShell at the project root.
3. Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\installer\Build-Windows.ps1 -Strict -GenerateDevelopmentLockfile -ApplyFormatting`.
4. The **first** NSIS `/WX` compile happens before Cargo. The second compiles
   real signed-or-unsigned release binaries as configured. The normal output
   is `dist\AEGISRemote-3.6.0-Engineering-NSIS-Setup.exe`.
5. Test install/start/health/uninstall only on a disposable Windows VM using
   `installer\Test-NSIS-OnWindows.ps1 -ConfirmDisposableVm`.

This source package contains no precompiled Windows product or installer and
no reviewed `Cargo.lock`. A generated development lockfile must be reviewed
before release. Product release status stays NO-GO.

**Superseded by:** `M19_NSIS_9100_LANGUAGE1033_PERMANENT_FIX.md`.
