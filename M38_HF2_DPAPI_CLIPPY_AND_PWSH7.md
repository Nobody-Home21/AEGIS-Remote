# AEGIS M38 HF2 — DPAPI Clippy and Windows build launcher fix

**Engineering source candidate only.** This update starts from the M38 rustfmt-corrected full source archive.

## Root causes and fix

1. **Strict Windows Clippy** reported `clippy::unnecessary_mut_passed` at the `CryptUnprotectData` call. Its `input` and `entropy` parameters are const pointers; now the two input `DataBlob` values are immutable and passed as `&input` / `&entropy`. The mutable `output` parameter remains mutable. No encryption, entropy, private-key format or API authorization logic was changed.
2. **Wrong shell**: `powershell.exe` is Windows PowerShell 5.1 and fails the script's intentional `#requires -Version 7.0`. Use `pwsh.exe`. The added `Build-Verified-Isolated.cmd` chooses PowerShell 7 from PATH, falls back to the standard Program Files location, otherwise fails with an actionable message. It never lowers the version requirement.

## Build commands (Windows x64/MSVC)

Run in a fresh extraction, from the source root:

```powershell
pwsh.exe -NoProfile -Command '$PSVersionTable.PSVersion.ToString()'
cargo fmt --all -- --check
cargo clippy --locked -p aegis-hub --all-targets -- -D warnings
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
.\Build-Verified-Isolated.cmd
```

Alternatively run `pwsh.exe -NoProfile -File .\Build-Verified-Isolated.ps1 -Component All` or use the existing `Build-All-Engineering.cmd` launcher.

The build will refuse to publish production artifacts until its required validation gates succeed. Do not rename or edit the hashed files in this distribution; source-integrity verification will reject them. Extract the replacement archive to a new directory instead.

## Verification boundary

The Python source-contract tests and SHA-256 source manifest are not substitutes for Windows Rustfmt, Rust Clippy, Windows builds, signed release checks or two-computer acceptance tests.

The source manifest has been regenerated for this *new* distribution; original signing/approval must be performed independently.
