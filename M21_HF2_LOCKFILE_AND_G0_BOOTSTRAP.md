# AEGIS M21 HF2 — Cargo.lock bootstrap and strict G0 workflow

## Root cause

The distributed source checkout intentionally omitted `Cargo.lock`, but the
previous Windows verification instructions ran `cargo check --locked` and
`cargo clippy --locked` immediately. Cargo correctly refused to generate a
missing lockfile with `--locked`. **The error happens before compilation and
is not a Clippy warning or Rust code defect.**

### Fix your current checkout without downloading another distribution

Open PowerShell inside the AEGIS project directory, then run:

```powershell
cargo generate-lockfile
if ($LASTEXITCODE -ne 0) { throw 'Cargo.lock generation failed' }
cargo check --locked -p aegis-ui --all-targets
if ($LASTEXITCODE -ne 0) { throw 'UI compile failed' }
cargo clippy --locked -p aegis-ui --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw 'UI strict Clippy failed' }
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw 'Workspace strict Clippy failed' }
```

`cargo generate-lockfile` accesses the configured registry unless `--offline`
is specified. Use `cargo generate-lockfile --offline` ONLY when the complete
required dependency metadata is available in Cargo's local cache. The
result is an **UNREVIEWED development Cargo.lock**, not a production-approved
software bill of materials or a signed dependency attestation.

## New single-command UI quality workflow

From the clean extracted project root, execute:

```powershell
.\Run-UI-Quality.cmd
```

This calls `installer/Initialize-CargoLock.ps1`. If `Cargo.lock` is absent, it
generates a development lockfile, checks its structural header and SHA-256,
records `quality\lock-bootstrap\cargo-lock-provenance.json`, and *then* runs
Rustfmt check, native UI compiler check, native UI strict Clippy, and native
workspace strict Clippy. It stops immediately on any failing command.

If you already have the previously reviewed lockfile, use this alternative
PowerShell command, choosing its actual original path:

```powershell
.\installer\Invoke-UI-Quality.ps1 `
    -ExistingLockfile 'C:\PATH\TO\PREVIOUS\VALIDATED\Cargo.lock'
```

To assert a known SHA-256 of an approved lockfile without overwriting any
existing file, run:

```powershell
.\installer\Initialize-CargoLock.ps1 `
    -ExistingLockfile 'C:\PATH\TO\PREVIOUS\VALIDATED\Cargo.lock' `
    -ExpectedSha256 '<64-character hash obtained from your approved build records>'
```

The hash comparison verifies *identity*, not human/security review. The
bootstrap evidence always records `reviewed=false` and
`production_approved=false`. Dependency review and independent release
approval must be recorded in a separate trusted release system.

## G0/G1–G7 remain independent

`Run-Full-Sanity.cmd` and `Run-M21-G0-G7.cmd` remain fail-closed. They do not
regard a newly generated development lockfile as reviewed. **A pass from
Run-UI-Quality.cmd does not equal G0 approval**, and none of G1–G7 can pass
without the required multi-machine and signed runtime evidence.

For a Windows engineering installer build, the existing `Build-Installer.cmd`
already opts into `-GenerateDevelopmentLockfile` and performs separate edition
builds. Production release mode remains denied.

## Verification limits

The source tests check that the bootstrap precedes all locked checks and does
not silently overwrite a different Cargo.lock. Native Cargo and Windows
PowerShell execution were not available in the source-authoring environment;
execute and retain those outputs on the Windows build workstation.
