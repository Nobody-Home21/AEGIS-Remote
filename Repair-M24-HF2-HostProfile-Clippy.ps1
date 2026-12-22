# Surgical, idempotent repair for the M24 HF2 field_reassign_with_default test failure.
# Does not overwrite the user's Cargo.lock or touch shipping binary assets.
[CmdletBinding()]
param([switch]$RunChecks)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$source = Join-Path $root 'crates\aegis-common\src\host_profile.rs'
$lockfile = Join-Path $root 'Cargo.lock'
if (-not (Test-Path -LiteralPath (Join-Path $root 'Cargo.toml') -PathType Leaf)) {
    throw 'Run this script from the project root beside Cargo.toml (not an extracted installer subfolder).'
}
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Missing HostProfile source: $source" }
$before = [IO.File]::ReadAllText($source)
$old = @'
        let mut p = HostProfile::default();
        p.schema_version = 2;
        assert!(p.validate().is_err());
'@
$new = @'
        // Deliberately invalid starting schema: initialize it directly so
        // strict Clippy does not reject field reassignment after Default.
        let mut p = HostProfile {
            schema_version: 2,
            ..HostProfile::default()
        };
        assert!(p.validate().is_err());
'@
$normalized = $before.Replace("`r`n", "`n")
if ($normalized.Contains($old)) {
    if ([regex]::Matches($normalized, [regex]::Escape($old)).Count -ne 1) {
        throw 'Found the HostProfile test pattern more than once. No changes made.'
    }
    $backup = $source + '.pre-HF3-' + (Get-Date -Format 'yyyyMMddHHmmss') + '.bak'
    Copy-Item -LiteralPath $source -Destination $backup -ErrorAction Stop
    $updated = $normalized.Replace($old, $new)
    if ($before.Contains("`r`n")) { $updated = $updated.Replace("`n", "`r`n") }
    [IO.File]::WriteAllText($source, $updated, [Text.UTF8Encoding]::new($false))
    Write-Host "Source corrected. Backup: $backup"
} elseif ($normalized.Contains($new)) {
    Write-Host 'HostProfile strict-Clippy fix is already present; no files changed.'
} else {
    throw 'Expected M24 HF2 HostProfile test pattern was not found. Refusing a blind edit.'
}
if (-not (Test-Path -LiteralPath $lockfile -PathType Leaf)) {
    Write-Warning 'Cargo.lock not found; no lockfile was created or replaced.'
} else {
    Write-Host "Existing Cargo.lock preserved. SHA256: $((Get-FileHash $lockfile -Algorithm SHA256).Hash)"
}
if ($RunChecks) {
    if (-not (Test-Path -LiteralPath $lockfile -PathType Leaf)) { throw 'Cargo.lock required for --locked checks. Supply your existing lockfile.' }
    if (-not (Get-Command cargo.exe -ErrorAction SilentlyContinue)) { throw 'cargo.exe not found.' }
    Push-Location $root
    try {
        & cargo.exe fmt --all -- --check
        if ($LASTEXITCODE -ne 0) { throw 'Rustfmt verification failed.' }
        & cargo.exe clippy --locked -p aegis-common --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'Shared aegis-common strict Clippy failed.' }
        & cargo.exe test --locked -p aegis-common
        if ($LASTEXITCODE -ne 0) { throw 'Shared aegis-common tests failed.' }
        & cargo.exe clippy --locked -p aegis-ui --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'UI strict Clippy failed.' }
        & cargo.exe clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'Native workspace strict Clippy failed.' }
    } finally { Pop-Location }
    Write-Host 'PASS: Rustfmt, common unit tests, and common/UI/native workspace strict Clippy. Installer and G0-G7 not implied.'
}
