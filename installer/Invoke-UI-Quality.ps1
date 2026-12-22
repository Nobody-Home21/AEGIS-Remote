# One entry point for all native UI gates, with a guarded lockfile bootstrap.
[CmdletBinding()]
param(
    [switch]$GenerateDevelopmentLockfile,
    [switch]$ApplyFormatting,
    [string]$ExistingLockfile = '',
    [switch]$Offline,
    [switch]$UiOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
& (Join-Path $PSScriptRoot 'Initialize-CargoLock.ps1') `
    -GenerateDevelopmentLockfile:$GenerateDevelopmentLockfile -ExistingLockfile $ExistingLockfile -Offline:$Offline
if (-not (Get-Command 'cargo.exe' -ErrorAction SilentlyContinue)) { throw 'cargo.exe is missing.' }
Push-Location $root
try {
    & (Join-Path $PSScriptRoot 'Invoke-RustLiteralPreflight.ps1')
    & (Join-Path $PSScriptRoot 'Invoke-TestModuleOrderPreflight.ps1')
    & (Join-Path $PSScriptRoot 'Invoke-QuickActionsClippyPreflight.ps1')
    & (Join-Path $PSScriptRoot 'Invoke-DefaultFieldClippyPreflight.ps1')
    if ($ApplyFormatting) {
        Write-Host '[preflight] Normalize Rust formatting in this ENGINEERING checkout'
        & cargo.exe fmt --all
        if ($LASTEXITCODE -ne 0) { throw 'Rust formatting normalization failed.' }
    }
    Write-Host '[1/5] Rust formatting verification'
    & cargo.exe fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { throw 'Rustfmt --check failed. Run cargo fmt --all, review the changes, and retry.' }
    Write-Host '[2/5] shared aegis-common strict all-targets Clippy (including tests)'
    & cargo.exe clippy --locked -p aegis-common --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'AEGIS shared-common strict Clippy failed.' }
    if (-not $UiOnly) {
        Write-Host '[attended] attended binary all-targets strict Clippy'
        & cargo.exe clippy --locked -p aegis-attended --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'AEGIS attended engine strict Clippy failed.' }
    }
    Write-Host '[3/5] aegis-ui native all-targets compiler check'
    & cargo.exe check --locked -p aegis-ui --all-targets
    if ($LASTEXITCODE -ne 0) { throw 'AEGIS UI compilation failed.' }
    Write-Host '[4/5] aegis-ui strict Clippy'
    & cargo.exe clippy --locked -p aegis-ui --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'AEGIS UI strict Clippy failed.' }
    if (-not $UiOnly) {
        Write-Host '[5/5] native workspace strict Clippy (excluding browser-only WASM crate)'
        & cargo.exe clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'Native workspace strict Clippy failed.' }
    }
    Write-Host 'PASS: selected native UI quality checks. Not a full G0 or commercial release approval.'
} finally {
    Pop-Location
}
