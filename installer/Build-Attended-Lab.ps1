# M23 explicitly consented engineering LAN remote-session lab distribution.
# NEVER part of Full/Host/QuickSupport production installers.
# Does not deploy services, firewall rules, unattended access, or credentials.
[CmdletBinding()]
param(
    [switch]$ConfirmIsolatedPrivateLab,
    [switch]$GenerateDevelopmentLockfile,
    [switch]$ApplyFormatting,
    [switch]$Strict,
    [switch]$Production
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($Production) { throw 'Production attended-lab deployment is prohibited.' }
if (-not $ConfirmIsolatedPrivateLab) { throw 'Use -ConfirmIsolatedPrivateLab only on isolated disposable Windows VMs. No production remote sessions.' }
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$manifest = Join-Path $root 'Cargo.toml'
$target = 'x86_64-pc-windows-msvc'
$release = Join-Path $root "target\$target\release"
$out = Join-Path $root 'dist\M23-Isolated-Attended-Lab'
$pending = "$out.pending"
if (Test-Path -LiteralPath $out) { throw "Previous lab release exists; refusing overwrite: $out" }
if (Test-Path -LiteralPath $pending) { throw "Stale lab staging directory: $pending" }
if (-not (Get-Command cargo.exe -ErrorAction SilentlyContinue)) { throw 'Windows Rust/Cargo toolchain is required.' }
if ($GenerateDevelopmentLockfile) {
    & (Join-Path $PSScriptRoot 'Initialize-CargoLock.ps1') -GenerateDevelopmentLockfile
} else {
    & (Join-Path $PSScriptRoot 'Initialize-CargoLock.ps1')
}
Push-Location $root
try {
    if ($ApplyFormatting) {
        & cargo.exe fmt --all
        if ($LASTEXITCODE -ne 0) { throw 'Rustfmt normalization failed.' }
    }
    if ($Strict) {
        & cargo.exe fmt --all -- --check
        if ($LASTEXITCODE -ne 0) { throw 'Rustfmt check failed.' }
        & cargo.exe clippy --locked -p aegis-attended -p aegis-ui --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'Attended LAN lab Clippy failed.' }
        & cargo.exe test --locked -p aegis-attended -p aegis-ui
        if ($LASTEXITCODE -ne 0) { throw 'Attended LAN lab tests failed.' }
    }
    & cargo.exe build --release --locked --target $target --bin aegis-attended-lab --bin aegis-viewer-lab
    if ($LASTEXITCODE -ne 0) { throw 'Attended LAN lab Windows release build failed.' }
} finally {
    Pop-Location
}
$names = @('aegis-attended-lab.exe','aegis-viewer-lab.exe')
foreach ($name in $names) {
    $binary = Join-Path $release $name
    if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw "Missing attended lab binary: $binary" }
    if ((Get-Item -LiteralPath $binary).Length -lt 32768) { throw "Truncated attended lab binary: $binary" }
}
# Stage both and only both binaries. Production binaries and installers NEVER mix.
New-Item -ItemType Directory -Path $pending -Force | Out-Null
try {
    $records = @()
    foreach ($name in $names) {
        $from = Join-Path $release $name
        $to = Join-Path $pending $name
        Copy-Item -LiteralPath $from -Destination $to -ErrorAction Stop
        $before = (Get-FileHash -LiteralPath $from -Algorithm SHA256).Hash
        $after = (Get-FileHash -LiteralPath $to -Algorithm SHA256).Hash
        if ($before -ne $after) { throw "Attended lab staging checksum mismatch: $name" }
        $records += [ordered]@{ file=$name; sha256=$after; bytes=(Get-Item -LiteralPath $to).Length }
    }
    Copy-Item -LiteralPath (Join-Path $root 'docs\M23_ISOLATED_ATTENDED_LAB.md') `
        -Destination (Join-Path $pending 'READ_ME_BEFORE_LAB.md') -ErrorAction Stop
    $evidence = [ordered]@{
        schema='aegis.m23.isolated-lab.v1'; production_approved=$false;
        remote_session_accepted=$false; unattended_supported=$false;
        generated_utc=(Get-Date).ToUniversalTime().ToString('o');
        isolated_private_lab_acknowledged=$true;
        cargo_lock_sha256=(Get-FileHash -LiteralPath (Join-Path $root 'Cargo.lock') -Algorithm SHA256).Hash;
        files=$records;
        note='Requires separate two-machine authenticated runtime acceptance. This kit is NOT a production edition.'
    }
    $evidence | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $pending 'BUILD-EVIDENCE.json') -Encoding UTF8
    [IO.Directory]::Move($pending,$out)
    $archive = Join-Path $root 'dist\AEGIS-M23-Isolated-Attended-Lab.zip'
    if (Test-Path -LiteralPath $archive) { throw "Archive already exists: $archive" }
    Compress-Archive -LiteralPath $out -DestinationPath $archive -CompressionLevel Optimal
    Write-Host "M23 attended LAN lab engineering kit built: $archive"
    Write-Warning 'Lab kit is not installed or enabled by Full, Host or Quick Support. Human consent and isolated two-machine test required.'
} finally {
    if (Test-Path -LiteralPath $pending) { Remove-Item -LiteralPath $pending -Recurse -Force }
}
