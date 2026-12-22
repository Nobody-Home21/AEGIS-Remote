# Engineering Cargo.lock bootstrap. Never represents a generated lock as reviewed.
# A release process must independently review, approve and pin the lock hash.
[CmdletBinding()]
param(
    [switch]$GenerateDevelopmentLockfile,
    [string]$ExistingLockfile = '',
    [switch]$Offline,
    [string]$ExpectedSha256 = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$lock = Join-Path $root 'Cargo.lock'
$manifest = Join-Path $root 'Cargo.toml'
if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { throw "Missing workspace Cargo.toml: $manifest" }
if ($ExistingLockfile -and $GenerateDevelopmentLockfile) {
    throw 'Choose an existing lockfile OR generate a development lockfile; do not request both.'
}
if ($ExpectedSha256 -and $ExpectedSha256 -notmatch '^[a-fA-F0-9]{64}$') {
    throw 'ExpectedSha256 must be a full 64-character SHA-256 hexadecimal digest.'
}
$origin = 'existing-workspace-file'
if ($ExistingLockfile) {
    $source = (Resolve-Path -LiteralPath $ExistingLockfile -ErrorAction Stop).Path
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Lockfile source is not a file: $source" }
    $sourceHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    if (Test-Path -LiteralPath $lock -PathType Leaf) {
        $currentHash = (Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash
        if ($currentHash -ne $sourceHash) { throw 'Cargo.lock already exists with different contents. Refusing to overwrite it.' }
    } else {
        Copy-Item -LiteralPath $source -Destination $lock -ErrorAction Stop
    }
    $origin = 'copied-from-explicit-source'
} elseif (-not (Test-Path -LiteralPath $lock -PathType Leaf)) {
    if (-not $GenerateDevelopmentLockfile) {
        throw 'Cargo.lock is missing. Supply -ExistingLockfile <path>, or opt into -GenerateDevelopmentLockfile for ENGINEERING ONLY.'
    }
    if (-not (Get-Command 'cargo.exe' -ErrorAction SilentlyContinue)) {
        throw 'cargo.exe is missing; install the Rust/Cargo toolchain before generating Cargo.lock.'
    }
    $arguments = @('generate-lockfile', '--manifest-path', $manifest)
    if ($Offline) { $arguments += '--offline' }
    Write-Warning 'Generating an UNREVIEWED development Cargo.lock. Dependency selection and security review are required before release.'
    Push-Location $root
    try {
        & cargo.exe @arguments
        if ($LASTEXITCODE -ne 0) { throw "cargo generate-lockfile failed (exit $LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
    $origin = if ($Offline) { 'generated-development-offline' } else { 'generated-development-online' }
}
if (-not (Test-Path -LiteralPath $lock -PathType Leaf)) { throw 'Cargo.lock is still absent after initialization.' }
if ((Get-Item -LiteralPath $lock).Length -lt 50) { throw 'Cargo.lock is unexpectedly small or empty.' }
if (-not (Select-String -LiteralPath $lock -Pattern '^name\s*=\s*"aegis-lan"\s*$' -Quiet)) {
    throw 'M25 requires the new aegis-lan crate, but this Cargo.lock predates M25. For an ENGINEERING checkout only, back up the old lockfile and explicitly run cargo generate-lockfile, then review all dependency changes. The old lockfile will not be silently overwritten.'
}
$header = Get-Content -LiteralPath $lock -TotalCount 15
if (-not ($header -match '^version\s*=\s*\d+')) {
    throw 'Cargo.lock is not a recognized modern Cargo lockfile (missing version header).'
}
$sha256 = (Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash
if ($ExpectedSha256 -and $ExpectedSha256.ToUpperInvariant() -ne $sha256) {
    throw "Cargo.lock SHA-256 mismatch. Expected $ExpectedSha256; found $sha256. Refusing locked checks."
}
$evidenceDir = Join-Path $root 'quality\lock-bootstrap'
if (-not (Test-Path -LiteralPath $evidenceDir)) { New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null }
$evidence = [ordered]@{
    schema = 'aegis.m21.cargo-lock-bootstrap.v1'
    created_utc = (Get-Date).ToUniversalTime().ToString('o')
    sha256 = $sha256
    origin = $origin
    reviewed = $false
    production_approved = $false
    note = 'A successful locked Cargo build proves dependency resolution consistency, NOT an independent security or license review.'
}
$evidence | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $evidenceDir 'cargo-lock-provenance.json') -Encoding UTF8
Write-Host "Cargo.lock ready: $lock"
Write-Host "Cargo.lock SHA-256: $sha256"
Write-Warning 'Cargo.lock dependency review status: UNVERIFIED. Commercial release remains NO-GO.'
