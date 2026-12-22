#requires -Version 7.0
<#
AEGIS immutable-source build runner.
Verifies distributed source hashes, stages only manifest-approved files, runs
legacy formatting/compilation exclusively in the staging checkout, and publishes
successful engineering artifacts only after re-verifying the original checkout.
This does not attest that remote access, native installers or SaaS are production ready.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('All','Editions','Hub','Full','Host','QuickSupport','Web','Linux')]
    [string]$Component,
    [switch]$SecureCandidate,
    [string]$SignThumbprint = '',
    [string]$LinuxDistro = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'AEGIS engineering build requires Windows x64, MSVC and PowerShell 7.' }
if ($SecureCandidate -and ($Component -ne 'All' -or $SignThumbprint -notmatch '^[0-9a-fA-F]{40}$')) {
    throw 'SecureCandidate requires complete All-edition build and a pinned Windows signing thumbprint.'
}

$project = $PSScriptRoot
$dist = Join-Path $project 'dist'
New-Item -ItemType Directory -Path $dist -Force | Out-Null
$failure = Join-Path $dist 'BUILD_NOT_VALIDATED.txt'
[IO.File]::WriteAllText($failure, 'AEGIS build is not validated. Do not deploy partial output.', [Text.UTF8Encoding]::new($false))
# Read the original source manifest *after* verifying it with the authoritative verifier.
& (Join-Path $project 'Verify-Full-Product.ps1') -Root $project
# Fail BEFORE any long Windows compilation if WSL2 Linux build is unavailable.
if ($Component -in @('All','Linux')) {
    & (Join-Path $project 'installer/Build-Linux.ps1') -LinuxDistro $LinuxDistro -Preflight
}
$manifest = Get-Content -LiteralPath (Join-Path $project 'SOURCE_MANIFEST.json') -Raw -Encoding UTF8 | ConvertFrom-Json -AsHashtable
if ($manifest.files.Count -lt 280) { throw 'Incomplete AEGIS manifest.' }
if ($SecureCandidate -and $manifest.cargo_lock_reviewed -ne $true) {
    throw 'Secure candidate blocked: Cargo.lock is pinned but explicitly unreviewed. Complete independent dependency review and approve its provenance before signing.'
}
$stamp = [Guid]::NewGuid().ToString('N')
# Keep MSVC, aws-lc and the Rust linker away from a long Downloads path.
$stageParent = if ($env:AEGIS_BUILD_ROOT) { $env:AEGIS_BUILD_ROOT } else { [IO.Path]::GetTempPath() }
if (-not [IO.Path]::IsPathFullyQualified($stageParent) -or $stageParent -notmatch '^[A-Za-z]:[\\/]') {
    throw 'AEGIS_BUILD_ROOT must be an absolute path on a local drive.'
}
$stageParent = [IO.Path]::GetFullPath($stageParent)
$parentInfo = Get-Item -LiteralPath $stageParent -Force
if (-not $parentInfo.PSIsContainer -or $parentInfo.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
    throw 'Choose an existing private local directory without a junction for AEGIS_BUILD_ROOT.'
}
$stage = Join-Path $stageParent ('ag' + $stamp.Substring(0,12))
$stagedRoot = Join-Path $stage 's'
if ($stagedRoot.Length -gt 64) {
    throw 'The build path is too long for native Windows dependencies. Set AEGIS_BUILD_ROOT to a short private directory, for example D:\Build, and retry.'
}
New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
New-Item -ItemType Directory -Path $stagedRoot -ErrorAction Stop | Out-Null
$priorTarget = $env:CARGO_TARGET_DIR
$priorBuildTarget = $env:CARGO_BUILD_TARGET
$priorTemp = $env:TEMP
$priorTmp = $env:TMP
$sourcePrefix = [IO.Path]::GetFullPath($project) + [IO.Path]::DirectorySeparatorChar
$stagePrefix = [IO.Path]::GetFullPath($stagedRoot) + [IO.Path]::DirectorySeparatorChar
$published = $false
try {
    $env:CARGO_TARGET_DIR = Join-Path $stagedRoot 'target'
    $env:CARGO_BUILD_TARGET = $null
    $env:TEMP = Join-Path $stage 'tmp'
    $env:TMP = $env:TEMP
    New-Item -ItemType Directory -Path $env:TEMP -ErrorAction Stop | Out-Null
    foreach ($entry in $manifest.files.GetEnumerator()) {
        $rel = [string]$entry.Key
        if ([IO.Path]::IsPathRooted($rel) -or $rel.Contains(':') -or $rel -match '(^|[\\/])\.\.([\\/]|$)') {
            throw "Unsafe source manifest path: $rel"
        }
        $from = [IO.Path]::GetFullPath((Join-Path $project $rel))
        $to = [IO.Path]::GetFullPath((Join-Path $stagedRoot $rel))
        if (-not $from.StartsWith($sourcePrefix, [StringComparison]::OrdinalIgnoreCase) -or
            -not $to.StartsWith($stagePrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Source path escapes project: $rel"
        }
        if (-not (Test-Path -LiteralPath $from -PathType Leaf)) { throw "Missing source file: $rel" }
        if ((Get-Item -LiteralPath $from -Force).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
            throw "Refusing reparse-point source in trusted stage: $rel"
        }
        $parent = Split-Path $to -Parent
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
        [IO.File]::Copy($from, $to, $false)
    }
    [IO.File]::Copy((Join-Path $project 'SOURCE_MANIFEST.json'), (Join-Path $stagedRoot 'SOURCE_MANIFEST.json'), $false)
    if (-not $manifest.files.Contains('Cargo.lock')) { throw 'Missing pinned engineering dependency lock.' }
    [IO.File]::WriteAllText((Join-Path $stagedRoot '.AEGIS-STAGING-MARKER'), 'Temporary isolated AEGIS build checkout.', [Text.UTF8Encoding]::new($false))
    # Validate staged bytes, too, before any build script is allowed to format them.
    & (Join-Path $stagedRoot 'Verify-Full-Product.ps1') -Root $stagedRoot
    # Refuse to overwrite prior build outputs BEFORE invoking Cargo.
    $expected = switch ($Component) {
        'All' { @('M27-Rust-Hub-Engineering','M25-Engineering-Editions','Web','M36-Start','Linux-x64') }
        'Editions' { @('M25-Engineering-Editions','M36-Start') }
        'Hub' { @('M27-Rust-Hub-Engineering') }
        'Web' { @('Web') }
        'Linux' { @('Linux-x64') }
        default { @('M25-Engineering-Editions') }
    }
    foreach ($candidate in $expected) {
        if (Test-Path -LiteralPath (Join-Path $dist $candidate)) {
            throw "Existing product output: $(Join-Path $dist $candidate). Preserve or move it before rebuilding."
        }
    }
    Write-Host "AEGIS isolated $Component build: $stagedRoot" -ForegroundColor Cyan
    Push-Location $stagedRoot
    try {
        switch ($Component) {
        'All' {
            & (Join-Path $stagedRoot 'Build-All-Engineering.ps1') -IsolatedWorkspace -SecureCandidate:$SecureCandidate -SignThumbprint $SignThumbprint -LinuxDistro $LinuxDistro
        }
        'Hub' {
            & (Join-Path $stagedRoot 'installer/Build-M27-Rust-Hub.ps1')
        }
        'Editions' {
            & (Join-Path $stagedRoot 'installer/Build-Windows.ps1') -Edition All -Strict
        }
        'Full' {
            & (Join-Path $stagedRoot 'installer/Build-Windows.ps1') -Edition Full -Strict
        }
        'Host' {
            & (Join-Path $stagedRoot 'installer/Build-Windows.ps1') -Edition Host -Strict
        }
        'QuickSupport' {
            & (Join-Path $stagedRoot 'installer/Build-Windows.ps1') -Edition QuickSupport -Strict
        }
        'Web' {
            & (Join-Path $stagedRoot 'installer/Build-Web.ps1')
        }
        'Linux' {
            & (Join-Path $stagedRoot 'installer/Build-Linux.ps1') -LinuxDistro $LinuxDistro
        }
        }
        if ($Component -in @('All','Editions')) {
            & (Join-Path $stagedRoot 'installer/Build-Start.ps1') -SecureCandidate:$SecureCandidate -SignThumbprint $SignThumbprint
        }
    } finally { Pop-Location }
    $stageDist = Join-Path $stagedRoot 'dist'
    $folders = switch ($Component) {
        'All' { @('M27-Rust-Hub-Engineering','M25-Engineering-Editions','Web','M36-Start','Linux-x64') }
        'Editions' { @('M25-Engineering-Editions','M36-Start') }
        'Hub' { @('M27-Rust-Hub-Engineering') }
        'Web' { @('Web') }
        'Linux' { @('Linux-x64') }
        default { @('M25-Engineering-Editions') }
    }
    foreach ($name in $folders) {
        if (-not (Test-Path -LiteralPath (Join-Path $stageDist $name) -PathType Container)) {
            throw "Build returned without required output: $name"
        }
        if (Test-Path -LiteralPath (Join-Path $dist $name)) {
            throw "Existing destination must not be overwritten: $(Join-Path $dist $name). Move it to a safe location and rerun."
        }
    }
    if ($Component -in @('All','Hub')) {
        $hub = Join-Path $stageDist 'M27-Rust-Hub-Engineering'
        if (Test-Path -LiteralPath (Join-Path $hub 'BUILD_NOT_VALIDATED.txt')) {
            throw 'Hub still marked not validated; refusing to publish artifacts.'
        }
        foreach ($bin in @('aegis-hub.exe','aegis-link.exe')) {
            if (-not (Test-Path -LiteralPath (Join-Path $hub $bin) -PathType Leaf)) {
                throw "Missing Hub engineering artifact: $bin"
            }
        }
    }
    if ($Component -in @('All','Linux')) {
        $kit = Join-Path $stageDist 'Linux-x64/AEGIS-M38-Linux-x64.tar.gz'
        $python = Get-Command python.exe -ErrorAction Stop
        & $python.Source -B (Join-Path $stagedRoot 'tools/verify_linux_kit.py') --archive $kit --source-manifest (Join-Path $stagedRoot 'SOURCE_MANIFEST.json')
        if ($LASTEXITCODE -ne 0) { throw 'Linux x64 kit re-verification failed before publishing.' }
    }
    if ($Component -eq 'All' -and -not (Test-Path -LiteralPath (Join-Path $stageDist 'Full-Product-Engineering-Build-Evidence.json') -PathType Leaf)) {
        throw 'Full-product build evidence is missing.'
    }
    if ($SecureCandidate) {
        # This is an Authenticode / content hardening gate, NOT release
        # authorization. Dual PQ+classical manifest signatures are issued
        # later by independent offline publisher operators.
        $python = Get-Command 'python.exe' -ErrorAction Stop
        foreach ($folder in $folders) {
            $artifact = Join-Path $stageDist $folder
            & $python.Source -B (Join-Path $stagedRoot 'tools/hardened_artifact_gate.py') --root $artifact --native auto
            if ($LASTEXITCODE -ne 0) { throw "Hardening content gate rejected $folder" }
        }
        & (Join-Path $stagedRoot 'installer/Verify-ReleaseAuthenticode.ps1') -ArtifactDirectory $stageDist -PublisherThumbprint $SignThumbprint -RequireTimestamp
    }
    # Re-verify the immutable *original*, so code generation/formatting cannot
    # accidentally rewrite files outside the staging checkout.
    & (Join-Path $project 'Verify-Full-Product.ps1') -Root $project
    if ((Get-FileHash -LiteralPath (Join-Path $stagedRoot 'Cargo.lock')).Hash -ne $manifest.files['Cargo.lock']) {
        throw 'Cargo.lock changed during the staged build.'
    }
    $products = @($folders)
    if ($Component -eq 'All') { $products += 'Full-Product-Engineering-Build-Evidence.json' }
    . (Join-Path $stagedRoot 'installer/Publish-VerifiedBuild.ps1')
    Publish-AegisBuild -Source $stageDist -Destination $dist -Entries $products
    Remove-Item -LiteralPath $failure -Force
    $published = $true
    Write-Host "PASS: $Component engineering artifacts published; source manifest remains unchanged." -ForegroundColor Green
    if ($SecureCandidate) {
        Write-Warning 'Signed native candidate only. Require independent dual-signature publisher approval before ANY production installation.'
    } else {
        Write-Warning 'Engineering binaries are not signed or approved for production remote access.'
    }
} finally {
    $env:CARGO_TARGET_DIR = $priorTarget
    $env:CARGO_BUILD_TARGET = $priorBuildTarget
    $env:TEMP = $priorTemp
    $env:TMP = $priorTmp
    if ($published) {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    } else {
        Write-Warning "Build not validated. Isolated staging directory preserved for diagnostics: $stage"
    }
}
