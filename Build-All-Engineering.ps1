#requires -Version 7.0
<#
  Build all independent AEGIS engineering editions and Rust Hub.
  One-click orchestrator, fail closed. Refuses to declare release ready.
  Each child build performs its own native tests, strict Clippy and packaging.
#>
[CmdletBinding()]
param([switch]$IsolatedWorkspace, [switch]$SecureCandidate, [string]$SignThumbprint = '', [string]$LinuxDistro = '')
if (-not $IsolatedWorkspace) {
    & (Join-Path $PSScriptRoot 'Build-Verified-Isolated.ps1') -Component All -SecureCandidate:$SecureCandidate -SignThumbprint $SignThumbprint -LinuxDistro $LinuxDistro
    return
}
if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot '.AEGIS-STAGING-MARKER') -PathType Leaf)) {
    throw 'The internal build path is only allowed in a verified isolated source checkout.'
}
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Full Windows product build requires a Windows x64 host with MSVC and NSIS.' }
$project = $PSScriptRoot
$dist = Join-Path $project 'dist'
New-Item -ItemType Directory -Path $dist -Force | Out-Null
$failureMarker = Join-Path $dist 'FULL_PRODUCT_BUILD_NOT_VALIDATED.txt'
$evidencePath = Join-Path $dist 'Full-Product-Engineering-Build-Evidence.json'
if (Test-Path -LiteralPath $evidencePath) { Remove-Item -LiteralPath $evidencePath -Force }
[IO.File]::WriteAllText($failureMarker,'AEGIS engineering build has NOT completed all native edition and Hub gates. Do not distribute this output.',[Text.UTF8Encoding]::new($false))
Push-Location $project
try {
    Write-Host '[1/5] Verify the entire full-product source distribution' -ForegroundColor Cyan
    & (Join-Path $project 'Verify-Full-Product.ps1')
    Write-Host '[2/5] Compile and package independent Rust/WASM Web edition' -ForegroundColor Cyan
    & (Join-Path $project 'installer/Build-Web.ps1')
    if (-not (Test-Path -LiteralPath (Join-Path $dist 'Web/Web-Build-Evidence.json') -PathType Leaf)) {
        throw 'Web engineering build evidence missing.'
    }
    Write-Host '[3/5] Build, test and strict-Clippy the Rust Hub and connector' -ForegroundColor Cyan
    & (Join-Path $project 'installer/Build-M27-Rust-Hub.ps1') -SecureCandidate:$SecureCandidate -SignThumbprint $SignThumbprint
    if (Test-Path -LiteralPath (Join-Path $dist 'M27-Rust-Hub-Engineering/BUILD_NOT_VALIDATED.txt')) {
        throw 'Hub build still marked incomplete.'
    }
    foreach ($name in @('aegis-hub.exe','aegis-link.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $dist "M27-Rust-Hub-Engineering/$name") -PathType Leaf)) {
            throw "Missing verified Hub engineering executable: $name"
        }
    }
    Write-Host '[4/5] Compile and package separate Full, Host and QuickSupport editions' -ForegroundColor Cyan
    & (Join-Path $project 'installer/Build-Windows.ps1') -Edition All -Strict -SecureCandidate:$SecureCandidate -SignThumbprint $SignThumbprint
    $editionRoot = Join-Path $dist 'M25-Engineering-Editions' # retained historical output folder in existing build scripts
    foreach ($edition in @('Full','Host','QuickSupport')) {
        if (-not (Test-Path -LiteralPath (Join-Path $editionRoot $edition) -PathType Container)) {
            throw "Required edition distribution missing: $edition"
        }
    }
    Write-Host '[5/5] Compile and package x64 Linux MUSL Hub and Web Client using WSL2' -ForegroundColor Cyan
    & (Join-Path $project 'installer/Build-Linux.ps1') -LinuxDistro $LinuxDistro
    $linuxRoot = Join-Path $dist 'Linux-x64'
    foreach ($name in @('AEGIS-M38-Linux-x64.tar.gz','Linux-Build-Evidence.json','AEGIS-M38-Linux-x64.sha256')) {
        if (-not (Test-Path -LiteralPath (Join-Path $linuxRoot $name) -PathType Leaf)) {
            throw "Missing Linux x64 release artifact: $name"
        }
    }
    $manifestHash = (Get-FileHash -LiteralPath (Join-Path $project 'SOURCE_MANIFEST.json') -Algorithm SHA256).Hash
    $evidence = [ordered]@{
        schema='aegis.m29.full-product-engineering.v1'
        utc=(Get-Date).ToUniversalTime().ToString('o')
        source_manifest_sha256=$manifestHash
        hub='native executable tests, strict Clippy and release compilation passed on this machine'
        windows_editions='Full, Host and QuickSupport strict build script completed'
        web='WASM check, strict Clippy, wasm-bindgen completed'
        linux='WSL2 x86-64 MUSL Hub + Link and matching WASM codec built; Linux kit integrity checked'
        linux_kit='Linux-x64/AEGIS-M38-Linux-x64.tar.gz'
        commercial_approval=$false
        production_ready=$false
        warning='Engineering build only; dual publisher-signed manifest and production acceptance remain required.'
    }
    $evidence | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $evidencePath -Encoding UTF8
    Remove-Item -LiteralPath $failureMarker -Force
    Write-Host 'SUCCESS: All independent engineering build scripts finished. Production approval remains NO-GO.' -ForegroundColor Green
} finally { Pop-Location }
