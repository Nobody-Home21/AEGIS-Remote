#requires -Version 7.2
# Runs only in the isolated all-editions source build. Delivered files are
# hashed after installer creation. No hash comes from a runtime text file.
[CmdletBinding()]
param([string]$SignThumbprint = '', [switch]$SecureCandidate)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Run the isolated Windows build on an x64 MSVC build host.' }
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$source = Join-Path $dist 'M25-Engineering-Editions'
$dest = Join-Path $dist 'M36-Start'
$stage = Join-Path $dist 'M36-Start.pending'
$windows = Join-Path $stage 'Windows'
$target = 'x86_64-pc-windows-msvc'
if ((Test-Path -LiteralPath $stage) -or (Test-Path -LiteralPath $dest)) {throw 'Previous start package exists. Preserve it and use a clean checkout.'}
if (-not $env:CARGO_TARGET_DIR) {throw 'Start the verified isolated build from Build-Installer.cmd.'}
& (Join-Path $PSScriptRoot 'Verify-M25-Edition-Isolation.ps1') -EditionRoot $source
New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
Copy-Item -LiteralPath $source -Destination $windows -Recurse -ErrorAction Stop
& (Join-Path $PSScriptRoot 'Verify-M25-Edition-Isolation.ps1') -EditionRoot $windows
$pins = [ordered]@{
    AEGIS_FULL_SHA256 = 'Full/AEGISFull-3.6.0-Engineering-Setup.exe'
    AEGIS_QUICK_SHA256 = 'QuickSupport/AEGISQuickSupport-3.6.0.exe'
    AEGIS_HOST_SHA256 = 'Host/AEGISHost-3.6.0-Engineering-Setup.exe'
}
$old = @{}
$originalRustFlags = $env:RUSTFLAGS
if ($SecureCandidate) {
    if ($originalRustFlags) { throw 'Secure Start build refuses inherited RUSTFLAGS.' }
    $env:RUSTFLAGS = '-C control-flow-guard=yes'
}
Push-Location $root
try {
    foreach ($name in $pins.Keys) {
        $old[$name] = [Environment]::GetEnvironmentVariable($name,'Process')
        $hash = (Get-FileHash -LiteralPath (Join-Path $windows $pins[$name]) -Algorithm SHA256).Hash
        [Environment]::SetEnvironmentVariable($name,$hash,'Process')
    }
    & cargo.exe build --locked --release --target $target -p aegis-ui --bin aegis-start
    if ($LASTEXITCODE -ne 0) {throw 'Start screen compilation failed.'}
    $app = Join-Path $stage 'Start-AEGIS.exe'
    [IO.File]::Copy((Join-Path $env:CARGO_TARGET_DIR "$target/release/aegis-start.exe"),$app,$false)
    if ((Get-Item -LiteralPath $app).VersionInfo.FileVersion -ne '3.6.0.67') {throw 'Unexpected start screen version.'}
    $check = Start-Process -FilePath $app -ArgumentList '--verify-only' -PassThru
    if (-not $check.WaitForExit(30000)) {
        if (-not $check.HasExited) { $check.Kill() }
        throw 'The local package check timed out.'
    }
    if ($check.ExitCode -ne 0) { throw 'The start screen rejected the packaged editions.' }
    if ($SecureCandidate) {
        if ($SignThumbprint -notmatch '^[0-9a-fA-F]{40}$') { throw 'Authorized signer thumbprint required for signed start launcher.' }
        & signtool.exe sign /sha1 $SignThumbprint /fd SHA256 /tr 'http://timestamp.digicert.com' /td SHA256 $app
        if ($LASTEXITCODE -ne 0) { throw 'Start launcher signing failed.' }
        & (Join-Path $PSScriptRoot 'Verify-ReleaseAuthenticode.ps1') -ArtifactDirectory $stage -PublisherThumbprint $SignThumbprint -RequireTimestamp
    }
    $guides = Join-Path $stage 'docs'
    [void][IO.Directory]::CreateDirectory($guides)
    foreach ($guide in @('M67-TEAM.md','M67-ACCESS.md','M67-HUB.md')) {
        Copy-Item -LiteralPath (Join-Path (Join-Path $root 'docs') $guide) -Destination (Join-Path $guides $guide) -ErrorAction Stop
    }
    $verification = Join-Path $stage 'Verification'
    [void][IO.Directory]::CreateDirectory($verification)
    Copy-Item -LiteralPath (Join-Path $root 'docs/M36-SCREEN.html') -Destination (Join-Path $verification 'Display-check.html')
    Copy-Item -LiteralPath (Join-Path $root 'docs/M36-TRIAL.html') -Destination (Join-Path $verification 'Windows-trial.html')
    Copy-Item -LiteralPath (Join-Path $root 'docs/M36-PILOT.md') -Destination (Join-Path $windows 'PILOT.md')
    Copy-Item -LiteralPath (Join-Path $root 'docs/M36-ACCESS.md') -Destination (Join-Path $windows 'ACCESS.md')
    Copy-Item -LiteralPath (Join-Path $root 'docs/M36-START.html') -Destination (Join-Path $stage 'START-HERE.html')
    Copy-Item -LiteralPath (Join-Path $root 'crates/aegis-ui/assets/inter/OFL.txt') -Destination (Join-Path $stage 'Inter-OFL.txt')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'License.rtf') -Destination (Join-Path $stage 'Engineering-Terms.rtf')
    [IO.Directory]::Move($stage,$dest)
} finally {
    Pop-Location
    $env:RUSTFLAGS = $originalRustFlags
    foreach ($name in $old.Keys) { [Environment]::SetEnvironmentVariable($name,$old[$name],'Process') }
}
Write-Host 'The M67 start screen and all three programs were verified.'
