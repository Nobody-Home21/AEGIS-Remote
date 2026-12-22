#requires -Version 7.2
<#
    Run from the complete, extracted Windows package. Default mode uses the
    synthetic loopback test, never desktop capture, installation or discovery.
    Save only after a request to export. The report goes outside this tree.
#>
[CmdletBinding(DefaultParameterSetName='Direct')]
param(
    [string]$Root = $PSScriptRoot,
    [Parameter(ParameterSetName='Direct')][string]$ReportPath = '',
    [Parameter(ParameterSetName='Interactive')][switch]$OfferReport,
    [switch]$VerifyOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$dir = [IO.Path]::TrimEndingDirectorySeparator((Resolve-Path -LiteralPath $Root).ProviderPath)
$record = [ordered]@{
    schema = 'aegis.windows.pilot.check.v1'
    release = 'M66'
    checked_utc = [DateTime]::UtcNow.ToString('o')
    package = 'NOT_RUN'
    machine = 'NOT_RUN'
    private_ipv4 = 'NOT_RUN'
    managed_installation = 'NOT_RUN'
    local_transport = 'NOT_RUN'
    real_screen = 'MANUAL'
    two_pc = 'MANUAL'
    production_approved = $false
}
function Resolve-AegisCheckReport([string]$RequestedPath) {
    $report = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RequestedPath)
    $relative = [IO.Path]::GetRelativePath($dir,$report)
    if (-not [IO.Path]::IsPathRooted($relative) -and $relative -notmatch '^\.\.[\\/]') {
        throw 'Save the report outside the extracted package.'
    }
    if ([IO.Path]::GetFileName($report).Contains(':')) { throw 'Choose a regular JSON file.' }
    if ([IO.Path]::GetExtension($report) -ne '.json' -or (Test-Path -LiteralPath $report)) {
        throw 'Choose a new JSON report path. Existing reports are preserved.'
    }
    if (-not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($report))) {throw 'Report folder does not exist.'}
    # A folder link must never redirect the report into the verified package.
    $folder = [IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($report))
    while ($null -ne $folder) {
        if ($folder.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
            throw 'Choose a local report folder without linked directories.'
        }
        $folder = $folder.Parent
    }
    return $report
}
$report = $null
if ($ReportPath) { $report = Resolve-AegisCheckReport $ReportPath }
function Test-PrivateAddress([net.IPAddress]$Address) {
    if ($Address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {return $false}
    $octets = $Address.GetAddressBytes()
    return ($octets[0] -eq 10 -or ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) -or
        ($octets[0] -eq 192 -and $octets[1] -eq 168))
}

try {
    Write-Host 'AEGIS Remote M66  /  Local checks' -ForegroundColor Cyan
    Write-Host 'Checking the extracted package before running any application.'
    $record.package = 'FAIL'
    & (Join-Path $dir 'Verify-Package.ps1') -Root $dir
    & (Join-Path $dir 'Source/installer/Verify-M25-Edition-Isolation.ps1') -EditionRoot (Join-Path $dir 'Windows')
    $exe = Join-Path $dir 'Windows/QuickSupport/AEGISQuickSupport-3.6.0.exe'
    $build = Get-Content -LiteralPath (Join-Path $dir 'Verification/Build.json') -Raw | ConvertFrom-Json
    if ($build.distribution -ne 'AEGIS M66 engineering') { throw 'Unexpected release identity.' }
    $record.package = 'PASS'
    if (-not $VerifyOnly) {
        $record.machine = 'FAIL'
        if (-not $IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -ne 'X64') {
            throw 'Use a Windows x64 test PC. For archive checks only, use -VerifyOnly.'
        }
        if ((Get-Item -LiteralPath $exe).VersionInfo.FileVersion -ne '3.6.0.66') {throw 'Unexpected portable file version.'}
        $start = Join-Path $dir 'Start-AEGIS.exe'
        if ((Get-Item -LiteralPath $start).VersionInfo.FileVersion -ne '3.6.0.66') {throw 'Unexpected start screen version.'}
        $hashCheck = Start-Process -FilePath $start -ArgumentList '--verify-only' -PassThru
        if (-not $hashCheck.WaitForExit(30000)) {
            if (-not $hashCheck.HasExited) { $hashCheck.Kill() }
            throw 'Embedded file verification timed out.'
        }
        if ($hashCheck.ExitCode -ne 0) { $record.package='FAIL'; throw 'Program hashes differ from the start screen.' }
        $record.machine = 'PASS'
        $record.private_ipv4 = 'NOT_FOUND'
        try {
            foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
                if ($adapter.OperationalStatus -ne [Net.NetworkInformation.OperationalStatus]::Up) {continue}
                foreach ($ip in $adapter.GetIPProperties().UnicastAddresses) {
                    if (Test-PrivateAddress $ip.Address) { $record.private_ipv4 = 'FOUND' }
                }
            }
        } catch { $record.private_ipv4 = 'UNKNOWN' }
        if ($record.private_ipv4 -ne 'FOUND') { Write-Warning 'No active private IPv4 adapter confirmed. Check the LAN before sharing.' }
        $record.managed_installation = 'NONE_DETECTED'
        if ((Test-Path -LiteralPath 'HKLM:\Software\AEGISRemote') -or (Get-Service -Name AegisRemoteService -ErrorAction SilentlyContinue)) {
            $record.managed_installation = 'DETECTED'
            Write-Warning 'Do not install Full and Host together. Use Installed apps to remove an older managed edition before switching.'
        }
        $record.local_transport = 'FAIL'
        Write-Host 'Checking pairing, a generated picture, chat, file handoff and pause on this PC.'
        $test = Start-Process -FilePath $exe -ArgumentList '--check-transport' -PassThru
        if (-not $test.WaitForExit(30000)) {
            if (-not $test.HasExited) { $test.Kill() }
            throw 'Local connection check exceeded 30 seconds. Verify loopback connectivity or review endpoint policy.'
        }
        if ($test.ExitCode -ne 0) {throw "Local connection check failed with exit $($test.ExitCode)."}
        $record.local_transport = 'PASS'
        Write-Host 'PASS  Encrypted local round trip. No screen was captured.' -ForegroundColor Green
        Write-Host 'Open START-HERE.html for the separate two-PC and local screen checks.'
    } else {
        Write-Host 'Package verification completed. No application was started.'
    }
} finally {
    if ($OfferReport) {
        $homePath = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
        if ($homePath -and [IO.Directory]::Exists($homePath)) {
            Write-Host "Optional JSON report for the Windows trial. Destination is $homePath"
            $choice = Read-Host 'Save this check now? [y/N]'
            if ($choice -match '^(y|yes)$') {
                $stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')
                $nonce = [Guid]::NewGuid().ToString('N').Substring(0,8)
                $report = Resolve-AegisCheckReport (Join-Path $homePath "AEGIS-M66-Check-$stamp-$nonce.json")
            }
        } else { Write-Warning 'Profile folder unavailable. To save results, use -ReportPath in PowerShell.' }
    }
    if ($report) {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json -Depth 4))
        $out = [IO.File]::Open($report,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $out.Write($bytes,0,$bytes.Length) } finally { $out.Dispose() }
        Write-Host "Local check report saved to $report"
    }
}
