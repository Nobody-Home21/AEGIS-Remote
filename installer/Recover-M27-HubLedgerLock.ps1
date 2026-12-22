#requires -Version 7.0
<#
.SYNOPSIS
    Offline, explicitly authorized recovery of a STALE Rust Hub ledger sidecar.
.DESCRIPTION
    NEVER deletes or ignores a running Hub's lock. The operator must stop the
    Hub service and confirm that all containers/processes sharing the ledger
    are offline. A valid checksum/audit/replay state is mandatory first.
    The lock file is renamed and retained for incident investigation.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Ledger,
    [Parameter(Mandatory)][string]$HubExe,
    [Parameter(Mandatory)][switch]$ConfirmAllHubInstancesStopped
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $ConfirmAllHubInstancesStopped) { throw 'Explicit offline confirmation is required.' }
$ledgerPath = [IO.Path]::GetFullPath($Ledger)
$hubPath = (Resolve-Path -LiteralPath $HubExe -ErrorAction Stop).ProviderPath
if (-not (Test-Path -LiteralPath $ledgerPath -PathType Leaf)) {
    throw 'Ledger file missing: never create an empty replacement ledger.'
}
if ((Get-Item -LiteralPath $ledgerPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Reparse-point ledger refused.'
}
$lockPath = "$ledgerPath.lock"
if (-not (Test-Path -LiteralPath $lockPath -PathType Leaf)) {
    Write-Host 'No ledger .lock sidecar exists. No recovery required.'
    exit 0
}
if ((Get-Item -LiteralPath $lockPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Reparse-point lock refused.'
}
$lockText = [IO.File]::ReadAllText($lockPath)
if ($lockText -notmatch '(?m)^pid=(\d+)\s+opened=(\S+)$') {
    throw 'Lock metadata missing or malformed; investigate before proceeding.'
}
$lockPid = [int]$Matches[1]
if ($lockPid -lt 1) { throw 'Invalid lock PID.' }
$running = Get-Process -Id $lockPid -ErrorAction SilentlyContinue
if ($running) {
    throw "A process using recorded lock PID $lockPid still exists ($($running.ProcessName)). Refusing to rename lock."
}
# Detect AEGIS executables even if an old lock PID was recycled or differs.
$hubProcesses = @(Get-CimInstance Win32_Process -Filter "Name='aegis-hub.exe'" -ErrorAction Stop)
if ($hubProcesses.Count -gt 0) {
    throw "Found $($hubProcesses.Count) aegis-hub process(es). Stop and investigate all Hub instances first."
}
Write-Host 'Validating existing durable ledger before touching stale sidecar...'
& $hubPath inspect-state -state $ledgerPath
if ($LASTEXITCODE -ne 0) { throw 'Ledger invalid or Hub inspection failed. Preserve the lock and investigate state integrity.' }
# Keep the original lock evidence in a new, uniquely named file, never overwrite.
$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffffZ')
$archive = "$lockPath.recovered.$stamp"
if (Test-Path -LiteralPath $archive) { throw 'Recovery destination already exists.' }
Move-Item -LiteralPath $lockPath -Destination $archive -ErrorAction Stop
Write-Host "Recovery completed. Original sidecar retained as: $archive" -ForegroundColor Green
Write-Warning 'Start exactly one Hub instance and confirm restarted sessions are revoked. Any error requires further offline investigation.'
