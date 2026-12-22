# Read-only verification of an installed Windows AEGIS engineering build.
# Does not assert that remote desktop / unattended control works.
[CmdletBinding()]
param(
  [ValidateSet('Full','HostOnly','Core')][string]$Edition='Full',
  [switch]$RequireSigned,
  [switch]$ExpectTray
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$svc=Get-CimInstance Win32_Service -Filter "Name='AegisRemoteService'"
if (-not $svc) { throw 'AEGIS service not installed' }
if ($svc.StartMode -ne 'Auto') { throw 'Service startup is not Automatic' }
if ($svc.State -ne 'Running') { throw "Service state is $($svc.State), not Running" }
if ($svc.ProcessId -le 0) { throw 'Service reports Running without a valid process ID' }
if ($svc.StartName -notmatch 'LocalService') { throw "Unexpected service account: $($svc.StartName)" }
$null=& sc.exe qc AegisRemoteService
if ($LASTEXITCODE -ne 0) { throw 'SCM configuration query failed' }
$recovery=& sc.exe qfailure AegisRemoteService
if ($LASTEXITCODE -ne 0 -or ($recovery -join "`n") -notmatch 'RESTART') { throw 'SCM restart-on-failure configuration missing' }
# Read the installed service binary location: Advanced MSI can change the folder.
$commandLine=[string]$svc.PathName
$serviceExe=$null
if ($commandLine -match '^\s*"([^"]+aegis-service\.exe)"') {
  $serviceExe=$Matches[1]
} elseif ($commandLine -match '^\s*(.+?aegis-service\.exe)(?:\s|$)') {
  $serviceExe=$Matches[1]
}
if (-not $serviceExe -or -not (Test-Path -LiteralPath $serviceExe)) {
  throw "Cannot locate the installed service executable from SCM PathName: $commandLine"
}
$root=Split-Path -Path $serviceExe -Parent
$required=@('aegis-service.exe')
if ($Edition -eq 'Full') { $required+=@('aegis-remote.exe','aegis-host.exe','aegis-quicksupport.exe','aegis-tray.exe') }
if ($Edition -eq 'HostOnly') { $required+=@('aegis-host.exe','aegis-tray.exe') }
foreach ($exe in $required) {
  $path=Join-Path $root $exe
  if (-not (Test-Path -LiteralPath $path)) { throw "Missing installed file: $exe" }
  if ($RequireSigned) {
    $signature=Get-AuthenticodeSignature -LiteralPath $path
    if ($signature.Status -ne 'Valid') { throw "Invalid Authenticode signature: $exe" }
  }
}
if ($ExpectTray -or $Edition -in @('Full','HostOnly')) {
  $trayLaunch=Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name AEGISRemoteTray -ErrorAction Stop
  if ($trayLaunch -notmatch 'aegis-tray.exe') { throw 'Tray sign-in registration missing' }
}
$response=Invoke-WebRequest -Uri 'http://127.0.0.1:34918/healthz' -TimeoutSec 3 -UseBasicParsing
if ($response.StatusCode -ne 200) { throw 'Health endpoint did not return HTTP 200' }
$health=$response.Content | ConvertFrom-Json
if (-not $health.service_running -or $health.remote_ready -or $health.active_sessions -ne 0) {
  throw 'Health status is inconsistent or improperly claims remote readiness'
}
if ($health.version -ne '3.6.0') { throw "Unexpected version: $($health.version)" }
Write-Host "PASS: $Edition installer files, SCM startup/recovery, and honest health status."
Write-Warning 'Still requires separate testing: reboot, interactive tray, actual Windows session host, secure desktop and browser control.'
