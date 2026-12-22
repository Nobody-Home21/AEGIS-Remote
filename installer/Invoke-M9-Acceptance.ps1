# Windows engineering acceptance runner. Default checks are strictly read-only.
# -ExerciseScmRecovery deliberately terminates a STATUS-ONLY service in a test VM.
# It is not appropriate on production servers or during active remote sessions.
[CmdletBinding()]
param(
  [ValidateSet('Full','HostOnly','Core')][string]$Edition='Full',
  [switch]$RequireSigned,
  [switch]$ExerciseScmRecovery,
  [switch]$RegisterBootProbe,
  [int]$RecoveryTimeoutSeconds=90,
  [string]$ReportPath=''
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (-not $ReportPath) {
  $ReportPath=Join-Path $env:TEMP ('AEGIS-M9-Acceptance-{0}.json' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
$report=[ordered]@{
  milestone='M11'; version='3.0.0'; edition=$Edition
  timestamp_utc=(Get-Date).ToUniversalTime().ToString('o')
  machine=$env:COMPUTERNAME; checks=@(); result='FAIL'
  note='This service is status-only; remote desktop readiness is not being validated.'
}
function Record([string]$Check,[string]$State,[string]$Detail='') {
  $report.checks+=@{check=$Check;state=$State;detail=$Detail}
}
try {
  & (Join-Path $PSScriptRoot 'Verify-Windows.ps1') -Edition $Edition -RequireSigned:$RequireSigned
  if (-not $?) { throw 'Installed service verification failed' }
  Record 'Installed service, features, SCM, local health' 'PASS'
  $before=Get-CimInstance Win32_Service -Filter "Name='AegisRemoteService'"
  if (-not $before) {throw 'AEGIS service is missing'}
  $health=Invoke-RestMethod -Uri 'http://127.0.0.1:34918/healthz' -TimeoutSec 3
  if ($health.remote_ready -or $health.active_sessions -ne 0) {throw 'Remote control capability not approved for M9'}
  Record 'Remote-ready fails closed' 'PASS'
  if ($ExerciseScmRecovery) {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
      throw 'ExerciseScmRecovery requires an elevated Windows test VM session'
    }
    if ([int]$before.ProcessId -le 0) {throw 'No service PID available for recovery experiment'}
    $oldPid=[int]$before.ProcessId
    Stop-Process -Id $oldPid -Force -ErrorAction Stop
    $ready=$false
    $deadline=(Get-Date).AddSeconds([Math]::Max(15,[Math]::Min($RecoveryTimeoutSeconds,180)))
    while ((Get-Date) -lt $deadline) {
      Start-Sleep -Seconds 2
      $svc=Get-CimInstance Win32_Service -Filter "Name='AegisRemoteService'"
      if ($svc -and $svc.State -eq 'Running' -and [int]$svc.ProcessId -gt 0 -and [int]$svc.ProcessId -ne $oldPid) {
        try {
          $next=Invoke-RestMethod -Uri 'http://127.0.0.1:34918/healthz' -TimeoutSec 2
          if ($next.service_running -and -not $next.remote_ready -and $next.active_sessions -eq 0) {
            $ready=$true
            break
          }
        } catch { }
      }
    }
    if (-not $ready) {throw 'SCM failed to restore the health-only service within the deadline'}
    Record 'SCM crash recovery after forced termination' 'PASS'
  } else { Record 'SCM crash recovery' 'NOT_RUN' 'Opt in only on a disposable Windows VM' }
  if ($RegisterBootProbe) {
    & (Join-Path $PSScriptRoot 'Register-Headless-Acceptance.ps1')
    if (-not $?) {throw 'Could not register SYSTEM startup verification task'}
    Record 'SYSTEM boot probe registered' 'PASS' 'Requires VM reboot and subsequent headless-boot.json review'
  } else { Record 'SYSTEM boot probe' 'NOT_RUN' 'Use -RegisterBootProbe, then reboot a disposable test VM' }
  $report.result='PASS_WITH_OPEN_GATES'
} catch {
  Record 'Fatal error' 'FAIL' $_.Exception.Message
  $report.result='FAIL'
} finally {
  $folder=Split-Path -Parent $ReportPath
  if ($folder) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
  $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $ReportPath -Encoding UTF8
  Write-Host "Acceptance report: $ReportPath"
  Write-Host "Result: $($report.result)"
}
if ($report.result -eq 'FAIL') { exit 1 }
