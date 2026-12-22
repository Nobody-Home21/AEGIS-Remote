# Executed as SYSTEM at startup, before an interactive user is required.
# Read-only: this script NEVER opens a session, captures pixels, or injects input.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$target=Join-Path $env:ProgramData 'AEGISRemote\Acceptance'
New-Item -ItemType Directory -Path $target -Force | Out-Null
$result=[ordered]@{
  timestamp_utc=(Get-Date).ToUniversalTime().ToString('o')
  machine=$env:COMPUTERNAME
  user_context=[Security.Principal.WindowsIdentity]::GetCurrent().Name
  service_running=$false
  service_process_id=0
  health_ok=$false
  remote_ready=$null
  attempts=0
  result='FAIL'
}
# Service startup and the scheduled startup task have no guaranteed order.
# Read-only retry with a deadline avoids a false failure due to boot timing.
for ($attempt=1; $attempt -le 30; $attempt++) {
  $result.attempts=$attempt
  try {
    $svc=Get-CimInstance Win32_Service -Filter "Name='AegisRemoteService'"
    if (-not $svc) {throw 'SCM service was not installed'}
    $result.service_running=($svc.State -eq 'Running')
    $result.service_process_id=[int]$svc.ProcessId
    if ($result.service_running -and $result.service_process_id -gt 0) {
      $health=Invoke-RestMethod -Uri 'http://127.0.0.1:34918/healthz' -TimeoutSec 2
      $result.remote_ready=[bool]$health.remote_ready
      $result.health_ok=($health.service_running -eq $true -and $health.remote_ready -eq $false -and
        $health.active_sessions -eq 0 -and $health.version -eq '3.6.0')
      if ($result.health_ok -and $result.user_context -eq 'NT AUTHORITY\SYSTEM') {
        $result.result='PASS'
        break
      }
    }
  } catch {
    $result.error=$_.Exception.Message
  }
  if ($attempt -lt 30) { Start-Sleep -Seconds 2 }
}
$result | ConvertTo-Json -Depth 4 |
  Set-Content -LiteralPath (Join-Path $target 'headless-boot.json') -Encoding UTF8
if ($result.result -ne 'PASS') { exit 1 }
