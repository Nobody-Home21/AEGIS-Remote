# Destructive engineering acceptance: DISPOSABLE WINDOWS VM ONLY.
# Verifies that portable Quick Support remains separate from managed Full/Host.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$PortableExe,
  [switch]$ConfirmDisposableVm,
  [string]$OutputPath = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (-not $ConfirmDisposableVm) { throw 'Refusing Quick Support acceptance outside a disposable Windows VM.' }
if ($env:OS -ne 'Windows_NT') { throw 'This acceptance requires real Windows.' }
$exe=(Resolve-Path -LiteralPath $PortableExe -ErrorAction Stop).Path
if ([IO.Path]::GetFileName($exe) -notlike '*QuickSupport*.exe') { throw 'Expected standalone QuickSupport edition binary.' }
if (-not $OutputPath) { $OutputPath=Join-Path $env:TEMP ('AEGIS-QuickSupport-M21-'+(Get-Date -Format yyyyMMdd-HHmmss)+'.json') }
if (Test-Path -LiteralPath $OutputPath) { throw 'Refusing to overwrite an existing acceptance receipt.' }
$serviceBefore=Get-Service -Name 'AegisRemoteService' -ErrorAction SilentlyContinue
$regBefore=Test-Path 'HKLM:\Software\AEGISRemote'
$runBefore=Get-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'AEGISRemoteTray' -ErrorAction SilentlyContinue
if ($serviceBefore -or $regBefore -or $runBefore) { throw 'AEGIS managed edition already present. Refusing inconclusive portable test.' }
$report=[ordered]@{
 schema='aegis.m21.quick-support-standalone-acceptance.v1'
 utc=[DateTime]::UtcNow.ToString('o')
 computer=$env:COMPUTERNAME
 exe_sha256=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
 launch_status='NOT_RUN'; no_service_persistence='NOT_RUN'
 no_registry_persistence='NOT_RUN'; g6_accepted=$false
 local_transport='NOT_RUN'; production_ready=$false
}
$process=$null
try {
    # Same encrypted synthetic check as the Test this PC button. Run without UI.
    $check = Start-Process -FilePath $exe -ArgumentList '--check-transport' -PassThru -ErrorAction Stop
    if (-not $check.WaitForExit(30000)) {
        if (-not $check.HasExited) { $check.Kill() }
        throw 'Local transport check timed out.'
    }
    if ($check.ExitCode -ne 0) { throw "Local transport check failed with exit $($check.ExitCode)." }
    $report.local_transport = 'PASS'
  $process=Start-Process -FilePath $exe -PassThru -ErrorAction Stop
  Start-Sleep -Seconds 6
  if ($process.HasExited) { throw "QuickSupport exited unexpectedly with code $($process.ExitCode)." }
  $report.launch_status='PASS_ENGINEERING_LAUNCH_ONLY'
  if (Get-Service -Name 'AegisRemoteService' -ErrorAction SilentlyContinue) { throw 'Portable QuickSupport installed a persistent Windows service.' }
  $report.no_service_persistence='PASS'
  if (Test-Path 'HKLM:\Software\AEGISRemote') { throw 'Portable QuickSupport created a managed installation marker.' }
  $newRun=Get-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'AEGISRemoteTray' -ErrorAction SilentlyContinue
  if ($newRun) { throw 'Portable QuickSupport created persistent tray autostart.' }
  $report.no_registry_persistence='PASS'
} catch { $report.error=$_.Exception.Message; throw }
finally {
  if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
  $directory=Split-Path -Parent $OutputPath
  if ($directory -and -not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Force -Path $directory | Out-Null }
  $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
  Write-Host "QuickSupport engineering evidence: $OutputPath"
  Write-Warning 'G6 is NOT ACCEPTED: signing, upgrades, repair, rollback and managed-edition checks remain pending.'
}
