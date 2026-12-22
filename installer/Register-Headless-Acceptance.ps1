# Administrator-only acceptance helper, not a production installation component.
# Register before an intentional VM reboot; verify output while no user is signed in.
[CmdletBinding()]
param([switch]$Remove)
$ErrorActionPreference='Stop'
$taskName='AEGIS-Engineering-Headless-Boot-Probe'
$existing=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($Remove) {
  if ($existing) {Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
  Write-Host 'Headless acceptance task removed.'
  return
}
if ($existing) {throw 'Existing headless test task found; remove it before installing a new one.'}
$script=(Resolve-Path (Join-Path $PSScriptRoot 'Boot-Headless-Probe.ps1')).Path
$action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $script)
$trigger=New-ScheduledTaskTrigger -AtStartup
$principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -StartWhenAvailable
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
Write-Host 'Registered one boot-time read-only test. Reboot your disposable VM; read ProgramData\AEGISRemote\Acceptance\headless-boot.json. Remove task afterwards.'
