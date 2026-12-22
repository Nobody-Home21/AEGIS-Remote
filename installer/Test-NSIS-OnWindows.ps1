# DESTRUCTIVE end-to-end installer validation. DISPOSABLE Windows VM ONLY.
# Verifies actual SCM identity/health/uninstall; not a remote-access acceptance test.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InstallerPath,
    [ValidateSet('Full','Host')][string]$Edition = 'Full',
    [switch]$ConfirmDisposableVm,
    [string]$OutputDirectory = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDisposableVm) { throw 'Must supply -ConfirmDisposableVm on a disposable test VM.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Elevated PowerShell on a disposable Windows VM is required.'
}
$installer = (Resolve-Path -LiteralPath $InstallerPath -ErrorAction Stop).Path
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $env:TEMP ('AEGIS-NSIS-Smoke-' + (Get-Date -Format 'yyyyMMdd-HHmmss')) }
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$record = [ordered]@{
    schema='aegis-nsis-windows-install-acceptance-m20-edition-v1'; edition=$Edition; installer=$installer
    installer_sha256=(Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash
    started_utc=(Get-Date).ToUniversalTime().ToString('o')
    install='NOT_RUN'; no_overwrite='NOT_RUN'; runtime='NOT_RUN'; uninstall='NOT_RUN'
    result='FAIL'; local_transport='NOT_RUN'; production_ready=$false
}
$reg = 'HKLM:\Software\AEGISRemote'
$uninstallReg = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGIS' + $Edition + 'Engineering'
if (Get-Service -Name AegisRemoteService -ErrorAction SilentlyContinue) { throw 'Existing AEGIS service; refusing destructive test.' }
if (Test-Path -LiteralPath $reg) { throw 'Existing AEGIS registry marker; refusing destructive test.' }
try {
    $p = Start-Process -FilePath $installer -ArgumentList '/S' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Installation failed: exit $($p.ExitCode)" }
    $installDir = (Get-ItemProperty -LiteralPath $reg -ErrorAction Stop).InstallDir
    if (-not $installDir -or -not (Test-Path -LiteralPath $installDir -PathType Container)) { throw 'Missing owned installation directory.' }
    $mainBinary = if ($Edition -eq 'Full') { 'aegis-remote.exe' } else { 'aegis-host.exe' }
    $binaries = @('aegis-service.exe','aegis-tray.exe',$mainBinary)
    $forbidden = if ($Edition -eq 'Full') { @('aegis-host.exe','aegis-quicksupport.exe') } else { @('aegis-remote.exe','aegis-quicksupport.exe') }
    foreach ($item in $forbidden) { if (Test-Path -LiteralPath (Join-Path $installDir $item)) { throw "Foreign edition binary packaged: $item" } }
    foreach ($name in $binaries + @('Uninstall-AEGIS.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $installDir $name) -PathType Leaf)) { throw "Installed file missing: $name" }
    }
    if ((Get-ItemProperty -LiteralPath $reg -ErrorAction Stop).ActiveEdition -ne $Edition) { throw 'Installed edition registry identity mismatch.' }
    if (-not (Test-Path -LiteralPath $uninstallReg)) { throw 'Add/Remove Programs uninstall registration missing.' }
    $registered = Get-ItemProperty -LiteralPath $uninstallReg
    $mainPath = Join-Path $installDir $mainBinary
    if ($registered.DisplayVersion -ne '3.6.0.66' -or
        (Get-Item -LiteralPath $mainPath).VersionInfo.FileVersion -ne $registered.DisplayVersion -or
        $registered.DisplayIcon -ne ('"' + $mainPath + '",0')) { throw 'Installed display version or icon mismatch.' }
    $record.install = 'PASS'

    $service = Get-CimInstance Win32_Service -Filter "Name='AegisRemoteService'" -ErrorAction Stop
    if (-not $service -or $service.StartName -notin @('NT AUTHORITY\LocalService','NT AUTHORITY\Local Service')) {
        throw 'Service identity is not LocalService.'
    }
    $expectedImage = '"' + (Join-Path $installDir 'aegis-service.exe') + '"'
    if ($service.PathName -ne $expectedImage) { throw 'The service executable path is unquoted or does not match the installed binary.' }
    if ($service.StartMode -ne 'Auto') { throw 'Service startup is not Automatic.' }
    $qfailure = & "$env:WINDIR\System32\sc.exe" qfailure AegisRemoteService 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $qfailure -notmatch '(?i)RESTART') { throw 'Service recovery configuration missing.' }
    $running = $false
    for ($i=0; $i -lt 30; $i++) {
        if ((Get-Service -Name AegisRemoteService -ErrorAction Stop).Status -eq 'Running') { $running=$true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $running) { throw 'Service did not enter Running state.' }
    $health = Invoke-WebRequest -Uri 'http://127.0.0.1:34918/healthz' -UseBasicParsing -TimeoutSec 5
    if ($health.StatusCode -ne 200) { throw "Health returned $($health.StatusCode)." }
    $record.runtime = 'PASS'
    # Same encrypted synthetic check as the Test this PC button. Run without UI.
    $check = Start-Process -FilePath (Join-Path $installDir $mainBinary) -ArgumentList '--check-transport' -PassThru -ErrorAction Stop
    if (-not $check.WaitForExit(30000)) {
        if (-not $check.HasExited) { $check.Kill() }
        throw 'Local transport check timed out.'
    }
    if ($check.ExitCode -ne 0) { throw "Local transport check failed with exit $($check.ExitCode)." }
    $record.local_transport = 'PASS'


    # This installer MUST refuse a second installation without altering anything.
    $before = (Get-FileHash -LiteralPath (Join-Path $installDir 'aegis-service.exe') -Algorithm SHA256).Hash
    $again = Start-Process -FilePath $installer -ArgumentList '/S' -Wait -PassThru
    if ($again.ExitCode -eq 0) { throw 'Unsafe overwrite: second installation unexpectedly returned success.' }
    if ((Get-FileHash -LiteralPath (Join-Path $installDir 'aegis-service.exe') -Algorithm SHA256).Hash -ne $before) {
        throw 'Second install modified the existing service executable.'
    }
    $record.no_overwrite = 'PASS'

    $uninstall = Join-Path $installDir 'Uninstall-AEGIS.exe'
    $p = Start-Process -FilePath $uninstall -ArgumentList '/S' -Wait -PassThru
    # NSIS uninstallers sometimes proxy exit codes through a temporary helper.
    # The actual SCM/file/registry state is the acceptance authority.
    $record.uninstaller_return_code = $p.ExitCode
    $removed = $false
    for ($i=0; $i -lt 30; $i++) {
        if (-not (Get-Service -Name AegisRemoteService -ErrorAction SilentlyContinue)) { $removed=$true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $removed) { throw 'Service remains after uninstall.' }
    if (Test-Path -LiteralPath $reg) { throw 'Owner registry marker remains.' }
    if (Test-Path -LiteralPath $uninstallReg) { throw 'Uninstall ARP registration remains.' }
    foreach ($name in $binaries) {
        if (Test-Path -LiteralPath (Join-Path $installDir $name)) { throw "Owned file remains: $name" }
    }
    $record.uninstall = 'PASS'
    $record.result = 'PASS_ENGINEERING_INSTALL_LIFECYCLE_ONLY'
} catch {
    $record.error = $_.Exception.Message
    throw
} finally {
    $record.finished_utc = (Get-Date).ToUniversalTime().ToString('o')
    $record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'result.json') -Encoding UTF8
    Write-Host "NSIS disposable-VM evidence: $OutputDirectory"
}
