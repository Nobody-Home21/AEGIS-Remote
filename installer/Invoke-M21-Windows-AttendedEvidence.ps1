# Real two-machine interactive G2 engineering evidence COLLECTOR; NOT acceptance.
# Deliberately never marks G2 PASS or exposes private keys / pairing secrets.
[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidateSet('Host','Controller')][string]$Role,
 [Parameter(Mandatory)][string]$HostAddress,
 [Parameter(Mandatory)][string]$ControllerIp,
 [string]$PendingSessionId='',
 [string]$CoordinatorAddress='127.0.0.1:8787',
 [string]$EvidencePng='',
 [string]$ExpectedHostChallenge='',
 [string]$OutputPath='',
 [switch]$UseViewer,
 [switch]$ConfirmDisposableLab
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (-not $ConfirmDisposableLab) { throw 'Explicit disposable, isolated two-Windows-PC lab confirmation required.' }
if ($env:OS -ne 'Windows_NT') { throw 'Not a Windows host.' }
if (-not $OutputPath) { $OutputPath=Join-Path $env:TEMP ('AEGIS-G2-'+$Role+'-'+(Get-Date -Format yyyyMMdd-HHmmss)+'.json') }
if (Test-Path -LiteralPath $OutputPath) { throw 'Existing acceptance evidence must not be overwritten.' }
$id=[guid]::NewGuid().ToString('N')
$report=[ordered]@{
 schema='aegis.m21.windows-two-machine-evidence.v1'; role=$Role
 computer=$env:COMPUTERNAME; os=[Environment]::OSVersion.VersionString
 run_id=$id; utc=[DateTime]::UtcNow.ToString('o')
 host_address=$HostAddress; controller_ip=$ControllerIp
 challenge='' ; observed_challenge=''; challenge_confirmed=$false
 interactive_lab_executed=$false; source_lab_evidence=''
 real_windows_frame_verified=$false; input_permission_verified=$false
 lock_uac_revocation_verified=$false; stop_revocation_verified=$false
 g2_accepted=$false; production_ready=$false
}
$randomBytes=New-Object byte[] 16
$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($randomBytes) } finally { $rng.Dispose() }
$challenge=([BitConverter]::ToString($randomBytes)).Replace('-','').ToLowerInvariant()
try {
 if ($Role -eq 'Host') {
    $report.challenge=$challenge
    Write-Host 'Display the following one-use challenge in a normal application window on the HOST desktop:' -ForegroundColor Cyan
    Write-Host $challenge -ForegroundColor Yellow
    Write-Host 'Do not transmit this value through a remote-control authentication secret or record JWTs.'
    $ack=Read-Host 'Type READY only when the challenge is visible on the host physical/VM desktop'
    if ($ack -cne 'READY') { throw 'Host challenge was not displayed.' }
 } else {
    if ($ExpectedHostChallenge -notmatch '^[0-9a-f]{32}$') { throw 'Controller needs the 32-character challenge generated on the Host machine.' }
    $report.challenge=$ExpectedHostChallenge
 }
 $root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
 $older=Join-Path $PSScriptRoot 'Invoke-M18-TwoMachineAcceptance.ps1'
 $args=@{Role=$Role;HostAddress=$HostAddress;ControllerIp=$ControllerIp;CoordinatorAddress=$CoordinatorAddress;
    OutputPath=(Join-Path $env:TEMP ('AEGIS-M18-'+$Role+'-'+$id+'.json'))}
 if ($Role -eq 'Controller') {
    $args.PendingSessionId=$PendingSessionId; $args.EvidencePng=$EvidencePng
    if ($UseViewer) { $args.UseViewer=$true }
 }
 & $older @args
 if ($LASTEXITCODE -ne 0) { throw 'Interactive attended lab returned failure; no G2 acceptance.' }
 $report.interactive_lab_executed=$true
 $report.source_lab_evidence=$args.OutputPath
 if ($Role -eq 'Controller') {
    if (-not (Test-Path -LiteralPath $EvidencePng -PathType Leaf)) { throw 'No real screenshot evidence was supplied.' }
    $confirm=Read-Host 'Type the 32-character Host challenge you can actually READ in the remote screen evidence'
    $report.observed_challenge=$confirm.Trim().ToLowerInvariant()
    $report.challenge_confirmed=($report.observed_challenge -ceq $ExpectedHostChallenge)
    if (-not $report.challenge_confirmed) { throw 'Host challenge could not be observed through controller frame evidence.' }
    Write-Warning 'A matching challenge is only a human observation, not cryptographically established media provenance.'
 }
} catch { $report.error=$_.Exception.Message; throw }
finally {
 $folder=Split-Path -Parent $OutputPath
 if ($folder -and -not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Force -Path $folder | Out-Null }
 $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
 Write-Host "Two-machine lab evidence recorded: $OutputPath"
 Write-Warning 'G2 REMAINS NOT ACCEPTED pending consent/control/STOP/UAC/lock and independent QA/security signatures.'
}
