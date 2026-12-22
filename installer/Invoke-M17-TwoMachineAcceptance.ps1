# AEGIS M17 destructive-free, interactive two-machine laboratory evidence runner.
# This script cannot certify remote control by itself. It NEVER collects JWTs,
# private keys or pairing codes, and it never enables unattended access.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidateSet('Host','Controller')][string]$Role,
  [Parameter(Mandatory)][string]$HostAddress,
  [Parameter(Mandatory)][string]$ControllerIp,
  [string]$CoordinatorAddress='127.0.0.1:8787',
  [string]$PendingSessionId='',
  [string]$EvidencePng='',
  [switch]$UseViewer,
  [string]$OutputPath=''
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
function Parse-IPv4Endpoint([string]$value) {
  $parts=$value.Split(':')
  if($parts.Count -ne 2){throw "Use IPv4:PORT, got $value"}
  $ip=[System.Net.IPAddress]::None
  if(-not [System.Net.IPAddress]::TryParse($parts[0],[ref]$ip) -or
     $ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork){
    throw 'Only explicit IPv4 endpoints are supported in the M17 lab'
  }
  $port=0
  if(-not [int]::TryParse($parts[1],[ref]$port) -or $port -lt 1 -or $port -gt 65535){
    throw 'Invalid host port'
  }
  $bytes=$ip.GetAddressBytes()
  $isPrivate=($bytes[0] -eq 10) -or
    ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
    ($bytes[0] -eq 192 -and $bytes[1] -eq 168)
  if(-not $isPrivate){throw 'Only explicit RFC1918 lab endpoints are permitted'}
  return @{IP=$ip.ToString();Port=$port}
}
function Check-Png([string]$file) {
  if(-not $file -or -not (Test-Path -LiteralPath $file -PathType Leaf)) {return $null}
  $bytes=[IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $file).Path)
  if($bytes.Length -lt 33){throw 'Screenshot evidence is too short'}
  $sig=[byte[]](137,80,78,71,13,10,26,10)
  for($i=0;$i -lt 8;$i++){if($bytes[$i] -ne $sig[$i]){throw 'Screenshot evidence is not PNG'}}
  $w=([int64]$bytes[16] -shl 24) -bor ([int64]$bytes[17] -shl 16) -bor
     ([int64]$bytes[18] -shl 8) -bor [int64]$bytes[19]
  $h=([int64]$bytes[20] -shl 24) -bor ([int64]$bytes[21] -shl 16) -bor
     ([int64]$bytes[22] -shl 8) -bor [int64]$bytes[23]
  if($w -le 1 -or $h -le 1){throw '1x1 synthetic fixture is NOT Windows desktop evidence'}
  return [ordered]@{path=(Resolve-Path -LiteralPath $file).Path;width=$w;height=$h;
    bytes=$bytes.Length;sha256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash}
}
$hostEndpoint=Parse-IPv4Endpoint $HostAddress
$controller=Parse-IPv4Endpoint "${ControllerIp}:34920"
$lab=Join-Path $root 'dist/engineering-lab-only'
$exe=Join-Path $lab 'aegis-attended-lab.exe'
$viewer=Join-Path $lab 'aegis-viewer-lab.exe'
if(-not (Test-Path -LiteralPath $exe -PathType Leaf)){throw "Missing COMPILED M17 binary: $exe"}
if($Role -eq 'Controller' -and $UseViewer -and -not (Test-Path -LiteralPath $viewer)) {
  throw "Missing COMPILED GUI viewer: $viewer"
}
if($Role -eq 'Controller') {
  if(-not $PendingSessionId -or $PendingSessionId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'){throw 'Controller requires a valid coordinator pending-session UUID'}
  $coordParts=$CoordinatorAddress.Split(':')
  if($coordParts.Count -ne 2 -or $coordParts[0] -notin @('127.0.0.1')) {
    throw 'The M17 bearer-token client is loopback only; never use remote HTTP'
  }
}
if(-not $OutputPath){$OutputPath=Join-Path $root 'quality/m17-windows-two-machine-evidence.json'}
New-Item -ItemType Directory -Force (Split-Path -Parent $OutputPath) | Out-Null
$report=[ordered]@{
  milestone='M17'; version='3.6.0'; utc=[DateTime]::UtcNow.ToString('o')
  role=$Role; computer=$env:COMPUTERNAME; os=[Environment]::OSVersion.VersionString
  host_address=$HostAddress; approved_controller_ip=$controller.IP
  process_executed=$false; process_exit_code=$null
  frame_evidence=$null; operator_compared_host_screen=$false
  verified_remote_control=$false; verified_revocation_after_lock=$false
  full_g2_accepted=$false; production_ready=$false
  notes='Unsigned engineering lab. Human acceptance and real Windows security testing required.'
}
try {
  Write-Host "AEGIS M17 authorized lab: $Role on $env:COMPUTERNAME" -ForegroundColor Cyan
  Write-Warning 'DISPOSABLE Windows PCs/VMs only. Keep the network isolated; no public ingress or unattended access.'
  if($Role -eq 'Host') {
    if($hostEndpoint.IP -eq $controller.IP){throw 'Host and controller must be distinct private IP addresses'}
    Write-Host 'Host will print an EPHEMERAL identity public key. Provision that exact P-384 pin into the coordinator registry before creating a pending session.'
    Write-Host 'Do not record or transmit the private key, JWT or one-use support secret into evidence logs.'
    & $exe '--host-windows-private-lab-authorized' $HostAddress $ControllerIp
  } else {
    Write-Host 'Coordinator must be running in loopback lab mode with a privately protected signing key.'
    Write-Host 'The user-entered JWT must match the coordinator IdP audience, group and technician subject.'
    if($UseViewer) {
      Write-Host 'Enable Require centrally issued signed grant in the viewer and enter host/coordinator session settings.'
      & $viewer
    } else {
      & $exe '--client-private-lab-authorized' $HostAddress $CoordinatorAddress $PendingSessionId
    }
  }
  $report.process_executed=$true
  $report.process_exit_code=$LASTEXITCODE
  if($LASTEXITCODE -ne 0){throw "Interactive lab binary exited with code $LASTEXITCODE"}
  if($Role -eq 'Controller') {
    $report.frame_evidence=Check-Png $EvidencePng
    if($report.frame_evidence -ne $null){
      $comparison=Read-Host 'Type VERIFIED only after visually comparing the evidence PNG against the actual Host display'
      $report.operator_compared_host_screen=($comparison -ceq 'VERIFIED')
    }
  }
} finally {
  $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
  Write-Host "Evidence written: $OutputPath" -ForegroundColor Yellow
  Write-Warning 'G2 remains NOT ACCEPTED: separate cross-machine control, lock, revocation, operator identity and installer tests are required.'
}
