#requires -Version 7.0
<#
.MIRROR
  Capture NON-SECRET machine-side evidence for the attended Windows lab.
  Does not attempt to approve or simulate user consent, mouse events, or screen pixels.
#>
[CmdletBinding()]
param(
    [ValidateSet('Host','Full')][Parameter(Mandatory=$true)][string]$Role,
    [string]$LinkExecutable = '',
    [string]$ClientConfig = (Join-Path $env:LOCALAPPDATA 'AEGISRemote\HubIdentity\client.json'),
    [string]$OutputDirectory = (Join-Path $env:LOCALAPPDATA 'AEGISRemote\Acceptance-M28')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'This acceptance harness requires a real interactive Windows machine.' }
$project = Split-Path $PSScriptRoot -Parent
$cfg = (Resolve-Path -LiteralPath $ClientConfig -ErrorAction Stop).ProviderPath
$bin = if ($LinkExecutable) { (Resolve-Path -LiteralPath $LinkExecutable).ProviderPath } else {
    Join-Path $project 'dist\M27-Rust-Hub-Engineering\aegis-link.exe'
}
if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) { throw "Build Rust Hub/connector and verify its test gates first: $bin" }
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$stamp=(Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$report=Join-Path $OutputDirectory "M28-$Role-$stamp.json"
$sha=(Get-FileHash -LiteralPath $bin -Algorithm SHA256).Hash
# Passwords/private keys and full private cert records are NEVER copied to the evidence.
$log = @(& $bin status -config $cfg 2>&1 | ForEach-Object { $_.ToString() })
$exit = $LASTEXITCODE
$expectedRole = if ($Role -eq 'Full') {'technician'} else {'host'}
$matchesRole = $exit -eq 0 -and $log.Count -eq 1 -and $log[0] -cmatch ('^[^/]+/' + $expectedRole + '/[^/]+ \| Support ID ')
$reported = [ordered]@{
    verified_role = $matchesRole
    schema = 'aegis.m28.two-machine-evidence.v1'
    machine = $env:COMPUTERNAME
    role = $Role
    expected_enrolled_identity = $expectedRole
    utc = (Get-Date).ToUniversalTime().ToString('o')
    user_sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    link_sha256 = $sha
    status_exit_code = $exit
    status_output = @($log | ForEach-Object { $_ -replace '([A-Fa-f0-9]{64})','<CERTIFICATE_FINGERPRINT_REDACTED>' })
    manual_real_desktop_frames = 'NOT_VERIFIED'
    manual_input_scope_enforcement = 'NOT_VERIFIED'
    manual_host_stop_revocation = 'NOT_VERIFIED'
    manual_cross_network_session = 'NOT_VERIFIED'
    production_release = 'NO-GO'
}
$reported | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $report -Encoding utf8
Write-Host "Wrote unattended-safe machine-side evidence: $report"
if ($exit -ne 0) { throw "Enrolled Hub status probe failed on $Role ($exit)" }
if (-not $matchesRole) { throw "The Hub identity does not match the required $expectedRole role." }
Write-Warning 'This does NOT establish a remote session. Complete the manual two-Windows-machine tests and retain screen/input evidence.'
