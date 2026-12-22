# Native Windows CI preflight. No production activation or service installation.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
foreach ($exe in @('cargo','rustc','rustfmt')) {
  if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) {
    Write-Error "M56 NATIVE GATE BLOCKED: $exe is not installed."
    exit 20
  }
}
function Invoke-Gate([string]$program,[string[]]$params) {
  & $program @params
  if ($LASTEXITCODE -ne 0) { throw "M56 native gate failed: $program $($params -join ' '): exit $LASTEXITCODE" }
}
Invoke-Gate python @('-B','tools/m56_release_gate.py','--root','.')
Invoke-Gate cargo @('fmt','--all','--','--check')
Invoke-Gate cargo @('test','--locked','-p','aegis-hub','-p','aegis-attended','-p','aegis-ui','-p','aegis-session','--all-targets')
Invoke-Gate cargo @('clippy','--locked','-p','aegis-hub','-p','aegis-attended','-p','aegis-ui','-p','aegis-session','--all-targets','--','-D','warnings')
Invoke-Gate cargo @('test','--locked','-p','aegis-hub','--all-targets','--features','experimental-managed-relay')
Invoke-Gate cargo @('clippy','--locked','-p','aegis-hub','--all-targets','--features','experimental-managed-relay','--','-D','warnings')
Invoke-Gate cargo @('build','--locked','--release','-p','aegis-hub','--bin','aegis-hub','--bin','aegis-link','--features','experimental-managed-relay')
Invoke-Gate cargo @('build','--locked','--release','-p','aegis-attended','--bin','aegis-attended-lab')
Invoke-Gate cargo @('build','--locked','--release','-p','aegis-ui','--bin','aegis-viewer-lab')
Invoke-Gate python @('-B','tools/m56_release_gate.py','--root','.')
& python -B tools/m56_release_gate.py --root . --require-production
if ($LASTEXITCODE -ne 3) { throw "M56 negative production gate refused incorrectly: $LASTEXITCODE" }
Write-Host 'M56 NATIVE SOURCE AND RUST BUILD GATES PASS; DEPLOYMENT STILL NO-GO'
