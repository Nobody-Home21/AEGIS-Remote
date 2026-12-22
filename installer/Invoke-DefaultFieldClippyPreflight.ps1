# Advisory fast source guard for the M24 HostProfile test regression.
# Python is optional on developer systems; actual cargo clippy is mandatory.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$script = Join-Path $root 'quality\default_field_init_sanity.py'
if (-not (Test-Path -LiteralPath $script -PathType Leaf)) { throw "Missing default-field sanity check: $script" }
$launcher = Get-Command py.exe -ErrorAction SilentlyContinue
$python = Get-Command python.exe -ErrorAction SilentlyContinue
Push-Location $root
try {
    if ($null -ne $launcher) {
        & $launcher.Source -3 -B $script --root $root
        if ($LASTEXITCODE -ne 0) { throw 'Default-field preflight failed; fix source before Clippy.' }
    } elseif ($null -ne $python -and $python.Source -notlike '*\WindowsApps\python.exe') {
        & $python.Source -B $script --root $root
        if ($LASTEXITCODE -ne 0) { throw 'Default-field preflight failed; fix source before Clippy.' }
    } else {
        Write-Host '[preflight] Python unavailable; cargo clippy checks all targets and is authoritative.'
    }
} finally { Pop-Location }
