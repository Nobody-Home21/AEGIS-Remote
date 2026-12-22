#requires -Version 7.0
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    $pyLauncher = Get-Command 'py.exe' -ErrorAction SilentlyContinue
    $python = Get-Command 'python.exe' -ErrorAction SilentlyContinue
    if ($null -ne $pyLauncher) {
        & $pyLauncher.Source -3 -B -m quality.rust_m28_integration_preflight --root .
        if ($LASTEXITCODE -ne 0) { throw 'M28 in-app Hub and egui 0.37 preflight failed.' }
    } elseif ($null -ne $python -and $python.Source -notlike '*\WindowsApps\python.exe') {
        & $python.Source -B -m quality.rust_m28_integration_preflight --root .
        if ($LASTEXITCODE -ne 0) { throw 'M28 in-app Hub and egui 0.37 preflight failed.' }
    } else {
        Write-Host '[M28] Python unavailable; mandatory native Cargo and Clippy gates remain active.'
    }
} finally { Pop-Location }
