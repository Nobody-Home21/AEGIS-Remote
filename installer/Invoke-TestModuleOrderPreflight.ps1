# Advisory early check for Rust Clippy `items_after_test_module`.
# Python 3 is optional for developer machines; native Cargo Clippy is mandatory.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$scanner = Join-Path $root 'quality\rust_test_module_order.py'
if (-not (Test-Path -LiteralPath $scanner -PathType Leaf)) {
    throw "Rust test-module order preflight is missing: $scanner"
}
$pyLauncher = Get-Command 'py.exe' -ErrorAction SilentlyContinue
$python = Get-Command 'python.exe' -ErrorAction SilentlyContinue
Push-Location $root
try {
    if ($null -ne $pyLauncher) {
        & $pyLauncher.Source -3 -B $scanner --root $root
        if ($LASTEXITCODE -ne 0) { throw 'Rust test-module ordering preflight failed; move #[cfg(test)] modules after ordinary items.' }
    } elseif ($null -ne $python -and $python.Source -notlike '*\WindowsApps\python.exe') {
        & $python.Source -B $scanner --root $root
        if ($LASTEXITCODE -ne 0) { throw 'Rust test-module ordering preflight failed; move #[cfg(test)] modules after ordinary items.' }
    } else {
        Write-Host '[preflight] Python unavailable; required native Cargo Clippy will check test-module ordering.'
    }
} finally {
    Pop-Location
}
