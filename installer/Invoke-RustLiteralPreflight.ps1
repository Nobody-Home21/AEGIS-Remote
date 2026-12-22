# Optional Python source preflight for invalid Rust string escapes.
# No new Windows install requirement: cargo fmt/check remains the authority
# if Python 3 is unavailable on a developer workstation.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$runner = Join-Path $root 'quality\rust_literal_sanity.py'
if (-not (Test-Path -LiteralPath $runner -PathType Leaf)) {
    throw "Rust literal sanity source is missing: $runner"
}
$pyLauncher = Get-Command py.exe -ErrorAction SilentlyContinue
$python = Get-Command python.exe -ErrorAction SilentlyContinue
Push-Location $root
try {
    if ($null -ne $pyLauncher) {
        & $pyLauncher.Source -3 -B $runner --root $root
        if ($LASTEXITCODE -ne 0) { throw 'Rust source string escape preflight failed before formatting. Correct the reported literal.' }
    } elseif ($null -ne $python -and $python.Source -notlike '*\WindowsApps\python.exe') {
        & $python.Source -B $runner --root $root
        if ($LASTEXITCODE -ne 0) { throw 'Rust source string escape preflight failed before formatting. Correct the reported literal.' }
    } else {
        Write-Host '[preflight] Python unavailable: cargo fmt/check will perform native Rust syntax validation.'
    }
} finally { Pop-Location }
