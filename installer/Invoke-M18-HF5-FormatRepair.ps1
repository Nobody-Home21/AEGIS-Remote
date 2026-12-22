# AEGIS M18 HF5 explicit formatting repair.
# Only runs Rustfmt and optional project gates; no authorization or service change.
[CmdletBinding()]
param([switch]$RunEngineeringGates, [switch]$RequireWasm)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $root
$evidence = Join-Path $root 'quality/windows-format-hf5.json'
$result = [ordered]@{
  milestone = 'M18-HF5'
  version = '3.6.0'
  timestamp_utc = [DateTime]::UtcNow.ToString('o')
  toolchain = $null
  formatting_applied = $false
  rustfmt_check_passed = $false
  engineering_gates_passed = $false
  production_ready = $false
  status = 'BLOCKED'
  failure = $null
}
try {
  if (-not (Test-Path -LiteralPath (Join-Path $root 'Cargo.toml'))) {
    throw 'Run from the extracted AEGIS M18 workspace; Cargo.toml missing.'
  }
  $cargo = Get-Command cargo.exe -ErrorAction SilentlyContinue
  if (-not $cargo) { throw 'Rust Cargo is missing. Install stable MSVC Rust and rustfmt.' }
  $result.toolchain = (& cargo.exe --version)
  if ($LASTEXITCODE -ne 0) { throw 'Could not query Cargo version.' }

  Write-Host '[M18-HF5] Apply rustfmt to all workspace Rust files' -ForegroundColor Cyan
  & cargo.exe fmt --all
  if ($LASTEXITCODE -ne 0) { throw "cargo fmt --all failed (exit code $LASTEXITCODE)" }
  $result.formatting_applied = $true

  Write-Host '[M18-HF5] Independently verify rustfmt produces no diff' -ForegroundColor Cyan
  & cargo.exe fmt --all -- --check
  if ($LASTEXITCODE -ne 0) { throw "rustfmt verification failed (exit code $LASTEXITCODE)" }
  $result.rustfmt_check_passed = $true

  if ($RunEngineeringGates) {
    $gateArgs = @()
    if ($RequireWasm) { $gateArgs += '-RequireWasm' }
    & (Join-Path $PSScriptRoot 'Invoke-M18-EngineeringGates.ps1') @gateArgs
    if (-not $?) { throw 'M18 engineering gates did not complete.' }
    $result.engineering_gates_passed = $true
  }
  $result.status = 'LOCAL_FORMAT_VERIFIED_PRODUCTION_BLOCKED'
} catch {
  $result.status = 'FAILED'
  $result.failure = $_.Exception.Message
  throw
} finally {
  $result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $evidence -Encoding UTF8
  Write-Host "[M18-HF5] Evidence: $evidence"
  Write-Warning 'Source formatting is not evidence of Windows two-PC, unattended, browser, HA or installer acceptance.'
}
