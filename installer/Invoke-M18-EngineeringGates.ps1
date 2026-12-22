# Fail-closed, Windows-native M18 Cargo engineering gates (NSIS-only packaging elsewhere). No production
# authorization is implied by green unit tests or a successful MSI build.
[CmdletBinding()]
param(
  [switch]$GenerateDevelopmentLockfile,
  [switch]$BuildInstallers,
  [switch]$RequireWasm,
  [switch]$RunInstallerAcceptance,
  [switch]$ApplyFormatting
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
# Legacy installer gate retired: M19 uses NSIS only.
if ($BuildInstallers) { throw 'Legacy MSI installer gate retired. Use installer/Build-Windows.ps1 (NSIS only).' }
if ($RunInstallerAcceptance) { throw 'Legacy MSI acceptance retired. Use installer/Test-NSIS-OnWindows.ps1 on a disposable VM.' }

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root
$evidence = Join-Path $root 'quality/windows-execution-m18.json'
$result = [ordered]@{
  milestone='M18'; version='3.6.0'; created_utc=[DateTime]::UtcNow.ToString('o')
  cargo_lock_present=$false; rust_check_passed=$false; rustfmt_passed=$false; formatting_applied=$false
  clippy_passed=$false; unit_tests_passed=$false; smoke_passed=$false
  wasm_checked=$false; m18_authorized_lab_tests_passed=$false; msi_built=$false; setup_exe_built=$false; installer_acceptance_passed=$false
  windows_two_machine_lab_accepted=$false; browser_parity_accepted=$false
  unattended_remote_control_accepted=$false; production_hosting_modes_accepted=$false
  production_ready=$false; status='BLOCKED'; failed_step=$null; failure=$null
  gate_states=@{ G0='NOT_PASSED';G1='NOT_PASSED';G2='NOT_PASSED';G3='NOT_PASSED';
    G4='NOT_PASSED';G5='NOT_PASSED';G6='NOT_PASSED';G7='NOT_PASSED' }
  commands=@(); toolchain=$null
}
function Invoke-Gate {
  param([Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)][string]$Binary,
        [Parameter(Mandatory)][string[]]$Arguments)
  Write-Host "[M18] $Label" -ForegroundColor Cyan
  $script:result.commands += "$Binary $($Arguments -join ' ')"
  & $Binary @Arguments
  if ($LASTEXITCODE -ne 0) {
    $script:result.failed_step=$Label
    throw "$Label failed (exit code $LASTEXITCODE)"
  }
}
try {
  foreach($exe in @('cargo.exe','rustc.exe')) {
    if(-not (Get-Command $exe -ErrorAction SilentlyContinue)) {
      $result.failed_step='prerequisites'
      throw "Missing $exe; install the Windows MSVC Rust toolchain"
    }
  }
  $result.toolchain=(& rustc.exe --version)
  if (-not (Test-Path -LiteralPath (Join-Path $root 'Cargo.lock'))) {
    if (-not $GenerateDevelopmentLockfile) {
      $result.failed_step='Cargo.lock'
      throw 'Cargo.lock absent. Run with -GenerateDevelopmentLockfile, then review and commit it before CI/release.'
    }
    Invoke-Gate 'Generate UNREVIEWED development lockfile' 'cargo.exe' @('generate-lockfile')
    if ($BuildInstallers -or $RunInstallerAcceptance) {
      $result.failed_step='Unreviewed Cargo.lock'
      throw 'A freshly generated lockfile is unreviewed. Review and commit before installer builds.'
    }
  }
  $result.cargo_lock_present=$true
  # Formatting is opt-in because release/CI gates must never silently rewrite source.
  # This exists specifically to fix rustfmt verification exit code 1 from M18 HF3.
  if ($ApplyFormatting) {
    Invoke-Gate 'Explicit rustfmt source normalization' 'cargo.exe' @('fmt','--all')
    $result.formatting_applied=$true
  }
  Invoke-Gate 'Native Rust check (all targets)' 'cargo.exe' @('check','--locked','--workspace','--exclude','aegis-web','--all-targets')
  $result.rust_check_passed=$true
  Invoke-Gate 'rustfmt verification' 'cargo.exe' @('fmt','--all','--','--check')
  $result.rustfmt_passed=$true
  Invoke-Gate 'Clippy strict' 'cargo.exe' @('clippy','--locked','--workspace','--exclude','aegis-web','--all-targets','--','-D','warnings')
  $result.clippy_passed=$true
  Invoke-Gate 'Native tests' 'cargo.exe' @('test','--locked','--workspace','--exclude','aegis-web')
  $result.unit_tests_passed=$true
  Invoke-Gate 'M18 P-384 grant binding and negative tests' 'cargo.exe' @('test','--locked','-p','aegis-authorization')
  Invoke-Gate 'M18 coordinator pinned enrollment and snapshot tests' 'cargo.exe' @('test','--locked','-p','aegis-coordinator')
  Invoke-Gate 'M18 coordinator-to-host signed encrypted integration' 'cargo.exe' @('test','--locked','-p','aegis-coordinator','--test','m17_authorized_attended')
  $result.m18_authorized_lab_tests_passed=$true
  Invoke-Gate 'Hybrid ciphertext loopback smoke' 'cargo.exe' @('run','--locked','--release','-p','aegis-session-client','--','--self-test')
  $result.smoke_passed=$true
  if ($result.rust_check_passed -and $result.rustfmt_passed -and $result.clippy_passed -and
      $result.unit_tests_passed -and $result.m18_authorized_lab_tests_passed) {
    $result.gate_states.G0='LOCAL_NATIVE_PASS_WINDOWS_WASM_REMAIN_REQUIRED'
  }
  if (Get-Command rustup.exe -ErrorAction SilentlyContinue) {
    $installed=@(& rustup.exe target list --installed)
    if ($installed -contains 'wasm32-unknown-unknown') {
      Invoke-Gate 'WASM record and crypto adapter check' 'cargo.exe' @('check','--locked','-p','aegis-browser-session','--target','wasm32-unknown-unknown')
      Invoke-Gate 'WASM management shell check' 'cargo.exe' @('check','--locked','-p','aegis-web','--target','wasm32-unknown-unknown')
      $result.wasm_checked=$true
      if ($result.rust_check_passed -and $result.unit_tests_passed) {
        $result.gate_states.G0='LOCAL_NATIVE_AND_WASM_PASS_RELEASE_REVIEW_PENDING'
      }
    }
  }
  if ($RequireWasm -and -not $result.wasm_checked) {
    $result.failed_step='WASM target'; throw 'WASM target not installed or checked.'
  }
  # Passing local executable tests is not acceptance of G1-G7. A release
  # reviewer must separately verify signed MSI, Windows hosts, WASM, broker,
  # enrollment/HA/relays and all hosting modes with independent evidence.
  $result.status='LOCAL_EXECUTABLE_GATES_PASS_PRODUCTION_BLOCKED'
  $result.production_ready=$false
} catch {
  $result.status='FAILED'
  $result.failure=$_.Exception.Message
  throw
} finally {
  New-Item -ItemType Directory -Path (Split-Path -Parent $evidence) -Force | Out-Null
  $result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $evidence -Encoding UTF8
  Write-Host "[M18] Gate evidence: $evidence"
  Write-Warning 'Windows two-PC attended, browser, broker, SaaS, HA and unattended gates are NOT inferred from unit tests.'
}
