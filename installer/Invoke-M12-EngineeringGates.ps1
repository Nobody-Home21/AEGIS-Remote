# Runs compile/runtime checks against actual Rust code on a Windows build machine.
# Produces truthful validation evidence; does not enable unattended or WAN access.
[CmdletBinding()]
param([switch]$BuildInstallers)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# Legacy installer gate retired: M19 uses NSIS only.
if ($BuildInstallers) { throw 'Legacy MSI installer gate retired. Use installer/Build-Windows.ps1 (NSIS only).' }

$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root
$results=[ordered]@{milestone='M12';version='3.0.0';when_utc=[DateTime]::UtcNow.ToString('o');
  cargo_compiled=$false; rust_tests_passed=$false; loopback_smoke_passed=$false;
  format_checked=$false; clippy_checked=$false;
  wasm_checked=$false; windows_installer_built=$false;
  real_windows_desktop_accepted=$false; browser_to_windows_accepted=$false;
  unattended_host_accepted=$false; production_ready=$false}
$path=Join-Path $root 'm12/quality/windows-execution.json'
function Run([string]$Label,[string]$Binary,[string[]]$Arguments) {
    Write-Host "[M12] $Label"
    & $Binary @Arguments
    if ($LASTEXITCODE -ne 0) {throw "$Label failed (exit $LASTEXITCODE)"}
}
try {
    foreach($required in @('cargo.exe','rustc.exe')){
      if(-not (Get-Command $required -ErrorAction SilentlyContinue)){
        throw "Missing $required. Install Rust MSVC toolchain before execution."
      }
    }
    $toolchain=(& rustc.exe --version)
    Write-Host "[M12] $toolchain"
    if (-not (Test-Path Cargo.lock)) {
      Write-Warning 'Cargo.lock not present. Generating an UNPINNED DEVELOPMENT lockfile; review/commit for release.'
      Run 'Generate development Cargo.lock' 'cargo.exe' @('generate-lockfile')
    }
    Run 'Compile native Rust workspace' 'cargo.exe' @('check','--locked','--workspace','--exclude','aegis-web')
    $results.cargo_compiled=$true
    Run 'Rust formatter check' 'cargo.exe' @('fmt','--all','--','--check')
    $results.format_checked=$true
    Run 'Rust Clippy warnings-as-errors' 'cargo.exe' @('clippy','--locked','--workspace',
      '--exclude','aegis-web','--all-targets','--','-D','warnings')
    $results.clippy_checked=$true
    Run 'Execute native Rust tests' 'cargo.exe' @('test','--locked','--workspace','--exclude','aegis-web')
    $results.rust_tests_passed=$true
    Run 'M10 hybrid encrypted TCP executable smoke' 'cargo.exe' @('run','--locked','--release','-p','aegis-session-client','--','--self-test')
    Run 'M12 loopback protocol tests' 'cargo.exe' @('test','--locked','-p','aegis-attended')
    Run 'M12 opaque relay tests' 'cargo.exe' @('test','--locked','-p','aegis-relay')
    $results.loopback_smoke_passed=$true
    $targets=@()
    if(Get-Command rustup.exe -ErrorAction SilentlyContinue) {
      $targets=(& rustup.exe target list --installed)
    }
    if ($targets -contains 'wasm32-unknown-unknown') {
      Run 'WASM crypto and framing compile' 'cargo.exe' @('check','--locked','-p','aegis-browser-session','--target','wasm32-unknown-unknown')
      Run 'WASM UI compile' 'cargo.exe' @('check','--locked','-p','aegis-web','--target','wasm32-unknown-unknown')
      $results.wasm_checked=$true
    } else {Write-Warning 'WASM target unavailable; browser compile NOT EXECUTED.'}
} finally {
    New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force | Out-Null
    $results | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path -Encoding UTF8
    Write-Host "[M12] Evidence written to $path"
}
Write-Warning 'Windows capture, browser network, unattended and cloud-mode acceptance require separate tests; never infer PASS from compilation.'
