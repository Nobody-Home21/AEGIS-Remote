# Strict native Rust M55 build/test gate. Failure is never waived.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
try {
    foreach ($name in @('cargo', 'rustc', 'rustfmt', 'clippy-driver', 'python')) {
        if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
            throw "M55 BLOCKED: missing $name. Real Rust compilation is mandatory."
        }
    }
    if (-not (Test-Path -LiteralPath '.\Cargo.lock')) { throw 'M55 BLOCKED: Cargo.lock missing' }
    $steps = @(
        @('python', '-B', 'tools/m55_release_gate.py', '--root', '.'),
        @('python', '-B', '-m', 'pytest', '-q', '-p', 'no:cacheprovider', 'quality/tests/test_m55_native_attended_handoff.py'),
        @('cargo', 'fmt', '--all', '--', '--check'),
        @('cargo', 'test', '--locked', '-p', 'aegis-hub', '--all-targets'),
        @('cargo', 'clippy', '--locked', '-p', 'aegis-hub', '--all-targets', '--', '-D', 'warnings'),
        @('cargo', 'test', '--locked', '-p', 'aegis-hub', '--all-targets', '--features', 'experimental-managed-relay'),
        @('cargo', 'clippy', '--locked', '-p', 'aegis-hub', '--all-targets', '--features', 'experimental-managed-relay', '--', '-D', 'warnings'),
        @('cargo', 'test', '--locked', '-p', 'aegis-attended', '--all-targets'),
        @('cargo', 'clippy', '--locked', '-p', 'aegis-attended', '--all-targets', '--', '-D', 'warnings'),
        @('cargo', 'build', '--locked', '--release', '-p', 'aegis-hub', '--bin', 'aegis-hub', '--bin', 'aegis-link', '--features', 'experimental-managed-relay'),
        @('cargo', 'build', '--locked', '--release', '-p', 'aegis-attended', '--bin', 'aegis-attended-lab'),
        @('cargo', 'check', '--locked', '-p', 'aegis-ui', '-p', 'aegis-service', '--all-targets')
    )
    foreach ($step in $steps) {
        Write-Host ('VERIFY: ' + ($step -join ' '))
        $program = [string]$step[0]
        $argv = @($step | Select-Object -Skip 1)
        & $program @argv
        if ($LASTEXITCODE -ne 0) { throw "M55 FAILED: $program exited $LASTEXITCODE" }
    }
    Write-Host 'M55 native gates PASSED. Windows two-device E2EE remains unverified. PRODUCTION NO-GO.'
} finally { Pop-Location }
