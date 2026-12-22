# Windows developer preflight; deliberately does not issue production approval.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
try {
    foreach ($command in @('cargo', 'rustc', 'rustfmt', 'clippy-driver', 'python')) {
        if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
            throw "Native verification BLOCKED: $command is missing."
        }
    }
    if (-not (Test-Path -LiteralPath '.\Cargo.lock')) {
        throw 'Native verification BLOCKED: Cargo.lock is missing.'
    }
    $steps = @(
        @('python', '-B', 'tools/m54_release_gate.py', '--root', '.'),
        @('python', '-B', '-m', 'pytest', '-q', '-p', 'no:cacheprovider', 'quality/tests/test_m54_attended_workflows.py'),
        @('cargo', 'fmt', '--all', '--', '--check'),
        @('cargo', 'test', '--locked', '-p', 'aegis-hub', '--all-targets'),
        @('cargo', 'clippy', '--locked', '-p', 'aegis-hub', '--all-targets', '--', '-D', 'warnings'),
        @('cargo', 'test', '--locked', '-p', 'aegis-hub', '--all-targets', '--features', 'experimental-managed-relay'),
        @('cargo', 'clippy', '--locked', '-p', 'aegis-hub', '--all-targets', '--features', 'experimental-managed-relay', '--', '-D', 'warnings'),
        @('cargo', 'check', '--locked', '-p', 'aegis-ui', '-p', 'aegis-service', '--all-targets')
    )
    foreach ($step in $steps) {
        Write-Host ("RUNNING: " + ($step -join ' '))
        $arguments = @($step | Select-Object -Skip 1)
        & $step[0] @arguments
        if ($LASTEXITCODE -ne 0) {
            throw "Native verification FAILED: exit $LASTEXITCODE in $($step[0])."
        }
    }
    Write-Host 'M54 native Rust gates completed. Commercial deployment remains NO-GO.'
} finally {
    Pop-Location
}
