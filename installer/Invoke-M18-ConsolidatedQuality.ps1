# AEGIS M18 full-workspace Rust stabilization and fail-closed local G0 gate.
# Executes on a Windows MSVC Rust workstation. Does not assert any G1-G7 acceptance.
# Normal invocation is READ-ONLY: strict compiler, format, test and lint checks.
# --keep-going collects independent crate errors in the same run, without weakening gates.
# -ApplyFormatting normalizes Rust code before validation (with a backup).
# Only -ApplyAutoFixes explicitly opts into Clippy source mutation (with a backup).
# -CheckOnly also prohibits generating a development Cargo.lock.
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$ApplyAutoFixes,
    [switch]$ApplyFormatting,
    [switch]$RequireWasm,
    [switch]$GenerateDevelopmentLockfile,
    [ValidateRange(1, 6)][int]$MaxAutoFixPasses = 4,
    [switch]$RunExistingEngineeringGate
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $root
$stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')
$runDirectory = Join-Path $root ("quality/consolidated-runs/$stamp-$PID")
$logDirectory = Join-Path $runDirectory 'logs'
New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
$reportPath = Join-Path $runDirectory 'verification.json'
$script:stepIndex = 0
$script:report = [ordered]@{
    milestone = 'M18'
    source_version = '3.6.0'
    classification = 'LOCAL_BUILD_VALIDATION_NOT_PRODUCTION'
    started_utc = [DateTime]::UtcNow.ToString('o')
    toolchain = $null
    source_backup = $null
    check_only = [bool]$CheckOnly
    automatic_source_changes_requested = [bool]$ApplyAutoFixes
    format_source_requested = [bool]$ApplyFormatting
    lockfile_reviewed = $false
    native_check_passed = $false
    rustfmt_passed = $false
    native_clippy_strict_passed = $false
    native_tests_passed = $false
    grant_integration_passed = $false
    smoke_passed = $false
    wasm_check_passed = $false
    wasm_clippy_passed = $false
    auto_fix_passes = 0
    steps = @()
    remaining_clippy_diagnostics = @()
    status = 'RUNNING'
    failed_step = $null
    failure = $null
    production_ready = $false
    release_gates = @{G0='NOT_PASSED';G1='NOT_PASSED';G2='NOT_PASSED';G3='NOT_PASSED';G4='NOT_PASSED';G5='NOT_PASSED';G6='NOT_PASSED';G7='NOT_PASSED'}
}

function Invoke-LoggedCommand {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Binary,
        [Parameter(Mandatory)][string[]]$Arguments,
        [switch]$AllowNonzero
    )
    $script:stepIndex++
    $safeName = $Name -replace '[^A-Za-z0-9_-]', '_'
    $log = Join-Path $logDirectory ('{0:D2}-{1}.log' -f $script:stepIndex, $safeName)
    Write-Host "[AEGIS M18 QA] $Name" -ForegroundColor Cyan
    $oldPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        # Windows PowerShell 5.1 treats ordinary native stderr progress as
        # error records. Convert to strings; command success is ONLY exit code.
        & $Binary @Arguments 2>&1 | ForEach-Object { $_.ToString() } | Tee-Object -FilePath $log | Out-Host
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $oldPreference
    }
    if ($null -eq $exitCode) { $exitCode = 1 }
    $script:report.steps += [ordered]@{
        name=$Name; command="$Binary $($Arguments -join ' ')";
        exit_code=[int]$exitCode; passed=([int]$exitCode -eq 0); log=$log
    }
    if ($exitCode -ne 0 -and -not $AllowNonzero) {
        $script:report.failed_step = $Name
        throw "$Name failed ($exitCode). See $log"
    }
    return [int]$exitCode
}

function Get-RustFingerprint {
    # Hash content, not timestamp, so auto-fix looping stops when no source changed.
    $files = @(Get-ChildItem -LiteralPath (Join-Path $root 'crates') -Recurse -File -Filter '*.rs' |
        Sort-Object -Property FullName)
    $rows = foreach ($file in $files) {
        "$($file.FullName.Substring($root.Length))`t$((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash)"
    }
    $joined = [string]::Join("`n", [string[]]@($rows))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($joined))).Replace('-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }
}

function Save-RustSourceBackup {
    $backup = Join-Path $runDirectory 'source-before-automatic-repair'
    $files = @(Get-ChildItem -LiteralPath (Join-Path $root 'crates') -Recurse -File -Filter '*.rs')
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($root.Length).TrimStart('\','/')
        $target = Join-Path $backup $relative
        New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
        Copy-Item -LiteralPath $file.FullName -Destination $target
    }
    $script:report.source_backup = $backup
}

try {
    if ($CheckOnly -and ($ApplyAutoFixes -or $ApplyFormatting)) {
        throw '-CheckOnly cannot be combined with source-changing options'
    }
    foreach ($command in @('cargo.exe','rustc.exe')) {
        if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
            throw "Missing $command. This script must run on the Windows Rust/MSVC workstation."
        }
    }
    $script:report.toolchain = (& rustc.exe --version)
    if ($LASTEXITCODE -ne 0) { throw 'Rust compiler version inspection failed' }
    $lock = Join-Path $root 'Cargo.lock'
    if (-not (Test-Path -LiteralPath $lock)) {
        if (-not $GenerateDevelopmentLockfile) {
            throw 'Missing Cargo.lock: use -GenerateDevelopmentLockfile for a disposable development build, then review it.'
        }
        if ($CheckOnly) { throw '-CheckOnly cannot generate Cargo.lock' }
        [void](Invoke-LoggedCommand -Name 'Generate-development-lockfile' -Binary 'cargo.exe' -Arguments @('generate-lockfile'))
        Write-Warning 'A newly generated Cargo.lock is UNREVIEWED. Do not treat it as release-approved.'
    }
    $script:report.source_sha256_before = Get-RustFingerprint
    if ($ApplyAutoFixes -or $ApplyFormatting) { Save-RustSourceBackup }
    if ($ApplyFormatting) {
        [void](Invoke-LoggedCommand -Name 'Explicit-Rustfmt-source-normalization' -Binary 'cargo.exe' -Arguments @('fmt','--all'))
    }

    # Compile first: auto-fix cannot safely resolve genuine compiler failures.
    [void](Invoke-LoggedCommand -Name 'Native-workspace-all-targets-check' -Binary 'cargo.exe' -Arguments @(
        'check','--keep-going','--locked','--workspace','--exclude','aegis-web','--all-targets'))
    $script:report.native_check_passed = $true

    if ($ApplyAutoFixes) {
        # An explicit development-only opt-in; never mutate source in normal QA.
        # Clippy itself applies only compiler-provided machine-fixable suggestions.
        # No lint is suppressed, and strict compilation/tests must still pass.
        for ($pass = 1; $pass -le $MaxAutoFixPasses; $pass++) {
            $before = Get-RustFingerprint
            [void](Invoke-LoggedCommand -Name "Machine-fixable-Clippy-pass-$pass" -Binary 'cargo.exe' -Arguments @(
                'clippy','--fix','--locked','--allow-no-vcs','--allow-dirty',
                '--allow-staged','--workspace','--exclude','aegis-web','--all-targets') -AllowNonzero)
            [void](Invoke-LoggedCommand -Name "Rustfmt-after-Clippy-pass-$pass" -Binary 'cargo.exe' -Arguments @('fmt','--all'))
            # Fixing a library import may break test-only trait resolution.
            # Require all targets to compile AFTER mutations, not only before.
            [void](Invoke-LoggedCommand -Name "Native-check-after-autofix-$pass" -Binary 'cargo.exe' -Arguments @(
                'check','--keep-going','--locked','--workspace','--exclude','aegis-web','--all-targets'))
            $script:report.auto_fix_passes = $pass
            $lastExit = Invoke-LoggedCommand -Name "Strict-Clippy-pass-$pass" -Binary 'cargo.exe' -Arguments @(
                'clippy','--keep-going','--locked','--workspace','--exclude','aegis-web','--all-targets',
                '--','-D','warnings') -AllowNonzero
            if ($lastExit -eq 0) { $script:report.native_clippy_strict_passed = $true; break }
            if ((Get-RustFingerprint) -eq $before) {
                Write-Warning 'Clippy has remaining diagnostics that its automatic fixer cannot resolve.'
                break
            }
        }
    }
    else {
        $lastExit = Invoke-LoggedCommand -Name 'Strict-Clippy-readonly' -Binary 'cargo.exe' -Arguments @(
            'clippy','--keep-going','--locked','--workspace','--exclude','aegis-web','--all-targets',
            '--','-D','warnings') -AllowNonzero
        $script:report.native_clippy_strict_passed = ($lastExit -eq 0)
    }
    if (-not $script:report.native_clippy_strict_passed) {
        $lastLog = $script:report.steps[-1].log
        if (Test-Path -LiteralPath $lastLog) {
            $script:report.remaining_clippy_diagnostics = @(
                Select-String -LiteralPath $lastLog -Pattern '^error:','^warning:' |
                Select-Object -First 100 | ForEach-Object { $_.Line })
        }
        $script:report.failed_step='Strict Clippy'
        throw "Remaining non-automatic strict Clippy errors. Full diagnostics: $lastLog"
    }
    [void](Invoke-LoggedCommand -Name 'Rustfmt-strict-readonly' -Binary 'cargo.exe' -Arguments @('fmt','--all','--','--check'))
    $script:report.rustfmt_passed=$true
    [void](Invoke-LoggedCommand -Name 'Native-workspace-tests' -Binary 'cargo.exe' -Arguments @(
        'test','--locked','--workspace','--exclude','aegis-web'))
    $script:report.native_tests_passed=$true
    [void](Invoke-LoggedCommand -Name 'Signed-grant-coordinator-host-integration' -Binary 'cargo.exe' -Arguments @(
        'test','--locked','-p','aegis-coordinator','--test','m17_authorized_attended'))
    $script:report.grant_integration_passed=$true
    [void](Invoke-LoggedCommand -Name 'Hybrid-encrypted-loopback-smoke' -Binary 'cargo.exe' -Arguments @(
        'run','--locked','--release','-p','aegis-session-client','--','--self-test'))
    $script:report.smoke_passed=$true

    if ($RequireWasm) {
        if (-not (Get-Command 'rustup.exe' -ErrorAction SilentlyContinue)) {
            throw 'WASM validation requires rustup.exe and the wasm32-unknown-unknown target'
        }
        $targets = @(& rustup.exe target list --installed)
        if ($targets -notcontains 'wasm32-unknown-unknown') {
            throw 'Missing WASM target. Run: rustup target add wasm32-unknown-unknown'
        }
        [void](Invoke-LoggedCommand -Name 'WASM-cryptography-and-browser-check' -Binary 'cargo.exe' -Arguments @(
            'check','--keep-going','--locked','--target','wasm32-unknown-unknown',
            '-p','aegis-browser-session','-p','aegis-web','--all-targets'))
        $script:report.wasm_check_passed = $true
        [void](Invoke-LoggedCommand -Name 'WASM-strict-Clippy' -Binary 'cargo.exe' -Arguments @(
            'clippy','--keep-going','--locked','--target','wasm32-unknown-unknown',
            '-p','aegis-browser-session','-p','aegis-web','--all-targets',
            '--','-D','warnings'))
        $script:report.wasm_clippy_passed = $true
    }
    $script:report.source_sha256_after = Get-RustFingerprint
    $script:report.status='LOCAL_NATIVE_G0_PASS_NOT_PRODUCTION'
    if ($RequireWasm) { $script:report.status='LOCAL_NATIVE_AND_WASM_PASS_NOT_PRODUCTION' }
    $script:report.release_gates.G0='LOCAL_TESTS_PASSED_INDEPENDENT_ACCEPTANCE_REQUIRED'
    if ($RunExistingEngineeringGate) {
        $argsGate = @()
        if ($RequireWasm) { $argsGate += '-RequireWasm' }
        Write-Host '[AEGIS M18 QA] Running original engineering gate; it may also run installer checks.' -ForegroundColor Cyan
        & (Join-Path $PSScriptRoot 'Invoke-M18-EngineeringGates.ps1') @argsGate
        if (-not $?) { throw 'Original M18 engineering gate failed' }
    }
}
catch {
    $script:report.status='FAILED'
    $script:report.failure=$_.Exception.Message
    throw
}
finally {
    $script:report.completed_utc=[DateTime]::UtcNow.ToString('o')
    if (-not $script:report.Contains('source_sha256_after')) {
        $script:report.source_sha256_after = Get-RustFingerprint
    }
    $script:report | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $reportPath -Encoding UTF8
    Write-Host "[AEGIS M18 QA] Evidence: $reportPath"
    Write-Warning 'A local build pass is not Windows two-machine remote-control, broker, browser, HA, signed-installer or production-hosting acceptance.'
}
