"""M21 HF2 regression: clean source must be usable for ENGINEERING `--locked` checks.

These tests validate build control flow and fail-closed provenance. They do not
substitute for executing PowerShell/Cargo on Windows or reviewing dependencies.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
INIT = (ROOT/'installer/Initialize-CargoLock.ps1').read_text()
UI = (ROOT/'installer/Invoke-UI-Quality.ps1').read_text()
CMD = (ROOT/'Run-UI-Quality.cmd').read_text()
FULL = (ROOT/'Run-Full-Sanity.cmd').read_text()
BUILDER = (ROOT/'installer/Build-Editions.ps1').read_text()
CI = (ROOT/'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text()


def test_bootstrap_has_opt_in_development_generation_and_review_lock_pinning():
    assert '[switch]$GenerateDevelopmentLockfile' in INIT
    assert "'generate-lockfile', '--manifest-path', $manifest" in INIT
    assert "'--offline'" in INIT
    assert "ExpectedSha256 must be a full 64-character" in INIT
    assert "Cargo.lock SHA-256 mismatch." in INIT
    assert 'Get-FileHash -LiteralPath $lock -Algorithm SHA256' in INIT


def test_bootstrap_never_overwrites_conflicting_reviewed_file():
    assert 'Cargo.lock already exists with different contents. Refusing to overwrite it.' in INIT
    assert 'Choose an existing lockfile OR generate a development lockfile' in INIT
    assert 'Copy-Item -LiteralPath $source -Destination $lock' in INIT
    assert 'if (-not (Test-Path -LiteralPath $lock -PathType Leaf))' in INIT


def test_bootstrap_never_claims_auto_generated_lock_is_reviewed():
    assert 'reviewed = $false' in INIT
    assert 'production_approved = $false' in INIT
    assert 'Dependency selection and security review are required before release.' in INIT
    assert 'cargo-lock-provenance.json' in INIT
    assert 'schema = ' in INIT
    assert '/quality/lock-bootstrap/' in (ROOT/'.gitignore').read_text()


def test_invalid_or_empty_lockfile_fails_before_locked_cargo_commands():
    assert 'Cargo.lock is unexpectedly small or empty.' in INIT
    assert 'missing version header' in INIT
    assert 'Cargo.lock is still absent after initialization.' in INIT
    assert UI.index("Initialize-CargoLock.ps1") < UI.index('& cargo.exe check --locked')


def test_quality_pipeline_checks_format_ui_compilation_ui_clippy_and_workspace():
    assert '& cargo.exe fmt --all -- --check' in UI
    assert '& cargo.exe check --locked -p aegis-ui --all-targets' in UI
    assert '& cargo.exe clippy --locked -p aegis-ui --all-targets -- -D warnings' in UI
    assert '& cargo.exe clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings' in UI
    assert UI.index('fmt --all -- --check') < UI.index('check --locked -p aegis-ui')
    assert UI.index('check --locked -p aegis-ui') < UI.index('clippy --locked -p aegis-ui')
    assert UI.index('clippy --locked -p aegis-ui') < UI.index('clippy --locked --workspace')
    assert 'if ($LASTEXITCODE -ne 0)' in UI


def test_one_click_ui_quality_initializes_lock_for_clean_extraction():
    invoke = next(line for line in CMD.splitlines() if line.lower().startswith('powershell.exe '))
    assert 'Invoke-UI-Quality.ps1' in invoke
    assert '-GenerateDevelopmentLockfile' in invoke
    assert 'exit /b %CHECK_EXIT%' in CMD
    assert 'NO-GO' not in CMD or 'release' in CMD.lower()


def test_full_release_sanity_does_not_silently_mark_dev_lock_reviewed():
    assert 'Run-UI-Quality.cmd' in FULL
    assert 'UNREVIEWED' in FULL
    assert "record('Reviewed Cargo.lock','NOT_VERIFIED'" in (ROOT/'tools/release_sanity.py').read_text()
    assert 'g0=\'NOT_PASSED\'' in (ROOT/'tools/release_sanity.py').read_text()


def test_installer_builder_retains_no_lock_generation_in_packageonly_mode():
    assert 'if ($PackageOnly) {' in BUILDER
    assert 'GenerateDevelopmentLockfile' in BUILDER
    assert 'if (-not $GenerateDevelopmentLockfile)' in BUILDER
    assert 'if ($Production) { throw' in BUILDER
    assert BUILDER.index('if ($PackageOnly) {') < BUILDER.index('cargo.exe generate-lockfile')


def test_ci_remains_fail_closed_until_reviewed_lockfile_committed():
    assert 'Require reviewed Cargo.lock' in CI
    assert 'Cargo.lock missing. Generate, review and commit' in CI
    assert 'cargo check --locked -p aegis-ui --all-targets' in CI
    assert 'cargo clippy --locked -p aegis-ui --all-targets -- -D warnings' in CI
    assert 'generate-lockfile' not in CI


def test_negative_regression_missing_bootstrap_is_detectable():
    mutated = UI.replace("& (Join-Path $PSScriptRoot 'Initialize-CargoLock.ps1')", "# removed bootstrapping", 1)
    assert mutated != UI
    assert "& (Join-Path $PSScriptRoot 'Initialize-CargoLock.ps1')" not in mutated
    assert 'Initialize-CargoLock.ps1' in UI


def test_no_review_status_is_invented_by_associated_docs():
    doc = (ROOT/'M21_HF2_LOCKFILE_AND_G0_BOOTSTRAP.md').read_text()
    for token in ('Cargo.lock', 'UNREVIEWED', 'Run-UI-Quality.cmd', 'Run-Full-Sanity.cmd', 'G0'):
        assert token in doc
    assert 'production ready' not in doc.lower()
