"""Regression checks for the clean-checkout, source-to-NSIS entrypoint.

These are source-contract checks, not substitutes for PowerShell, Rust, NSIS,
or installer lifecycle tests on a real Windows host.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
CMD = (ROOT / 'Build-Installer.cmd').read_text()
WIN = (ROOT / 'installer/Build-Windows.ps1').read_text()
BUILD = (ROOT / 'installer/Build-NSIS.ps1').read_text()
DOC = (ROOT / 'M19_NSIS_SOURCE_FIRST_BUILD.md').read_text()


def test_one_click_compiles_source_instead_of_reusing_missing_binaries():
    call = next(line for line in CMD.splitlines() if 'Build-Windows.ps1' in line and 'powershell.exe' in line)
    assert '-Strict' in call
    assert '-GenerateDevelopmentLockfile' in call
    assert '-ApplyFormatting' in call
    assert '-PackageOnly' not in call
    assert 'powershell.exe -NoProfile' in call
    assert 'if not "%AEGIS_BUILD_EXIT%"=="0"' in CMD
    assert 'exit /b %AEGIS_BUILD_EXIT%' in CMD


def test_powershell_entrypoint_forwards_explicit_source_build_flags():
    assert '[switch]$ApplyFormatting' in WIN
    assert '-ApplyFormatting:$ApplyFormatting' in WIN
    assert '-GenerateDevelopmentLockfile:$GenerateDevelopmentLockfile' in WIN
    assert '-PackageOnly:$PackageOnly' in WIN
    assert 'Build-NSIS.ps1' in WIN
    assert 'wix.exe' not in WIN.lower()


def test_missing_lockfile_is_created_only_for_explicit_development_builds():
    source_branch = BUILD.split("} else {\n    if ($BinaryDirectory -or $ExistingBuildRoot)", 1)[1]
    assert 'if (-not (Test-Path -LiteralPath $lock -PathType Leaf))' in source_branch
    assert 'if (-not $GenerateDevelopmentLockfile)' in source_branch
    assert '& cargo.exe generate-lockfile' in source_branch
    assert 'Cargo reported success but Cargo.lock was not created' in source_branch
    assert '$lockGenerated = $true' in source_branch
    assert '& cargo.exe build --release --locked --target $target' in source_branch
    assert 'Production distribution is BLOCKED:' in BUILD


def test_source_build_autoformat_does_not_run_clippy_fixer():
    source_branch = BUILD.split("} else {\n    if ($BinaryDirectory -or $ExistingBuildRoot)", 1)[1]
    assert 'if ($ApplyFormatting)' in source_branch
    assert '& cargo.exe fmt --all' in source_branch
    assert '& cargo.exe fmt --all -- --check' in source_branch
    assert 'clippy --fix' not in BUILD
    assert source_branch.index('if ($ApplyFormatting)') < source_branch.index('cargo.exe clippy --locked')


def test_packageonly_still_never_runs_cargo():
    block = BUILD.split('if ($PackageOnly) {', 1)[1].split(
        "} else {\n    if ($BinaryDirectory -or $ExistingBuildRoot)", 1
    )[0]
    assert 'cargo.exe' not in block
    assert 'No Windows binaries found. -PackageOnly NEVER compiles.' in block
    assert 'Build-Installer.cmd' in block


def test_binary_verification_precedes_nsis_compilation():
    assert BUILD.index('Test-WindowsPE (Join-Path $binDir $name)') < BUILD.index("& $MakeNsisPath '/V2'")
    assert BUILD.index('Staging checksum mismatch') < BUILD.index("& $MakeNsisPath '/V2'")
    assert 'compiled_from_source=$fullSourceBuild' in BUILD
    assert 'development_lockfile_generated=$lockGenerated' in BUILD
    assert 'cargo_lock_sha256=$(' in BUILD


def test_clear_documented_clean_install_path():
    assert 'Build-Installer.cmd' in DOC
    assert '-Strict -GenerateDevelopmentLockfile -ApplyFormatting' in DOC
    assert 'Do not' not in DOC or '-PackageOnly' in DOC
    assert 'unreviewed' in DOC.lower()
    assert 'production' in DOC.lower()
    assert 'not' in DOC.lower()


def test_active_installer_has_no_wix_dependency():
    assert not list((ROOT / 'installer').glob('*.wxs'))
    assert 'wix.exe' not in BUILD.lower()
    assert 'wix.exe' not in WIN.lower()
    assert 'makensis.exe' in BUILD
    assert not (ROOT / 'installer/Product.wxs').exists()
