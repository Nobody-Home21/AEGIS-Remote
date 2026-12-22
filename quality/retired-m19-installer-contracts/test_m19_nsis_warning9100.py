"""M19 regression for NSIS warning 9100 (run actual makensis on Windows CI)."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
NSI = (ROOT / 'installer/AEGIS-Engineering-Setup.nsi').read_text(encoding='utf-8')
BUILD = (ROOT / 'installer/Build-NSIS.ps1').read_text(encoding='utf-8')
SMOKE = (ROOT / 'installer/Test-NSIS-Compiler.ps1').read_text(encoding='utf-8')
CI = (ROOT / '.github/workflows/windows-engineering.yml').read_text(encoding='utf-8')
DOC = (ROOT / 'M19_NSIS_VERSION_METADATA_AND_PREBUILD_PREFLIGHT.md').read_text(encoding='utf-8')


def metadata_keys(text):
    found = {}
    for match in re.finditer(r'(?m)^\s*VIAddVersionKey\s+/LANG=(\d+)\s+"([^"\r\n]+)"\s+"([^"\r\n]+)"', text):
        lang, key, value = match.groups()
        if lang != '1033':
            raise AssertionError('Wrong version-resource language ID for '+key+': '+lang)
        if key in found:
            raise AssertionError('Duplicate Windows version metadata key: ' + key)
        found[key] = value
    return found


def assert_required_version_metadata(text):
    keys = metadata_keys(text)
    for key in ('FileVersion', 'FileDescription', 'LegalCopyright'):
        assert key in keys and keys[key].strip(), 'NSIS /WX warning 9100: missing ' + key
    return keys


def test_all_standard_version_info_keys_present_and_nonempty():
    keys = assert_required_version_metadata(NSI)
    assert keys['LegalCopyright'] == 'Copyright (C) 2026 The Palace Tech. All rights reserved.'


def test_version_fields_match_numeric_and_display_values():
    keys = assert_required_version_metadata(NSI)
    assert 'VIProductVersion "3.6.0.0"' in NSI
    assert 'VIFileVersion "3.6.0.0"' in NSI
    assert keys['FileVersion'] == keys['ProductVersion'] == '3.6.0.0'
    assert 'AEGISRemote-3.6.0-Engineering-NSIS-Setup.exe' in keys['OriginalFilename']


def test_removing_legal_copyright_is_a_failing_regression():
    tampered = NSI.replace('VIAddVersionKey /LANG=1033 "LegalCopyright" ', ';VIAddVersionKey /LANG=1033 "LegalCopyright" ', 1)
    assert tampered != NSI
    try:
        assert_required_version_metadata(tampered)
    except AssertionError as err:
        assert 'LegalCopyright' in str(err)
    else:
        raise AssertionError('Missing copyright must fail the source contract')


def test_compiler_warnings_remain_fatal_in_real_and_smoke_builds():
    assert "'/WX'" in BUILD
    assert "'/WX'" in SMOKE
    assert '/WX-' not in BUILD + SMOKE
    assert '/V0' not in BUILD + SMOKE


def test_preflight_before_any_cargo_or_binary_staging():
    assert "& (Join-Path $PSScriptRoot 'Test-NSIS-Compiler.ps1')" in BUILD
    assert BUILD.index("& (Join-Path $PSScriptRoot 'Test-NSIS-Compiler.ps1')") < BUILD.index('if ($PackageOnly) {')
    assert BUILD.index("& (Join-Path $PSScriptRoot 'Test-NSIS-Compiler.ps1')") < BUILD.index('cargo.exe build --release')
    assert 'cargo.exe' not in SMOKE
    assert 'signtool.exe' not in SMOKE


def test_preflight_is_disposable_and_never_published():
    assert 'NON-EXECUTABLE' in SMOKE
    assert 'NONDEPLOYABLE.exe' in SMOKE
    assert 'finally {' in SMOKE
    assert 'Remove-Item -LiteralPath $smoke -Recurse -Force' in SMOKE
    assert 'dist\\' not in SMOKE
    assert '/installer/.nsis-compile-smoke/' in (ROOT / '.gitignore').read_text()


def test_preflight_uses_same_script_with_same_syntax_controls():
    assert 'AEGIS-Engineering-Setup.nsi' in SMOKE
    assert "'/DBUILD_DIR=.nsis-compile-smoke'" in SMOKE
    assert "'/DOUTPUT_EXE=.nsis-compile-smoke\\AEGIS-NSIS-CompileOnly-NONDEPLOYABLE.exe'" in SMOKE
    for name in ('aegis-service.exe','aegis-host.exe','aegis-tray.exe','aegis-remote.exe','aegis-quicksupport.exe'):
        assert name in SMOKE


def test_ci_executes_nsis_preflight_before_native_build():
    assert CI.index('Strict NSIS source compile with disposable placeholders before Rust builds') < CI.index('Check all native Rust targets')
    assert CI.index('Install NSIS 3 compiler') < CI.index('Strict NSIS source compile')
    assert 'Test-NSIS-Compiler.ps1' in CI
    assert 'Build-Windows.ps1 -PackageOnly -Strict' in CI


def test_release_documentation_preserves_go_nogo():
    assert 'NO-GO' in DOC
    assert 'no precompiled Windows product' in DOC
    assert 'before any Cargo compilation' in DOC
