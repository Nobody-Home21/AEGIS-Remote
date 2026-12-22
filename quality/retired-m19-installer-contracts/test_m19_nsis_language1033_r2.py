"""W9100 regression: all Windows VERSIONINFO string keys must share UI language 1033.

These SOURCE checks supplement, not replace, Windows makensis /WX and PE-resource
preflight. Tests are deliberately negative as well as positive.
"""
from pathlib import Path
import re

R = Path(__file__).resolve().parents[2]
N = (R/'installer/AEGIS-Engineering-Setup.nsi').read_text()
S = (R/'installer/Test-NSIS-Compiler.ps1').read_text()
B = (R/'installer/Build-NSIS.ps1').read_text()
W = (R/'installer/Build-Windows.ps1').read_text()
DOC = (R/'M19_NSIS_9100_LANGUAGE1033_PERMANENT_FIX.md').read_text()
CMD = (R/'Verify-Installer-Metadata.cmd').read_text()

# Capture ALL keys, with or without /LANG. Do not ignore malformed lines.
KEY_PATTERN = re.compile(r'(?m)^VIAddVersionKey(?:\s+/LANG=(\d+))?\s+"([^"\r\n]+)"\s+"([^"\r\n]+)"$')


def assert_language_contract(source):
    keys = KEY_PATTERN.findall(source)
    assert len(keys) == 8, f'expected 8 VERSIONINFO keys, found {len(keys)}'
    assert all(lang == '1033' for lang, key, value in keys), 'every Windows version string must belong to language 1033'
    assert len(set(key for lang, key, value in keys)) == 8
    return {key:value for lang, key, value in keys}


def test_every_version_key_uses_language_1033():
    keys = assert_language_contract(N)
    assert keys['LegalCopyright'].startswith('Copyright (C) 2026')
    assert keys['FileDescription'] and keys['FileVersion'] == '3.6.0.0'
    assert keys['ProductVersion'] == '3.6.0.0'
    assert '!insertmacro MUI_LANGUAGE "English"' in N
    assert 'AEGIS_M19_NSIS_LANG1033_RESOURCE_FIX_V2' in N


def test_regression_missing_language_on_copyright_rejected():
    tampered = N.replace('VIAddVersionKey /LANG=1033 "LegalCopyright"', 'VIAddVersionKey "LegalCopyright"', 1)
    assert tampered != N
    try:
        assert_language_contract(tampered)
    except AssertionError as exc:
        assert '1033' in str(exc)
    else:
        raise AssertionError('Missing copyright language qualifier was not detected')


def test_regression_alternate_language_for_productversion_rejected():
    tampered=N.replace('VIAddVersionKey /LANG=1033 "ProductVersion"','VIAddVersionKey /LANG=0 "ProductVersion"',1)
    assert tampered != N
    try:
        assert_language_contract(tampered)
    except AssertionError as exc:
        assert '1033' in str(exc)
    else:
        raise AssertionError('Mixed language version resource was not detected')


def test_regression_duplicate_language_blocks_rejected():
    tampered=N+'\nVIAddVersionKey "CompanyName" "Bad resource"\n'
    try:
        assert_language_contract(tampered)
    except AssertionError as exc:
        assert 'expected 8' in str(exc)
    else:
        raise AssertionError('Duplicate version metadata was not detected')


def test_real_preflight_checks_actual_compiled_windows_version_resource():
    assert '[System.Diagnostics.FileVersionInfo]::GetVersionInfo($compiled)' in S
    assert '$version.LegalCopyright' in S
    assert '$version.FileDescription' in S
    assert '$version.FileVersion' in S
    assert "'/WX'" in S and "'/WX'" in B
    assert 'NONDEPLOYABLE.exe' in S
    assert 'Remove-Item -LiteralPath $smoke -Recurse -Force' in S


def test_preflight_only_mode_needs_no_cargo_or_binaries():
    assert '[switch]$PreflightOnly' in B and '[switch]$PreflightOnly' in W
    assert '-PreflightOnly:$PreflightOnly' in W
    assert B.index('if ($PreflightOnly) {') < B.index('if ($PackageOnly) {')
    assert B.index('if ($PreflightOnly) {') < B.index('cargo.exe generate-lockfile')
    assert 'Build-Windows.ps1' in CMD and '-PreflightOnly -Strict' in CMD
    assert 'cargo.exe' not in CMD.lower()


def test_old_source_guard_and_corrected_path_explained():
    assert 'AEGIS_M19_NSIS_LANG1033_RESOURCE_FIX_V2' in B
    assert 'Outdated AEGIS NSIS installer source' in B
    assert 'AEGIS NSIS language-1033 metadata revision: V2' in B
    assert 'new and uniquely named' in DOC
    assert 'Verify-Installer-Metadata.cmd' in DOC
    assert 'NO-GO' in DOC
