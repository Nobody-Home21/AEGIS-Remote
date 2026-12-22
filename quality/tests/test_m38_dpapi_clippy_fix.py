"""Source-level regression gates; actual Windows/MSVC Clippy remains authoritative."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]

def test_dpapi_const_inputs_no_longer_trigger_unnecessary_mut_passed():
    source = (ROOT / 'crates/aegis-hub/src/client_key.rs').read_text(encoding='utf-8')
    assert 'input: *const DataBlob' in source
    assert 'entropy: *const DataBlob' in source
    assert re.search(r'\blet\s+input\s*=\s*DataBlob\s*\{', source)
    assert re.search(r'\blet\s+entropy\s*=\s*DataBlob\s*\{', source)
    assert not re.search(r'\blet\s+mut\s+(?:input|entropy)\s*=\s*DataBlob', source)
    assert re.search(
        r'\bCryptUnprotectData\s*\(\s*&input\s*,\s*ptr::null_mut\(\)\s*,\s*&entropy\s*,',
        source, re.S,
    )
    assert '&mut output' in source  # This is a required mutable OUT parameter.

def test_powershell7_safe_launcher_and_hard_version_guard():
    wrapper = (ROOT / 'Build-Verified-Isolated.cmd').read_text(encoding='utf-8')
    ps = (ROOT / 'Build-Verified-Isolated.ps1').read_text(encoding='utf-8')
    assert '#requires -Version 7.0' in ps
    assert 'pwsh.exe' in wrapper
    assert 'powershell.exe -' not in wrapper.lower()
    assert '-File "%~dp0Build-Verified-Isolated.ps1" -Component All' in wrapper
    assert 'exit /b %AEGIS_BUILD_EXIT%' in wrapper
