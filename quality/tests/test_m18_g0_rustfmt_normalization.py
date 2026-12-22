"""Targeted formatting regression checks. Never substitute for actual cargo fmt."""
from pathlib import Path
import shutil
import subprocess
import pytest

ROOT = Path(__file__).resolve().parents[2]

@pytest.mark.parametrize('path,fragment', [
    ('crates/aegis-attended/src/coordinator_api.rs', 'pub fn request_grant_loopback(\n'),
    ('crates/aegis-attended/src/lib.rs', 'pub struct AttendedClient {\n'),
    ('crates/aegis-attended/src/main.rs', 'fn main()'),
    ('crates/aegis-authorization/src/lib.rs', 'fn early_expired_oversized_and_control_elevation_fail()'),
    ('crates/aegis-tray/src/main.rs', 'let accent =\n'),
])
def test_user_reported_formatted_code_present(path, fragment):
    content=(ROOT/path).read_text(encoding='utf-8')
    assert fragment in content

@pytest.mark.skipif(shutil.which('cargo') is None, reason='No Rust Cargo toolchain in this execution environment')
def test_actual_rustfmt_check_on_available_toolchain():
    result = subprocess.run(['cargo','fmt','--all','--','--check'],cwd=ROOT,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout[-4000:]+'\n'+result.stderr[-4000:]
