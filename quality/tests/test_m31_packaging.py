"""Exercise the real edition verifier with tiny non-executable fixture data."""
import hashlib
import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EXE = "AEGISQuickSupport-3.6.0.exe"
VERIFY = ROOT / "installer" / "Verify-M25-Edition-Isolation.ps1"


@pytest.mark.parametrize("member,content,expected", [
    (EXE, b"good", None),
    (EXE, b"old!", "contents differ"),
    (EXE, b"x", "length mismatch"),
    ("old/" + EXE, b"good", "exactly one portable EXE"),
])
def test_portable_contains_same_program_even_if_both_hashes_match_manifest(tmp_path, member, content, expected):
    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("This integration test uses PowerShell 7.")
    folder = tmp_path / "QuickSupport"
    folder.mkdir()
    (folder / EXE).write_bytes(b"good")
    with zipfile.ZipFile(folder / "AEGISQuickSupport-3.6.0-Portable.zip", "w") as z:
        z.writestr(member, content)
    products = [{"path": f"QuickSupport/{p.name}", "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                for p in folder.iterdir()]
    (tmp_path / "M25-Edition-Build-Evidence.json").write_text(json.dumps({
        "editions": ["QuickSupport"], "production_approved": False, "products": products
    }), encoding="utf-8")
    result = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-File", str(VERIFY),
                             "-EditionRoot", str(tmp_path), "-Edition", "QuickSupport"],
                            timeout=30, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if expected is None:
        assert result.returncode == 0 and "PASS" in result.stdout, result.stdout
    else:
        assert result.returncode != 0 and expected in result.stdout, result.stdout


def test_check_pc_verifies_before_starting_the_synthetic_probe():
    script = (ROOT / "tools" / "Check-This-PC.ps1").read_text(encoding="utf-8")
    assert (script.index("Verify-Package.ps1") < script.index("Verify-M25-Edition-Isolation.ps1")
            < script.index("if (-not $VerifyOnly)") < script.index("Start-Process"))
    assert "WaitForExit(30000)" in script and "CreateNew" in script
    assert "--check-transport" in script and "FileVersion -ne '3.6.0.67'" in script
