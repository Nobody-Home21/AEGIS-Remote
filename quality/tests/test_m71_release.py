"""Live product checks. Older snapshot checks run separately."""

import json
import os
import shutil
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest
from quality.rust_contract import RustSource

ROOT = Path(__file__).resolve().parents[2]


def test_runtime_coverage_and_release_status():
    manifest = json.loads((ROOT / "SOURCE_MANIFEST.json").read_bytes())
    assert manifest["milestone"] == "M71"
    assert (
        manifest["application_runtime_language"]
        == "Rust workspace, Python Assist reference, browser JavaScript"
    )
    entries = manifest["files"]
    assert len(set(k.casefold() for k in entries)) == len(entries)
    assert {
        "Cargo.lock",
        "crates/aegis-hub/src/server/identity.rs",
        "tools/tests/m71_regression.py",
        "tools/tests/m71_federation.py",
        "tools/tests/m71_recovery.py",
        "tools/tests/m71_fleet.py",
        "deploy/team-linux/recovery.py",
        "crates/aegis-hub/src/team.rs",
        "crates/aegis-hub/src/server/team_api.rs",
        "crates/aegis-hub/src/client/account.rs",
        "crates/aegis-ui/src/directory.rs",
        "crates/aegis-attended/src/transfer_stream.rs",
        "crates/aegis-wire/src/stream.rs",
        "crates/aegis-hub/src/server/shield.rs",
        "crates/aegis-hub/src/geo.rs",
        "deploy/team-linux/country-access.sh",
        "docs/M71-COUNTRY-ACCESS.md",
        "tools/tests/m67_geo.py",
        "crates/aegis-ui/src/account_ui.rs",
        "deploy/team-linux/setup.py",
        "deploy/team-linux/setup.sh",
        "deploy/team-linux/aegis-team.service",
        "web/team/team.html",
        "web/team/team.js",
        "web/team/team.css",
        "tools/tests/team_accounts.py",
        "tools/tests/m67_accounts.py",
        "crates/aegis-hub/src/ledger/history.rs",
        "installer/New-PersonalSetup.ps1",
        "tools/tests/team_setup.py",
        "docs/M71-TEAM.md",
        "crates/aegis-hub/src/join.rs",
        "crates/aegis-ui/src/join_ui.rs",
        "crates/aegis-ui/src/personal.rs",
        "tools/tests/invitation.py",
        "assist/hub.py",
        "assist/web/app.mjs",
        "assist/web/bulk.mjs",
        "assist/web/input.mjs",
        "assist/web/print.mjs",
        "assist/web/pdf.worker.min.mjs",
        "assist/gestures.py",
        "assist/bulk.py",
        "mobile/android/AndroidManifest.xml",
        "mobile/android/src/lab/aegis/assist/MainActivity.java",
        "mobile/ios/AEGIS.swift",
        "mobile/ios/AEGIS.xcodeproj/project.pbxproj",
        "assist/web/admin.mjs",
        "installer/Assist-Offline.nsi",
    } <= entries.keys()
    for name in entries:
        assert sha256((ROOT / name).read_bytes()).hexdigest() == entries[name]
    verdict = json.loads((ROOT / "M71_RELEASE_GATES.json").read_bytes())
    assert verdict["team_web_file_limit_bytes"] == 5_000_000_000
    assert verdict["team_web_clipboard_limit_bytes"] == 20_000_000
    for key in (
        "signed_release",
        "commercial_approval",
        "independent_security_review",
        "production_ready",
        "feature_parity",
    ):
        assert verdict[key] is False
    assert "evaluation only" in (ROOT / "README.md").read_text(encoding="utf8")


@pytest.mark.parametrize("options", [[], ["-O"]])
def test_current_negative_gate(options):
    result = subprocess.run(
        [sys.executable, "-B", *options, "tools/verify_m71.py", "--require-production"],
        cwd=ROOT,
        capture_output=True,
        timeout=65,
    )
    assert result.returncode == 3 and b"M71 PRODUCTION NO-GO" in result.stdout, (
        result.stdout,
        result.stderr,
    )


def test_ps_preflight_clean_and_modified_files(tmp_path):
    exe = os.environ.get("AEGIS_PWSH") or shutil.which("pwsh")
    if not exe:
        pytest.skip("PowerShell 7 required for live preflight")
    work = tmp_path / "product with spaces" / "AEGIS-M71"
    work.mkdir(parents=True)
    raw = (ROOT / "SOURCE_MANIFEST.json").read_bytes()
    (work / "SOURCE_MANIFEST.json").write_bytes(raw)
    for member in json.loads(raw)["files"]:
        path = work / member
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / member, path)

    def run():
        return subprocess.run(
            [
                exe,
                "-NoProfile",
                "-NonInteractive",
                "-File",
                str(work / "Verify-Full-Product.ps1"),
                "-Root",
                str(work.parent),
            ],
            cwd=tmp_path,
            timeout=85,
            capture_output=True,
        )

    result = run()
    assert result.returncode == 0 and b"PASS:" in result.stdout, (
        result.stdout,
        result.stderr,
    )
    for rel in (
        "assist/web/app.mjs",
        "assist/hub.py",
        "Cargo.lock",
        "crates/aegis-hub/src/client.rs",
        "crates/aegis-hub/src/server/identity.rs",
        "tools/tests/m71_regression.py",
        "tools/tests/m71_federation.py",
        "tools/tests/m71_recovery.py",
        "tools/tests/m71_fleet.py",
        "deploy/team-linux/recovery.py",
        "crates/aegis-hub/src/team.rs",
        "crates/aegis-hub/src/server/team_api.rs",
        "crates/aegis-hub/src/client/account.rs",
        "crates/aegis-ui/src/directory.rs",
        "crates/aegis-attended/src/transfer_stream.rs",
        "crates/aegis-wire/src/stream.rs",
        "crates/aegis-hub/src/server/shield.rs",
        "crates/aegis-hub/src/geo.rs",
        "deploy/team-linux/country-access.sh",
        "docs/M71-COUNTRY-ACCESS.md",
        "tools/tests/m67_geo.py",
        "crates/aegis-ui/src/account_ui.rs",
        "deploy/team-linux/setup.py",
        "deploy/team-linux/setup.sh",
        "deploy/team-linux/aegis-team.service",
        "web/team/team.html",
        "web/team/team.js",
        "web/team/team.css",
        "tools/tests/team_accounts.py",
        "tools/tests/team_setup.py",
        "docs/M71-TEAM.md",
        "crates/aegis-hub/src/join.rs",
        "crates/aegis-ui/src/personal.rs",
    ):
        file = work / rel
        original = file.read_bytes()
        file.write_bytes(original + b"\n")
        assert run().returncode != 0
        assert file.read_bytes() == original + b"\n"
        file.write_bytes(original)
    data = json.loads(raw)
    data["files"].pop(next(k for k in data["files"] if k.startswith("docs/history/")))
    (work / "SOURCE_MANIFEST.json").write_text(json.dumps(data))
    assert run().returncode != 0
    data = json.loads(raw)
    data["application_runtime_language"] = "Rust"
    (work / "SOURCE_MANIFEST.json").write_text(json.dumps(data))
    assert run().returncode != 0


def test_current_workflow_and_metadata():
    pipeline = (ROOT / ".github/workflows/m71.yml").read_text()
    for term in (
        "windows-latest",
        "ubuntu-24.04",
        "Verify-Full-Product.ps1",
        "tools/build-m71.py --all",
        "tools/verify_m71.py",
        "--require-production",
        "assist/application.py test",
        "quality/tests managed_control/tests",
    ):
        assert term in pipeline
    for script in ("AEGIS-Engineering-Setup.nsi", "Assist-Offline.nsi", "Assist.nsi"):
        text = (ROOT / "installer" / script).read_text()
        assert 'VIAddVersionKey /LANG=1033 "LegalCopyright"' in text
        assert 'VIProductVersion "3.6.0.72"' in text
    assert "http://example.invalid" not in RustSource("use http::{HeaderMap};")
    assert "post(handler)" in RustSource("post(\n  handler,\n)")
