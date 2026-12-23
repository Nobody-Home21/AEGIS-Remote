"""Offline pilot resources in the local Windows build and the source kit."""
import base64
import hashlib
import re
from pathlib import Path
from html.parser import HTMLParser

import pytest

ROOT = Path(__file__).resolve().parents[2]


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.csp = None
        self.links = []

    def handle_starttag(self, tag, attributes):
        a = dict(attributes)
        if "id" in a:
            assert a["id"] not in self.ids
            self.ids.add(a["id"])
        if a.get("http-equiv") == "Content-Security-Policy":
            self.csp = a.get("content")
        if "href" in a:
            self.links.append(a["href"])
        assert "src" not in a
        assert not any(key.startswith("on") for key in a)


@pytest.mark.parametrize("name,required", [
    ("SCREEN", {"test", "motion", "first", "last", "reset", "upper", "lower", "help"}),
    ("TRIAL", {"export", "clear", "print", "state", "counts", "steps"}),
])
def test_offline_controls_have_matching_inline_script_digest(name, required):
    html = (ROOT / "docs" / f"M36-{name}.html").read_text(encoding="utf-8")
    page = Page()
    page.feed(html)
    assert required <= page.ids
    assert "default-src 'none'" in page.csp
    (script,) = re.findall("<script>(.*?)</script>", html, flags=re.S)
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"script-src 'sha256-{digest}'" in page.csp
    for token in ["localStorage", "sessionStorage", "fetch(", "XMLHttpRequest", "sendBeacon", "document.cookie"]:
        assert token not in script


def test_trial_observations_have_unique_keys_and_no_automatic_release():
    html = (ROOT / "docs/M36-TRIAL.html").read_text(encoding="utf-8")
    keys = re.findall(r'^\["([a-z]+)","', html, flags=re.M)
    assert len(keys) == len(set(keys)) == 27
    assert {"regions", "saved", "corners", "summary", "older", "duration", "grant", "revoke"} <= set(keys)
    assert 'release:"3.6.0.67"' in html and "production_approved:false" in html
    assert '["Untested","Pass","Fail","Skipped"]' in html


def test_start_kit_stages_only_local_guide_links():
    page = Page()
    page.feed((ROOT / "docs/M36-START.html").read_text(encoding="utf-8"))
    script = (ROOT / "installer/Build-Start.ps1").read_text(encoding="utf-8-sig")
    assert {"Verification/Windows-trial.html", "Verification/Display-check.html"} <= set(page.links)
    for href in page.links:
        assert not href.startswith("/") and ":" not in href and ".." not in href
        assert f"'{Path(href).name}'" in script
    for name in ("M36-SCREEN.html", "M36-TRIAL.html"):
        assert f"docs/{name}" in script and (ROOT / "docs" / name).is_file()


def test_generated_trial_controls_do_not_shadow_static_ids():
    html = (ROOT / "docs/M36-TRIAL.html").read_text(encoding="utf-8")
    page = Page()
    page.feed(html)
    keys = set(re.findall(r'^\["([a-z]+)","', html, flags=re.M))
    assert keys.isdisjoint(page.ids)
    assert {"fileReview", "apply", "cancel", "resume", "fileInput", "filters", "blocker"} <= page.ids


def test_pilot_receipts_are_bounded_optional_and_manual_results_stay_separate():
    html = (ROOT / "docs/M36-TRIAL.html").read_text(encoding="utf-8")
    script = (ROOT / "tools/Check-This-PC.ps1").read_text(encoding="utf-8")
    assert "aegis.windows.pilot.check.v1" in script and "aegis.windows.pilot.check.v1" in html
    assert html.index("file.size<=65536") < html.index("await file.arrayBuffer()")
    assert "innerHTML" not in html
    assert "r.production_approved===false" in html and 'r.two_pc==="MANUAL"' in html
    assert "aegis.manual.trial.v1" in html and "aegis.manual.trial.v2" in html
    assert "confirmChange(" in html and "readMachine" in html and "readTrial" in html


def test_optional_report_save_is_explicit_and_non_overwriting():
    script = (ROOT / "tools/Check-This-PC.ps1").read_text(encoding="utf-8")
    cmd = (ROOT / "tools/Check-This-PC.cmd").read_text(encoding="utf-8")
    assert "-OfferReport" in cmd
    assert "if ($OfferReport)" in script and "Read-Host" in script
    assert "[IO.FileMode]::CreateNew" in script and "ReparsePoint" in script
    assert script.index("Read-Host") < script.index("[IO.FileMode]::CreateNew")
    assert "ParameterSetName='Direct'" in script and "ParameterSetName='Interactive'" in script
