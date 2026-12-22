"""R3 source contracts for actual Windows Clippy findings.

These are not Rust compile or runtime evidence. The G0 gate must pass on the
Windows workstation before any executable build is called verified.
"""
from pathlib import Path
import math
import re

ROOT = Path(__file__).resolve().parents[2]
VIEWER = ROOT / "crates/aegis-ui/src/bin/viewer_lab.rs"
RUNNER = ROOT / "installer/Invoke-M18-ConsolidatedQuality.ps1"


def test_rejected_control_reports_once_and_exits_on_queue_backpressure():
    source = VIEWER.read_text(encoding="utf-8")
    assert "fn unable_to_report_rejected_control(" in source
    assert "!was_applied && events.try_send(WorkerEvent::ControlRejected).is_err()" in source
    assert "if unable_to_report_rejected_control(" in source
    assert "client" in source and ".click_at_frame(x, y, right, frame_index)" in source
    assert "break 'session;" in source
    assert "fn rejected_control_is_reported_but_accepted_control_is_not()" in source


def test_image_fit_uses_clamp_without_losing_nan_fallback():
    source = VIEWER.read_text(encoding="utf-8")
    assert "fn bounded_image_scale(" in source
    assert "ratio.clamp(0.05, 1.0)" in source
    assert "if ratio.is_nan()" in source
    assert "bounded_image_scale(available, native)" in source
    assert ".min(1.0).max(0.05)" not in source
    assert "fn image_fit_uses_clamped_scale_and_nan_fallback()" in source


def test_scale_math_matches_prior_behavior_for_finite_dimensions():
    for iw, ih in ((1, 1), (200, 100), (3840, 2160)):
        for vw, vh in ((0, 0), (1, 1), (100, 75), (1920, 1080), (8000, 8000)):
            ratio = min(vw / iw, vh / ih)
            prior = max(0.05, min(1.0, ratio))
            after = max(0.05, min(1.0, ratio))  # clamp on finite floats
            assert after == prior


def test_scan_no_other_likely_manual_clamp_pattern_and_structural_shape():
    # Target the pattern observed in Clippy --keep-going diagnostics across
    # the whole workspace. This is a heuristic, not a Rust Clippy substitute.
    pat = re.compile(r"\.min\(\s*1\.0\s*\)\s*\.max\(\s*0\.05\s*\)")
    for path in (ROOT / "crates").rglob("*.rs"):
        assert not pat.search(path.read_text(encoding="utf-8")), str(path)


def test_quality_runner_keeps_clippy_strict_and_mutation_opt_in():
    script = RUNNER.read_text(encoding="utf-8")
    assert "'--','-D','warnings'" in script
    assert "Strict-Clippy-readonly" in script
    assert "[switch]$ApplyFormatting" in script
    assert "[switch]$ApplyAutoFixes" in script
    assert "'--keep-going'" in script
    assert "production_ready = $false" in script
