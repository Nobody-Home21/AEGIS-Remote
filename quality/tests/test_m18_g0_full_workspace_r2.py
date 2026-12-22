"""G0 R2 source contracts. Actual Rust execution remains an independent gate."""
from pathlib import Path
import re
import base64

ROOT = Path(__file__).resolve().parents[2]
ATTENDED = ROOT / "crates/aegis-attended/src/lib.rs"
RUNNER = ROOT / "installer/Invoke-M18-ConsolidatedQuality.ps1"
WORKFLOW = ROOT / "docs/history/m57/input/.github/workflows/windows-engineering.yml.original"


def test_maximum_base64_capacity_uses_overflow_safe_ceil_division():
    code = ATTENDED.read_text(encoding="utf-8")
    assert "const MAX_PNG_BYTES: usize = 4 * 1024 * 1024;" in code
    assert "const MAX_FRAME_BASE64: usize = MAX_PNG_BYTES.div_ceil(3) * 4;" in code
    assert "((MAX_PNG_BYTES + 2) / 3) * 4" not in code
    assert (4 * 1024 * 1024 + 2) // 3 * 4 == 5_592_408


def test_rust_unit_test_checks_real_base64_encoding_for_three_byte_boundaries():
    code = ATTENDED.read_text(encoding="utf-8")
    assert "fn padded_base64_capacity_matches_encoded_lengths()" in code
    assert "base64::Engine::encode(&B64, bytes)" in code
    assert "size.div_ceil(3) * 4" in code
    for size in range(65):
        assert 4 * ((size + 2) // 3) == len(base64.b64encode(bytes(size)))


def test_no_other_known_manual_ceil_division_pattern_in_rust_workspace():
    # Scans common integer patterns, including the reported Base64 expression.
    pattern = re.compile(r"\(\s*\(?[A-Za-z_][A-Za-z_0-9]*\s*\+\s*[127]\)?\s*/\s*[238]\s*\)")
    for path in (ROOT / "crates").rglob("*.rs"):
        assert not pattern.search(path.read_text(encoding="utf-8")), str(path)


def test_workspace_checks_use_keep_going_but_never_ignore_failure():
    script = RUNNER.read_text(encoding="utf-8")
    assert script.count("'--keep-going'") >= 3
    assert "'--','-D','warnings'" in script
    assert "if (-not $script:report.native_clippy_strict_passed)" in script
    assert "source-before-automatic-repair" in script
    assert "[switch]$ApplyAutoFixes" in script
    assert "[switch]$ApplyFormatting" in script
    assert "production_ready = $false" in script


def test_ci_collects_more_errors_without_downgrading_strictness():
    ci = WORKFLOW.read_text(encoding="utf-8")
    assert "cargo check --keep-going --locked --workspace" in ci
    assert "cargo clippy --keep-going --locked --workspace" in ci
    assert "--all-targets -- -D warnings" in ci
