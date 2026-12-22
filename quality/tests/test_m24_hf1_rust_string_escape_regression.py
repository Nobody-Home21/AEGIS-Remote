r"""Regression against M23/M24 invalid Windows path literal in source."""
from pathlib import Path
import subprocess
import sys

from quality.rust_literal_sanity import check_source, scan_workspace

ROOT = Path(__file__).resolve().parents[2]


def test_all_rust_crate_string_literals_have_valid_escapes():
    problems = scan_workspace(ROOT)
    assert not problems, "\n".join(problems)


def test_original_m23_path_is_rejected():
    bad = r'.hint_text("C:\Users\...\AEGISRemote\Exports\aegis-computers-....json")'
    problems = check_source(bad, "regression.rs")
    assert any("unknown escape" in problem for problem in problems)


def test_raw_windows_path_is_accepted():
    good = r'.hint_text(r"C:\Users\...\AEGISRemote\Exports\aegis-computers-....json")'
    assert check_source(good) == []


def test_nested_comments_raw_strings_and_other_escapes_are_accepted():
    good = r'''
    let _raw = r#"C:\Users\?\path"#;
    let _multiline = "Line 1\nLine 2";
    let _quote = '\'';
    // let _commented = "C:\Users";
    /* nested /* comment "\U" */ still comment */
    let _normal = "C:\\Users\\Public";
    '''
    assert not check_source(good), check_source(good)


def test_sanity_cli_passes_extracted_workspaces():
    result = subprocess.run([sys.executable, "-B", "-m", "quality.rust_literal_sanity", "--root", str(ROOT)],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS:" in result.stdout


def test_aegis_ui_hint_uses_raw_string_literal():
    source = (ROOT / "crates/aegis-ui/src/lib.rs").read_text(encoding="utf-8")
    assert r'.hint_text(r"C:\Users\...\AEGISRemote\Exports\aegis-computers-....json")' in source
    assert r'.hint_text("C:\Users\...\AEGISRemote\Exports\aegis-computers-....json")' not in source
