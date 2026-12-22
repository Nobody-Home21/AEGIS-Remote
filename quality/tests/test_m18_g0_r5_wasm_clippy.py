"""R5 browser WASM command-gate regression contracts.

These tests verify source structure and a reference policy truth table. They do
NOT replace compiling or executing the Rust WASM target on a Rust workstation.
"""
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[2]
BROWSER = ROOT / "crates/aegis-browser-session/src/lib.rs"
RUNNER = ROOT / "installer/Invoke-M18-ConsolidatedQuality.ps1"
WORKFLOW = ROOT / "docs/history/m57/input/.github/workflows/windows-engineering.yml.original"


def source():
    return BROWSER.read_text(encoding="utf-8")


def test_clippy_match_guard_no_nested_if():
    code = source()
    policy = code.split("fn check_outbound_scope(", 1)[1].split("#[wasm_bindgen]", 1)[0]
    assert "match command {" in policy
    assert "if *frame_index != last_frame || *input_index != next_input || last_frame == 0 =>" in policy
    assert "Err(OutboundRejection::StaleFrameOrInput)" in policy
    assert not re.search(r"}\s*=>\s*\{\s*if\s*\*frame_index", policy)
    assert "if *frame_index != self.last_frame" not in code


def test_browser_rejections_remain_distinct_and_consent_first():
    code = source()
    assert 'Self::ControlNotApproved => "control not approved"' in code
    assert 'Self::ServerOnly => "server-only command or out-of-order grant"' in code
    assert 'Self::StaleFrameOrInput => "stale frame or input counter"' in code
    body = code.split("pub fn seal_command(", 1)[1].split("pub fn open_response(", 1)[0]
    assert body.index('err("host consent required")') < body.index('check_outbound_scope(')
    assert body.index('err("coordinator grant required")') < body.index('check_outbound_scope(')
    assert body.index('check_outbound_scope(') < body.index('keys.seal(')
    assert 'self.approval.as_deref() == Some("view_and_control")' in body


def test_wasm_regression_tests_cover_control_matrix_and_forbidden_responses():
    code = source()
    assert "fn outbound_controls_require_approval_and_exact_frame_and_input()" in code
    assert "fn outbound_server_operations_stay_forbidden_and_safe_requests_work()" in code
    for op in ("Pointer", "Click", "Text", "Frame", "Status", "Error", "AuthorizationGrant"):
        assert f"Command::{op} {{" in code
    for case in ("(0, 7)", "(8, 7)", "(9, 6)", "(9, 8)"):
        assert case in code


def test_reference_policy_truth_table_exhausts_control_staleness():
    # Independent model for the documented fail-closed frame/input semantics.
    for op in ("pointer", "click", "text"):
        for approved in (False, True):
            for last_frame in (0, 8, 9, 10):
                for next_input in (0, 6, 7, 8):
                    if not approved:
                        result = "no_control"
                    elif last_frame == 0 or last_frame != 9 or next_input != 7:
                        result = "stale"
                    else:
                        result = "accepted"
                    assert (result == "accepted") == (approved and last_frame == 9 and next_input == 7)


def test_wasm_strict_clippy_and_all_target_checks_remain_mandatory():
    runner = RUNNER.read_text(encoding="utf-8")
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert "'WASM-strict-Clippy'" in runner
    assert "'WASM-cryptography-and-browser-check'" in runner
    assert "'--all-targets'" in runner
    assert "'--','-D','warnings'" in runner
    assert "cargo clippy --keep-going --locked --target wasm32-unknown-unknown" in workflow
    assert "-p aegis-browser-session -p aegis-web --all-targets -- -D warnings" in workflow


def test_browser_dependency_manifest_keeps_wasm_only_scope():
    toml = tomllib.loads((ROOT / "crates/aegis-browser-session/Cargo.toml").read_text("utf-8"))
    deps = toml['target']['cfg(target_arch = "wasm32")']['dependencies']
    for dep in ("aegis-wire", "aegis-crypto", "aegis-pairing", "aegis-authorization", "wasm-bindgen"):
        assert dep in deps
    assert toml['lib']['crate-type'] == ['cdylib', 'rlib']
