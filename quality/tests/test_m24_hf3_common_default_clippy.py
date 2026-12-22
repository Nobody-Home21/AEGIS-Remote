"""M24 HF3 host-profile Clippy regression and shared-crate gate contracts.

This source-level check catches a narrow known defect, but cannot replace
native Rust all-targets Clippy or functional validation on Windows.
"""
from pathlib import Path
import re
import subprocess
import sys

from quality.default_field_init_sanity import check_source, scan_workspace

ROOT = Path(__file__).resolve().parents[2]
COMMON = (ROOT/'crates/aegis-common/src/host_profile.rs').read_text()
BUILDER = (ROOT/'installer/Build-Editions.ps1').read_text()
UI_GATE = (ROOT/'installer/Invoke-UI-Quality.ps1').read_text()
CI = (ROOT/'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text()
LAB = (ROOT/'crates/aegis-ui/src/bin/viewer_lab.rs').read_text()


def test_host_profile_test_initializes_invalid_schema_in_struct_literal():
    function = COMMON.split('fn invalid_host_profile_fails_closed()',1)[1].split('fn concurrent_host_label_update_rejects_stale_write()',1)[0]
    assert re.search(r'let\s+mut\s+p\s*=\s*HostProfile\s*\{\s*schema_version:\s*2,\s*\.\.HostProfile::default\(\)\s*\}', function)
    assert 'p.schema_version = HOST_PROFILE_SCHEMA;' in function
    assert 'p.display_name = "bad\\rdevice".into();' in function
    assert 'p.site_label = "y".repeat(81);' in function
    assert 'assert!(p.validate().is_ok());' in function
    assert 'let mut p = HostProfile::default();\n        p.schema_version = 2;' not in function
    assert 'allow(clippy::field_reassign_with_default)' not in COMMON


def test_negative_source_fixture_detects_exact_failure():
    bad = 'fn negative() {\n  let mut p = HostProfile::default();\n  p.schema_version = 2;\n}'
    issues = check_source(bad, 'negative.rs')
    assert len(issues)==1 and 'HostProfile.schema_version' in issues[0]


def test_drop_bearing_lab_viewer_uses_safe_in_place_mutation():
    # Struct update syntax can move fields out of a type implementing Drop.
    assert 'impl Drop for LabViewer' in LAB
    assert 'let mut viewer = LabViewer::default();' in LAB
    assert 'viewer.endpoint =' in LAB
    assert not check_source(LAB, 'viewer_lab.rs')


def test_all_rust_crates_have_no_direct_non_drop_default_mutations():
    assert scan_workspace(ROOT)==[]


def test_cli_is_executable_against_this_extraction():
    result = subprocess.run([sys.executable,'-B','-m','quality.default_field_init_sanity','--root',str(ROOT)],cwd=ROOT,capture_output=True,text=True)
    assert result.returncode==0,result.stdout+result.stderr
    assert 'PASS:' in result.stdout


def test_windows_build_checks_common_tests_before_gui_and_workspace():
    assert "Invoke-DefaultFieldClippyPreflight.ps1" in BUILDER
    assert BUILDER.index('Invoke-DefaultFieldClippyPreflight.ps1') < BUILDER.index('cargo.exe fmt --all')
    assert 'cargo.exe clippy --locked -p aegis-common --all-targets -- -D warnings' in BUILDER
    assert BUILDER.index('cargo.exe clippy --locked -p aegis-common') < BUILDER.index('cargo.exe clippy --locked -p aegis-ui')
    assert BUILDER.index('cargo.exe clippy --locked -p aegis-ui') < BUILDER.index('cargo.exe clippy --locked --workspace')


def test_ui_quality_and_ci_run_shared_crate_preflight():
    assert 'Invoke-DefaultFieldClippyPreflight.ps1' in UI_GATE
    assert 'cargo.exe clippy --locked -p aegis-common --all-targets -- -D warnings' in UI_GATE
    assert CI.index('Reject immediate Default field reassignments before Rust compilation') < CI.index('Compile M25 GUI')
    assert CI.index('Strict shared aegis-common all-targets Clippy') < CI.index('Compile M25 GUI')
    assert 'cargo clippy --locked -p aegis-common --all-targets -- -D warnings' in CI


def test_in_place_repair_is_idempotent_and_keeps_cargo_lock():
    repair = (ROOT/'Repair-M24-HF2-HostProfile-Clippy.ps1').read_text()
    assert 'Get-FileHash $lockfile -Algorithm SHA256' in repair
    assert 'Copy-Item -LiteralPath $source -Destination $backup' in repair
    assert 'WriteAllText' in repair
    assert 'HostProfile strict-Clippy fix is already present' in repair
    assert "cargo.exe clippy --locked -p aegis-common --all-targets -- -D warnings" in repair
    assert "cargo.exe clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings" in repair
    assert 'cargo.exe test --locked -p aegis-common' in repair
    assert 'generate-lockfile' not in repair
    import re
    old_match = re.search(r"(?ms)^\$old = @'\n(.*?)\n'@",repair)
    new_match = re.search(r"(?ms)^\$new = @'\n(.*?)\n'@",repair)
    assert old_match and new_match
    assert old_match.group(1) not in COMMON
    assert new_match.group(1) in COMMON


def test_preflight_handles_adjacent_comments_without_overblocking():
    with_comment = 'let mut p = HostProfile::default();\n// comment\np.schema_version = 2;'
    assert check_source(with_comment,'bad.rs')
    unrelated = 'let mut result = ServedSession::default();\nwhile result.requests < 100 { }'
    assert not check_source(unrelated,'ok.rs')
