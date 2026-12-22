"""HF6 strict Clippy build regressions (source checks, not Cargo execution)."""
from pathlib import Path
from quality.rust_contract import read_contract_text

ROOT = Path(__file__).resolve().parents[2]


def source(path: str) -> str:
    return read_contract_text(ROOT / path)


def test_text_validation_uses_match_guard_not_collapsible_nested_if():
    wire = source('crates/aegis-wire/src/lib.rs')
    assert '} if text.len() > 256' in wire
    assert '|| *generation == 0' in wire
    assert 'invalid text command' in wire
    assert 'text_match_guard_keeps_valid_input_and_rejects_stale_input' in wire


def test_default_mode_is_derived_and_stays_self_hosted():
    common = source('crates/aegis-common/src/lib.rs')
    assert 'Default, PartialEq, Eq, Serialize, Deserialize' in common
    assert '#[default]' in common
    assert 'SelfHosted' in common
    assert 'impl Default for DeploymentMode' not in common


def test_user_settings_test_initializes_dark_theme_in_struct_literal():
    common = source('crates/aegis-common/src/lib.rs')
    assert 'let v = UserSettings { dark_theme: count % 2 == 0,' in common
    assert 'let mut v = UserSettings::default()' not in common


def test_lock_file_opens_explicitly_preserve_content():
    common = source('crates/aegis-common/src/lib.rs')
    store = source('crates/aegis-coordinator/src/store.rs')
    assert '.create(true).truncate(false)' in store
    assert '.create(true).truncate(false)' in common
    assert 'existing_lock_file_is_not_truncated' in common
    assert '.truncate(true)' not in common
    assert '.truncate(true)' not in store


def test_strict_release_gate_is_still_enforced():
    script = (ROOT / 'installer/Invoke-M18-EngineeringGates.ps1').read_text(encoding='utf-8')
    assert "'clippy','--locked','--workspace'" in script
    assert "'-D','warnings'" in script
    assert 'clippy_passed=$true' in script
