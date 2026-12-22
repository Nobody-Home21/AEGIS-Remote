"""M28 HF2 regression for strict Clippy's `unused_must_use` in the Hub.

These are source checks, not native Rust compilation or two-PC acceptance.
"""
from quality.rust_contract import read_contract_text
from pathlib import Path
import shutil

from quality.rust_hub_clippy_preflight import check

ROOT = Path(__file__).resolve().parents[2]
SERVER_PATH = ROOT / 'crates/aegis-hub/src/server.rs'
SOURCE = read_contract_text(SERVER_PATH)


def test_heartbeat_response_is_inspected_not_suppressed():
    assert 'let heartbeat_response = heartbeat(' in SOURCE
    assert 'assert_eq!(heartbeat_response.0["online"].as_bool(), Some(true));' in SOURCE
    assert 'assert_eq!(heartbeat_response.0["support_id"].as_str(), Some(host.support_id.as_str()));' in SOURCE
    assert '#[allow(unused_must_use)]' not in SOURCE
    assert '#[expect(unused_must_use)]' not in SOURCE
    assert 'let _ = heartbeat(' not in SOURCE
    assert check(ROOT) == []


def _copy_preflight_inputs(tmp_path):
    root = tmp_path / 'workspace'
    (root / 'crates/aegis-hub/src').mkdir(parents=True)
    shutil.copy2(ROOT / 'Cargo.toml', root / 'Cargo.toml')
    shutil.copy2(ROOT / 'crates/aegis-hub/Cargo.toml', root / 'crates/aegis-hub/Cargo.toml')
    for filename in ('client.rs', 'server.rs', 'ledger.rs', 'pki.rs', 'model.rs'):
        shutil.copy2(ROOT / 'crates/aegis-hub/src' / filename,
                     root / 'crates/aegis-hub/src' / filename)
    return root


def test_bare_must_use_heartbeat_call_is_rejected(tmp_path):
    root = _copy_preflight_inputs(tmp_path)
    file = root / 'crates/aegis-hub/src/server.rs'
    text = file.read_text(encoding='utf-8')
    assert 'let heartbeat_response = heartbeat(' in text
    file.write_text(text.replace('let heartbeat_response = heartbeat(', 'heartbeat(', 1))
    failures = check(root)
    assert any('discarded must-use Json' in s for s in failures)
    assert any('must bind ApiResult' in s for s in failures)


def test_unbound_host_offline_and_create_session_are_rejected(tmp_path):
    root = _copy_preflight_inputs(tmp_path)
    file = root / 'crates/aegis-hub/src/server.rs'
    original = file.read_text(encoding='utf-8')
    for binding, handler in (
        ('let response = host_offline(', 'host_offline'),
        ('let (_, requested) = create_session(', 'create_session'),
    ):
        assert binding in original
        file.write_text(original.replace(binding, handler + '(', 1))
        assert any(f'discarded must-use Json from {handler} test' in finding
                   for finding in check(root))
        file.write_text(original)


def test_clippy_silencing_let_underscore_is_rejected(tmp_path):
    root = _copy_preflight_inputs(tmp_path)
    file = root / 'crates/aegis-hub/src/server.rs'
    file.write_text(file.read_text(encoding='utf-8').replace('let heartbeat_response = heartbeat(',
                                                                'let _ = heartbeat(', 1))
    assert any('discarded must-use Json' in s for s in check(root))


def test_missing_public_heartbeat_response_contract_is_rejected(tmp_path):
    root = _copy_preflight_inputs(tmp_path)
    file = root / 'crates/aegis-hub/src/server.rs'
    for expected, error in (
        ('assert_eq!(heartbeat_response.0["online"].as_bool(), Some(true));', 'online=true'),
        ('assert_eq!(heartbeat_response.0["support_id"].as_str(), Some(host.support_id.as_str()));', 'registered Support ID'),
    ):
        original = file.read_text(encoding='utf-8')
        exact = expected
        if 'support_id' in expected:
            exact = 'assert_eq!(\n            heartbeat_response.0["support_id"].as_str(),\n            Some(host.support_id.as_str())\n        );'
        assert exact in original
        file.write_text(original.replace(exact, '// removed assertion in negative fixture', 1))
        assert any(error in finding for finding in check(root))
        file.write_text(original)


def test_m28_hub_build_still_enforces_all_targets_strict_clippy():
    script = (ROOT / 'installer/Build-M27-Rust-Hub.ps1').read_text(encoding='utf-8')
    assert 'quality.rust_hub_clippy_preflight' in script
    assert 'cargo.exe test --locked -p aegis-hub --all-targets' in script
    assert 'cargo.exe clippy --locked -p aegis-hub --all-targets -- -D warnings' in script
    assert 'cargo.exe build --locked --release -p aegis-hub' in script
    assert '-SkipTests' not in script


def test_fix_does_not_modify_production_heartbeat_function_signature():
    assert 'async fn heartbeat(State(h): State<Arc<Hub>>, Extension(peer): Extension<ClientFingerprint>, body: Bytes) -> ApiResult<Json<Value>>' in SOURCE
    assert 'Ok(Json(json!({"support_id":p.support_id,"online":true})))' in SOURCE


def _load_repair():
    import importlib.util
    filename = ROOT / 'Repair-M28-HF2-Hub-Heartbeat.py'
    spec = importlib.util.spec_from_file_location('m28_hf2_repair', filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _unbound_fixture():
    return '''async fn foreground_host_offline_revokes_pending_sessions_and_prevents_new_requests() {
        heartbeat(
            State(hub.clone()),
            Extension(host_pin.clone()),
            Bytes::new(),
        )
        .await
        .expect("foreground sharing heartbeat");
        assert!(hub.is_online(&host.fingerprint).await);
    }
'''


def test_repair_accepts_multiline_rustfmt_source_and_is_idempotent(tmp_path):
    mod = _load_repair()
    root = tmp_path
    (root / 'Cargo.toml').write_text('[workspace]\nmembers=[]\n', encoding='utf-8')
    f = root / mod.RELATIVE
    f.parent.mkdir(parents=True)
    original = _unbound_fixture()
    f.write_text(original, encoding='utf-8')
    assert mod.repair(root, True) == 'needs-repair'
    assert mod.repair(root, False) == 'repaired'
    assert mod.repair(root, True) == 'already-fixed'
    assert f.with_name('server.rs.m28-hf2.bak').read_text(encoding='utf-8') == original
    content = f.read_text(encoding='utf-8')
    assert 'let heartbeat_response = heartbeat(' in content
    assert mod.ONLINE in content
    assert mod.SUPPORT in content
    assert f.read_text(encoding='utf-8') == content


def test_repair_rejects_unexpected_source_without_writing(tmp_path):
    mod = _load_repair()
    (tmp_path / 'Cargo.toml').write_text('[workspace]\nmembers=[]\n', encoding='utf-8')
    f = tmp_path / mod.RELATIVE
    f.parent.mkdir(parents=True)
    f.write_text('async fn noop() {}\n', encoding='utf-8')
    import pytest
    with pytest.raises(ValueError, match='Unknown Hub test revision'):
        mod.repair(tmp_path, False)
    assert f.read_text(encoding='utf-8') == 'async fn noop() {}\n'
    assert not f.with_name('server.rs.m28-hf2.bak').exists()


def test_repair_refuses_to_overwrite_existing_backup(tmp_path):
    mod = _load_repair()
    (tmp_path / 'Cargo.toml').write_text('[workspace]\nmembers=[]\n', encoding='utf-8')
    f = tmp_path / mod.RELATIVE
    f.parent.mkdir(parents=True)
    f.write_text(_unbound_fixture(), encoding='utf-8')
    backup = f.with_name('server.rs.m28-hf2.bak')
    backup.write_text('operator-backup\n')
    import pytest
    with pytest.raises(ValueError, match='backup'):
        mod.repair(tmp_path, False)
    assert backup.read_text() == 'operator-backup\n'
    assert f.read_text() == _unbound_fixture()
