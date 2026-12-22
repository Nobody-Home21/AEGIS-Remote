"""M15 SOURCE CONTRACT checks, not native Rust execution.
The Rust tests in store.rs still need to compile and run via Cargo.
"""
from pathlib import Path
from quality.rust_contract import read_contract_text
import json
import tomllib
ROOT=Path(__file__).resolve().parents[2]

def read(rel):return read_contract_text(ROOT/rel, encoding='utf8')

def test_nsis_current_m15_workspace_and_distribution_have_consistent_versions():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'version')

def test_m15_coordinator_sessions_are_optional_but_never_active_without_enrollment():
    s=read('crates/aegis-coordinator/src/lib.rs')
    assert 'session_store_path: Option<PathBuf>' in s
    assert '#[serde(default)]' in s
    assert 'let restored = match &store' in s
    assert 'remote_ready: false' in s and 'unattended_enabled: false' in s
    assert 'StatusCode::NOT_IMPLEMENTED' in s
    store=read('crates/aegis-coordinator/src/store.rs')
    assert 'lock.try_lock()' in store
    assert 'fn two_coordinators_cannot_write_same_snapshot()' in store
    assert 'SessionPhase::PendingConsent' in s
    assert 's.technician == new.technician' in s
    assert 'TOO_MANY_REQUESTS' in s

def test_m15_atomic_store_fails_closed_on_foreign_or_corrupt_snapshot():
    s=read('crates/aegis-coordinator/src/store.rs')
    for requirement in (
        'const MAX_SNAPSHOT_BYTES: u64 = 4 * 1024 * 1024',
        'const MAX_SESSIONS: usize = 10_000',
        'Component::ParentDir', 'symlink_metadata',
        'serde_json::from_slice', 'snapshot.schema != 2',
        'snapshot.tenant != self.tenant',
        'validate_row(&row, &self.tenant, now)?',
        'Duplicate stored session ID',
        'write_all(&body)', 'sync_all()', 'fs::rename(&temporary,&self.path)',
        'create_new(true)', 'options.mode(0o600)',
        'if result.is_err() {let _=fs::remove_file(&temporary);}',
    ): assert requirement in s,requirement

def test_m15_disk_save_precedes_success_response():
    s=read('crates/aegis-coordinator/src/lib.rs')
    create=s[s.index('async fn request_session'):s.index('async fn list_sessions')]
    assert create.index('store.persist(&sessions)') < create.index('StatusCode::CREATED')
    assert '*sessions=previous' in create
    revoke=s[s.index('async fn revoke('):s.index('async fn not_enrolled')]
    assert revoke.index('s.phase=SessionPhase::Revoked') < revoke.index('store.persist(&sessions)')
    assert revoke.index('store.persist(&sessions)') < revoke.index('StatusCode::NO_CONTENT')
    assert 'existing.phase=original' not in revoke

def test_m15_rust_store_has_negative_invariants():
    s=read('crates/aegis-coordinator/src/store.rs')
    for name in ('durable_pending_roundtrip_and_revocation',
                 'corruption_and_tenant_mismatch_fail_closed',
                 'duplicate_ids_and_foreign_tenant_cannot_be_loaded',
                 'stale_sessions_do_not_resurrect',
                 'original_snapshot_survives_rejected_invalid_write',
                 'symlink_snapshot_and_insecure_directory_are_rejected'):
        assert 'fn '+name+'(' in s

def test_m15_viewer_bounded_control_and_desktop_guard_before_frame():
    viewer=read('crates/aegis-ui/src/bin/viewer_lab.rs')
    assert 'mpsc::sync_channel(16)' in viewer
    assert 'mpsc::sync_channel(3)' in viewer
    assert 'tx.try_send(WorkerEvent::Frame' in viewer
    assert 'stop.load(Ordering::Acquire)' in viewer
    assert 'self.displayed_frame=Some(frame_index)' in viewer
    assert 'frame_index:client.last_frame_index()' in viewer
    assert 'drop(client);' in viewer
    assert 'tx.try_send(WorkerCmd::Click' in viewer
    host=read('crates/aegis-attended/src/lib.rs')
    start=host.index('Command::ViewFrame => {')
    branch=host[start:host.index('cmd @ (Command::Pointer',start)]
    assert branch.index('host.check_active(Instant::now()).map_err(wrap)?') < branch.index('send_command(&mut socket, &mut keys, &Command::Frame')
    assert 'observed.zeroize()' in host
    assert 'pub fn click_at_frame(&mut self' in host
    assert 'displayed_frame > self.last_frame' in host
    assert 'click_at_frame(0,0,false,client.last_frame_index()+1)' in host

def test_nsis_current_m15_installer_refuses_reboot_pending_as_pass():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'smoke')

def test_m15_config_example_has_no_implicit_persistence():
    for p in (ROOT/'deploy').glob('coordinator.*example.json'):
        config=json.loads(p.read_text())
        assert config.get('session_store_path') in (None,'')
