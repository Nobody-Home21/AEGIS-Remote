"""M12 *structural* contracts only. These never compile or execute Rust."""
from pathlib import Path
from quality.rust_contract import read_contract_text
import re
import tomllib
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[2]
def read(rel):return read_contract_text(ROOT/rel, encoding='utf-8')

def test_nsis_current_release_version_consistent_across_windows_artifacts():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'version')

def test_healthz_works_with_normal_loopback_http_11_host_header():
    code=read('crates/aegis-service/src/main.rs')
    assert '"127.0.0.1:34918"' in code
    assert '"localhost:34918"' in code
    assert 'Host: localhost.evil:34918' in code
    assert 'Host: 127.0.0.1:8080' in code
    assert "Host: 127.0.0.1:34918" in code
    assert '127.0.0.1:34918/healthz' in read('installer/Verify-Windows.ps1')

def test_stop_is_host_owned_not_controller_request():
    s=read('crates/aegis-attended/src/lib.rs')
    assert '#[derive(Clone, Default)]' in s and 'pub struct StopSignal' in s
    assert 'serve_one_with_stop' in s and 'stop.check()' in s
    assert 'host.check_active' in s
    cli=read('crates/aegis-attended/src/main.rs')
    assert 'Type STOP then Enter' in cli and 'start_stop_console(stop.clone())' in cli
    assert 'serve_one_with_stop' in cli
    assert 'pub enum Command' in read('crates/aegis-wire/src/lib.rs')
    assert 'StopSharing' not in read('crates/aegis-wire/src/lib.rs')

def test_network_listener_cannot_outlive_pairing_grant():
    s=read('crates/aegis-attended/src/lib.rs')
    assert 'pending.set_nonblocking(true)?' in s
    assert 'permit.validate(Instant::now())?' in s
    assert 'thread::sleep(POLL_INTERVAL)' in s
    assert 'None if bind.is_loopback() && peer.is_loopback()' in s
    assert 'check_host_network(bind, peer.ip(), expected_controller)?' in s
    assert 'serve_one_with_network_scope(listener, identity, permit, HostBackends::new(capture, input, guard), stop, None, None)' in s

def test_network_timeouts_cannot_discard_partial_frames():
    s=read('crates/aegis-attended/src/lib.rs')
    assert 'impl<F: FnMut() -> io::Result<()>> Read for GuardedReader' in s
    assert 'receive_command_limited(&mut monitored, &mut keys, 4096)' in s
    assert 'checked_reader_preserves_fragmented_frame_across_timeouts' in s

def test_sizes_rejected_before_allocating_payloads():
    w=read('crates/aegis-wire/src/lib.rs')
    assert 'pub fn read_with_limit' in w
    assert w.index('if len > limit') < w.index('let mut payload = vec![0u8; len]')
    s=read('crates/aegis-attended/src/lib.rs')
    for name in ('MAX_HANDSHAKE_BYTES','MAX_ENCRYPTED_BYTES','Frame::read_with_limit'):
        assert name in s
    assert 'Frame::read_with_limit(socket, 128)' in s

def test_rust_negative_regressions_present_not_falsely_recorded_as_pass():
    s=read('crates/aegis-attended/src/lib.rs')
    for n in ('local_stop_interrupts_pending_accept_without_remote_peer',
              'local_stop_interrupts_partial_handshake',
              'screen_lock_terminates_authenticated_idle_session',
              'permit_expiry_closes_unclaimed_listener'):
        assert n in s
    doc=read('m12/docs/IMPLEMENTATION_STATUS.md')
    assert 'not executed' in doc.lower()
    assert 'SOURCE_ONLY_EXPERIMENTAL_NOT_PRODUCTION' in doc

def test_nsis_current_release_installer_still_blocks_production_and_keeps_remote_unavailable():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'payload')

def test_current_windows_gate_script_retains_evidence_and_fail_closed_gates():
    script=read('installer/Invoke-M12-EngineeringGates.ps1')
    for token in ("milestone='M12'", "version='3.0.0'", 'cargo.exe',
                  'windows-execution.json','loopback_smoke_passed', 'production_ready=$false'):
        assert token in script
    assert 'm12/quality/' in script
