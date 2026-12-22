"""M53 regression contracts and independent lifecycle oracle.

Python checks are source-oriented only. The two authored Rust unit tests in
`server/managed/relay.rs` require a native Cargo run before acceptance.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
from quality.rust_contract import read_contract_text
import subprocess
import sys
import shutil
import threading
from concurrent.futures import ThreadPoolExecutor
from itertools import permutations

import pytest

ROOT = Path(__file__).resolve().parents[2]
RELAY = ROOT / "crates/aegis-hub/src/server/managed/relay.rs"


def source() -> str:
    return read_contract_text(RELAY,encoding="utf-8")


def method_body(text: str, method: str) -> str:
    needle = f"fn {method}("
    pos = text.index(needle)
    brace = text.index("{", pos)
    depth = 0
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[brace : i + 1]
    raise AssertionError(f"incomplete Rust body: {method}")


def test_signed_websocket_actor_is_preserved_by_m53():
    s = source()
    assert 'authenticated(&h, &headers, &Bytes::new(), "GET", &route)?' in s
    assert 'h.relay_socket(id, actor.id, role, socket).await' in s
    assert 'expected == &participant' in s
    assert 'headers.contains_key(header::ORIGIN)' in s
    assert 'fn pairing_policy(managed: &ManagedState' in s
    assert 'request.target_id == signed_host_id' in s


def test_join_requires_unused_and_unexpired_one_use_id():
    s = source()
    check = method_body(s, "relay_stage_allows")
    assert '!consumed && &session.expires_at > now' in check
    assert 'session.phase == ManagedConnectPhase::ConsentedTransportOnly' in check
    assert 'session.access_mode == ManagedAccessMode::Attended' in check
    assert '!session.endpoint_password_checked' in check
    may_attach = method_body(s, 'may_attach')
    assert 'managed.consumed_relay_requests.contains(id)' in may_attach
    assert 'relay_stage_allows(session, consumed, joining, &now)' in may_attach
    assert 'managed.permits_request(' in may_attach


def test_live_forwarding_requires_durable_marker_not_original_90_second_window():
    stage = method_body(source(), 'relay_stage_allows')
    assert 'let stage = if joining {' in stage
    assert '} else {\n        consumed\n    };' in stage
    assert '!consumed && &session.expires_at > now' in stage
    assert 'relay_state_requires_durable_one_use_commit_for_live_forwarding' in source()
    assert 'while self.may_attach(&id, &participant, technician, false)' in source()


def test_stale_room_removal_is_pointer_identity_scoped():
    helper = method_body(source(), 'take_matching_room')
    assert 'Arc::ptr_eq(active, room)' in helper
    assert 'rooms.remove(id)' in helper
    assert helper.index('Arc::ptr_eq') < helper.index('rooms.remove(id)')
    close = method_body(source(), 'close_relay')
    assert 'take_matching_room(&mut entries, id, room)' in close
    assert 'let Some(current) = removed else { return; };' in close
    assert close.index('let Some(current)') < close.index('current.lock().await.stop.send_replace(true)')
    assert close.index('let Some(current)') < close.index('self.ledger.update(|state|')


def test_room_pairing_serializes_against_teardown_and_still_uses_m52_atomic_ledger():
    s = source()
    commit = method_body(s, 'consume_registered_room')
    assert 'let entries = self.relays.lock().await;' in commit
    assert 'Arc::ptr_eq(active, room)' in commit
    assert 'let guard = room.lock().await;' in commit
    assert '*guard.stop.borrow() || !*guard.ready.borrow()' in commit
    assert 'self.consume_once(id, signed_host_id)' in commit
    assert commit.index('let entries') < commit.index('let guard') < commit.index('self.consume_once(')
    actual = method_body(s, 'consume_once')
    assert 'pairing_policy(&state.managed, id, signed_host_id, &now)?;' in actual
    assert actual.index('pairing_policy(') < actual.index('state.managed.consumed_relay_requests.insert')
    assert 'self.consume_registered_room(&id, &participant, &room).await' in s


def test_relay_closure_always_carries_own_room_reference():
    s = source()
    body = method_body(s, 'relay_socket')
    assert 'self.close_relay(&id, &room).await;' in body
    assert 'self.close_relay(&id).await' not in body
    assert 'stale_room_teardown_never_closes_a_new_registered_room' in s
    assert 'relay_state_requires_durable_one_use_commit_for_live_forwarding' in s


def test_m53_changes_only_the_managed_relay_rust_source_against_m52(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    base = json.loads((ROOT / 'M52_SOURCE_BASELINE.json').read_text(encoding='utf8'))
    files = base['rust_files']
    actual = {str(p.relative_to(ROOT)) for p in ROOT.rglob('*.rs')}
    assert len(files) == 82
    assert actual == set(files)
    changed = [name for name, digest in files.items()
               if sha256((ROOT / name).read_bytes()).hexdigest() != digest]
    # M55 builds on M54; only its three explicit workflow/attended files may
    # diverge in addition to M53's preserved server relay change.
    expected = ['crates/aegis-attended/src/main.rs',
                'crates/aegis-hub/src/bin/aegis-link.rs',
                'crates/aegis-hub/src/managed_relay.rs',
                'crates/aegis-hub/src/server/managed/relay.rs']
    if (ROOT / 'M56_RELEASE_GATES.json').exists():
        expected.append('crates/aegis-ui/src/bin/viewer_lab.rs')
    if (ROOT / 'M57_RELEASE_GATES.json').exists():
        expected.insert(0,'crates/aegis-attended/src/lib.rs')
    assert changed == expected
    m53 = json.loads((ROOT / 'M53_SOURCE_BASELINE.json').read_text(encoding='utf8'))
    assert sha256((ROOT / 'crates/aegis-hub/src/server/managed/relay.rs').read_bytes()).hexdigest() == (m53['rust_files']['crates/aegis-hub/src/server/managed/relay.rs'])
    assert len(base['source_files']) == 608


def test_sensitive_legacy_mtls_and_ledger_files_remain_unchanged(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    pinned = json.loads((ROOT / 'M51_UNCHANGED_BASELINE.json').read_text())['files']
    for filename, digest in pinned.items():
        assert sha256((ROOT / filename).read_bytes()).hexdigest() == digest, filename
    server = read_contract_text((ROOT / 'crates/aegis-hub/src/server.rs'))
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in server
    managed = read_contract_text((ROOT / 'crates/aegis-hub/src/server/managed.rs'))
    assert 'if relay_enabled { router.merge(relay::routes()) } else { router }' in managed
    assert 'experimental-managed-relay' in (ROOT / 'crates/aegis-hub/Cargo.toml').read_text()


@dataclass(frozen=True)
class Stage:
    joining: bool = True
    consumed: bool = False
    expired: bool = False
    consented: bool = True
    attended: bool = True
    password_checked: bool = False


def allowed(s: Stage) -> bool:
    """Independent decision table; NOT a call to native Rust policy."""
    return (s.consented and s.attended and not s.password_checked
            and ((s.joining and not s.consumed and not s.expired)
                 or (not s.joining and s.consumed)))


@pytest.mark.parametrize('mutation', [
    {'consumed': True}, {'expired': True}, {'consented': False},
    {'attended': False}, {'password_checked': True},
    {'joining': False},
])
def test_prejoin_independent_state_oracle_rejects_illegal_transition(mutation):
    assert allowed(Stage())
    assert not allowed(replace(Stage(), **mutation))


@pytest.mark.parametrize('mutation', [
    {'consumed': False}, {'consented': False},
    {'attended': False}, {'password_checked': True}, {'joining': True},
])
def test_active_relay_oracle_fails_closed_after_state_mutation(mutation):
    active = Stage(joining=False, consumed=True, expired=True)
    assert allowed(active)  # Joining has expired, but the established session has not.
    assert not allowed(replace(active, **mutation))


def test_teardown_concurrency_oracle_never_evicts_replacement():
    """Pure concurrent model, not a native Rust execution."""
    old = object()
    new = object()
    for events in permutations(('install_new', 'close_old', 'close_new')):
        registry = {'request': old}
        for event in events:
            if event == 'install_new':
                registry['request'] = new
            if event == 'close_old' and registry.get('request') is old:
                registry.pop('request', None)
            if event == 'close_new' and registry.get('request') is new:
                registry.pop('request', None)
        if events.index('install_new') < events.index('close_old') and events.index('close_new') < events.index('install_new'):
            # The old close ran after new room registration: no eviction.
            assert registry.get('request') is new

    registry = {'request': old}
    lock = threading.Lock()
    new_is_installed = threading.Event()
    def reconnect():
        with lock:
            registry['request'] = new
            new_is_installed.set()
    def stale_teardown():
        assert new_is_installed.wait(3)
        with lock:
            if registry.get('request') is old:
                registry.pop('request', None)
    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = [pool.submit(stale_teardown) for _ in range(100)]
        reconnect()
        for f in futures:
            f.result(timeout=3)
    assert registry['request'] is new


def test_release_gate_cannot_be_promoted_to_production_even_with_optimized_python(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    # Historical lifecycle contract is retained, but M54's cumulative gate
    # validates the now-extended source inventory.
    gate = ROOT / ('tools/m57_release_gate.py' if (ROOT/'M57_RELEASE_GATES.json').exists() else 'tools/m56_release_gate.py' if (ROOT/'M56_RELEASE_GATES.json').exists() else 'tools/m54_release_gate.py')
    for flags in ((), ('-O',)):
        p = subprocess.run([sys.executable, *flags, str(gate), '--root', str(ROOT),
                            '--require-production'], capture_output=True,
                           text=True, timeout=12)
        assert p.returncode == 3, p.stdout + p.stderr
        assert 'NO-GO' in p.stdout


def test_release_gate_rejects_forged_status_when_provided_a_complete_source(tmp_path):
    """Copy the complete tree and forge a production gate without touching source."""
    tree = tmp_path / 'm54'
    shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns(
        '.pytest_cache', '__pycache__', '*.pyc'))
    gate_file = tree / ('M57_RELEASE_GATES.json' if (tree/'M57_RELEASE_GATES.json').exists() else 'M56_RELEASE_GATES.json' if (tree/'M56_RELEASE_GATES.json').exists() else 'M54_RELEASE_GATES.json')
    forged = json.loads(gate_file.read_text())
    forged['status'] = 'GO'
    gate_file.write_text(json.dumps(forged))
    gate_program = tree / ('tools/m57_release_gate.py' if (tree/'M57_RELEASE_GATES.json').exists() else 'tools/m56_release_gate.py' if (tree/'M56_RELEASE_GATES.json').exists() else 'tools/m54_release_gate.py')
    result = subprocess.run([sys.executable, str(gate_program),
                             '--root', str(tree)], capture_output=True,
                            text=True, timeout=12)
    assert result.returncode == 3
    assert 'production' in result.stderr.lower() or 'NO-GO' in result.stderr
