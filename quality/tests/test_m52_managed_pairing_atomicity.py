"""M52 signed actor / atomic pairing security source regression tests.

IMPORTANT: Python executes the verification logic and source contracts only.
Feature-gated Rust unit tests are authored in relay.rs but require cargo.
"""
from __future__ import annotations
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
from quality.rust_contract import read_contract_text
import re
import subprocess
import sys

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[2]
RELAY = ROOT / "crates/aegis-hub/src/server/managed/relay.rs"
MANAGED = ROOT / "crates/aegis-hub/src/server/managed.rs"
CONSENT = ROOT / "crates/aegis-hub/src/server/managed/consent.rs"


def src():
    return read_contract_text(RELAY,encoding="utf8")


def method_body(contents: str, name: str) -> str:
    start = contents.index(f"fn {name}(")
    brace = contents.index("{", start)
    depth = 0
    for pos in range(brace, len(contents)):
        if contents[pos] == "{":
            depth += 1
        elif contents[pos] == "}":
            depth -= 1
            if not depth:
                return contents[brace : pos + 1]
    raise AssertionError("incomplete method body " + name)


def test_m52_signed_actor_survives_actual_websocket_upgrade():
    source = src()
    handler = source[source.index("async fn relay(") : source.index("fn pairing_policy(")]
    socket = source[source.index("async fn relay_socket(") : source.index("let room = {", source.index("async fn relay_socket("))]
    assert 'authenticated(&h, &headers, &Bytes::new(), "GET", &route)?' in handler
    assert "h.relay_socket(id, actor.id, role, socket).await" in handler
    assert "async fn relay_socket(self: Arc<Self>, id: String, participant: String," in socket
    assert "expected == &participant" in socket
    assert "if !bound_to_signed_actor || !self.may_attach(" in socket
    assert 'if technician { session.requester_id.clone() } else { session.target_id.clone() }' not in socket
    assert "headers.contains_key(header::ORIGIN)" in handler
    assert '"/api/v2/sessions/{id}/relay"' in handler


def test_m52_persisted_one_use_marker_cannot_beat_atomic_authorization():
    source = src()
    block = method_body(source, "consume_once")
    assert "self.ledger.update(|state|" in block
    assert "pairing_policy(&state.managed, id, signed_host_id, &now)?;" in block
    assert "state.managed.consumed_relay_requests.insert(id.to_owned())" in block
    assert "state.record(now, \"hub\", \"managed.relay.paired\", id)?" in block
    assert block.index("pairing_policy(") < block.index(".consumed_relay_requests.insert")
    assert "self.consume_registered_room(&id, &participant, &room).await" in source
    assert "self.consume_once(id, signed_host_id)" in source
    assert "let admitted = if role == PeerRole::Host" in source


def test_m52_atomic_policy_covers_all_security_invariants():
    policy = method_body(src(), "pairing_policy")
    for check in (
        "managed.connect_requests.get(id)",
        "request.access_mode == ManagedAccessMode::Attended",
        "request.phase == ManagedConnectPhase::ConsentedTransportOnly",
        "!request.endpoint_password_checked",
        "&request.expires_at > now",
        "request.target_id == signed_host_id",
        "!managed.consumed_relay_requests.contains(id)",
        "managed.permits_request(&request.requester_id,",
        "&request.target_id, request.access_mode, &request.scope, now)",
        "managed.devices.get(&request.requester_id)",
        "managed.devices.get(&request.target_id)",
        "!requester.disabled && !target.disabled",
        'requester.edition == "full"',
        'matches!(target.edition.as_str(), "host" | "full")',
        "requester.tenant == request.tenant",
        "target.tenant == request.tenant",
        "fresh(requester) && fresh(target)",
    ):
        assert check in policy, check


def test_existing_active_room_checks_revocation_and_preserves_no_session_cap():
    source = src()
    assert "while self.may_attach(&id, &participant, technician, false)" in source
    assert "tokio::time::sleep(Duration::from_secs(1)).await" in source
    assert "_ = stop.changed() => {}" in source
    assert 'session.access_mode == ManagedAccessMode::Attended' in source
    assert '!consumed && &session.expires_at > now' in source
    assert "self.close_relay(&id, &room).await" in source
    assert "Message::Ping(Bytes::new())" in source


def test_rust_native_feature_specific_negative_cases_are_authored():
    rust = src()
    for name in (
        "atomic_join_policy_accepts_only_matching_unconsumed_attended_request",
        "atomic_join_policy_denies_expired_consent_or_scope_escalation",
        "atomic_join_policy_denies_revocation_disablement_or_cross_tenant",
    ):
        assert f"fn {name}()" in rust
    rust_tests = rust[rust.index("#[cfg(test)]\nmod tests {") :]
    assert 'state.consumed_relay_requests.insert(id.clone())' in rust_tests
    assert 'state.devices.get_mut(&host).unwrap().disabled = true;' in rust_tests
    assert 'state.devices.get_mut(&host).unwrap().tenant = "other".into();' in rust_tests
    assert 'state.connect_requests.get_mut(&id).unwrap().access_mode = ManagedAccessMode::FullPassword;' in rust_tests


def test_m52_feature_default_and_legacy_server_were_not_reclassified(m57_snapshot):
    cargo = (ROOT / "crates/aegis-hub/Cargo.toml").read_text()
    server = read_contract_text((ROOT / "crates/aegis-hub/src/server.rs"))
    managed = read_contract_text(MANAGED)
    consent = read_contract_text(CONSENT)
    assert re.search(r"(?m)^default\s*=\s*\[\s*\]$", cargo)
    assert '#[cfg(feature = "experimental-managed-relay")]' in managed
    assert 'if relay_enabled { router.merge(relay::routes()) } else { router }' in managed
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in server
    assert '"remote_control_authorized":false' in consent
    assert '"relay_available":false' in consent
    for previous in ("M51_UNCHANGED_BASELINE.json",):
        baseline = json.loads((ROOT / previous).read_text())
        for name, expected in baseline["files"].items():
            assert hashlib.sha256((m57_snapshot / name).read_bytes()).hexdigest() == expected, name


def test_signed_upgrade_cannot_be_cross_used_by_other_host():
    # Executable P-384 confirmation of transcript binding. This is an
    # independent cryptography check, not a Rust WebSocket runtime test.
    controller = ec.generate_private_key(ec.SECP384R1())
    host = ec.generate_private_key(ec.SECP384R1())
    device = "1111111111111111"
    nonce = "abcdef0123456789" * 4
    timestamp = 1797312000
    route = "/api/v2/sessions/" + "a" * 32 + "/relay"
    empty_sha256 = hashlib.sha256(b"").hexdigest()
    transcript = f"AEGIS-M40-DEVICE-V1\n{device}\n{timestamp}\n{nonce}\nGET\n{route}\n{empty_sha256}\n".encode()
    signature = controller.sign(transcript, ec.ECDSA(hashes.SHA384()))
    controller.public_key().verify(signature, transcript, ec.ECDSA(hashes.SHA384()))
    for invalid in (
        transcript.replace(device.encode(), b"2222222222222222"),
        transcript.replace(b"GET\n", b"POST\n"),
        transcript.replace(b"/relay\n", b"/decision\n"),
    ):
        with pytest.raises(InvalidSignature):
            controller.public_key().verify(signature, invalid, ec.ECDSA(hashes.SHA384()))
    with pytest.raises(InvalidSignature):
        host.public_key().verify(signature, transcript, ec.ECDSA(hashes.SHA384()))


@dataclass(frozen=True)
class Oracle:
    signed_host: str = "2222222222222222"
    target: str = "2222222222222222"
    requester_edition: str = "full"
    target_edition: str = "host"
    tenant_request: str = "pilot"
    tenant_requester: str = "pilot"
    tenant_target: str = "pilot"
    allowed: bool = True
    scope_requested: str = "view"
    max_scope: str = "pointer"
    active_consent: bool = True
    password_checked: bool = False
    consumed: bool = False
    requester_disabled: bool = False
    target_disabled: bool = False
    requester_last_seen_sec: int = 0
    target_last_seen_sec: int = 0
    expires_sec: int = 90
    grant_expires_sec: int = 300
    access_mode: str = "attended"


def oracle(s: Oracle) -> bool:
    # Independent deterministic policy oracle for adversarial scenario matrix.
    # It cannot substitute for executing the actual Rust pairing_policy.
    return (
        s.signed_host == s.target
        and s.requester_edition == "full"
        and s.target_edition in {"full", "host"}
        and s.tenant_request == s.tenant_requester == s.tenant_target
        and s.allowed
        and s.active_consent
        and not s.password_checked
        and not s.consumed
        and not s.requester_disabled
        and not s.target_disabled
        and -30 <= s.requester_last_seen_sec < 90
        and -30 <= s.target_last_seen_sec < 90
        and s.expires_sec > 0
        and s.grant_expires_sec > 0
        and s.scope_requested in {"view", "pointer"}
        and (s.scope_requested == "view" or s.max_scope == "pointer")
        and s.access_mode == "attended"
    )


@pytest.mark.parametrize("mutation", [
    {"signed_host": "3333333333333333"},
    {"requester_edition": "quick"},
    {"target_edition": "quick"},
    {"tenant_requester": "other"},
    {"tenant_target": "other"},
    {"allowed": False},
    {"active_consent": False},
    {"password_checked": True},
    {"consumed": True},
    {"requester_disabled": True},
    {"target_disabled": True},
    {"requester_last_seen_sec": 90},
    {"target_last_seen_sec": 90},
    {"requester_last_seen_sec": -31},
    {"target_last_seen_sec": -31},
    {"expires_sec": 0},
    {"grant_expires_sec": 0},
    {"scope_requested": "pointer", "max_scope": "view"},
    {"access_mode": "full_password"},
    {"access_mode": "quick_password"},
])
def test_adversarial_pairing_oracle_rejects_individual_policy_mutation(mutation):
    base = Oracle()
    assert oracle(base)
    assert not oracle(replace(base, **mutation))


def test_release_gate_is_fail_closed_even_under_python_optimized_execution(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    gate = ROOT / "tools/m52_release_gate.py"
    for flags in ([], ["-O"]):
        check = subprocess.run(
            [sys.executable, *flags, str(gate), "--root", str(ROOT), "--require-production"],
            capture_output=True, text=True, timeout=12,
        )
        assert check.returncode == 3, check.stdout + check.stderr
        assert "NO-GO" in check.stdout


def _gate_fixture(tmp_path: Path) -> Path:
    """Minimum real-byte fixture for verifying gate tampering detection."""
    baseline = json.loads((ROOT / "M51_UNCHANGED_BASELINE.json").read_text())
    paths = set(baseline["files"]) | {
        "M51_UNCHANGED_BASELINE.json", "M52_RELEASE_GATES.json",
        "crates/aegis-hub/src/server/managed/relay.rs",
        "quality/tests/test_m52_managed_pairing_atomicity.py",
    }
    for path in paths:
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / path).read_bytes())
    return tmp_path


def test_m52_gate_rejects_forged_production_approval(tmp_path):
    root = _gate_fixture(tmp_path)
    gate_file = root / "M52_RELEASE_GATES.json"
    flags = json.loads(gate_file.read_text())
    flags["production_deployment_approved"] = True
    flags["status"] = "GO"
    gate_file.write_text(json.dumps(flags))
    result = subprocess.run([sys.executable, str(ROOT / "tools/m52_release_gate.py"),
                             "--root", str(root)], capture_output=True, text=True, timeout=8)
    assert result.returncode == 3
    assert "unverified release approval" in result.stderr
    assert "production_deployment_approved" in result.stderr


def test_m52_gate_rejects_signed_actor_binding_removal(tmp_path):
    root = _gate_fixture(tmp_path)
    relay = root / "crates/aegis-hub/src/server/managed/relay.rs"
    src = relay.read_text()
    assert "h.relay_socket(id, actor.id, role, socket).await" in src
    relay.write_text(src.replace("h.relay_socket(id, actor.id, role, socket).await",
                                 "h.relay_socket(id, role, socket).await"))
    result = subprocess.run([sys.executable, str(ROOT / "tools/m52_release_gate.py"),
                             "--root", str(root)], capture_output=True, text=True, timeout=8)
    assert result.returncode == 3
    assert "atomic pairing source missing" in result.stderr
