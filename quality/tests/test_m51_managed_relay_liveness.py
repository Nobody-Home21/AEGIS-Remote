"""M51 negative source/security contracts: not equivalent to compiling Rust."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
from quality.rust_contract import read_contract_text
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def source(path: str) -> str:
    return read_contract_text((ROOT / path),encoding="utf-8")


def test_signed_presence_is_automatic_and_covers_both_socket_roles():
    src = source("crates/aegis-hub/src/managed_relay.rs")
    assert "pub async fn with_verified_presence<T, F>" in src
    assert src.count("with_verified_presence(config_path, async {") >= 3
    assert "crate::managed_client::heartbeat(config_path)" in src
    assert "tokio::select!" in src
    assert "result = renew_presence(config_path) => match result" in src
    assert "result = activity => result" in src
    assert "last_verified.elapsed() >= PRESENCE_FAILURE_BUDGET" in src
    assert 'anyhow::bail!("managed presence renewal failed; stopping encrypted bridge")' in src


def test_presence_lifetime_is_bounded_below_90_second_lease():
    src = source("crates/aegis-hub/src/managed_relay.rs")
    assert "PRESENCE_PERIOD: Duration = Duration::from_secs(25)" in src
    assert "PRESENCE_FAILURE_BUDGET: Duration = Duration::from_secs(70)" in src
    assert "Duration::from_secs(10)" in src
    assert "last_verified = tokio::time::Instant::now()" in src
    assert "tokio::time::MissedTickBehavior::Delay" in src
    assert "fn signed_presence_worker_renews_well_before_server_lease()" in src
    server = source("crates/aegis-hub/src/server/managed.rs")
    assert "ChronoDuration::seconds(90)" in server


def test_foreground_roles_cannot_be_implicitly_promoted():
    src = source("crates/aegis-hub/src/managed_relay.rs")
    assert "require_edition(config_path, true)?" in src
    assert "require_edition(config_path, false)?" in src
    assert 'cfg.edition == "full"' in src
    assert 'matches!(cfg.edition.as_str(), "full" | "host")' in src
    assert "crate::model::valid_support_id(&cfg.device_id)" in src
    assert "bind.ip().is_loopback()" in src
    assert "endpoint.ip().is_loopback()" in src


def test_idle_relays_get_ping_with_dead_peer_watchdog_and_no_total_cap():
    src = source("crates/aegis-hub/src/server/managed/relay.rs")
    assert "_ = keepalive.tick() => Message::Ping(Bytes::new())" in src
    assert src.index("_ = keepalive.tick() => Message::Ping(Bytes::new())") < src.index("message = receive.recv() => match message")
    assert "Duration::from_secs(25)" in src
    assert "timeout(Duration::from_secs(75), inbound.next())" in src
    assert "Message::Pong(_) => continue" in src
    assert "tokio::time::MissedTickBehavior::Delay" in src
    assert "while self.may_attach(&id, &participant, technician, false)" in src
    assert "!consumed && &session.expires_at > now" in src
    assert "Message::Binary(bytes)" in src
    assert "Message::Close(_) => break" in src


def test_session_password_portal_and_old_mtls_do_not_get_control_from_relay():
    relay = source("crates/aegis-hub/src/server/managed/relay.rs")
    cfg = source("crates/aegis-hub/src/pki.rs")
    assert "session.access_mode == ManagedAccessMode::Attended" in relay
    assert "headers.contains_key(header::ORIGIN)" in relay
    assert "session.endpoint_password_checked" in relay
    assert '"https://aegis.securegatewaylabs.com/"' in cfg
    assert 'cfg!(feature = "experimental-managed-relay")' in cfg
    assert "self.quick_guest_tenant.is_none()" in cfg
    assert "SelfSigned" not in relay


def test_m50_sensitive_paths_unchanged_bit_for_bit(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    old = json.loads(source("M51_UNCHANGED_BASELINE.json"))
    assert len(old["files"]) >= 10
    for name, expected in old["files"].items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == expected, name


def test_production_gate_stays_no_go_even_with_python_optimization(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    cmd = ROOT / "tools/m51_release_gate.py"
    for flags in ([], ["-O"]):
        checked = subprocess.run([sys.executable, *flags, str(cmd), "--root", str(ROOT),
                                  "--require-production"], capture_output=True, text=True, timeout=12)
        assert checked.returncode == 3
        assert "NO-GO" in checked.stdout


def test_production_gate_fails_on_tampered_evidence(tmp_path):
    # Copy only the minimal expected files while falsifying one release gate.
    gates = json.loads(source("M51_RELEASE_GATES.json"))
    gates["production_deployment_approved"] = True
    (tmp_path / "M51_RELEASE_GATES.json").write_text(json.dumps(gates))
    baseline = json.loads(source("M51_UNCHANGED_BASELINE.json"))
    (tmp_path / "M51_UNCHANGED_BASELINE.json").write_text(json.dumps(baseline))
    # Supply all real baseline evidence, so rejection must arise from the
    # forged production status rather than an unrelated missing source file.
    for name in baseline["files"]:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())
    for name in ("crates/aegis-hub/src/managed_relay.rs",
                 "crates/aegis-hub/src/server/managed/relay.rs"):
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())
    checked = subprocess.run([sys.executable, str(ROOT / "tools/m51_release_gate.py"),
                              "--root", str(tmp_path)], capture_output=True, text=True, timeout=12)
    assert checked.returncode == 3
    assert "production_deployment_approved" in checked.stderr
