"""Lightweight source regression guards (NOT a substitute for Go race integration)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HUB = ROOT / "services" / "aegis-hub"

def read(p: str) -> str:
    return (ROOT / p).read_text(encoding="utf-8")


def test_m26_has_both_real_cli_entries():
    assert (HUB / "cmd/aegis-hub/main.go").is_file()
    assert (HUB / "cmd/aegis-link/main.go").is_file()


def test_go_hub_no_external_dependencies():
    contents = (HUB / "go.mod").read_text()
    assert "module aegis.local/hub" in contents
    assert "require" not in contents


def test_go_hub_bind_mtls_tls13_and_role():
    code = read("services/aegis-hub/internal/hub/server.go")
    for value in ("tls.VersionTLS13", "tls.RequireAndVerifyClientCert", "r.TLS.VerifiedChains", "p.Fingerprint", "!entry.Disabled"):
        assert value in code


def test_rfc1918_udp_port_range_fixed_and_signed():
    lan = read("services/aegis-hub/internal/hub/attended_identity.go")
    for value in ("34920", "34927", "ecdsa.Verify", "IsRFC1918", "from.Port != expectedPort", "StableSupportID"):
        assert value in lan


def test_relay_is_approved_participants_only_and_ciphertext_opaque():
    relay = read("services/aegis-hub/internal/hub/relay.go")
    assert "sess.Phase != PhaseApproved" in relay
    assert "canSee(sess, actor)" in relay
    assert "http.Hijacker" in relay
    assert "io.CopyN" in relay
    assert "h.closeRelayLocked" in relay


def test_hub_session_contains_tenant_audit_revocation():
    server = read("services/aegis-hub/internal/hub/server.go")
    for value in ("PhaseRevoked", "RequestID", "replayKey", "tenant", "PhaseExpired", "h.closeRelayLocked"):
        assert value in server


def test_hub_requires_signed_live_host_identity_for_connector():
    src = read("services/aegis-hub/cmd/aegis-link/main.go")
    for value in ("hub.ProbeAttendedLAN", "hub.AttendedPublicKey", "fingerprint mismatch", "DecideWithHostKey", "AttendedPublicKey == \"\""):
        assert value in src


def test_legacy_m25_attended_engine_has_human_code_bridge():
    src = read("crates/aegis-attended/src/main.rs")
    assert 'b"AEGIS-ATTENDED-LAN-CODE-V1\\0"' in src
    assert "fn pairing_input_secret(" in src
    assert "invalid_code_cannot_become_a_pairing_secret" in src


def test_offline_enrollment_and_persistent_support_ids():
    src = read("services/aegis-hub/internal/hub/bootstrap.go")
    assert "func Enroll(" in src and "func RotateHost(" in src
    assert "StableSupportID" in src
    assert "pki" in src and "ca-key.pem" in src


def test_runtime_refuses_unpatched_go_except_loopback_dev():
    src = read("services/aegis-hub/internal/hub/runtime.go")
    assert "minor == 27 && patch >= 5" in src
    assert "allowDev && IsLoopbackListener(listen)" in src


def test_web_portal_separate_origin_and_real_api_no_cors():
    server = read("services/aegis-hub/internal/hub/server.go")
    js = read("services/aegis-hub/internal/hub/portal/app.js")
    assert "Content-Security-Policy" in server
    assert "/v1/self" in js and "/v1/devices" in js
    assert "innerHTML" not in js and "Access-Control-Allow-Origin" not in server


def test_no_test_enrollment_secrets_distributed_in_source():
    for file in HUB.rglob("*"):
        if file.is_file() and file.suffix in {".pem", ".pfx", ".p12", ".key"}:
            raise AssertionError(f"private enrollment artifacts in source: {file}")


def test_build_requires_patched_go_toolchain():
    ps = read("installer/Build-M26-Hub.ps1")
    assert "Go 1.27.5+ required" in ps
    assert "go test -race" in ps
    assert "go vet" in ps


def test_live_smoke_will_refuse_denied_transport():
    sh = read("services/aegis-hub/scripts/smoke-local.sh")
    assert '"$code" = 403' in sh
    assert '127.0.0.1' in sh and 'test' in sh or 'session' in sh


def test_gates_no_premature_production_approval():
    doc = read("docs/M26_HUB_ENGINEERING_ACCEPTANCE.md")
    assert "NO-GO" in doc
    assert "G3: NOT IMPLEMENTED" in doc
    assert "G4: NOT IMPLEMENTED" in doc
