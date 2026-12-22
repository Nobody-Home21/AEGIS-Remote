"""M27 HF3 reproducible regression checks; not substitutes for native Clippy.

See `cargo clippy --locked -p aegis-hub --all-targets -- -D warnings`
and the actual mTLS/relay integration tests for authoritative results.
"""
from __future__ import annotations

from quality.rust_contract import read_contract_text
from pathlib import Path
import re

from quality.rust_hub_clippy_preflight import check, hybrid_group_filter_count

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'crates/aegis-hub/src'


def source(file: str) -> str:
    return read_contract_text((SRC / file))


def test_known_hf2_strict_clippy_regressions_are_absent():
    assert check(ROOT) == []


def test_preflight_rejects_incomplete_project_root(tmp_path):
    assert check(tmp_path)


def test_explicit_crypto_provider_used_in_both_tls_configs():
    for file, side in [('server.rs', 'ServerConfig'), ('client.rs', 'ClientConfig')]:
        text = source(file)
        assert f'rustls::{side}::builder_with_provider(provider)' in text
        assert '.with_protocol_versions(&[&rustls::version::TLS13])?' in text
        assert 'let mut provider = rustls::crypto::aws_lc_rs::default_provider();' in text
        assert hybrid_group_filter_count(text) >= 1
        assert 'group.name() == rustls::NamedGroup::X25519MLKEM768' in text
        assert 'builder_with_protocol_versions(' not in text
        assert 'rustls::crypto::ring::default_provider()' not in text


def test_explicit_aws_lc_webpki_client_cert_verifier_and_required_mtls():
    text = source('server.rs')
    assert 'WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))' in text
    assert '.with_client_cert_verifier(verifier)' in text
    assert '.with_single_cert(certificates, key)?' in text
    assert 'WebPkiClientVerifier::builder(' not in text


def test_private_hub_ca_only_trust_for_rest_and_relay_clients():
    text = source('client.rs')
    assert '.tls_built_in_root_certs(false)' in text
    assert '.add_root_certificate(root)' in text
    assert '.min_tls_version(reqwest::tls::Version::TLS_1_3)' in text
    assert 'let mut roots = RootCertStore::empty();' in text
    assert '.with_root_certificates(roots)' in text
    assert '.https_only(true)' in text
    assert '.redirect(reqwest::redirect::Policy::none())' in text
    assert 'danger_accept_invalid_certs' not in text


def test_no_deprecated_rustls_or_known_redundant_ledger_returns():
    text = source('ledger.rs')
    assert 'use anyhow::{ensure, Context, Result};' in text
    assert 'bail!' not in text
    assert 'Ok(serde_json::from_slice(data).context(' not in text
    assert 'serde_json::from_slice(data).context("unsupported JSON shape")' in text
    assert 'Ok(opts.open(path).with_context(' not in text
    assert 'opts.open(path).with_context(' in text


def test_disabled_identity_revoke_has_one_scope_combined_condition():
    text = source('pki.rs')
    assert re.search(r'if\s+\(session\.host_key == fingerprint \|\| session\.technician_key == fingerprint\)\s*&&\s*session\.phase\.active\(\)', text)
    assert not re.search(r'if session\.host_key == fingerprint.*?\{\s*if session\.phase\.active\(\)', text, re.S)
    assert 'session.phase = SessionPhase::Revoked;' in text


def test_active_sessions_cannot_survive_disabled_identities():
    text = source('model.rs')
    assert '!session.phase.active() || (!host.disabled && !tech.disabled)' in text
    assert '"disabled identity retains an active session"' in text
    assert '"disabled Host cannot retain an active pending session"' in text
    assert '"disabled technician cannot retain an active session"' in text
    assert '"terminal session remains auditable after credential disable"' in text


def test_approved_relay_transport_requires_attended_p384_key():
    text = source('model.rs')
    assert 'session.phase != SessionPhase::HostApprovedTransportOnly || !session.attended_public_key.is_empty()' in text
    assert '"Host-approved session missing attended identity"' in text
    assert 'attended_fingerprint(&session.attended_public_key)? == session.attended_fingerprint' in text
    assert '"approved transport requires a verified attended Host key"' in text


def test_bidirectional_durable_idempotency_and_replay_binding_retained():
    text = source('model.rs')
    assert 'self.requests.get(&replay_key) == Some(id)' in text
    assert '"orphaned replay marker"' in text
    assert '"replay marker scope or request binding mismatch"' in text
    assert 'audit_hash(item)' in text


def test_ledger_updates_continue_to_fail_stop_after_commit_failure():
    text = source('ledger.rs')
    assert 'guard.failed = true;' in text
    assert '"fatal durable commit failure; process must stop"' in text
    assert '"single writer already running, or stale lock requires investigation"' in text
    assert 'fn replay_cannot_be_reset_by_reinitialization()' in text


def test_strict_json_no_last_value_wins_on_sensitive_http_actions():
    text = source('server.rs')
    assert 'crate::ledger::strict_json(body)' in text
    assert text.count('strict_request_body(&headers, &body)?') == 3
    assert 'let rule: crate::model::AccessRule = strict_request_body' in text
    assert '"invalid or ambiguous JSON fields"' in text
    assert 'async fn create_session(' in text and 'let input: SessionRequest = strict_request_body' in text
    assert 'async fn decide(' in text and 'let decision: HostDecision = strict_request_body' in text
    assert 'Json(input): Json<SessionRequest>' not in text
    assert 'Json(decision): Json<HostDecision>' not in text


def test_json_rejects_duplicate_content_type_headers_and_wrong_media_types():
    text = source('server.rs')
    assert 'headers.get_all(header::CONTENT_TYPE).iter().count() != 1' in text
    assert 'StatusCode::UNSUPPORTED_MEDIA_TYPE' in text
    assert '"one application/json Content-Type required"' in text
    assert 'fn duplicate_json_and_wrong_content_types_are_rejected_before_authorization()' in text
    assert '"duplicate Content-Type headers cannot alter security parsing"' in text


def test_session_request_body_remains_bounded_and_http_origin_unprivileged():
    text = source('server.rs')
    assert 'DefaultBodyLimit::max(2048)' in text
    assert 'validate_relay_origin(&headers)?;' in text
    assert 'headers.contains_key(header::ORIGIN)' in text
    assert 'h.principal(&peer).await?' in text
    assert 'with_upgrades()' in text


def test_relay_both_participants_revoked_on_end():
    text = source('server.rs')
    assert 'self.revoke_after_disconnect(&id).await;' in text
    assert 'approved_relay_session(&self, &id)' in text
    assert 'self.close_relay(&id).await;' in text
    assert 'let connection_slots = Arc::new(Semaphore::new(128));' in text


def test_previous_binaries_cannot_be_mistaken_for_successful_new_build():
    text = (ROOT/'installer/Build-M27-Rust-Hub.ps1').read_text(encoding='utf-8')
    assert "foreach ($oldName in @('aegis-hub.exe', 'aegis-link.exe', 'aegis-hub', 'aegis-link', 'SHA256.json'))" in text
    assert "BUILD_NOT_VALIDATED.txt" in text
    assert text.index("[IO.File]::WriteAllText($incomplete") < text.index("foreach ($oldName")
    assert "Remove-Item -LiteralPath $incomplete -ErrorAction Stop" in text
    assert 'cargo.exe clippy --locked -p aegis-hub --all-targets -- -D warnings' in text
    assert 'cargo.exe test --locked -p aegis-hub --all-targets' in text
    assert 'cargo.exe build --locked --release -p aegis-hub' in text
    assert '-SkipTests' not in text


def test_source_preflight_is_before_native_cargo_on_windows_and_ci():
    script = (ROOT/'installer/Build-M27-Rust-Hub.ps1').read_text(encoding='utf-8')
    assert 'quality.rust_hub_clippy_preflight' in script
    assert script.index('quality.rust_hub_clippy_preflight') < script.index('cargo.exe test --locked')
    ci = (ROOT/'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text(encoding='utf-8')
    assert 'quality.rust_hub_clippy_preflight' in ci
    assert ci.index('quality.rust_hub_clippy_preflight') < ci.index('cargo clippy --locked -p aegis-hub')


def test_no_clippy_deprecation_suppression_added():
    for file in ['model.rs','ledger.rs','client.rs','pki.rs','server.rs']:
        text = source(file)
        assert '#[allow(deprecated)]' not in text
        assert '#[allow(unused_imports)]' not in text
        assert '#[allow(clippy::needless_question_mark)]' not in text
        assert '#[allow(clippy::collapsible_if)]' not in text


def test_rust_only_runtime_and_no_retired_go_service():
    assert not (ROOT / 'services').exists()
    assert not list((ROOT / 'crates').rglob('*.go'))
    assert (ROOT / 'crates/aegis-hub/src/bin/aegis-hub.rs').is_file()
    assert (ROOT / 'crates/aegis-hub/src/bin/aegis-link.rs').is_file()
