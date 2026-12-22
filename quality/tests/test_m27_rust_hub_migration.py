"""Contracts for Rust-only runtime; Rust unit and mTLS tests are authoritative."""
from quality.rust_contract import read_contract_text
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
HUB = ROOT / 'crates/aegis-hub'

def source(name):
    return read_contract_text((HUB / 'src' / name))

def test_no_go_language_product_sources_or_build_requirements():
    assert not list(ROOT.rglob('*.go'))
    assert not list(ROOT.rglob('go.mod'))
    assert not list(ROOT.rglob('go.sum'))
    build = (ROOT / 'installer/Build-M27-Rust-Hub.ps1').read_text()
    assert 'cargo.exe build' in build and 'cargo.exe clippy' in build
    assert 'Patched Go toolchain is required' not in build
    assert '"crates/aegis-hub"' in (ROOT / 'Cargo.toml').read_text()

def test_full_and_connector_are_rust_application_binaries():
    manifest = (HUB / 'Cargo.toml').read_text()
    assert 'name = "aegis-hub"' in manifest
    assert 'name = "aegis-link"' in manifest
    for path in ['bin/aegis-hub.rs', 'bin/aegis-link.rs']:
        assert (HUB / 'src' / path).is_file()
    assert 'tokio-rustls' in manifest and 'axum' in manifest

def test_tls_only_authenticates_public_key_pin_and_roles():
    server = source('server.rs')
    for token in ['WebPkiClientVerifier', 'ClientFingerprint', 'peer_certificates()',
                  'certificate_spki', 'with_client_cert_verifier', 'principal(&peer)',
                  'req.extensions_mut().insert(identity.clone())']:
        assert token in server
    assert 'Access-Control-Allow-Origin' not in server
    # Managed v2 enrollment is an explicit opt-in certificate-free identity
    # path, but legacy relay and web routes MUST retain the mTLS guard.
    assert 'let verifier = if managed_enabled {' in server
    assert 'builder.allow_unauthenticated().build()?' in server
    assert 'builder.build()?' in server
    assert 'let tls = load_server_tls(&config, managed_ledger.is_some())?;' in server
    assert 'async fn require_legacy_certificate(' in server
    assert 'request.extensions().get::<ClientFingerprint>().is_none()' in server
    assert server.count('.layer(middleware::from_fn(require_legacy_certificate))') >= 2

def test_durable_ledger_and_replay_protection():
    ledger = source('ledger.rs')
    model = source('model.rs')
    for token in ['create_new(true)', 'failed: bool', 'sess.phase = SessionPhase::Revoked',
                  'strict_json', 'Sha256::digest', 'write_atomic', 'single writer']:
        assert token in ledger
    for token in ['MAX_REQUESTS', 'requests: BTreeMap', 'audit_hash', 'audit chain broken',
                  'support_id', 'technician_key', 'approved_control']:
        assert token in model

def test_relay_is_certificate_and_consent_scoped():
    server = source('server.rs')
    assert 'SessionPhase::HostApprovedTransportOnly' in server
    assert 'can_see(&s, &p)' in server
    assert 'relay_socket' in server and 'close_relay' in server
    assert 'bytes.len() <= 256 * 1024' in server
    assert 'Duration::from_secs(75), inbound.next()' in server
    assert 'item.relay_started = true' in server
    assert 'mpsc::channel(16)' in server and 'timeout(STALL, send)' in server
    assert 'timeout(STALL, outbound.send(packet))' in server and 'stop.changed()' in server
    assert 'host_identity_sec1' in server and 'attended_fingerprint' in server

def test_offline_enrollment_rotation_and_temporary_lan_key():
    pki = source('pki.rs')
    link = source('bin/aegis-link.rs')
    assert 'pub fn bootstrap' in pki and 'pub fn enroll' in pki and 'pub fn rotate_host' in pki
    assert 'private_read' in pki and 'client-key.pem' in pki
    assert 'aegis_lan::discover' in link
    assert 'APPROVE VIEW' in link and 'APPROVE CONTROL' in link
    assert 'Signed LAN invitation' in link
    assert 'secret' not in source('client.rs').split('pub async fn request')[1].split('pub async fn session')[0]

def test_compiled_rust_security_tests_exist():
    tests = read_contract_text((HUB / 'tests/rust_hub_mtls.rs'))
    for word in ['real_mtls_support_id_enrollment_tenant_and_consent_denial',
                 'offline_enrollment_and_rotation', 'cross-tenant', 'session']:
        assert word in tests

def test_migration_has_no_go_runtime_container_or_ci_job():
    ci = (ROOT / 'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text()
    assert 'actions/setup-go' not in ci
    assert 'cargo test --locked -p aegis-hub' in ci
    docker = (ROOT / 'deploy/rust-hub/Dockerfile').read_text()
    assert 'cargo build --locked --release -p aegis-hub' in docker
    assert 'FROM rust:' in docker


def test_legacy_m26_ledger_fixture_checksum_and_audit_chain():
    import hashlib, json
    fixture = HUB / 'tests/fixtures/m26_go_v1_ledger.json'
    parsed = json.loads(fixture.read_bytes())
    payload = json.dumps(parsed['payload'], separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    assert hashlib.sha256(payload).hexdigest() == parsed['checksum']
    audit = parsed['payload']['audit'][0]
    fields = ['AEGIS-AUDIT-1', str(audit['sequence']), audit['at'], audit['actor'],
              audit['action'], audit['object'], audit['previous_hash']]
    assert hashlib.sha256('\0'.join(fields).encode()).hexdigest() == audit['hash']
    tests = read_contract_text((HUB / 'tests/rust_hub_mtls.rs'))
    assert 'legacy_m26_go_envelope_and_audit_hash_compatible' in tests


def test_offline_disable_and_rust_only_workflow():
    pki = source('pki.rs')
    cli = source('bin/aegis-hub.rs')
    assert 'pub fn disable(' in pki
    assert '"disable" =>' in cli
    assert 'session.phase = SessionPhase::Revoked' in pki
    assert not (ROOT / '.github/workflows/m26-hub-engineering.yml').exists()
    for ci in (ROOT / '.github/workflows').glob('*.yml'):
        assert 'actions/setup-go' not in ci.read_text()

# M27 HF2 source guardrails. These assert critical control-flow contracts;
# only native cargo tests can establish actual Rust runtime correctness.

def test_hf2_replay_restart_fixture_is_not_an_orphan_marker():
    ledger = source('ledger.rs')
    assert 'fn pending_fixture()' in ledger
    assert 'fixture.validate().expect("fixture must be structurally valid")' in ledger
    assert 's.requests.insert("tenant\\0tech\\0request"' not in ledger
    assert 'SessionPhase::Revoked' in ledger
    assert 'fn orphaned_or_cross_scoped_replay_commit_cannot_mutate_state()' in ledger


def test_hf2_replay_markers_are_bidirectionally_bound():
    model = source('model.rs')
    assert '"session missing exact replay marker"' in model
    assert '"orphaned replay marker"' in model
    assert '"replay marker scope or request binding mismatch"' in model
    assert 'self.requests.get(&replay_key) == Some(id)' in model


def test_hf2_tls_enforces_version_13_for_hub_and_clients():
    server = source('server.rs')
    client = source('client.rs')
    for source_code, which in ((server, 'ServerConfig'), (client, 'ClientConfig')):
        assert f'{which}::builder_with_provider(provider)' in source_code
        assert '.with_protocol_versions(&[&rustls::version::TLS13])?' in source_code
        assert 'rustls::crypto::aws_lc_rs::default_provider()' in source_code
        assert 'rustls::crypto::ring::default_provider()' not in source_code
        assert 'builder_with_protocol_versions(' not in source_code
    assert 'WebPkiClientVerifier::builder_with_provider' in server
    assert '.min_tls_version(reqwest::tls::Version::TLS_1_3)' in client
    assert 'with_client_cert_verifier' in server


def test_hf2_browser_ws_origin_is_rejected_before_relay_upgrade():
    src = source('server.rs')
    assert 'fn validate_relay_origin(headers: &HeaderMap) -> ApiResult<()>' in src
    assert 'headers.contains_key(header::ORIGIN)' in src
    assert 'validate_relay_origin(&headers)?;' in src
    assert 'cross_site_websocket_origins_are_always_denied' in src


def test_hf2_relay_revocation_race_and_capacity_are_bounded():
    src = source('server.rs')
    assert 'fn approved_relay_session(' in src
    assert 'if !approved_relay_session(&self, &id) { return; }' in src
    assert 'self.close_relay(&id).await;' in src
    assert 'Semaphore::new(128)' in src
    assert 'connection_slots.clone().try_acquire_owned()' in src
    assert 'http.max_buf_size(16 * 1024).timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(12));' in src


def test_hf2_hub_stops_for_sigterm_and_ctrl_c():
    src = source('server.rs')
    assert 'async fn shutdown_signal()' in src
    assert 'SignalKind::terminate()' in src
    assert 'tokio::signal::ctrl_c()' in src
    assert 'let shutdown = shutdown_signal();' in src


def test_hf2_client_idempotent_retries_do_not_mint_new_sessions():
    src = source('client.rs')
    assert 'pub async fn request_with_id(' in src
    assert 'ensure!(valid_request_id(request_id)' in src
    assert 'self.request_with_id(support, control, &fresh_id()).await' in src
    integration = read_contract_text((HUB / 'tests/rust_hub_mtls.rs'))
    assert 'idempotent retry' in integration
    assert 'same request ID cannot change consent scope' in integration


def test_hf2_live_mtls_and_websocket_relay_tests_exist():
    integration = read_contract_text((HUB / 'tests/rust_hub_mtls.rs'))
    assert 'rust_mtls_relay_transports_opaque_bytes_and_revokes_both_peers' in integration
    assert 'client without a certificate' in integration
    assert 'forward deadline' in integration
    assert 'technician relay finalized' in integration
    assert 'cross-tenant session access denied' in integration


def test_hf2_pkis_validate_hostname_and_remove_orphan_credentials():
    pki = source('pki.rs')
    assert 'fn verify_server_name(name: &str) -> Result<()>' in pki
    assert 'format!("https://[{server_name}]:8443")' in pki
    assert 'std::fs::remove_dir_all(&directory)' in pki
    assert 'credential cleanup failed' in pki
    assert 'bootstrap_hostname_must_be_a_valid_san_and_https_origin' in pki


def test_hf2_build_never_distributes_untested_stale_binaries():
    ps = (ROOT / 'installer/Build-M27-Rust-Hub.ps1').read_text()
    assert 'BUILD_NOT_VALIDATED.txt' in ps
    assert 'ledger::tests::replay_cannot_be_reset_by_reinitialization' in ps
    assert 'cargo.exe test --locked -p aegis-hub --all-targets' in ps
    assert 'SkipTests' not in ps
    assert 'Remove-Item -LiteralPath $incomplete' in ps
    assert 'BUILD_NOT_VALIDATED.txt' in (ROOT / 'installer/Run-M27-Rust-Hub-Interactive.ps1').read_text()


def test_hf2_stale_ledger_lock_recovery_is_offline_and_fail_closed():
    script = (ROOT / 'installer/Recover-M27-HubLedgerLock.ps1').read_text()
    for required in ['ConfirmAllHubInstancesStopped', 'Get-Process -Id $lockPid',
                     "Name='aegis-hub.exe'", 'inspect-state -state $ledgerPath',
                     'Move-Item -LiteralPath $lockPath']:
        assert required in script
    assert 'Remove-Item -LiteralPath $lockPath' not in script


def test_hf2_network_hub_refuses_co_located_offline_ca_signing_key():
    src = source('server.rs')
    assert 'fn assert_offline_ca_not_deployed(c: &ServerConfig) -> Result<()>' in src
    assert 'pki/ca-key.pem' in src
    assert 'assert_offline_ca_not_deployed(&config)?;' in src
    assert 'offline_enrollment_ca_key_must_not_be_on_serving_host' in src
    tests = read_contract_text((HUB / 'tests/rust_hub_mtls.rs'))
    assert tests.count('move CA signer offline') >= 2
