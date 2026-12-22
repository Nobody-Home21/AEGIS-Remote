"""M17 source contracts; deliberately NOT Rust execution or Windows acceptance."""
from pathlib import Path
from quality.rust_contract import read_contract_text
import tomllib
ROOT=Path(__file__).resolve().parents[2]

def source(path):return read_contract_text(ROOT/path)

def test_nsis_current_m17_release_versions_and_fail_closed_prod():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'version')

def test_generator_existed_after_missing_m16_symbol_fixed():
    s=source('crates/aegis-attended/src/lib.rs')
    assert 'pub fn new_pairing_secret() -> String' in s
    assert 'OsRng.fill_bytes(&mut secret)' in s
    assert 'secret.zeroize()' in s

def test_coordinator_issuer_requires_authenticated_pending_device_session():
    s=source('crates/aegis-coordinator/src/lib.rs')
    assert '/v1/sessions/{id}/grant' in s
    assert 'auth(&state,&headers)?' in s
    assert 'self.store.is_none()' in s
    assert 'SessionPhase::PendingConsent' in s
    assert 'SessionPhase::GrantIssued' in s
    assert 'store.persist(&sessions).is_err()' in s
    assert 'ClientHello' in s and 'Sha384::digest(hello_bytes)' in s
    assert 'row.technician_issuer != principal.issuer' in s
    assert 'row.device_identity_sha384' in s

def test_host_requires_encrypted_signed_grant_after_pairing():
    s=source('crates/aegis-attended/src/lib.rs')
    pairing=s.index('verify_pairing_proof(&mut socket, &mut keys, &permit')
    issue=s.index('Command::AuthorizationGrant{signed_grant_json}=>signed_grant_json')
    engine=s.index('HostEngine::with_expiry',pairing)
    assert pairing < issue < engine
    assert 'policy.replay_ledger.verify_and_consume' in s
    assert 'requires_control:permit.consent==Consent::ViewAndControl' in s
    assert 'HostEngine::with_expiry(binding,capture,input,guard,grant_deadline)' in s

def test_controller_sends_authorization_inside_aead_and_never_in_hello():
    s=source('crates/aegis-attended/src/lib.rs')
    assert s.index('send_pairing_proof(&mut stream, &mut keys, &options.pairing_secret') < s.index('send_command(&mut stream,&mut keys,\n                &Command::AuthorizationGrant')
    assert 'Command::AuthorizationGrant {..}' in s
    wire=source('crates/aegis-wire/src/lib.rs')
    assert 'AuthorizationGrant { signed_grant_json: String }' in wire
    assert 'signed_grant_json.len()>8192' in wire

def test_loopback_only_bearer_client_and_nonexposure():
    s=source('crates/aegis-attended/src/coordinator_api.rs')
    assert 'if !address.ip().is_loopback()' in s
    assert 'jwt.split(\'.\').count()!=3' in s
    assert 'Authorization: Bearer {jwt}' in s
    assert 'Connection: close' in s
    assert 'received authenticated' not in s.lower()

def test_negative_executable_integration_source_present_and_ci_requires_it():
    t=source('crates/aegis-coordinator/tests/m17_authorized_attended.rs')
    for case in ['coordinator_issued_one_use_grant_allows_host_consented_encrypted_view',
                 'wrong_technician_cannot_get_grant_and_repeat_issuance_is_denied',
                 'control_requested_without_coordinator_permission_is_rejected_by_host']:
        assert 'fn '+case in t
    ci=source('docs/history/m57/input/.github/workflows/windows-engineering.yml.original')
    assert 'cargo test --locked -p aegis-coordinator --test m17_authorized_attended' in ci

def test_native_windows_only_lab_cli_is_explicit_opt_in():
    s=source('crates/aegis-attended/src/main.rs')
    assert '--host-windows-private-lab-authorized' in s
    assert '--client-private-lab-authorized' in s
    assert 'read_lab_jwt()' in s
    assert 'read_to_string(path)' in s
    assert 'APPROVE VIEW' in s and 'APPROVE CONTROL' in s

def test_m17_release_gate_prevents_false_windows_pass():
    s=source('installer/Invoke-M18-EngineeringGates.ps1')
    assert 'windows_two_machine_lab_accepted=$false' in s
    assert 'production_ready=$false' in s
    assert 'm18_authorized_lab_tests_passed=$false' in s
    assert 'windows-execution-m18.json' in s


def test_m17_jwt_http_route_full_synthetic_session_source():
    s=source('crates/aegis-coordinator/tests/m17_authorized_attended.rs')
    assert 'fn jwt_authenticated_http_issuance_admits_encrypted_host_view' in s
    assert 'fn http_route_denies_invalid_jwt_before_grant_issuance' in s
    assert 'request_grant_loopback(web_addr,&session,&jwt,hello)' in s
    assert 'axum::serve(web_listener,aegis_coordinator::router(web_state))' in s
    assert 'assert_eq!(denied.unwrap_err().kind(),io::ErrorKind::PermissionDenied);' in s

def test_nsis_current_m17_local_lab_coordinator_binary_packaged_separately():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'payload')


def test_m17_windows_ephemeral_lab_signing_has_no_persisted_secret():
    s=source('crates/aegis-coordinator/src/main.rs')
    assert '--lab-ephemeral-key-id' in s
    assert 'SigningKey::random(&mut OsRng)' in s
    assert 'Signing key is LOST' not in s  # message uses lowercase wording
    assert 'load_lab_signer' in s
    assert 'Raw signing-key file import on Windows is refused' in s
