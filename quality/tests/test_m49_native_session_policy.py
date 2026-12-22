"""M49 Rust-source policy gates. These tests do NOT compile/execute Rust."""
from pathlib import Path
from quality.rust_contract import read_contract_text
ROOT = Path(__file__).resolve().parents[2]

def src(name):
    return read_contract_text((ROOT / name),encoding='utf-8')

MODEL = 'crates/aegis-hub/src/model.rs'
MANAGED = 'crates/aegis-hub/src/server/managed.rs'
CONSENT = 'crates/aegis-hub/src/server/managed/consent.rs'
CLI = 'crates/aegis-hub/src/bin/aegis-hub.rs'


def test_default_deny_native_managed_grants_are_durable_and_backward_compatible():
    model=src(MODEL)
    assert 'pub access_grants: BTreeMap<String, ManagedAccessGrant>' in model
    assert 'pub quick_consumed_generations: BTreeMap<String, u64>' in model
    assert model.count('#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]')>=3
    assert 'pub fn permits_request' in model
    assert 'self.access_grants.get(&key).is_some_and' in model
    assert '&grant.expires_at > now' in model
    assert 'scope == "pointer" && grant.max_scope == "pointer"' in model
    assert 'fn default_deny_and_scope_restriction()' in model


def test_admin_grants_require_exact_id_tenant_edition_scope_expiry_and_offline_ledger():
    code=src(MANAGED)
    for token in (
        'pub fn authorize_device(', 'pub fn revoke_device_access(',
        'Ledger::open(state_path)?', 'requester!=target',
        'initiator.tenant==recipient.tenant', 'initiator.edition=="full"',
        'access_mode.for_target(&recipient.edition)',
        '(1..=720).contains(&hours)', 'matches!(scope,"view"|"pointer")',
        'ensure!(!state.managed.access_grants.contains_key(&key)',
        'state.managed.access_grants.insert(key,ManagedAccessGrant',
        'state.record(Utc::now(),"offline-administrator","managed.access.grant"',
        'state.managed.access_grants.remove(&key)',
        'state.managed.cancel_for_grant(requester,target,access_mode)',
        '"managed.access.revoke"',
    ):
        assert token in code, token
    cli=src(CLI)
    assert '"managed-authorize-device" =>' in cli
    assert '"managed-revoke-access" =>' in cli


def test_enrollment_or_tenant_equality_never_authorizes_session():
    consent=src(CONSENT)
    assert consent.count('state.managed.permits_request(')==3  # create/consent/password
    assert 'requester lacks explicit target and scope authorization' in consent
    assert 'access grant revoked or expired before consent' in consent
    assert 'managed access grant revoked or expired before password decision' in consent
    assert 'remote_control_authorized":false' in consent
    assert '"relay_available":false' in consent
    assert '.route("/api/v2/sessions/{id}/password-decision", post(password_decision))' in consent


def test_quick_close_cancels_active_requests_before_disabling_ledger_record():
    code=src(MANAGED)
    start=code.index('async fn quick_close(')
    end=code.index('async fn recover(',start)
    block=code[start:end]
    assert 'device.disabled=true;' in block
    assert 'state.managed.cancel_for_device(&id)' in block
    assert 'fn device_retirement_cancels_live_requests_and_preserves_replay_tombstone()' in src(MODEL)
    assert 'state.record(Utc::now(),"managed-quick","quick.close"' in block


def test_consumed_quick_password_codes_are_durable_independent_of_session_retention():
    model=src(MODEL)
    consent=src(CONSENT)
    assert 'pub fn quick_generation_fresh(&self' in model
    assert 'self.quick_consumed_generations.get(quick_id)' in model
    assert 'generation > durable.max(historic)' in model
    assert 'fn durable_quick_generation_survives_request_compaction()' in model
    assert 'fn device_retirement_cancels_live_requests_and_preserves_replay_tombstone()' in model
    assert 'state.managed.quick_generation_fresh(&actor.id,input.generation)' in consent
    assert 'state.managed.quick_consumed_generations.insert(actor.id.clone(),input.generation)' in consent


def test_revocation_disables_all_live_sessions_and_persists_tombstones():
    managed=src(MANAGED)
    start=managed.index('pub fn disable_device(')
    end=managed.index('pub fn revoke_key(',start)
    block=managed[start:end]
    assert 'device.disabled=true' in block
    assert 'state.managed.cancel_for_device(id)' in block
    assert 'self.access_grants.retain(|_,grant|' in src(MODEL)
    assert 'Keep consumed Quick generations as tombstones' in block


def test_legacy_relay_does_not_inherit_new_unauthenticated_access():
    server=src('crates/aegis-hub/src/server.rs')
    assert 'require_legacy_certificate' in server
    assert '.layer(middleware::from_fn(require_legacy_certificate))' in server
    assert 'WebPkiClientVerifier' in server
    assert '.route("/v1/sessions/{id}/relay", get(websocket_relay))' in server
    consent=src(CONSENT)
    assert 'remote_control_authorized":false' in consent


def test_source_contains_rust_native_policy_unit_tests_and_no_wildcard_grants():
    model=src(MODEL)
    assert 'fn mode_is_edition_bound()' in model
    assert 'fn default_deny_and_scope_restriction()' in model
    assert 'fn durable_quick_generation_survives_request_compaction()' in model
    assert 'fn device_retirement_cancels_live_requests_and_preserves_replay_tombstone()' in model
    assert 'managed_grant_key(requester_id: &str, target_id: &str, mode: ManagedAccessMode)' in model
    assert 'matches!(grant.max_scope.as_str(), "view" | "pointer")' in model


def test_release_guard_cannot_be_disabled_using_python_optimization():
    import subprocess, sys
    for optimized in (False,True):
        args=[sys.executable]
        if optimized:args.append('-O')
        args.extend([str(ROOT/'tools/m49_release_gate.py'),'--root',str(ROOT),
            '--require-production'])
        check=subprocess.run(args,capture_output=True,text=True,timeout=8)
        assert check.returncode==3
        assert 'NO-GO' in check.stdout
