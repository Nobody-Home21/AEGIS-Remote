"""Consolidated G0 static regression contracts; NOT a substitute for Cargo execution."""
from pathlib import Path
import re
import pytest
from quality.rust_contract import read_contract_text

ROOT = Path(__file__).resolve().parents[2]

def source(path):
    return read_contract_text(ROOT / path)

@pytest.mark.parametrize('source_file,prohibited,required', [
    ('crates/aegis-pairing/src/lib.rs', 'hash.update(&[byte.to_ascii_lowercase()])', 'hash.update([byte.to_ascii_lowercase()])'),
    ('crates/aegis-pairing/src/lib.rs', 'hash.update(&(transcript.len() as u32).to_be_bytes())', 'hash.update((transcript.len() as u32).to_be_bytes())'),
    ('crates/aegis-pairing/src/lib.rs', 'hash.update(&transcript)', 'hash.update(transcript)'),
    ('crates/aegis-coordinator/src/store.rs', 'if row.expires_unix > now {\n                if loaded.insert(', 'if row.expires_unix > now && loaded.insert(row.id, row).is_some()'),
    ('crates/aegis-browser-session/src/lib.rs', 'Sha384::digest(&serialized)', 'Sha384::digest(serialized)'),
    ('crates/aegis-coordinator/src/lib.rs', 'Sha384::digest(&hello_bytes)', 'Sha384::digest(hello_bytes)'),
    ('crates/aegis-coordinator/src/lib.rs', 'Sha384::digest(&identity_bytes)', 'Sha384::digest(identity_bytes)'),
    ('crates/aegis-coordinator/src/lib.rs', 'Sha384::digest(&pubkey)', 'Sha384::digest(pubkey)'),
    ('crates/aegis-coordinator/tests/m17_authorized_attended.rs', 'Sha384::digest(&pubkey)', 'Sha384::digest(pubkey)'),
])
def test_reported_and_proactively_audited_clippy_patterns(source_file,prohibited,required):
    code = source(source_file)
    assert required in code
    assert prohibited not in code


def test_session_store_preflight_is_side_effect_free_and_covered_by_rust_test():
    s=source('crates/aegis-coordinator/src/store.rs')
    c=source('crates/aegis-coordinator/src/lib.rs')
    assert 'pub(crate) fn validate_path(path: &Path, tenant: &str)' in s
    assert 'SessionStore::validate_path(path, &self.tenant_id)?' in c
    assert 'fn configuration_preflight_never_creates_or_locks_storage()' in s
    assert 'Self::validate_path(&path, &tenant)?' in s
    assert 'SessionStore::new(path.clone(), self.tenant_id.clone())' not in c


def test_full_source_has_no_blanket_clippy_suppression():
    code='\n'.join(p.read_text(encoding='utf-8') for p in (ROOT/'crates').rglob('*.rs'))
    assert not re.search(r'#\s*!?\[\s*allow\s*\(\s*clippy\s*::',code)
    assert len(list((ROOT/'crates').rglob('*.rs'))) >= 26


def test_consolidated_script_checks_all_native_crates_under_strict_clippy():
    s=source('installer/Invoke-M18-ConsolidatedQuality.ps1')
    for key in ('--workspace','--exclude','aegis-web','--all-targets',"'-D','warnings'",
                'Machine-fixable-Clippy-pass-', 'Strict-Clippy-pass-', 'Get-RustFingerprint',
                'source-before-automatic-repair', 'source_sha256_before',
                'source_sha256_after', 'remaining_clippy_diagnostics'):
        assert key in s
    assert 'AllowNonzero' in s
    assert 'Tee-Object -FilePath $log | Out-Host' in s  # do not contaminate function exit-code output
    assert "LOCAL_NATIVE_G0_PASS_NOT_PRODUCTION" in s
    assert "production_ready = $false" in s


def test_workspace_runner_executes_native_tests_signed_grant_and_crypto_smoke():
    s=source('installer/Invoke-M18-ConsolidatedQuality.ps1')
    for key in ('Native-workspace-tests','Signed-grant-coordinator-host-integration',
                'Hybrid-encrypted-loopback-smoke','m17_authorized_attended',
                'aegis-session-client','--self-test','Rustfmt-strict-readonly',
                'WASM-cryptography-and-browser-check', 'WASM-strict-Clippy'):
        assert key in s


def test_check_only_does_not_run_cargo_fix_or_rustfmt_mutation():
    s=source('installer/Invoke-M18-ConsolidatedQuality.ps1')
    assert 'if ($ApplyAutoFixes) {' in s
    assert "if ($CheckOnly) { throw '-CheckOnly cannot generate Cargo.lock' }" in s
    assert 'Strict-Clippy-readonly' in s
    assert 'Rustfmt-strict-readonly' in s
    assert 'check_only = [bool]$CheckOnly' in s
    assert 'automatic_source_changes_requested = [bool]$ApplyAutoFixes' in s


def test_existing_security_and_clippy_fixes_survive_full_workspace_release():
    common=source('crates/aegis-common/src/lib.rs')
    wire=source('crates/aegis-wire/src/lib.rs')
    service=source('crates/aegis-service/src/main.rs')
    tray=source('crates/aegis-tray/src/main.rs')
    crypto=source('crates/aegis-crypto/src/lib.rs')
    for fragment in ('.truncate(false)','#[default]','#[derive(Debug, Clone, Default'):
        assert fragment in common
    assert 'if text.len() > 256' in wire
    assert 'const _: () = assert!(MAX_INFLIGHT_HEALTH <= 16);' in service
    assert '(5..27).contains(&x)' in tray
    assert 'event.id == self.open.id()' in tray
    assert 'EncapsulationKey1024::new(&encoded)' in crypto


def test_manifest_dependency_lockfile_contract_not_silently_changed():
    # No dependency graph change: protects the user's reviewed Cargo.lock from drift.
    assert 'aegis-session = { path = "../aegis-session" }' in source('crates/aegis-session-client/Cargo.toml')
