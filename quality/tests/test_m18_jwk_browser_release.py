"""M18 source contracts; never substitute for Rust execution or Windows acceptance."""
from pathlib import Path
from quality.rust_contract import read_contract_text
import tomllib
R=Path(__file__).resolve().parents[2]
def src(path):return read_contract_text(R/path, encoding='utf-8')

def test_raw_jwk_fields_survive_until_private_material_is_rejected():
    code=src('crates/aegis-coordinator/src/lib.rs')
    for term in ['HashMap<String, serde_json::Value>','const PUBLIC_FIELDS:',
        'v.keys().any(', 'VerifyingKey::from_sec1_bytes(&point)',
        'm18_private_jwk_material_is_rejected_before_parser_can_drop_fields',
        'm18_p384_off_curve_coordinates_are_rejected']:
        assert term in code

def test_browser_can_send_transcript_bound_grant_before_consent_without_downgrade():
    s=src('crates/aegis-browser-session/src/lib.rs')
    assert 'pub fn new_authorized(' in s
    assert 'session.require_grant=true' in s
    assert 'pub fn client_authorization_grant_frame(' in s
    assert 'signed.claims.client_hello_sha384!=hex::encode(Sha384::digest(serialized))' in s
    assert 'host approval before signed grant is forbidden' in s
    assert 'stale frame or input counter' in s
    assert 'self.disconnect();' in s
    cfg=tomllib.loads(src('crates/aegis-browser-session/Cargo.toml'))
    assert 'aegis-authorization' in cfg['target']["cfg(target_arch = \"wasm32\")"]['dependencies']

def test_nsis_current_unsigned_preview_is_never_advertised_as_functional_quick_support():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'payload')

def test_m18_engineering_does_not_pretend_local_rust_tests_are_g0_through_g7():
    s=src('installer/Invoke-M18-EngineeringGates.ps1')
    for text in ["milestone='M18'",'windows-execution-m18.json',
                 'gate_states=@{',"G1='NOT_PASSED'", "G7='NOT_PASSED'",
                 '$result.production_ready=$false',
                 'Review and commit before installer builds']:
        assert text in s
