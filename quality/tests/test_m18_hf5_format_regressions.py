"""Rustfmt HF5 regression checks. Format remains verified by cargo fmt itself."""
from pathlib import Path
from quality.rust_contract import RustSource, _tokens

ROOT = Path(__file__).resolve().parents[2]

def test_source_contracts_ignore_rustfmt_whitespace_without_merging_identifiers():
    s = RustSource('let host = check(&host);')
    assert 'let host=check(&host);' in s
    assert 'let host' in s
    assert 'lethost' not in s
    assert 'let host=check(&other);' not in s

def test_optional_rustfmt_commas_are_not_semantic_source_contract_changes():
    s = RustSource('foo(x, y,); Widget { enabled: true, }')
    assert 'foo(x,y)' in s
    assert 'Widget { enabled: true }' in s
    assert 'Widget { enabled: false }' not in s

def test_rust_literal_contents_are_not_normalized():
    s = RustSource('let message = "grant denied";')
    assert 'let message="grant denied"' in s
    assert 'let message="grantdenied"' not in s

def test_rust_source_slices_preserve_token_aware_assertions():
    s = RustSource('fn first() { let x = 1; } fn second() {}')
    section = s[s.index('fn first('):s.index('fn second(')]
    assert 'let x=1;' in section
    assert 'let x=2;' not in section

def test_explicit_formatting_is_not_silent_in_release_gates():
    script = (ROOT/'installer/Invoke-M18-EngineeringGates.ps1').read_text(encoding='utf-8')
    assert '[switch]$ApplyFormatting' in script
    assert "if ($ApplyFormatting) {" in script
    assert "@('fmt','--all')" in script
    assert "@('fmt','--all','--','--check')" in script

def test_original_hf1_hf4_security_fixes_remain_present():
    crypto = (ROOT/'crates/aegis-crypto/src/lib.rs').read_text(encoding='utf-8')
    service = (ROOT/'crates/aegis-service/src/main.rs').read_text(encoding='utf-8')
    viewer = (ROOT/'crates/aegis-ui/src/bin/viewer_lab.rs').read_text(encoding='utf-8')
    auth = RustSource((ROOT/'crates/aegis-authorization/src/lib.rs').read_text(encoding='utf-8'))
    assert 'EncapsulationKey1024::new(&encoded)' in crypto
    assert 'use super::{is_health_request, is_managed_status_request, MAX_INFLIGHT_HEALTH};' in service
    assert 'let mut viewer = LabViewer::default();' in viewer
    assert '!valid_claim_duration(claims)' in auth
