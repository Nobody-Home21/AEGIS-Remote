"""Prevent regression to Rust E0425 in the service test module. Source-only check."""
from pathlib import Path
from quality.rust_contract import read_contract_text

SERVICE = Path(__file__).resolve().parents[2] / "crates/aegis-service/src/main.rs"


def test_parent_scope_imports_are_explicit():
    source = read_contract_text(SERVICE, encoding='utf-8')
    assert "#[cfg(test)]\nmod tests {\n    use super::{is_health_request, is_managed_status_request, MAX_INFLIGHT_HEALTH};" in source
    assert source.count("fn is_health_request(request: &[u8]) -> bool") == 1
    assert source.count("const MAX_INFLIGHT_HEALTH: usize = 8;") == 1


def test_status_security_cases_remain_present():
    source = read_contract_text(SERVICE, encoding='utf-8')
    for case in ("fragmented_header_classifier_is_strict", "health_rejects_ambiguous_host_and_request_smuggling", "health_concurrency_limit_is_small_and_fixed", "release_gate_declares_not_remote_ready"):
        assert f"fn {case}()" in source
    assert "addr.ip().is_loopback()" in source
    assert '"404 Not Found"' in source
    assert "if host_seen { return false; }" in source
