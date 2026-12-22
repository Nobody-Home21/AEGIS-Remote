"""Source policy assertions; NOT executable Rust or production acceptance."""
from __future__ import annotations
import importlib.util
from pathlib import Path
import tempfile

ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "tools" / "run_m19_validation.py"


def import_runner():
    spec = importlib.util.spec_from_file_location("aegis_m19_gate", RUNNER)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def test_go_supported_compiler_version_policy() -> None:
    m = import_runner()
    assert m.go_version_supported("go version go1.27.5 windows/amd64")
    assert m.go_version_supported("go version go1.28 linux/amd64")
    assert not m.go_version_supported("go version go1.27.4 linux/amd64")
    assert not m.go_version_supported("go version go1.23.2 linux/amd64")
    assert not m.go_version_supported("go not installed")


def test_source_fingerprint_detects_byte_changes_and_excludes_runtime_cache() -> None:
    m = import_runner()
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        (base / "Cargo.toml").write_text("[workspace]\n")
        (base / "crates" / "example").mkdir(parents=True)
        file = base / "crates" / "example" / "lib.rs"
        file.write_text("pub const N:u32=1;\n")
        first, n = m.source_fingerprint(base)
        assert n == 2
        (base / "target").mkdir()
        (base / "target" / "generated.rs").write_text("pub const EVIL:u32=1;")
        assert m.source_fingerprint(base) == (first, n)
        file.write_text("pub const N:u32=2;\n")
        assert m.source_fingerprint(base)[0] != first


def test_nsis_current_existing_product_release_remains_explicitly_disabled():
    from quality.nsis_contract import assert_nsis_contract
    assert_nsis_contract(Path(__file__).resolve().parents[2], 'policy')


def test_new_signaling_service_has_real_mtls_and_no_unverified_authorization() -> None:
    source = (ROOT / "services" / "aegis-signaling" / "service.go").read_text()
    main = (ROOT / "services" / "aegis-signaling" / "cmd" / "aegis-signaling" / "main.go").read_text()
    assert '"authorization_ready"' in source
    assert 'host_acknowledged_not_authorized' in source
    assert "crypto/rand" in source and "RequestID" in source
    assert "RequireAndVerifyClientCert" in main
    assert "tls.VersionTLS13" in main
    assert "MinVersion" in main


def test_m19_ci_runs_race_negative_tests_on_supported_go() -> None:
    ci = (ROOT / ".github" / "workflows" / "windows-engineering.yml").read_text()
    assert "go-version: '1.27.5'" in ci
    assert "go test -race -count=1 ./..." in ci
    assert "M19 Go tests are a subsystem proof" in ci


def test_m19_validator_never_issues_production_pass() -> None:
    source = RUNNER.read_text()
    assert 'report["release_verdict"] = "NO_GO"' in source
    assert 'report["production_ready"] = False' in source
    assert '"rust-wasm-clippy"' in source
    assert '"rust-native-clippy"' in source
    assert '"rustfmt"' in source
    assert '"go-race-tests"' in source


def test_m19_signaling_denies_ambiguous_json_and_public_exposure() -> None:
    source = (ROOT / "services" / "aegis-signaling" / "service.go").read_text()
    main = (ROOT / "services" / "aegis-signaling" / "cmd" / "aegis-signaling" / "main.go").read_text()
    assert "canonicalName := strings.ToLower(key)" in source
    assert "canonicalNames[canonicalName]" in source
    assert "validateListen(c.Listen)" in main
    assert "ip.IsLoopback()" in main


def test_m19_acceptance_never_treats_mtls_signaling_as_release_approval() -> None:
    import json
    matrix = json.loads((ROOT / "docs" / "M19_ACCEPTANCE_DELTA.json").read_text())
    assert matrix["release_verdict"] == "NO_GO"
    assert matrix["commercial_capabilities_accepted"] == 0
    assert matrix["total_capabilities"] == len(matrix["items"])
    assert len(matrix["items"]) >= 18
    assert all(x["commercial_acceptance"] == "NOT_PASSED" for x in matrix["items"])
