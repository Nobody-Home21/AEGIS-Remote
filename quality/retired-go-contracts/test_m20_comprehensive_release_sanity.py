"""Regression coverage for issues hidden by native-only G0 checks.

Do not treat these source checks as substitute for Windows compiler or UI QA.
"""
from pathlib import Path
import importlib.util
import json
import re

ROOT = Path(__file__).resolve().parents[2]
web = (ROOT / 'crates/aegis-web/src/lib.rs').read_text()
native = (ROOT / 'crates/aegis-ui/src/lib.rs').read_text()
web_builder = (ROOT / 'installer/Build-Web.ps1').read_text()
ci = (ROOT / '.github/workflows/windows-engineering.yml').read_text()
server = (ROOT / 'services/aegis-signaling/cmd/aegis-signaling/main.go').read_text()

spec = importlib.util.spec_from_file_location('release_sanity', ROOT / 'tools/release_sanity.py')
audit = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(audit)


def test_native_and_wasm_have_no_removed_context_style_api():
    for source in [web, native]:
        assert 'ctx().style()' not in source
        assert 'ctx().set_style(' not in source
    assert audit.missing_api_usage() == []


def test_web_theme_uses_explicit_egui_037_style_and_immediate_frame():
    assert 'ui.ctx().set_theme(egui::Theme::Dark)' in web
    assert 'style_of(egui::Theme::Dark)' in web
    assert 'set_style_of(egui::Theme::Dark, style)' in web
    assert 'ui.set_style(active_style)' in web
    assert 'fn show_boot_error()' in web
    assert 'runner.start(' in web and 'await.is_err()' in web
    assert 'error_panel.set_attribute("style", "display: flex")' in web


def test_web_build_checks_real_wasm_code_before_compiling_assets():
    assert web_builder.index('cargo.exe check') < web_builder.index('cargo.exe clippy') < web_builder.index('cargo.exe build')
    assert 'wasm32-unknown-unknown' in web_builder
    assert '--all-targets -- -D warnings' in web_builder
    assert 'Build-Web.ps1' not in (ROOT/'installer/Build-Editions.ps1').read_text() # web independent
    assert 'Check actual browser WASM targets before Clippy' in ci


def test_signaling_config_rejects_duplicate_keys_and_symlinks_before_unmarshal():
    for token in ('scanUniqueJSON','duplicate or ambiguous JSON configuration key','os.Lstat(path)',
                  'ModeSymlink','info.Mode().Perm()&0o022','configuration nesting limit exceeded'):
        assert token in server
    assert server.index('scanUniqueJSON(preflight, 0)') < server.index('d.DisallowUnknownFields()')
    gotests=(ROOT / 'services/aegis-signaling/cmd/aegis-signaling/main_test.go').read_text()
    assert 'TestConfigDuplicateRootAndNestedFieldsFailClosed' in gotests
    assert 'TestConfigSymlinkAndGroupWritableFailClosed' in gotests
    assert 'TestConfigNestedLimitFailsClosed' in gotests


def test_complete_release_matrix_never_claims_success_from_source_tests():
    assert sorted(audit.RELEASE_GATES)==[f'G{i}' for i in range(8)]
    source=(ROOT/'tools/release_sanity.py').read_text()
    assert "commercial_release='NO_GO'" in source
    assert "g0='NOT_PASSED'" in source
    assert "'Native Rust and WASM build gates','NOT_RUN'" in source
    assert "'Reviewed Cargo.lock','FAIL'" in source
    assert "--mode full" in source


def test_audit_requires_real_rust_windows_and_wasm_commands():
    a=(ROOT/'tools/release_sanity.py').read_text()
    for command in ('Rust native all-target check','Rust native strict Clippy', 'Rust native integration tests',
                    'Rust release Win64 binaries','WASM all-target check','WASM strict Clippy','WASM release build'):
        assert command in a
    assert "if platform.system()=='Windows':" in a
    assert "release['gates']['G0']['status']=g0" in a


def test_go_toolchain_policy_detects_outdated_and_supported_versions():
    assert not audit.go_version_secure('go version go1.23.2 linux/amd64')
    assert not audit.go_version_secure('go version go1.27.4 windows/amd64')
    assert audit.go_version_secure('go version go1.27.5 linux/amd64')
    assert audit.go_version_secure('go version go1.28.0 linux/amd64')
    assert not audit.go_version_secure('go version devel go1.28rc2 linux/amd64')


def test_release_source_invariants_are_true_and_negative_detection_is_real():
    assert audit.validate_static_boundaries()==[]
    old_regex = [re.compile(r'\bctx(?:\(\))?\.style\(\)'),re.compile(r'\bctx(?:\(\))?\.set_style\(')]
    assert old_regex[0].search('ui.ctx().style()')
    assert old_regex[1].search('ui.ctx().set_style(style)')


def test_edition_isolation_and_runtime_marked_not_ready():
    nsi=(ROOT/'installer/AEGIS-Engineering-Setup.nsi').read_text()
    assert 'AEGIS_FULL' in nsi and 'AEGIS_HOST' in nsi
    assert 'aegis-quicksupport.exe' not in nsi
    assert 'remote_ready: false' in (ROOT/'crates/aegis-common/src/lib.rs').read_text()
    assert 'Production distribution' not in web # no remote capability implied


def test_web_assets_staged_and_published_atomically():
    assert 'Web.pending' in web_builder
    assert '[IO.Directory]::Move($pending, $dir)' in web_builder
    assert 'Previous Web distribution exists' in web_builder
    assert 'aegis_web.js' in web_builder
    assert 'aegis_web_bg.wasm' in web_builder
    assert 'Get-FileHash' in web_builder
    assert 'Web-Build-Evidence.json' in web_builder
    assert web_builder.index('wasm-bindgen.exe --target web') < web_builder.index('[IO.Directory]::Move($pending, $dir)')


def test_source_audit_exits_nonzero_when_any_release_prerequisite_fails():
    source = (ROOT/'tools/release_sanity.py').read_text()
    assert 'return 1 if failed else 0' in source
    assert "s['name']!='Reviewed Cargo.lock'" not in source
    assert "s['name']!='Patched Go runtime for deployable signaling'" not in source
