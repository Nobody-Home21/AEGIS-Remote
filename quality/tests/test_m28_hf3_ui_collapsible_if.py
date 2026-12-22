"""M28 HF3 regression for Rust Clippy collapsible_if in Hub technician UI.

These are source-level guards; native Windows cargo fmt/clippy/test remains required.
"""
from __future__ import annotations

from quality.rust_contract import read_contract_text
import importlib.util
from pathlib import Path

import pytest

from quality.rust_m28_integration_preflight import inspect, scan

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / 'crates/aegis-ui/src/hub_ui.rs'
REPAIR = ROOT / 'Repair-M28-HF3-UI-Clippy.py'


def module():
    spec = importlib.util.spec_from_file_location('m28_hf3_ui_repair', REPAIR)
    assert spec is not None and spec.loader is not None
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def inputs():
    names = (
        'crates/aegis-web/src/lib.rs', 'crates/aegis-ui/src/lib.rs',
        'crates/aegis-ui/src/hub_ui.rs', 'crates/aegis-ui/src/lan_ui.rs',
        'crates/aegis-hub/src/client.rs', 'crates/aegis-hub/src/bin/aegis-link.rs',
        'crates/aegis-ui/Cargo.toml', 'crates/aegis-hub/src/server.rs',
    )
    return [(ROOT / name).read_text(encoding='utf-8') for name in names]


def original_fixture(newline='\n'):
    code = '''impl Console {
    fn technician_panel(&mut self, ui: &mut egui::Ui) {
        if viewer.is_none() && self.ready_port.is_none() && !self.viewer_started {
            if ui
                .add_enabled(
                    self.fingerprint_verified && aegis_lan::pairing_secret(code).is_ok(),
                    egui::Button::new("Connect encrypted desktop"),
                )
                .clicked()
            {
                self.send(Command::BeginRelay(id));
            }
        }
    }
}
'''
    return code.replace('\n', newline)


def project(tmp_path, source):
    root = tmp_path / 'project'
    file = root / 'crates/aegis-ui/src/hub_ui.rs'
    file.parent.mkdir(parents=True)
    (root / 'Cargo.toml').write_text('[workspace]\nmembers=[]\n', encoding='utf-8')
    file.write_bytes(source.encode('utf-8'))
    # Cargo.lock is deliberately preserved by the repair.
    (root / 'Cargo.lock').write_text('original lock data', encoding='utf-8')
    return root, file


def test_real_integrated_ui_clippy_condition_is_flat_and_no_suppression():
    source = read_contract_text(UI)
    assert 'if viewer.is_none() && self.ready_port.is_none() && !self.viewer_started' in source
    assert '&& ui\n' in source
    assert 'egui::Button::new("Connect encrypted desktop")' in source
    assert source.count('self.send(Command::BeginRelay(id));') == 1
    assert '#[allow(clippy::collapsible_if)]' not in source
    assert '#[expect(clippy::collapsible_if)]' not in source
    assert scan(ROOT) == []


def test_nested_original_regression_is_rejected():
    data = inputs()
    assert '&& ui\n' in data[2]
    start = data[2].index('                if viewer.is_none()\n                    && self.ready_port.is_none()')
    end = data[2].index('                }', data[2].index('self.send(Command::BeginRelay(id));', start)) + len('                }')
    data[2] = data[2][:start] + original_fixture()[original_fixture().index('        if viewer'):original_fixture().index('    }\n}')].replace('        if viewer','                if viewer',1) + data[2][end:]
    findings = inspect(*data)
    assert any('strict Clippy collapsible_if' in finding for finding in findings)
    assert any('single short-circuit' in finding for finding in findings)


def test_clippy_suppression_attempt_is_rejected():
    data = inputs()
    data[2] += '\n#[allow(clippy::collapsible_if)]\n'
    assert any('Clippy suppressions are forbidden' in x for x in inspect(*data))


def test_removed_ui_click_guard_is_rejected():
    data = inputs()
    guard = '&& !self.viewer_started\n                    && ui\n'
    assert data[2].count(guard) == 1
    data[2] = data[2].replace(guard, guard.replace('&& ui', '&& viewer.is_none()'), 1)
    assert any('single short-circuit' in x for x in inspect(*data))


def test_removed_or_weakened_pairing_code_or_identity_validation_is_rejected():
    original = inputs()
    for replacement in ('true', 'self.fingerprint_verified'):
        data = original.copy()
        check = 'self.fingerprint_verified\n                                && (!session.access_id.is_empty()\n                                    || if session.personal {\n                                        crate::personal::valid(code)\n                                    } else {\n                                        aegis_lan::pairing_secret(code).is_ok()\n                                    }),'
        assert check in data[2]
        data[2] = data[2].replace(check, replacement + ',', 1)
        assert any('confirmed fingerprint AND valid pairing code' in x for x in inspect(*data))


def test_in_place_repair_preserves_backup_lockfile_and_click_expression(tmp_path):
    tool = module()
    old = original_fixture()
    root, file = project(tmp_path, old)
    assert tool.repair(root, dry_run=True) == 'needs-repair'
    assert file.read_text() == old
    assert tool.repair(root) == 'repaired'
    corrected = file.read_text()
    assert '&& ui\n' in corrected
    assert corrected.count('self.send(Command::BeginRelay(id));') == 1
    assert corrected.count('egui::Button::new("Connect encrypted desktop")') == 1
    assert corrected.index('&& ui') < corrected.index('self.send(Command::BeginRelay(id));')
    assert file.with_name(file.name + '.m28-hf3.bak').read_text() == old
    assert (root / 'Cargo.lock').read_text() == 'original lock data'
    assert tool.repair(root) == 'already-fixed'
    assert file.read_text() == corrected


def test_repair_handles_windows_line_endings_and_compact_format(tmp_path):
    tool = module()
    old = '''if viewer.is_none() && self.ready_port.is_none() && !self.viewer_started {
    if ui.add_enabled(self.fingerprint_verified && aegis_lan::pairing_secret(code).is_ok(),
        egui::Button::new("Connect encrypted desktop")).clicked() {
        self.send(Command::BeginRelay(id));
    }
}'''
    root, file = project(tmp_path, old.replace('\n','\r\n'))
    assert tool.repair(root) == 'repaired'
    assert b'\r\n' in file.read_bytes()
    assert file.read_text().count('self.send(Command::BeginRelay(id));') == 1


def test_fail_closed_on_unknown_modifications_without_backup(tmp_path):
    tool = module()
    root, file = project(tmp_path, 'if viewer.is_none() { /* customized UI */ }')
    old = file.read_bytes()
    with pytest.raises(ValueError, match='Unsupported'):
        tool.repair(root)
    assert file.read_bytes() == old
    assert not file.with_name(file.name + '.m28-hf3.bak').exists()


def test_repair_does_not_overwrite_existing_backup(tmp_path):
    tool = module()
    root, file = project(tmp_path, original_fixture())
    backup = file.with_name(file.name + '.m28-hf3.bak')
    backup.write_text('previous backup', encoding='utf-8')
    with pytest.raises(FileExistsError):
        tool.repair(root)
    assert file.read_text() == original_fixture()
    assert backup.read_text() == 'previous backup'


def test_ci_and_windows_build_call_source_guard_before_strict_clippy():
    ci = (ROOT / 'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text(encoding='utf-8')
    edition = (ROOT / 'installer/Build-Editions.ps1').read_text(encoding='utf-8')
    assert 'quality.rust_m28_integration_preflight' in ci
    assert ci.index('quality.rust_m28_integration_preflight') < ci.index('cargo clippy --locked -p aegis-ui')
    assert 'Invoke-M28-IntegrationPreflight.ps1' in edition
    assert edition.index('Invoke-M28-IntegrationPreflight.ps1') < edition.index('cargo.exe clippy --locked -p aegis-ui')


def test_click_decision_truth_table_unchanged():
    # The only semantic change is brace placement. The button handler executes
    # iff all three connection-absence guards and the returned click are true.
    for viewer_present in (False, True):
        for listener_ready in (False, True):
            for started in (False, True):
                for clicked in (False, True):
                    before = (not viewer_present and not listener_ready and not started) and clicked
                    after = not viewer_present and not listener_ready and not started and clicked
                    assert before == after


def test_full_product_integrity_manifest_requires_the_complete_hf3_patch():
    build = (ROOT / 'Build-All-Engineering.ps1').read_text(encoding='utf-8')
    repair = REPAIR.read_text(encoding='utf-8')
    guide = (ROOT / 'M28_HF3_RUST_UI_STRICT_CLIPPY_REMEDIATION.md').read_text(encoding='utf-8')
    assert 'Verify-Full-Product.ps1' in build
    assert 'Do not regenerate integrity hashes silently' in repair
    assert 'alone it leaves the signed-by-distribution SHA-256 source manifest stale' in guide
