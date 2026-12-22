"""Executable source-level guards for the two observed M25 GUI Clippy failures.

Rust toolchain `cargo clippy --all-targets -- -D warnings` is still required.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
UI = (ROOT / 'crates/aegis-ui/src/lib.rs').read_text(encoding='utf-8')
LAN_UI = (ROOT / 'crates/aegis-ui/src/lan_ui.rs').read_text(encoding='utf-8')
GUARD = (ROOT / 'installer/Invoke-QuickActionsClippyPreflight.ps1').read_text(encoding='utf-8')

NESTED_TOOLS = re.compile(
    r'for\s*\(label,\s*desc\)\s+in\s+commands\s*\{\s*'
    r'if\s+needle\.is_empty\(\)\s*\|\|\s*'
    r'format!\(\s*"\{label\} \{desc\}"\s*\)\s*\.to_lowercase\(\)\s*\.contains\(&needle\)\s*'
    r'\{\s*if\s+ui\s*\.add_sized', re.S,
)
DEAD_HELPER = re.compile(r'^\s*pub\s+fn\s+start_lookup\s*\(', re.M)


def test_tools_command_palette_collapses_click_with_search_predicate():
    palette = UI.split('fn quick_actions_dialog(', 1)[1].split('fn settings_dialog(', 1)[0]
    assert not NESTED_TOOLS.search(palette)
    assert 'for (label, desc) in commands' in palette
    assert re.search(
        r'if\s*\(\s*needle\.is_empty\(\)\s*\|\|\s*'
        r'format!\(\s*"\{label\} \{desc\}"\s*\)\s*'
        r'\.to_lowercase\(\)\s*\.contains\(&needle\)\s*\)\s*&&',
        palette,
    )
    assert re.search(r'&&\s+ui\s*\.add_sized\s*\(', palette)
    assert '"Add computer" => add = true' in palette
    assert '"Library tools" => tools = true' in palette
    assert '_ => show_preferences = true' in palette
    assert '#[allow(clippy::collapsible_if)]' not in palette
    assert '#[expect(clippy::collapsible_if)]' not in palette


def test_dead_lan_helper_removed_without_disabling_active_async_discovery():
    assert not DEAD_HELPER.search(LAN_UI)
    assert 'use aegis_lan::LocatedHost;' in LAN_UI
    assert 'use aegis_lan::{LocatedHost, Target};' not in LAN_UI
    probe = UI.split('fn probe_endpoint(', 1)[1].split('fn remote_home(', 1)[0]
    assert 'thread::spawn(move ||' in probe
    assert 'aegis_lan::discover(&target)' in probe
    assert 'aegis_lan::Target::SupportId(id)' in probe
    assert 'found.support_id == *id' in probe


def test_negative_fixtures_reproduce_clippy_regressions():
    bad_tools = '''for (label, desc) in commands {
        if needle.is_empty() || format!("{label} {desc}").to_lowercase().contains(&needle) {
            if ui.add_sized([ui.available_width(), 33.0], button).clicked() {
                add = true;
            }
        }
    }'''
    assert NESTED_TOOLS.search(bad_tools)
    assert DEAD_HELPER.search('pub fn start_lookup(target: Target) -> Receiver<Result<LocatedHost, String>> {')


def test_m25_static_preflight_runs_before_any_cargo_clippy():
    assert 'commandPalettePattern' in GUARD
    assert 'start_lookup' in GUARD
    assert 'dead_code' in GUARD
    for rel in ('installer/Invoke-UI-Quality.ps1', 'installer/Build-Editions.ps1'):
        script = (ROOT / rel).read_text(encoding='utf-8')
        assert 'Invoke-QuickActionsClippyPreflight.ps1' in script
        assert script.index('Invoke-QuickActionsClippyPreflight.ps1') < script.index('cargo.exe clippy --locked')
    ci = (ROOT / 'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text(encoding='utf-8')
    assert 'Invoke-QuickActionsClippyPreflight.ps1' in ci
    assert ci.index('Invoke-QuickActionsClippyPreflight.ps1') < ci.index('cargo clippy --locked')


def test_no_lint_suppression_and_existing_m25_security_boundary_preserved():
    for src in (UI, LAN_UI):
        assert '#[allow(dead_code)]' not in src
        assert '#[expect(dead_code)]' not in src
        assert '#[allow(clippy::collapsible_if)]' not in src
    assert 'lan_ui::Viewer::start' in UI
    assert 'Sharing::start' in UI
    assert 'pairing_secret(&self.lan_code_input).is_ok()' in UI


def test_in_place_repair_is_idempotent_on_complete_hf1_source():
    import importlib.util
    path = ROOT / 'Repair-M25-HF1-StrictClippy.py'
    spec = importlib.util.spec_from_file_location('aegis_m25_hf1_repair', path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.fix_palette(UI) == UI
    assert module.fix_lan(LAN_UI) == LAN_UI
