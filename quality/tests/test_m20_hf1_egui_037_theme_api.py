"""M20 HF1: egui 0.37 theme APIs and compiler gate source-level regression.

These tests do not substitute for native Rust compilation or Windows UI QA.
"""
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[2]
UI = (ROOT / 'crates/aegis-ui/src/lib.rs').read_text(encoding='utf-8')
BUILD = (ROOT / 'installer/Build-Editions.ps1').read_text(encoding='utf-8')
CI = (ROOT / 'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text(encoding='utf-8')
PACKAGE = (ROOT / 'crates/aegis-ui/Cargo.toml').read_text(encoding='utf-8')


def theme_section():
    return UI.split('    fn apply_theme(&mut self, ctx: &egui::Context) {', 1)[1].split('    fn shell_title(', 1)[0]


def test_old_removed_context_methods_absent_from_product():
    assert not re.search(r'\bctx\.style\(\)', UI)
    assert not re.search(r'\bctx\.set_style\(', UI)


def test_exact_egui_037_style_methods_present():
    section = theme_section()
    assert 'ctx.style_of(theme)' in section
    assert 'ctx.set_style_of(theme, style)' in section
    assert 'ctx.set_theme(theme)' in section


def test_egui_theme_selection_is_explicit_for_light_and_dark():
    section = theme_section()
    assert 'egui::Theme::Dark' in section
    assert 'egui::Theme::Light' in section
    assert 'if self.settings.dark_theme' in section
    assert 'ctx.set_theme(theme)' in section
    assert section.index('ctx.set_theme(theme)') < section.index('ctx.style_of(theme)')
    assert section.index('ctx.style_of(theme)') < section.index('ctx.set_style_of(theme, style)')


def test_style_is_derived_from_selected_theme_not_os_default():
    section = theme_section()
    assert 'let mut style = (*ctx.style_of(theme)).clone();' in section
    assert 'let p = palette(self.settings.dark_theme);' in section
    assert 'style.visuals = visuals;' in section
    assert 'visuals.override_text_color = Some(p.ink);' in section
    assert 'visuals.panel_fill = p.background;' in section
    assert 'visuals.window_fill = p.surface;' in section
    assert 'ctx.set_style_of(theme, style);' in section
    assert 'self.applied_theme = Some(self.settings.dark_theme);' in section


def test_light_and_dark_theme_are_both_explicit_palettes():
    assert 'fn palette(dark: bool)' in UI
    assert 'C::from_rgb(11, 20, 40)' in UI
    assert 'C::from_rgb(243, 246, 252)' in UI


def test_all_three_editions_share_the_fixed_theme_renderer():
    assert 'pub enum Edition' in UI
    for edition in ('Desktop', 'Host', 'QuickSupport'):
        assert edition in UI
    assert 'fn apply_theme(&mut self, ctx: &egui::Context)' in UI
    assert UI.count('fn apply_theme(&mut self, ctx: &egui::Context)') == 1


def test_dependency_is_egui_037_via_eframe():
    manifest = tomllib.loads(PACKAGE)
    assert manifest['dependencies']['eframe']['version'] == '0.37'


def test_builder_checks_egui_native_api_before_full_workspace_clippy():
    assert 'cargo.exe check --locked -p aegis-ui --all-targets' in BUILD
    assert 'cargo.exe clippy --locked -p aegis-ui --all-targets -- -D warnings' in BUILD
    assert BUILD.index('cargo.exe check --locked -p aegis-ui --all-targets') < BUILD.index('cargo.exe clippy --locked --workspace')
    assert 'AEGIS UI / egui 0.37 API compile preflight failed.' in BUILD


def test_ci_checks_egui_api_before_other_target_checks():
    early = CI.index('Compile M25 GUI against pinned egui 0.37 API before workspace gates')
    later = CI.index('Check all native Rust targets')
    assert early < later
    assert 'cargo check --locked -p aegis-ui --all-targets' in CI
    assert 'cargo clippy --locked -p aegis-ui --all-targets -- -D warnings' in CI


def test_existing_release_and_authorization_gates_remain():
    assert 'NO-GO' in BUILD
    assert 'production_approved=$false' in BUILD
    assert 'Connect with host consent' in UI and 'lan_fingerprint_confirmed' in UI


def test_ci_acceptance_uses_actual_m20_edition_paths():
    for edition in ('Full', 'Host'):
        expected = (
            '.\\dist\\M25-Engineering-Editions\\' + edition + '\\'
            + f'AEGIS{edition}-3.6.0-Engineering-Setup.exe'
        )
        assert expected in CI
    assert '-InstallerPath .\\dist\\Full\\' not in CI
    assert '-InstallerPath .\\dist\\Host\\' not in CI
    assert 'dist/M25-Engineering-Editions/M25-Edition-Build-Evidence.json' in CI
    assert 'dist/*BUILD_EVIDENCE.json' not in CI
    assert 'dist/SHA256SUMS.txt' not in CI


def test_root_ui_applies_current_style_without_one_frame_theme_flash():
    renderer = UI.split('impl eframe::App for AegisApp', 1)[1]
    assert 'let active_style = ui.ctx().style_of(current_theme);' in renderer
    assert 'ui.set_style(active_style);' in renderer
    assert renderer.index('self.apply_theme(ui.ctx());') < renderer.index('ui.set_style(active_style);')
    assert renderer.index('ui.set_style(active_style);') < renderer.index('egui::Panel::top("aegis_global_header")')
