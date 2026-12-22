"""Regression checks for M21 HF3 responsive egui Panel rewrite.

These are static structural contracts. They do NOT substitute for running
Rust, verifying actual pixels, or an interactive Windows review.
"""
from quality.rust_contract import read_contract_text
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
UI = read_contract_text((ROOT / 'crates/aegis-ui/src/lib.rs'))
WIN = (ROOT / 'installer/Capture-UI-Visual-Acceptance.ps1').read_text()
ACCEPT = (ROOT / 'quality/M21_HF3_VISUAL_ACCEPTANCE.md').read_text()
RENDERER = UI.split('impl eframe::App for AegisApp {', 1)[1].split('pub fn launch(edition: Edition)', 1)[0]


def test_main_layout_uses_real_panels_rather_than_centered_tall_horizontal_ui():
    for call in [
        'egui::Panel::top("aegis_global_header")',
        'egui::Panel::bottom("aegis_global_status")',
        'egui::Panel::left("aegis_workspace_navigation")',
        'egui::Panel::right("aegis_selected_computer")',
        'egui::CentralPanel::default()',
    ]:
        assert call in RENDERER, call
    assert 'ui.allocate_ui(egui::vec2(rail, total)' not in RENDERER
    assert 'ui.allocate_ui(egui::vec2(list, total)' not in RENDERER
    assert 'ui.horizontal(|ui| {\n                                ui.allocate_ui' not in RENDERER


def test_panel_order_is_top_bottom_left_right_center():
    pieces = ['Panel::top(', 'Panel::bottom(', 'Panel::left(', 'Panel::right(', 'CentralPanel::default()']
    # The independent viewer uses its own central panel and returns early.
    viewer, workspace = RENDERER.split('if self.edition != Edition::Desktop {', 1)
    assert 'self.desktop_bar(ui, p)' in viewer and 'if self.resident.viewer {' in viewer
    assert 'CentralPanel::default()' in viewer and 'self.directory_page(ui, p)' in viewer
    points = [workspace.index(piece) for piece in pieces]
    assert points == sorted(points)


def test_detail_panel_exists_only_for_selected_devices_at_wide_width():
    assert 'let show_detail = wide && self.selected.is_some() && (self.view == View::Favorites || (self.view == View::Devices && self.directory.saved));' in RENDERER
    assert 'if show_detail {' in RENDERER
    assert '1250.0' in UI
    assert 'DesktopLayout::ThreeColumns' in UI
    assert 'self.device_detail(ui)' in RENDERER


def test_adaptive_compact_navigation_and_back_action_are_wired():
    assert 'let show_sidebar = layout != DesktopLayout::Stacked;' in RENDERER
    assert 'if !show_sidebar {' in RENDERER
    assert 'self.compact_navigation(ui);' in RENDERER
    assert 'if self.selected.is_some() && !show_detail {' in RENDERER
    assert 'Back to computers' in RENDERER
    assert 'fn compact_navigation(' in UI
    for text in ['Computers', 'Favorites', 'Diagnostics']:
        assert f'"{text}"' in UI


def test_status_view_is_full_central_content_not_a_right_side_sliver():
    assert 'View::Status => {' in RENDERER
    assert 'aegis_diagnostics_scroll' in RENDERER
    assert 'self.status_panel(ui)' in RENDERER
    assert 'self.device_list(ui)' in RENDERER
    assert '(self.view == View::Favorites || (self.view == View::Devices && self.directory.saved))' in RENDERER


def test_zero_devices_get_a_real_top_onboarding_action():
    assert 'Your computer library is ready' in UI
    assert 'Add your first computer' in UI
    assert 'self.add_device = true;' in UI
    assert 'GET STARTED' in UI
    assert 'ui.columns(3, |columns|' in UI
    assert 'self.workspace_overview(ui)' in RENDERER
    assert 'SAVED COMPUTERS' in UI
    assert 'FAVORITES' in UI
    assert 'COLLECTIONS' in UI


def test_no_blank_right_details_panel_when_nothing_selected():
    renderer = RENDERER
    assert 'self.selected.is_some()' in renderer.split('let show_detail = ',1)[1].split(';',1)[0]
    assert 'if show_detail {' in renderer
    assert 'if self.selected.is_some() && !show_detail' in renderer


def test_no_fixed_full_height_horizontal_child_ui_anywhere_in_renderer():
    assert 'let total =' not in RENDERER
    assert 'ui.horizontal(|ui| {' not in RENDERER
    # A short, wrapping compact toolbar is safe. Main height is panel-managed.
    assert 'ui.horizontal_wrapped(|ui|' in UI


def test_settings_and_device_dialog_are_usable_at_supported_sizes():
    device_modal = UI.split('fn device_dialog(',1)[1].split('fn settings_dialog(',1)[0]
    for marker in ('default_width(515.0)', 'min_width(385.0)',
                   'desired_width(f32::INFINITY)', 'Save computer', 'Cancel',
                   'self.devices_read_only', 'Device {', 'd.validate()'):
        assert marker in device_modal, marker
    assert 'fn settings_dialog(' in UI
    assert 'write_devices_checked' in UI


def test_footer_is_short_and_errors_show_on_top_instead():
    assert 'fn notification_banner(' in UI
    assert 'ui.small_button("Dismiss")' in UI
    footer = UI.split('fn footer(',1)[1].split('fn sidebar(',1)[0]
    assert 'Unattended access off' in footer or 'Remote sessions unavailable' in footer
    assert '.on_hover_text(self.readiness_text())' in footer
    assert 'ui.label(egui::RichText::new(&self.message)' not in footer

def test_unsupported_icon_glyphs_removed_from_navigation():
    nav = UI.split('fn sidebar(',1)[1].split('fn compact_navigation(',1)[0]
    assert '▦' not in nav
    assert '◉' not in nav
    assert '★' not in nav


def test_native_edition_distinction_and_fail_closed_remote_connection():
    assert 'Edition::Desktop' in UI and 'Edition::Host' in UI and 'Edition::QuickSupport' in UI
    assert 'Connect with host consent' in UI and 'lan_fingerprint_confirmed' in UI
    assert 'Saved addresses are not authorizations' in UI
    assert 'Hub ID and code are NOT yet authorized for remote-control sessions.' in UI


def test_responsive_boundaries_are_exercised_by_rust_unit_tests():
    assert 'assert_eq!(choose_layout(759.9), DesktopLayout::Stacked);' in UI
    assert 'assert_eq!(choose_layout(760.0), DesktopLayout::TwoColumns);' in UI
    assert 'assert_eq!(choose_layout(1249.9), DesktopLayout::TwoColumns);' in UI
    assert 'assert_eq!(choose_layout(1250.0), DesktopLayout::ThreeColumns);' in UI
    assert '.with_min_inner_size(if edition == Edition::Desktop { [640.0, 520.0]' in UI


def test_visual_capture_requires_real_windows_pixels_and_human_acceptance():
    for marker in ('-ConfirmInteractiveDesktop', 'GetWindowRect', 'MoveWindow',
                   'CopyFromScreen', 'visual-evidence.json', 'CAPTURED_REVIEW_REQUIRED',
                   'manual_review_required = $true', 'automated_visual_approval = $false'):
        assert marker in WIN, marker
    assert 'No source-level assertion or screenshot capture substitutes' in ACCEPT
    assert '1280×760' in ACCEPT and '700×560' in ACCEPT
    assert 'DPI' in ACCEPT


def test_regression_negative_guard_detects_old_centered_horizonal_layout():
    bad = RENDERER.replace('egui::Panel::left("aegis_workspace_navigation")',
                           'ui.allocate_ui(egui::vec2(rail, total)')
    assert bad != RENDERER
    assert 'ui.allocate_ui(egui::vec2(rail, total)' in bad
    assert 'ui.allocate_ui(egui::vec2(rail, total)' not in RENDERER
