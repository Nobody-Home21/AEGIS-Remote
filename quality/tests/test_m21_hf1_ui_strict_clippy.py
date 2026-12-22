"""Targeted regression for M21's `-D dead-code` readiness_text failure.

These tests run before native Clippy and cannot substitute for it. They verify
that production UI code calls the readiness helper, that the helper is
edition-specific and fail-closed, and that no other AegisApp private methods
were silently orphaned by the M20 UI redesign.
"""
from quality.rust_contract import read_contract_text
from pathlib import Path
import importlib.util
import re

ROOT = Path(__file__).resolve().parents[2]
UI = read_contract_text((ROOT / 'crates/aegis-ui/src/lib.rs'))
SANITY = ROOT / 'tools/release_sanity.py'

spec = importlib.util.spec_from_file_location('_m21_source_sanity', SANITY)
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_readiness_helper_is_actually_rendered_in_shipping_footer():
    method = 'fn readiness_text(&self) -> &\'static str'
    assert UI.count(method) == 1
    footer = UI.split('    fn footer(&mut self, ui: &mut egui::Ui) {', 1)[1]
    footer = footer.split('    fn sidebar(', 1)[0]
    assert '.on_hover_text(self.readiness_text());' in footer
    assert 'ui.horizontal_wrapped(|ui|' in footer


def test_all_three_editions_keep_distinct_fail_closed_readiness():
    method = UI.split("    fn readiness_text(&self) -> &'static str {", 1)[1]
    method = method.split('    fn apply_theme(', 1)[0]
    for edition in ('Desktop', 'Host', 'QuickSupport'):
        assert f'Edition::{edition} =>' in method
    assert 'Unattended access requires a Host-issued key' in method
    assert 'secure Session-0 broker incomplete' in method
    assert 'Attended LAN' in method
    assert 'disabled' in method.lower()

def test_no_dead_code_attributes_or_synthetic_lint_suppressions():
    assert '#[allow(dead_code)]' not in UI
    assert '#[expect(dead_code)]' not in UI
    assert '#![allow(dead_code)]' not in UI


def test_all_aegisapp_private_methods_have_runtime_references():
    assert module.unused_aegis_ui_private_methods(UI) == []


def test_regression_detects_removed_readiness_call():
    mutated = UI.replace('self.readiness_text()', '"Remote access unavailable"')
    assert mutated != UI
    assert module.unused_aegis_ui_private_methods(mutated) == ['readiness_text']

def test_native_builder_still_refuses_strict_clippy_warnings():
    builder = (ROOT / 'installer/Build-Editions.ps1').read_text(encoding='utf-8')
    assert 'cargo.exe clippy --locked -p aegis-ui --all-targets -- -D warnings' in builder
    assert 'AEGIS UI strict Clippy preflight failed.' in builder
    assert builder.index('cargo.exe check --locked -p aegis-ui --all-targets') < builder.index('cargo.exe clippy --locked -p aegis-ui --all-targets -- -D warnings')


def test_g0_auditor_flags_unreferenced_methods_but_not_as_compile_pass():
    assert 'unused_aegis_ui_private_methods(ui_source)' in SANITY.read_text()
    assert 'strict Clippy dead-code risk' in SANITY.read_text()
    assert 'A full strict Clippy run remains' in SANITY.read_text()
