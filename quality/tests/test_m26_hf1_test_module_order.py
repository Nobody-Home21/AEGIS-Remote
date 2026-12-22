"""M26 HF1: regressions for the attended lab's file-scope test-module order.

Source checks are advisory: actual Windows cargo fmt/clippy/test remain required.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from quality.rust_test_module_order import (
    closing_brace,
    scan_project,
    violations_in_source,
)

ROOT = Path(__file__).resolve().parents[2]
ATTENDED = ROOT / 'crates/aegis-attended/src/main.rs'
REPAIR = ROOT / 'Repair-M26-HF1-Attended-Module-Order.py'


def load_repair():
    spec = importlib.util.spec_from_file_location('m26_hf1_repair', REPAIR)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_actual_binary_has_main_before_tests_and_original_tests_preserved():
    source = ATTENDED.read_text(encoding='utf-8')
    assert source.index('fn pairing_input_secret(') < source.index('fn run_client(')
    assert source.index('fn run_client(') < source.index('fn main(')
    assert source.index('fn main(') < source.index('mod m26_pairing_tests {')
    assert source.count('#[cfg(test)]\nmod m26_pairing_tests {') == 1
    assert 'fn human_host_code_matches_lan_pairing_proof()' in source
    assert 'fn invalid_code_cannot_become_a_pairing_secret()' in source
    assert 'eb007f25f3ad38d9bd23f21291556de194b79123cb0f69a16881f63edb2b9b44' in source
    assert '#[allow(clippy::items_after_test_module)]' not in source
    assert '#[expect(clippy::items_after_test_module)]' not in source
    assert not violations_in_source(source)


def test_original_m26_order_reproduces_lint_source_guard():
    bad = '#[cfg(test)]\nmod m26_pairing_tests {\n    #[test]\n    fn t() {}\n}\n\nfn run_client() {}\nfn main() {}\n'
    errors = violations_in_source(bad)
    assert len(errors) == 1
    assert errors[0][1] == 'm26_pairing_tests'
    assert errors[0][2] == 7


def test_comments_strings_raw_literals_and_braces_do_not_confuse_guard():
    src = '''fn main() {}
#[cfg(test)]
mod tests {
    #[test]
    fn example() {
        let _ = "} this is not a closing brace";
        let _ = r###"{ } // /*"###;
        let _ = '{';
        /* outer { /* nested } */ done } */
        if true { assert!(true); }
    }
}
// comment after final module is allowed
/* trailing block comment */
'''
    assert violations_in_source(src) == []
    assert closing_brace(src, src.index('mod tests {') + len('mod tests ')) < len(src)


def test_guard_flags_a_following_attribute_and_ordinary_item():
    source = '#[cfg(test)]\nmod tests { fn t() {} }\n\n#[cfg(windows)]\nfn after() {}\n'
    assert violations_in_source(source)


def test_multiple_consecutive_test_modules_are_legal_but_regular_tail_is_not():
    tests = ('fn main() {}\n'
             '#[cfg(test)]\nmod first_tests { fn a() {} }\n'
             '// a comment between distinct test-only modules\n'
             '#[cfg(test)]\nmod second_tests { fn b() {} }\n')
    assert violations_in_source(tests) == []
    bad = tests + '#[cfg(unix)]\nfn an_actual_runtime_item() {}\n'
    assert violations_in_source(bad)


def test_project_wide_scan_is_clean():
    assert scan_project(ROOT) == []


def test_scanner_fails_closed_for_wrong_workspace(tmp_path):
    assert scan_project(tmp_path)


def test_in_place_repair_is_idempotent_and_keeps_backup(tmp_path):
    mod = load_repair()
    project = tmp_path / 'checkout'
    file = project / mod.RELATIVE
    file.parent.mkdir(parents=True)
    (project / 'Cargo.toml').write_text('[workspace]\nmembers=[]\n')
    original = '''fn pairing_input_secret() {}
#[cfg(test)]
mod m26_pairing_tests {
    #[test]
    fn human_host_code_matches_lan_pairing_proof() {}
    #[test]
    fn invalid_code_cannot_become_a_pairing_secret() {}
}

fn run_client() {}
fn main() {}
'''
    file.write_text(original)
    assert mod.repair(project, dry_run=True) == 'needs-repair'
    assert mod.repair(project) == 'repaired'
    changed = file.read_text()
    assert changed.index('fn main()') < changed.index('mod m26_pairing_tests')
    assert changed.count('fn human_host_code_matches_lan_pairing_proof()') == 1
    assert changed.count('fn invalid_code_cannot_become_a_pairing_secret()') == 1
    assert file.with_name(file.name + '.m26-hf1.bak').read_text() == original
    assert mod.repair(project) == 'already-fixed'
    assert file.read_text() == changed
    assert not violations_in_source(changed)


def test_in_place_repair_works_after_rustfmt_multiline_changes(tmp_path):
    mod = load_repair()
    root = tmp_path
    file = root / mod.RELATIVE
    file.parent.mkdir(parents=True)
    (root / 'Cargo.toml').write_text('[workspace]\nmembers=[]\n')
    source = '''fn pairing_input_secret() {}
#[cfg(test)]
mod m26_pairing_tests {
    #[test]
    fn human_host_code_matches_lan_pairing_proof() {
        assert_eq!("ok", "ok");
    }
    #[test]
    fn invalid_code_cannot_become_a_pairing_secret() {
        assert!(true);
    }
}

fn run_client(
    arg: String,
) -> String {
    arg
}
fn main() {}
'''
    file.write_text(source)
    assert mod.repair(root) == 'repaired'
    assert file.read_text().count('fn run_client(') == 1
    assert 'assert_eq!("ok", "ok");' in file.read_text()


def test_repair_rejects_unrecognized_source_without_mutating(tmp_path):
    mod = load_repair()
    root = tmp_path
    file = root / mod.RELATIVE
    file.parent.mkdir(parents=True)
    (root / 'Cargo.toml').write_text('[workspace]\nmembers=[]\n')
    original = 'fn main() {}\n'
    file.write_text(original)
    with pytest.raises(ValueError, match='one M26 pairing'):
        mod.repair(root)
    assert file.read_text() == original
    assert not file.with_name(file.name + '.m26-hf1.bak').exists()


def test_windows_build_and_ci_invoke_guard_early_and_strict_attended_clippy():
    for rel in ('installer/Build-Editions.ps1', 'installer/Invoke-UI-Quality.ps1'):
        text = (ROOT / rel).read_text(encoding='utf-8')
        assert 'Invoke-TestModuleOrderPreflight.ps1' in text
        assert text.index('Invoke-TestModuleOrderPreflight.ps1') < text.index('cargo.exe fmt')
        assert 'cargo.exe clippy --locked -p aegis-attended --all-targets -- -D warnings' in text
        assert text.index('Invoke-TestModuleOrderPreflight.ps1') < text.index('cargo.exe clippy --locked')
    ci = (ROOT / 'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text(encoding='utf-8')
    assert 'quality.rust_test_module_order' in ci
    assert 'cargo clippy --locked -p aegis-attended --all-targets -- -D warnings' in ci
    assert ci.index('quality.rust_test_module_order') < ci.index('cargo clippy --locked')
    assert 'clippy --keep-going --locked --workspace' in ci


def test_no_security_or_persistence_changes_for_the_fix():
    assert REPAIR.is_file()
    assert 'Cargo.lock' in REPAIR.read_text(encoding='utf-8')
    assert 'shutil.copymode' in REPAIR.read_text(encoding='utf-8')
    src = ATTENDED.read_text(encoding='utf-8')
    assert 'fn pairing_input_secret(value: &str)' in src
    assert 'run_host(' in src and 'run_client(' in src
