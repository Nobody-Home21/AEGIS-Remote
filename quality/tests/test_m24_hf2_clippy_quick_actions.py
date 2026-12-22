"""Source regression against M24 Clippy collapsible_if in quick-action buttons.

These static checks are not substitutes for cargo clippy -- -D warnings.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
UI = (ROOT/'crates/aegis-ui/src/lib.rs').read_text(encoding='utf-8')
GUARD = (ROOT/'installer/Invoke-QuickActionsClippyPreflight.ps1').read_text(encoding='utf-8')
REPAIR = (ROOT/'Repair-M24-HF1-QuickActions.ps1').read_text(encoding='utf-8')


def old_nested_if(label: str) -> re.Pattern:
    return re.compile(
        r'if\s+needle\.is_empty\(\)\s*\|\|\s*"' + re.escape(label)
        + r'"\.contains\(&needle\)\s*\{\s*if\s+ui\.add_sized',
        re.S,
    )


def test_quick_actions_preserve_active_buttons_and_side_effects():
    dialog = UI.split('fn quick_actions_dialog(',1)[1].split('fn settings_dialog(',1)[0]
    for label in ('Add computer','Library tools','Remote control','Favorites','Recent checks'):
        assert label in dialog
    assert '"Add computer" => add = true' in dialog
    assert '"Library tools" => tools = true' in dialog
    assert 'next_view = Some(view);' in dialog
    assert 'find_partner = Some(' in dialog

def test_two_quick_action_conditions_collapsed_without_suppression():
    dialog = UI.split('fn quick_actions_dialog(',1)[1].split('fn settings_dialog(',1)[0]
    assert 'let commands = [' in dialog and 'for (label, desc) in commands' in dialog
    assert 'if needle.is_empty() || format!("{label} {desc}")' in dialog
    assert not old_nested_if('add computer').search(dialog)
    assert not old_nested_if('library tools backup import').search(dialog)
    assert '#[allow(clippy::collapsible_if)]' not in dialog
    assert '#[expect(clippy::collapsible_if)]' not in dialog

def test_negative_fixtures_detect_both_pre_fix_failure_modes():
    for predicate,label,action in [
        ('add computer','Add computer','add'),
        ('library tools backup import','Library tools / backup','tools')
    ]:
        source = f'''if needle.is_empty() || "{predicate}".contains(&needle) {{
            if ui.add_sized([ui.available_width(), 32.0], egui::Button::new("{label}")).clicked() {{
                {action} = true;
            }}
        }}'''
        assert old_nested_if(predicate).search(source)


def test_fast_guard_runs_before_formatting_or_strict_clippy():
    for rel in ('installer/Invoke-UI-Quality.ps1','installer/Build-Editions.ps1'):
        source = (ROOT/rel).read_text(encoding='utf-8')
        assert 'Invoke-QuickActionsClippyPreflight.ps1' in source
        assert source.index('Invoke-QuickActionsClippyPreflight.ps1') < source.index('cargo.exe fmt --all')
        assert source.index('Invoke-QuickActionsClippyPreflight.ps1') < source.index('cargo.exe clippy --locked')
    assert "'add computer'" in GUARD
    assert "'library tools backup import'" in GUARD
    assert 'collapsible_if' in GUARD
    ci = (ROOT/'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text(encoding='utf-8')
    assert ci.index('Reject quick-action nested conditions') < ci.index('Compile M25 GUI')


def test_in_place_repair_makes_backup_preserves_lock_and_rechecks():
    assert "Copy-Item -LiteralPath $src -Destination $backup" in REPAIR
    assert 'Cargo.lock' in REPAIR
    assert "'yyyyMMddHHmmss'" in REPAIR
    assert 'WriteAllText' in REPAIR
    assert 'Invoke-QuickActionsClippyPreflight.ps1' in REPAIR
    assert 'cargo.exe clippy --locked -p aegis-ui' in REPAIR


def test_repair_match_and_replacement_blocks_match_current_source():
    # Historic HF2 repair remains archived for users still on HF1; M25 has
    # a new categorized command palette, not the old exact two-button body.
    import re
    matches = re.findall(r'(?ms)^        (?:Old|New) = @\'\n(.*?)\n\'@', REPAIR)
    assert len(matches) == 4
    assert all(old != new for old,new in [(matches[0],matches[1]),(matches[2],matches[3])])
    assert 'let commands = [' in UI
    assert 'Find AEGIS endpoint' in UI

