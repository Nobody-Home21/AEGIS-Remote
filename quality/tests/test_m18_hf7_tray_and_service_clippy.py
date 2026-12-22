"""HF7 Clippy regressions: source checks do not replace executable Cargo/Clippy."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TRAY = ROOT / 'crates/aegis-tray/src/main.rs'
SERVICE = ROOT / 'crates/aegis-service/src/main.rs'


def test_tray_shield_stays_inside_icon():
    src = TRAY.read_text(encoding='utf-8')
    for feature in ['(5..27).contains(&x)', '(3..28).contains(&y)', 'y + d / 2 < 28','y >= 3 + d / 4']:
        assert feature in src
    pixels={(x,y) for x in range(5,27) for y in range(3,28)
            if y+abs(x-16)//2 < 28 and y>=3+abs(x-16)//4}
    assert (16,27) in pixels and (16,3) in pixels
    assert all(0 < x < 31 and 0 < y < 31 for x,y in pixels)


def test_tray_monogram_and_close_behavior():
    src = TRAY.read_text(encoding='utf-8')
    assert '(9..=21).contains(&y)' in src
    assert 'd.abs_diff((y - 9) / 2) <= 1' in src and 'y == 18 && d <= 4' in src
    ui=(ROOT/'crates/aegis-ui/src/lib.rs').read_text(encoding='utf-8')
    region=ui[ui.index('fn restore_main('):ui.index('fn start_tray(')]
    for cmd in ['V::CancelClose','V::Visible(false)','V::Visible(true)','V::Focus','Notice::Exit','resident::tray_ready()']:
        assert cmd in region
    for removed in ['V::Minimized(true)','AlwaysOnTop','background_badge','V::InnerSize']:
        assert removed not in region


def test_menu_routing_removes_needless_ref_without_changing_branches():
    src = TRAY.read_text(encoding='utf-8')
    for item, action in [
        ('open', 'launch_desktop(false)'),
        ('settings_item', 'launch_desktop(true)'),
        ('exit_item', 'elwt.exit();'),
    ]:
        assert f'event.id == self.{item}.id()' in src
        assert f'&event.id == self.{item}.id()' not in src
        assert action in src


def test_health_worker_cap_compiled_and_existing_runtime_test_kept():
    src = SERVICE.read_text(encoding='utf-8')
    assert 'const MAX_INFLIGHT_HEALTH: usize = 8;' in src
    assert 'const _: () = assert!(MAX_INFLIGHT_HEALTH <= 16);' in src
    assert 'assert_eq!(MAX_INFLIGHT_HEALTH, 8);' in src
    assert '        assert!(MAX_INFLIGHT_HEALTH <= 16);' not in src
    assert 'if previous >= MAX_INFLIGHT_HEALTH' in src


def test_strict_clippy_policy_not_relaxed():
    script = (ROOT/'installer/Invoke-M18-EngineeringGates.ps1').read_text(encoding='utf-8')
    assert "'-D','warnings'" in script
    assert 'clippy_passed=$true' in script
    assert '#[allow(clippy::' not in TRAY.read_text(encoding='utf-8')
    assert '#[allow(clippy::' not in SERVICE.read_text(encoding='utf-8')
