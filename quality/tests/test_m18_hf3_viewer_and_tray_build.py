"""HF3 guardrails for Rust E0509 and deprecated tray event loop. Source only."""
from pathlib import Path
from quality.rust_contract import read_contract_text

ROOT = Path(__file__).resolve().parents[2]
VIEWER = read_contract_text(ROOT / 'crates/aegis-ui/src/bin/viewer_lab.rs')
TRAY = read_contract_text(ROOT / 'crates/aegis-tray/src/main.rs')


def test_viewer_constructs_default_before_field_assignment():
    assert 'impl Drop for LabViewer' in VIEWER
    assert 'let mut viewer = LabViewer::default();' in VIEWER
    assert 'viewer.endpoint = "127.0.0.1:34920".into();' in VIEWER
    assert 'viewer.coordinator_address = "127.0.0.1:8787".into();' in VIEWER
    assert '..Default::default()}))))' not in VIEWER
    assert 'fn viewer_starts_disconnected_and_preserves_drop_shutdown()' in VIEWER
    assert 'if let Some(flag)=self.stop_signal.as_ref(){flag.store(true,Ordering::Release);}' in VIEWER


def test_tray_migrated_to_winit_application_handler():
    assert 'impl ApplicationHandler for TrayApp' in TRAY
    assert 'fn resumed(' in TRAY and 'fn window_event(' in TRAY
    assert 'fn about_to_wait(' in TRAY
    assert 'event_loop.run_app(&mut app)?;' in TRAY
    assert 'event_loop.run(' not in TRAY
    assert 'AEGISRemoteTray' in TRAY
    assert 'p.tray_on_logon && p.show_tray_icon' in TRAY
    assert 'resident::tray_lock()' in TRAY
    assert 'with_menu_on_left_click(false)' in TRAY
    assert 'with_menu_on_right_click(true)' in TRAY
    assert '&& !resident::running(true) && !resident::running(false)' in TRAY
    assert 'Notice::Exit' in TRAY and 'Notice::Stop' in TRAY


def test_tray_status_remains_status_only_and_lifecycle_is_bounded():
    assert 'Notice::Shared' in TRAY and 'Screen sharing active' in TRAY
    assert 'Notice::Pending' in TRAY and 'Incoming request' in TRAY
    assert 'Service: Running' in TRAY and 'Service: Offline' in TRAY
    assert 'ControlFlow::WaitUntil(Instant::now()+Duration::from_millis(180))' in TRAY
    assert 'self.last_probe.elapsed() >= Duration::from_secs(2)' in TRAY
