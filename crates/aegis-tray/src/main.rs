//! Per-user tray UI. Never runs inside the Windows service or elevates privileges.
#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]
#[cfg(not(windows))]
fn main() {
    eprintln!("AEGIS Tray requires an interactive Windows desktop.");
}

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    tray::run()
}

#[cfg(windows)]
mod tray {
    use aegis_common::resident::{self, Notice};
    use std::{
        process::Command,
        time::{Duration, Instant},
    };
    use tray_icon::{
        menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
        Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent,
    };
    use winit::{
        application::ApplicationHandler,
        event::WindowEvent,
        event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
        window::WindowId,
    };

    #[cfg(windows)]
    mod singleton {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS},
            System::Threading::CreateMutexW,
        };
        pub struct TrayGuard(windows_sys::Win32::Foundation::HANDLE);
        impl Drop for TrayGuard {
            fn drop(&mut self) {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
        pub fn acquire() -> Option<TrayGuard> {
            let name: Vec<u16> = "Local\\AEGISRemoteTray"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
                if handle.is_null() {
                    return None;
                }
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    CloseHandle(handle);
                    return None;
                }
                Some(TrayGuard(handle))
            }
        }
    }

    fn status_icon(color: [u8; 4]) -> Icon {
        let mut pixels = vec![0u8; 32 * 32 * 4];
        for y in 0..32 {
            for x in 0usize..32 {
                let index = (y * 32 + x) * 4;
                let d = x.abs_diff(16usize);
                let inner = (5..27).contains(&x)
                    && (3..28).contains(&y)
                    && y + d / 2 < 28
                    && y >= 3 + d / 4;
                let accent =
                    (9..=21).contains(&y) && (d.abs_diff((y - 9) / 2) <= 1 || (y == 18 && d <= 4));
                let c = if inner {
                    if accent {
                        [255, 255, 255, 255]
                    } else {
                        color
                    }
                } else {
                    [0, 0, 0, 0]
                };
                pixels[index..index + 4].copy_from_slice(&c);
            }
        }
        Icon::from_rgba(pixels, 32, 32).expect("valid static RGBA tray icon")
    }
    fn launch_desktop(settings: bool) {
        let mut found = false;
        for host in [true, false] {
            if resident::running(host) {
                found = true;
                let _ = resident::send(
                    host,
                    if settings {
                        Notice::Settings
                    } else {
                        Notice::Open
                    },
                );
            }
        }
        if found {
            return;
        }
        if let Ok(exe) = std::env::current_exe() {
            let desktop = exe.with_file_name("aegis-remote.exe");
            let host = exe.with_file_name("aegis-host.exe");
            let target = if desktop.is_file() { desktop } else { host };
            if target.is_file() {
                let mut cmd = Command::new(target);
                if settings {
                    cmd.arg("--settings");
                }
                let _ = cmd.spawn();
            }
        }
    }
    // winit 0.30 removed the closure-based EventLoop::run from its preferred API.
    // Keep the tray and its menu items owned by the handler for the loop's lifetime.
    struct TrayApp {
        tray: tray_icon::TrayIcon,
        open: MenuItem,
        computers: MenuItem,
        access: MenuItem,
        diagnostics: MenuItem,
        readiness_item: MenuItem,
        settings_item: MenuItem,
        status_item: MenuItem,
        exit_item: MenuItem,
        stop_item: MenuItem,
        last_probe: Instant,
        pending: Option<std::sync::mpsc::Receiver<bool>>,
    }

    impl ApplicationHandler for TrayApp {
        // This program intentionally has no window. The per-user tray is its UI.
        fn resumed(&mut self, _event_loop: &ActiveEventLoop) {}
        fn window_event(
            &mut self,
            _event_loop: &ActiveEventLoop,
            _window_id: WindowId,
            _event: WindowEvent,
        ) {
        }

        fn about_to_wait(&mut self, elwt: &ActiveEventLoop) {
            elwt.set_control_flow(ControlFlow::WaitUntil(
                Instant::now() + Duration::from_millis(180),
            ));
            while let Ok(event) = TrayIconEvent::receiver().try_recv() {
                if matches!(
                    event,
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                ) {
                    launch_desktop(false);
                }
            }
            while let Ok(event) = MenuEvent::receiver().try_recv() {
                if event.id == self.open.id() {
                    launch_desktop(false)
                } else if event.id == self.settings_item.id() {
                    launch_desktop(true)
                } else if event.id == self.computers.id() {
                    let _ = resident::send(false, Notice::Computers);
                } else if event.id == self.access.id() || event.id == self.diagnostics.id() {
                    for host in [true, false] {
                        if resident::running(host) {
                            let _ = resident::send(
                                host,
                                if event.id == self.access.id() {
                                    Notice::Access
                                } else {
                                    Notice::Diagnostics
                                },
                            );
                        }
                    }
                } else if event.id == self.stop_item.id() {
                    for host in [true, false] {
                        let _ = resident::send(host, Notice::Stop);
                    }
                } else if event.id == self.exit_item.id() {
                    for host in [true, false] {
                        let _ = resident::send(host, Notice::Exit);
                    }
                    elwt.exit();
                    return;
                }
            }
            let full = resident::running(false);
            let host = resident::running(true);
            if !full
                && !host
                && !aegis_common::read_settings().is_ok_and(|p| p.tray_on_logon && p.show_tray_icon)
            {
                elwt.exit();
                return;
            }
            let has = |flag| {
                (full && resident::flag(false, flag)) || (host && resident::flag(true, flag))
            };
            let sharing = has(Notice::Shared);
            let pending = has(Notice::Pending);
            let status = if sharing {
                "Screen sharing active"
            } else if pending {
                "Incoming request · open to review"
            } else if has(Notice::Listening) {
                "Ready for requests"
            } else {
                "Incoming access off"
            };
            if self.readiness_item.text() != status {
                self.readiness_item.set_text(status);
                let icon_color = if sharing {
                    [198, 42, 66, 255]
                } else if pending {
                    [188, 101, 0, 255]
                } else {
                    [49, 90, 222, 255]
                };
                let _ = self.tray.set_icon(Some(status_icon(icon_color)));
                let _ = self
                    .tray
                    .set_tooltip(Some(format!("AEGIS Remote · {status}")));
            }
            self.computers.set_enabled(full);
            self.settings_item.set_enabled(!sharing);
            self.access.set_enabled((full || host) && !sharing);
            self.diagnostics.set_enabled((full || host) && !sharing);
            self.stop_item.set_enabled(full || host);
            if self.pending.is_none() && self.last_probe.elapsed() >= Duration::from_secs(2) {
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                self.pending = Some(rx);
                self.last_probe = Instant::now();
                let _ = std::thread::Builder::new()
                    .name("aegis-tray-health".into())
                    .spawn(move || {
                        let _ = tx.send(aegis_common::probe_service().is_ok());
                    });
            }
            if let Some(rx) = &self.pending {
                let up = match rx.try_recv() {
                    Ok(up) => up,
                    Err(std::sync::mpsc::TryRecvError::Empty) => return,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => false,
                };
                self.pending = None;
                self.status_item.set_text(if up {
                    "Service: Running"
                } else {
                    "Service: Offline"
                });
            }
        }
    }

    pub(super) fn run() -> Result<(), Box<dyn std::error::Error>> {
        let _single_instance = match singleton::acquire() {
            Some(guard) => guard,
            None => return Ok(()),
        };
        let initial = aegis_common::read_settings()?;
        if (!initial.tray_on_logon || !initial.show_tray_icon)
            && !resident::running(true)
            && !resident::running(false)
        {
            return Ok(());
        }
        let event_loop = EventLoop::new()?;
        let menu = Menu::new();
        let open = MenuItem::new("Open AEGIS Remote", true, None);
        let settings_item = MenuItem::new("Settings", true, None);
        let status_item = MenuItem::new("Service: Checking...", false, None);
        let readiness_item = MenuItem::new("Desktop access · managed in AEGIS", false, None);
        let stop_item = MenuItem::new("Stop incoming sharing", true, None);
        let exit_item = MenuItem::new("Exit AEGIS", true, None);
        let computers = MenuItem::new("Computers & contacts", resident::running(false), None);
        let access = MenuItem::new("Personal access…", true, None);
        let diagnostics = MenuItem::new("Diagnostics", true, None);
        menu.append(&open)?;
        menu.append(&computers)?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&access)?;
        menu.append(&settings_item)?;
        menu.append(&diagnostics)?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&status_item)?;
        menu.append(&readiness_item)?;
        menu.append(&stop_item)?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&exit_item)?;
        let tray = TrayIconBuilder::new()
            .with_tooltip("AEGIS Remote - checking service")
            .with_icon(status_icon([49, 90, 222, 255]))
            .with_menu_on_left_click(false)
            .with_menu_on_right_click(true)
            .with_menu(Box::new(menu))
            .build()?;
        let Some(_ready) = resident::tray_lock()? else {
            return Ok(());
        };
        let mut app = TrayApp {
            computers,
            access,
            diagnostics,
            readiness_item,
            tray,
            open,
            settings_item,
            status_item,
            exit_item,
            stop_item,
            pending: None,
            last_probe: Instant::now() - Duration::from_secs(5),
        };
        // Only the installer-owned logon entry sets this flag. Tray repair
        // from a running desktop client must never relaunch the UI.
        if initial.launch_at_sign_in(
            std::env::args_os().nth(1).is_some_and(|v| v == "--logon"),
            resident::running(false) || resident::running(true),
        ) {
            launch_desktop(false);
        }
        event_loop.run_app(&mut app)?;
        Ok(())
    }
}
