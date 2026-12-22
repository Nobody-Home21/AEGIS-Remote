//! Explicitly attended host engine. Capture is confined to the logged-on
//! console's normal desktop; no service/SYSTEM input, no secure desktop access.
//! Local consent must originate from trusted local UI, NEVER controller RPC.
//! Unattended operation and logon-screen access are not implemented.
//! Image encryption/transport is the caller's responsibility. In particular,
//! confirm_delivered must be invoked only after authenticated encryption and
//! transport success. Until then, remote input is denied by SessionGate.
use aegis_session::{Binding, Consent, Denied, Phase, SessionGate};
use aegis_wire::Command;
mod damage;
mod scatter;
pub use aegis_wire::MAX_REGIONS as REGION_LIMIT;
pub use scatter::{ChangeSet, EncodedRegion};
pub mod display;
mod encode;
#[cfg(windows)]
mod monitor;
pub mod region;
pub use damage::{Damage, RawDesktop};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct ScreenFrame {
    pub index: u64,
    pub width: u32,
    pub height: u32,
    pub png: Vec<u8>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostError {
    DesktopUnavailable,
    NoConsent,
    CaptureFailure,
    InputFailure,
    InvalidFrame,
    Denied(Denied),
}
impl From<Denied> for HostError {
    fn from(d: Denied) -> Self {
        HostError::Denied(d)
    }
}
pub trait DesktopGuard {
    fn normal_interactive_desktop(&self) -> bool;
}
pub trait CaptureBackend {
    fn capture_native(&mut self) -> Option<Result<RawDesktop, HostError>> {
        None
    }
    fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError>;
}
pub trait InputBackend {
    fn apply(&mut self, command: &Command) -> Result<(), HostError>;
}

pub struct HostEngine<C: CaptureBackend, I: InputBackend, G: DesktopGuard> {
    binding: Binding,
    gate: SessionGate,
    capture: C,
    input: I,
    desktop: G,
    frame_index: u64,
    bounds: (u32, u32),
    bounds_since: u64,
    baseline: Option<RawDesktop>,
}
impl<C: CaptureBackend, I: InputBackend, G: DesktopGuard> HostEngine<C, I, G> {
    pub fn new(
        binding: Binding,
        capture: C,
        input: I,
        desktop: G,
        _now: Instant,
    ) -> Result<Self, HostError> {
        Self::with_expiry(binding, capture, input, desktop, None)
    }
    pub fn with_expiry(
        binding: Binding,
        capture: C,
        input: I,
        desktop: G,
        expires: Option<Instant>,
    ) -> Result<Self, HostError> {
        let gate = SessionGate::with_expiry(binding.clone(), expires)?;
        Ok(Self {
            binding,
            gate,
            capture,
            input,
            desktop,
            frame_index: 0,
            bounds: (0, 0),
            bounds_since: 0,
            baseline: None,
        })
    }
    pub fn phase(&self) -> Phase {
        self.gate.phase()
    }
    pub fn generation(&self) -> u64 {
        self.gate.generation()
    }
    /// Regularly called while waiting for network data. A locked desktop or
    /// expired/revoked consent ends the session *without* waiting for a peer
    /// request or a capture/input attempt.
    pub fn check_active(&mut self, now: Instant) -> Result<(), HostError> {
        self.require_desktop()?;
        self.gate.authorize_view(&self.binding, now)?;
        Ok(())
    }
    fn require_desktop(&mut self) -> Result<(), HostError> {
        if !self.desktop.normal_interactive_desktop() {
            self.gate.revoke();
            return Err(HostError::DesktopUnavailable);
        }
        Ok(())
    }
    pub fn approve_from_local_ui(
        &mut self,
        now: Instant,
        choice: Consent,
    ) -> Result<(), HostError> {
        self.require_desktop()?;
        self.gate.approve(&self.binding, now, choice)?;
        Ok(())
    }
    pub fn clear_baseline(&mut self) {
        self.baseline = None;
        self.bounds_since = self.frame_index.saturating_add(1);
    }
    pub fn capture_update(&mut self, now: Instant, after: u64) -> Result<(u64, Damage), HostError> {
        let (index, mut update) = self.capture_regions(now, after, false)?;
        let part = update.regions.pop();
        Ok((
            index,
            Damage {
                width: update.width,
                height: update.height,
                rect: part.as_ref().map(|p| p.rect),
                png: part.map_or_else(Vec::new, |p| p.bytes),
            },
        ))
    }
    pub fn capture_regions(
        &mut self,
        now: Instant,
        after: u64,
        allow_regions: bool,
    ) -> Result<(u64, ChangeSet), HostError> {
        self.check_active(now)?;
        if let Some(native) = self.capture.capture_native() {
            let raw = native?;
            self.require_desktop()?;
            let base = if after != 0 && after == self.frame_index {
                self.baseline.as_ref()
            } else {
                None
            };
            let delta = raw.updates(base, allow_regions)?;
            self.check_active(Instant::now())?;
            self.advance(delta.width, delta.height)?;
            self.baseline = Some(raw);
            Ok((self.frame_index, delta))
        } else {
            let ScreenFrame {
                index,
                width,
                height,
                png,
            } = self.capture_view(now)?;
            Ok((
                index,
                ChangeSet {
                    width,
                    height,
                    regions: vec![EncodedRegion {
                        rect: [0, 0, width, height],
                        bytes: png,
                    }],
                },
            ))
        }
    }
    fn advance(&mut self, width: u32, height: u32) -> Result<(), HostError> {
        self.frame_index = self
            .frame_index
            .checked_add(1)
            .ok_or(HostError::InvalidFrame)?;
        if self.bounds != (width, height) {
            self.bounds_since = self.frame_index;
            self.bounds = (width, height);
        }
        Ok(())
    }
    pub fn capture_view(&mut self, now: Instant) -> Result<ScreenFrame, HostError> {
        self.require_desktop()?;
        self.gate.authorize_view(&self.binding, now)?;
        let (width, height, png) = self.capture.capture_png()?;
        self.require_desktop()?; // Do not leak a frame captured across a lock/UAC transition.
        if width == 0
            || width > 7680
            || height == 0
            || height > 4320
            || u64::from(width) * u64::from(height) > 3840 * 2160
            || png.len() > 4 * 1024 * 1024
            || !png.starts_with(b"\x89PNG\r\n\x1a\n")
        {
            return Err(HostError::InvalidFrame);
        }
        self.baseline = None;
        self.advance(width, height)?;
        Ok(ScreenFrame {
            index: self.frame_index,
            width,
            height,
            png,
        })
    }
    /// The caller must have successfully encrypted and transmitted the frame
    /// using the approved session's keys before recording its control reference.
    pub fn confirm_encrypted_delivery(
        &mut self,
        now: Instant,
        index: u64,
    ) -> Result<(), HostError> {
        self.require_desktop()?;
        if index == 0 || index != self.frame_index {
            return Err(HostError::InvalidFrame);
        }
        self.gate.record_frame(&self.binding, now, index)?;
        Ok(())
    }
    pub fn apply_input(&mut self, now: Instant, command: &Command) -> Result<(), HostError> {
        self.require_desktop()?;
        command.validate().map_err(|_| HostError::InvalidFrame)?;
        if let Command::DesktopInput {
            gesture: aegis_wire::Gesture::Drag { to_x, to_y },
            ..
        } = command
        {
            if *to_x as u32 >= self.bounds.0 || *to_y as u32 >= self.bounds.1 {
                return Err(HostError::InvalidFrame);
            }
        }
        if let Command::Pointer { x, y, .. } | Command::DesktopInput { x, y, .. } = command {
            if *x < 0 || *y < 0 || *x as u32 >= self.bounds.0 || *y as u32 >= self.bounds.1 {
                return Err(HostError::InvalidFrame);
            }
        }
        let (frame, input, generation) = match command {
            Command::Pointer {
                frame_index,
                input_index,
                generation,
                ..
            }
            | Command::DesktopInput {
                frame_index,
                input_index,
                generation,
                ..
            }
            | Command::Click {
                frame_index,
                input_index,
                generation,
                ..
            }
            | Command::Text {
                frame_index,
                input_index,
                generation,
                ..
            } => (*frame_index, *input_index, *generation),
            _ => return Err(HostError::NoConsent),
        };
        // A newer frame may already be in transit while the user clicks.
        // Honour the session gate's recent-frame window within one resolution.
        if frame < self.bounds_since {
            return Err(HostError::InvalidFrame);
        }
        self.gate
            .authorize_input(&self.binding, now, input, frame, generation)?;
        self.require_desktop()?;
        self.input.apply(command)
    }
    pub fn revoke(&mut self) {
        self.gate.revoke();
    }
}
impl<C: CaptureBackend, I: InputBackend, G: DesktopGuard> Drop for HostEngine<C, I, G> {
    fn drop(&mut self) {
        self.gate.revoke();
    }
}

#[cfg(windows)]
pub mod windows {
    pub use super::monitor::{displays, ConsoleScreen, PinnedScreen};
    use super::*;
    use enigo::{Button, Coordinate, Direction, Enigo, Keyboard, Mouse, Settings};

    /// User-initiated local-only capture check. No pixels are written or sent.
    /// The caller must request this by an explicit local UI button click.
    pub fn local_capture_probe() -> Result<(u32, u32), HostError> {
        if !ConsoleGuard.normal_interactive_desktop() {
            return Err(HostError::DesktopUnavailable);
        }
        let (w, h, bytes) = ConsoleScreen.capture_png()?;
        if !ConsoleGuard.normal_interactive_desktop() {
            return Err(HostError::DesktopUnavailable);
        }
        if bytes.len() > 4 * 1024 * 1024 || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err(HostError::InvalidFrame);
        }
        Ok((w, h))
    }
    pub struct ConsoleInput {
        device: Enigo,
        pointer_only: bool,
        web_actions: bool,
        pending: Option<(i32, i32, u64)>,
    }
    impl ConsoleInput {
        pub fn web_capable() -> Result<Self, HostError> {
            let mut backend = Self::pointer_only()?;
            backend.web_actions = true;
            Ok(backend)
        }
        pub fn pointer_only() -> Result<Self, HostError> {
            let mut backend = Self::new()?;
            backend.pointer_only = true;
            Ok(backend)
        }
        pub fn new() -> Result<Self, HostError> {
            Ok(Self {
                device: Enigo::new(&Settings::default()).map_err(|_| HostError::InputFailure)?,
                pointer_only: false,
                web_actions: false,
                pending: None,
            })
        }
    }
    // An operator must never be able to click our own local consent UI.
    // Reject an indeterminate window owner as well. Check again on the
    // button event because the foreground window can change after a move.
    type Window = *mut std::ffi::c_void;
    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn WindowFromPoint(point: Point) -> Window;
        fn GetForegroundWindow() -> Window;
        fn GetWindowThreadProcessId(window: Window, pid: *mut u32) -> u32;
        fn GetAsyncKeyState(key: i32) -> i16;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, id: u32) -> Window;
        fn QueryFullProcessImageNameW(
            process: Window,
            flags: u32,
            path: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(h: Window) -> i32;
    }
    fn permitted_window(hwnd: Window) -> bool {
        let mut pid = 0;
        // SAFETY: HWND is borrowed, pid and path are live writable buffers.
        // Use only PROCESS_QUERY_LIMITED_INFORMATION, closing every opened handle.
        unsafe {
            if hwnd.is_null()
                || GetWindowThreadProcessId(hwnd, &mut pid) == 0
                || pid == 0
                || pid == std::process::id()
            {
                return false;
            }
            let h = OpenProcess(0x1000, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut path = [0u16; 1024];
            let mut n = path.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, path.as_mut_ptr(), &mut n) != 0;
            CloseHandle(h);
            ok && String::from_utf16(&path[..n as usize]).is_ok_and(|path| {
                path.rsplit('\\')
                    .next()
                    .is_some_and(|name| !name.to_ascii_lowercase().starts_with("aegis"))
            })
        }
    }
    fn outside_this_application(x: i32, y: i32) -> bool {
        // SAFETY: POINT is passed by value, no ownership is transferred.
        permitted_window(unsafe { WindowFromPoint(Point { x, y }) })
    }
    impl ConsoleInput {
        fn desktop_action(
            &mut self,
            x: i32,
            y: i32,
            g: &aegis_wire::Gesture,
        ) -> Result<(), HostError> {
            use aegis_wire::Gesture::*;
            use enigo::Key as VirtualKey;
            self.pending = None;
            // No combining remote input with a locally held modifier or mouse button.
            if [1, 2, 4, 16, 17, 18, 91, 92]
                .iter()
                .any(|k| unsafe { GetAsyncKeyState(*k) } < 0)
            {
                return Err(HostError::NoConsent);
            }
            let denied = || HostError::NoConsent;
            let failure = |_| HostError::InputFailure;
            let point =
                |a, b, w, h| a >= 0 && b >= 0 && a < w && b < h && outside_this_application(a, b);
            if matches!(g, Type { .. } | Key { .. }) {
                if !permitted_window(unsafe { GetForegroundWindow() }) {
                    return Err(denied());
                }
            } else {
                let (w, h) = self.device.main_display().map_err(failure)?;
                if !point(x, y, w, h) {
                    return Err(denied());
                }
                self.device
                    .move_mouse(x, y, Coordinate::Abs)
                    .map_err(failure)?;
                if self.device.location().map_err(failure)? != (x, y)
                    || !outside_this_application(x, y)
                {
                    return Err(denied());
                }
            }
            match g {
                Move => Ok(()),
                Click { button } => self.device.button(
                    if button == "left" {
                        Button::Left
                    } else {
                        Button::Right
                    },
                    Direction::Click,
                ),
                Drag { to_x, to_y } => {
                    let (w, h) = self.device.main_display().map_err(failure)?;
                    if !point(*to_x, *to_y, w, h) {
                        return Err(denied());
                    }
                    self.device
                        .button(Button::Left, Direction::Press)
                        .map_err(failure)?;
                    let moved = self.device.move_mouse(*to_x, *to_y, Coordinate::Abs);
                    let released = self.device.button(Button::Left, Direction::Release);
                    moved.and(released)
                }
                Scroll { lines } => self.device.scroll(*lines, enigo::Axis::Vertical),
                Type { text } => self.device.text(text),
                Key { key } => self.device.key(
                    match key.as_str() {
                        "Enter" => VirtualKey::Return,
                        "Tab" => VirtualKey::Tab,
                        "Backspace" => VirtualKey::Backspace,
                        "Delete" => VirtualKey::Delete,
                        "Home" => VirtualKey::Home,
                        "End" => VirtualKey::End,
                        "ArrowUp" => VirtualKey::UpArrow,
                        "ArrowDown" => VirtualKey::DownArrow,
                        "ArrowLeft" => VirtualKey::LeftArrow,
                        "ArrowRight" => VirtualKey::RightArrow,
                        "PageUp" => VirtualKey::PageUp,
                        "PageDown" => VirtualKey::PageDown,
                        _ => return Err(denied()),
                    },
                    Direction::Click,
                ),
            }
            .map_err(failure)
        }
    }
    impl InputBackend for ConsoleInput {
        fn apply(&mut self, cmd: &Command) -> Result<(), HostError> {
            if let Command::DesktopInput { x, y, gesture, .. } = cmd {
                if !self.web_actions {
                    return Err(HostError::NoConsent);
                }
                cmd.validate().map_err(|_| HostError::InvalidFrame)?;
                return self.desktop_action(*x, *y, gesture);
            }
            if self.pointer_only {
                // A standalone click must never use a local user's cursor.
                // Require a paired move, the same frame, and an unchanged location.
                match cmd {
                    Command::Pointer {
                        x, y, frame_index, ..
                    } => {
                        self.pending = None;
                        let (w, h) = self
                            .device
                            .main_display()
                            .map_err(|_| HostError::InputFailure)?;
                        if *x < 0 || *y < 0 || *x >= w || *y >= h {
                            return Err(HostError::InvalidFrame);
                        }
                        if !outside_this_application(*x, *y) {
                            return Err(HostError::NoConsent);
                        }
                        self.device
                            .move_mouse(*x, *y, Coordinate::Abs)
                            .map_err(|_| HostError::InputFailure)?;
                        self.pending = Some((*x, *y, *frame_index));
                        return Ok(());
                    }
                    Command::Click {
                        frame_index,
                        button,
                        ..
                    } if matches!(button.as_str(), "left" | "right") => {
                        let (x, y) = self
                            .device
                            .location()
                            .map_err(|_| HostError::InputFailure)?;
                        if self.pending.take() != Some((x, y, *frame_index))
                            || !outside_this_application(x, y)
                        {
                            return Err(HostError::NoConsent);
                        }
                    }
                    _ => return Err(HostError::NoConsent),
                }
            }
            match cmd {
                Command::Pointer { x, y, .. } => self
                    .device
                    .move_mouse(*x, *y, Coordinate::Abs)
                    .map_err(|_| HostError::InputFailure),
                Command::Click { button, .. } => self
                    .device
                    .button(
                        if button == "left" {
                            Button::Left
                        } else {
                            Button::Right
                        },
                        Direction::Click,
                    )
                    .map_err(|_| HostError::InputFailure),
                Command::Text { text, .. } => {
                    self.device.text(text).map_err(|_| HostError::InputFailure)
                }
                _ => Err(HostError::NoConsent),
            }
        }
    }
    /// Limited, fail-closed Windows console gate. RDP and Winlogon/secure
    /// desktops are deliberately outside this experimental worker's scope.
    pub struct ConsoleGuard;
    impl DesktopGuard for ConsoleGuard {
        fn normal_interactive_desktop(&self) -> bool {
            normal_console_desktop()
        }
    }
    fn normal_console_desktop() -> bool {
        use std::ffi::c_void;
        type Handle = *mut c_void;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> Handle;
            fn GetCurrentProcessId() -> u32;
            fn WTSGetActiveConsoleSessionId() -> u32;
            fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
            fn CloseHandle(handle: Handle) -> i32;
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn OpenProcessToken(process: Handle, desired: u32, token: *mut Handle) -> i32;
            fn GetTokenInformation(
                token: Handle,
                information_class: u32,
                info: *mut c_void,
                length: u32,
                required: *mut u32,
            ) -> i32;
        }
        #[link(name = "user32")]
        extern "system" {
            fn OpenInputDesktop(flags: u32, inherit: i32, access: u32) -> Handle;
            fn GetUserObjectInformationW(
                handle: Handle,
                kind: i32,
                info: *mut c_void,
                length: u32,
                required: *mut u32,
            ) -> i32;
            fn CloseDesktop(handle: Handle) -> i32;
        }
        unsafe {
            let console = WTSGetActiveConsoleSessionId();
            if console == u32::MAX {
                return false;
            }
            let mut current = u32::MAX;
            if ProcessIdToSessionId(GetCurrentProcessId(), &mut current) == 0 || console != current
            {
                return false;
            }
            let mut token: Handle = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) == 0 {
                return false;
            }
            let mut elevation = 0u32;
            let mut required = 0u32;
            // TokenElevation = 20. Refuse privileged worker processes.
            let queried = GetTokenInformation(
                token,
                20,
                (&mut elevation as *mut u32).cast(),
                std::mem::size_of::<u32>() as u32,
                &mut required,
            ) != 0;
            CloseHandle(token);
            if !queried || elevation != 0 {
                return false;
            }
            let desktop = OpenInputDesktop(0, 0, 0x0001);
            if desktop.is_null() {
                return false;
            }
            let mut name = [0u16; 64];
            let mut used = 0u32;
            let ok = GetUserObjectInformationW(
                desktop,
                2,
                name.as_mut_ptr().cast(),
                (name.len() * 2) as u32,
                &mut used,
            ) != 0;
            CloseDesktop(desktop);
            if !ok || used < 2 {
                return false;
            }
            let end = name.iter().position(|&ch| ch == 0).unwrap_or(name.len());
            String::from_utf16_lossy(&name[..end]).eq_ignore_ascii_case("Default")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };
    fn binding() -> Binding {
        Binding {
            tenant: "org".into(),
            device: "host".into(),
            technician: "tech".into(),
            handshake: "verified".into(),
        }
    }
    struct Guard(Arc<AtomicBool>);
    impl DesktopGuard for Guard {
        fn normal_interactive_desktop(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
    }
    struct FakeScreen;
    impl CaptureBackend for FakeScreen {
        fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError> {
            Ok((32, 32, b"\x89PNG\r\n\x1a\nDATA".to_vec()))
        }
    }
    struct FakeInput(Arc<AtomicUsize>);
    impl InputBackend for FakeInput {
        fn apply(&mut self, _: &Command) -> Result<(), HostError> {
            self.0.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }
    fn engine(
        enabled: Arc<AtomicBool>,
        touched: Arc<AtomicUsize>,
        now: Instant,
    ) -> HostEngine<FakeScreen, FakeInput, Guard> {
        HostEngine::new(
            binding(),
            FakeScreen,
            FakeInput(touched),
            Guard(enabled),
            now,
        )
        .unwrap()
    }
    fn pointer(frame: u64, seq: u64, generation: u64) -> Command {
        Command::Pointer {
            x: 12,
            y: 14,
            frame_index: frame,
            input_index: seq,
            generation,
        }
    }
    #[test]
    fn no_input_without_explicit_local_control_consent() {
        let now = Instant::now();
        let touched = Arc::new(AtomicUsize::new(0));
        let mut h = engine(Arc::new(AtomicBool::new(true)), touched.clone(), now);
        assert!(h.capture_view(now).is_err());
        h.approve_from_local_ui(now, Consent::ViewOnly).unwrap();
        let frame = h.capture_view(now).unwrap();
        h.confirm_encrypted_delivery(now, frame.index).unwrap();
        assert!(h
            .apply_input(now, &pointer(frame.index, 1, h.generation()))
            .is_err());
        assert_eq!(touched.load(Ordering::Relaxed), 0);
    }
    #[test]
    fn frame_delivery_required_before_control() {
        let now = Instant::now();
        let touched = Arc::new(AtomicUsize::new(0));
        let mut h = engine(Arc::new(AtomicBool::new(true)), touched.clone(), now);
        h.approve_from_local_ui(now, Consent::ViewAndControl)
            .unwrap();
        let frame = h.capture_view(now).unwrap();
        assert!(h
            .apply_input(now, &pointer(frame.index, 1, h.generation()))
            .is_err());
        h.confirm_encrypted_delivery(now, frame.index).unwrap();
        h.apply_input(now, &pointer(frame.index, 1, h.generation()))
            .unwrap();
        assert_eq!(touched.load(Ordering::Relaxed), 1);
        assert!(h
            .apply_input(now, &pointer(frame.index, 1, h.generation()))
            .is_err());
    }
    #[test]
    fn click_can_follow_a_newer_frame_but_not_a_resolution_change() {
        struct Resized(u8);
        impl CaptureBackend for Resized {
            fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError> {
                self.0 += 1;
                Ok((
                    if self.0 < 3 { 32 } else { 64 },
                    32,
                    b"\x89PNG\r\n\x1a\nDATA".to_vec(),
                ))
            }
        }
        let now = Instant::now();
        let touched = Arc::new(AtomicUsize::new(0));
        let mut h = HostEngine::new(
            binding(),
            Resized(0),
            FakeInput(touched.clone()),
            Guard(Arc::new(AtomicBool::new(true))),
            now,
        )
        .unwrap();
        h.approve_from_local_ui(now, Consent::ViewAndControl)
            .unwrap();
        for i in 1..=3 {
            let f = h.capture_view(now).unwrap();
            h.confirm_encrypted_delivery(now, f.index).unwrap();
            if i == 2 {
                h.apply_input(now, &pointer(1, 1, h.generation())).unwrap();
            }
        }
        assert_eq!(
            h.apply_input(now, &pointer(2, 2, h.generation())),
            Err(HostError::InvalidFrame)
        );
        assert_eq!(touched.load(Ordering::Relaxed), 1);
    }
    #[test]
    fn off_screen_input_never_reaches_the_operating_system() {
        let now = Instant::now();
        let touched = Arc::new(AtomicUsize::new(0));
        let mut h = engine(Arc::new(AtomicBool::new(true)), touched.clone(), now);
        h.approve_from_local_ui(now, Consent::ViewAndControl)
            .unwrap();
        let f = h.capture_view(now).unwrap();
        h.confirm_encrypted_delivery(now, f.index).unwrap();
        for (x, y) in [(-1, 0), (0, -1), (32, 0), (0, 32)] {
            let cmd = Command::Pointer {
                x,
                y,
                frame_index: f.index,
                input_index: 1,
                generation: h.generation(),
            };
            assert_eq!(h.apply_input(now, &cmd), Err(HostError::InvalidFrame));
        }
        assert_eq!(touched.load(Ordering::Relaxed), 0);
    }
    #[test]
    fn desktop_lock_is_terminal_even_when_unlocked() {
        let now = Instant::now();
        let on = Arc::new(AtomicBool::new(true));
        let mut h = engine(on.clone(), Arc::new(AtomicUsize::new(0)), now);
        h.approve_from_local_ui(now, Consent::ViewAndControl)
            .unwrap();
        on.store(false, Ordering::Release);
        assert_eq!(
            h.capture_view(now).unwrap_err(),
            HostError::DesktopUnavailable
        );
        on.store(true, Ordering::Release);
        assert!(h.capture_view(now).is_err());
    }
}
