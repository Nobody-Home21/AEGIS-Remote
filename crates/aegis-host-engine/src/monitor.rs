//! Per-display Windows capture for the foreground consent flow. Device
//! coordinates are physical pixels relative to this display, even if the
//! desktop origin is negative. No virtual-desktop capture or monitor fallback.
use super::{
    display::{complete, Display},
    encode,
    region::{AreaSource, Layout, Selection},
    windows::ConsoleGuard,
    CaptureBackend, DesktopGuard, HostError, RawDesktop,
};
use std::{
    mem::size_of,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{LPARAM, RECT},
    Graphics::Gdi::*,
    UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI},
};

fn inspect(handle: HMONITOR) -> Result<Display, HostError> {
    let mut info = MONITORINFOEXW::default();
    info.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
    let mut mode = DEVMODEW {
        dmSize: size_of::<DEVMODEW>() as u16,
        ..Default::default()
    };
    let (mut dx, mut dy) = (0, 0);
    // SAFETY: Windows validates the borrowed HMONITOR. The structures have
    // initialized sizes and live through each synchronous call.
    unsafe {
        if handle.is_null()
            || GetMonitorInfoW(handle, std::ptr::addr_of_mut!(info).cast()) == 0
            || info.szDevice[31] != 0
            || EnumDisplaySettingsW(info.szDevice.as_ptr(), ENUM_CURRENT_SETTINGS, &mut mode) == 0
            || GetDpiForMonitor(handle, MDT_EFFECTIVE_DPI, &mut dx, &mut dy) < 0
            || dx == 0
            || dx != dy
        {
            return Err(HostError::DesktopUnavailable);
        }
    }
    let len = info
        .szDevice
        .iter()
        .position(|c| *c == 0)
        .ok_or(HostError::DesktopUnavailable)?;
    let name =
        String::from_utf16(&info.szDevice[..len]).map_err(|_| HostError::DesktopUnavailable)?;
    let monitor = name
        .strip_prefix(r"\\.\DISPLAY")
        .and_then(|n| n.parse::<u32>().ok())
        .filter(|n| *n > 0)
        .ok_or(HostError::DesktopUnavailable)?;
    // SAFETY: EnumDisplaySettingsW filled the display member of DEVMODEW.
    let spec = unsafe { mode.Anonymous1.Anonymous2 };
    let rotation = match spec.dmDisplayOrientation {
        DMDO_DEFAULT => 0f32,
        DMDO_90 => 90.,
        DMDO_180 => 180.,
        DMDO_270 => 270.,
        _ => return Err(HostError::DesktopUnavailable),
    };
    Ok(Display {
        primary: info.monitorInfo.dwFlags & 1 != 0,
        device: info.szDevice,
        handle: handle as usize,
        layout: Layout {
            monitor,
            size: [mode.dmPelsWidth, mode.dmPelsHeight],
            origin: [spec.dmPosition.x, spec.dmPosition.y],
            rotation_bits: rotation.to_bits(),
            scale_bits: (dx as f32 / 96.).to_bits(),
        },
    })
}
struct Inventory {
    items: Vec<Display>,
    failed: bool,
}
unsafe extern "system" fn collect(handle: HMONITOR, _: HDC, _: *mut RECT, ptr: LPARAM) -> i32 {
    // SAFETY: enumerate passes its own stack object, only for this synchronous
    // enumeration. No pointer or borrowed monitor resource escapes the callback.
    let list = unsafe { &mut *(ptr as *mut Inventory) };
    if list.items.len() < 32 {
        if let Ok(d) = inspect(handle) {
            list.items.push(d);
            return 1;
        }
    }
    list.failed = true;
    0
}
/// Metadata only. Opening this list never captures pixels or opens a listener.
pub fn displays() -> Result<Vec<Display>, HostError> {
    let mut list = Inventory {
        items: Vec::with_capacity(32),
        failed: false,
    };
    // SAFETY: callback runs synchronously on this thread.
    let ok = unsafe {
        EnumDisplayMonitors(
            null_mut(),
            null(),
            Some(collect),
            &mut list as *mut Inventory as LPARAM,
        )
    };
    if ok == 0 || list.failed {
        return Err(HostError::DesktopUnavailable);
    }
    Display::checked_list(list.items)
}
fn primary() -> Result<Display, HostError> {
    displays()?
        .into_iter()
        .find(|d| d.primary)
        .ok_or(HostError::DesktopUnavailable)
}
#[derive(Clone, Copy)]
pub struct PinnedScreen(pub Display);
impl PinnedScreen {
    pub fn check(&self) -> Result<(), HostError> {
        if !ConsoleGuard.normal_interactive_desktop() {
            return Err(HostError::DesktopUnavailable);
        }
        self.0.check(inspect(self.0.handle as HMONITOR)?)
    }
    fn read(&self, area: Option<Selection>) -> Result<RawDesktop, HostError> {
        self.check()?;
        let rect = self.0.scope(area, false)?;
        let raw = read_bitmap(self.0, rect)?;
        self.check()?;
        Ok(raw)
    }
    /// For an explicit local preview before an invitation.
    pub fn preview(&self) -> Result<RawDesktop, HostError> {
        self.read(None)
    }
}
impl DesktopGuard for PinnedScreen {
    fn normal_interactive_desktop(&self) -> bool {
        self.check().is_ok()
    }
}
impl AreaSource for PinnedScreen {
    fn layout(&self) -> Result<Layout, HostError> {
        self.check()?;
        Ok(self.0.layout)
    }
    fn read_area(&mut self, selection: Selection) -> Result<RawDesktop, HostError> {
        // AreaCapture verifies the layout and desktop on both sides of this read.
        let rect = self.0.scope(Some(selection), false)?;
        self.check()?;
        read_bitmap(self.0, rect)
    }
}
fn png(frame: RawDesktop) -> Result<(u32, u32, Vec<u8>), HostError> {
    Ok((
        frame.width,
        frame.height,
        encode::frame(frame.width, frame.height, &frame.rgba)?,
    ))
}
impl CaptureBackend for PinnedScreen {
    fn capture_native(&mut self) -> Option<Result<RawDesktop, HostError>> {
        Some(self.read(None))
    }
    fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError> {
        png(self.read(None)?)
    }
}
/// Existing single-display probe and lab adapter. The interactive GUI always
/// carries the same PinnedScreen from invitation through disconnect.
pub struct ConsoleScreen;
impl CaptureBackend for ConsoleScreen {
    fn capture_native(&mut self) -> Option<Result<RawDesktop, HostError>> {
        Some(primary().and_then(|d| PinnedScreen(d).read(None)))
    }
    fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError> {
        png(PinnedScreen(primary()?).read(None)?)
    }
}

#[derive(Default)]
struct Resources {
    source: HDC,
    memory: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
}
impl Resources {
    fn detach(&mut self) -> Result<(), HostError> {
        if !self.previous.is_null() {
            // SAFETY: previous originated from the same memory DC on this thread.
            if unsafe { SelectObject(self.memory, self.previous) } != self.bitmap {
                return Err(HostError::CaptureFailure);
            }
            self.previous = null_mut();
        }
        Ok(())
    }
}
impl Drop for Resources {
    fn drop(&mut self) {
        let _ = self.detach();
        // SAFETY: these handles belong exclusively to this scope. Destroy the
        // memory DC first so even a failed restore leaves no selected bitmap.
        unsafe {
            if !self.memory.is_null() {
                DeleteDC(self.memory);
            }
            if !self.bitmap.is_null() {
                DeleteObject(self.bitmap);
            }
            if !self.source.is_null() {
                DeleteDC(self.source);
            }
        }
    }
}
fn read_bitmap(display: Display, [x, y, w, h]: [u32; 4]) -> Result<RawDesktop, HostError> {
    let [width, height] = display.layout.validate()?.size;
    if w == 0
        || h == 0
        || x.checked_add(w).is_none_or(|v| v > width)
        || y.checked_add(h).is_none_or(|v| v > height)
    {
        return Err(HostError::InvalidFrame);
    }
    let mut info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w as i32,
            biHeight: -(h as i32),
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: only checked device names populated by GetMonitorInfoW reach
    // here. Bounds are capped at 8,294,400 pixels. All GDI handles remain
    // thread-local. The 32-bit, top-down DIB has exactly width*4 stride.
    unsafe {
        let name = display.device.as_ptr();
        let mut res = Resources {
            source: CreateDCW(name, name, null(), null()),
            ..Default::default()
        };
        if res.source.is_null()
            || GetDeviceCaps(res.source, HORZRES as i32) != width as i32
            || GetDeviceCaps(res.source, VERTRES as i32) != height as i32
        {
            return Err(HostError::DesktopUnavailable);
        }
        res.memory = CreateCompatibleDC(res.source);
        if res.memory.is_null() {
            return Err(HostError::CaptureFailure);
        }
        res.bitmap = CreateCompatibleBitmap(res.source, w as i32, h as i32);
        if res.bitmap.is_null() {
            return Err(HostError::CaptureFailure);
        }
        let prev = SelectObject(res.memory, res.bitmap);
        if prev.is_null() || prev as isize == -1 {
            return Err(HostError::CaptureFailure);
        }
        res.previous = prev;
        if BitBlt(
            res.memory, 0, 0, w as i32, h as i32, res.source, x as i32, y as i32, SRCCOPY,
        ) == 0
        {
            return Err(HostError::CaptureFailure);
        }
        res.detach()?;
        let mut frame = RawDesktop {
            width: w,
            height: h,
            rgba: vec![0; w as usize * h as usize * 4],
        };
        let lines = GetDIBits(
            res.memory,
            res.bitmap,
            0,
            h,
            frame.rgba.as_mut_ptr().cast(),
            &mut info,
            DIB_RGB_COLORS,
        );
        drop(res);
        complete(frame, lines)
    }
}
