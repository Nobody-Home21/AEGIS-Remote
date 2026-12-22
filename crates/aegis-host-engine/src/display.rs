//! The sharing user's local choice. The transport never supplies a monitor,
//! rectangle or new display identity. A coordinate change requires a new choice.
#[cfg(any(windows, test))]
use super::RawDesktop;
use super::{
    region::{Layout, Selection},
    HostError,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Display {
    pub layout: Layout,
    pub primary: bool,
    pub(crate) handle: usize,
    pub(crate) device: [u16; 32],
}
impl Display {
    pub fn title(self) -> String {
        let [w, h] = self.layout.size;
        let id = self.layout.monitor;
        let role = if self.primary { "Primary" } else { "Extended" };
        format!("Display {id}   ·   {role}   ·   {w} × {h}")
    }
    pub fn check(self, live: Self) -> Result<(), HostError> {
        if self != live || self.handle == 0 || self.device[0] == 0 || self.device[31] != 0 {
            return Err(HostError::DesktopUnavailable);
        }
        self.layout.validate().map(drop)
    }
    pub fn allows_pointer(self) -> bool {
        self.primary && self.layout.origin == [0, 0] && self.layout.validate().is_ok()
    }
    pub fn scope(self, area: Option<Selection>, pointer: bool) -> Result<[u32; 4], HostError> {
        self.layout.validate()?;
        if pointer && (area.is_some() || !self.allows_pointer()) {
            return Err(HostError::NoConsent);
        }
        if let Some(area) = area {
            area.check(self.layout)?;
            Ok(area.rect())
        } else {
            let [w, h] = self.layout.size;
            Ok([0, 0, w, h])
        }
    }
    #[cfg(any(windows, test))]
    pub(crate) fn checked_list(mut displays: Vec<Self>) -> Result<Vec<Self>, HostError> {
        if displays.len() > 32 || displays.iter().filter(|d| d.primary).count() != 1 {
            return Err(HostError::DesktopUnavailable);
        }
        displays.sort_by_key(|d| (!d.primary, d.layout.monitor));
        for (i, d) in displays.iter().enumerate() {
            if d.handle == 0
                || d.device[0] == 0
                || d.device[31] != 0
                || d.layout.monitor == 0
                || displays[..i].iter().any(|prev| {
                    d.handle == prev.handle
                        || d.device == prev.device
                        || d.layout.monitor == prev.layout.monitor
                })
            {
                return Err(HostError::DesktopUnavailable);
            }
        }
        Ok(displays)
    }
}
#[cfg(any(windows, test))]
pub(crate) fn complete(mut raw: RawDesktop, lines: i32) -> Result<RawDesktop, HostError> {
    let count = u64::from(raw.width) * u64::from(raw.height);
    if count == 0
        || count > 3840 * 2160
        || raw.rgba.len() != count as usize * 4
        || lines != raw.height as i32
    {
        return Err(HostError::CaptureFailure);
    }
    for pixel in raw.rgba.as_chunks_mut::<4>().0 {
        pixel.swap(0, 2);
        pixel[3] = 255;
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn monitor(id: u32, primary: bool) -> Display {
        let mut device = [0; 32];
        device[0] = id as u16;
        Display {
            handle: id as usize,
            device,
            primary,
            layout: Layout {
                size: [1920, 1080],
                monitor: id,
                origin: if primary { [0, 0] } else { [-1920, -200] },
                scale_bits: 1.25f32.to_bits(),
                rotation_bits: 0f32.to_bits(),
            },
        }
    }
    #[test]
    fn sorted_unambiguous_displays_only() {
        let p = monitor(2, true);
        let q = monitor(1, false);
        assert_eq!(Display::checked_list(vec![q, p]).unwrap(), [p, q]);
        for list in [
            vec![],
            vec![q],
            vec![p, p],
            vec![p, q, q],
            vec![
                p,
                Display {
                    device: p.device,
                    ..q
                },
            ],
            vec![
                p,
                Display {
                    handle: p.handle,
                    ..q
                },
            ],
        ] {
            assert!(Display::checked_list(list).is_err())
        }
    }
    #[test]
    fn identical_size_does_not_authorize_another_device() {
        let a = monitor(1, true);
        let b = monitor(2, false);
        assert_eq!(a.check(a), Ok(()));
        for changed in [
            b,
            Display {
                handle: b.handle,
                ..a
            },
            Display {
                device: b.device,
                ..a
            },
            Display {
                primary: false,
                ..a
            },
            Display {
                layout: Layout {
                    scale_bits: 1.5f32.to_bits(),
                    ..a.layout
                },
                ..a
            },
            Display {
                layout: Layout {
                    rotation_bits: 180f32.to_bits(),
                    ..a.layout
                },
                ..a
            },
        ] {
            assert_eq!(a.check(changed), Err(HostError::DesktopUnavailable));
        }
    }
    #[test]
    fn crop_is_monitor_relative_and_secondary_is_view_only() {
        let p = monitor(1, true);
        let q = monitor(2, false);
        let rect = [1810, 900, 110, 180];
        let crop = Some(Selection::new(q.layout, rect).unwrap());
        assert_eq!(q.scope(crop, false), Ok(rect));
        assert!(p.scope(crop, false).is_err());
        assert_eq!(q.scope(None, false), Ok([0, 0, 1920, 1080]));
        assert_eq!(q.scope(None, true), Err(HostError::NoConsent));
        assert!(p.scope(None, true).is_ok());
        assert_eq!(
            p.scope(Some(Selection::new(p.layout, rect).unwrap()), true),
            Err(HostError::NoConsent)
        );
    }
    #[test]
    fn top_down_bgra_is_converted_in_place_and_partial_rows_are_dropped() {
        let frame = || RawDesktop {
            width: 1,
            height: 2,
            rgba: vec![9, 2, 7, 0, 30, 40, 51, 8],
        };
        for lines in [-1, 0, 1, 3] {
            assert!(complete(frame(), lines).is_err());
        }
        let raw = frame();
        let storage = raw.rgba.as_ptr();
        let done = complete(raw, 2).unwrap();
        assert_eq!(done.rgba.as_ptr(), storage);
        assert_eq!(done.rgba, [7, 2, 9, 255, 51, 40, 30, 255]);
    }
}
