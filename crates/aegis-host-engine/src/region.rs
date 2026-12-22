//! A local, one-invitation crop. Coordinates are in the physical pixels
//! returned by the preview. A changed display must never widen the selection.
use super::{encode, CaptureBackend, HostError, RawDesktop};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub monitor: u32,
    pub size: [u32; 2],
    pub origin: [i32; 2],
    pub rotation_bits: u32,
    pub scale_bits: u32,
}
impl Layout {
    pub fn validate(self) -> Result<Self, HostError> {
        let [w, h] = self.size;
        let scale = f32::from_bits(self.scale_bits);
        let angle = f32::from_bits(self.rotation_bits);
        if !(1..=7680).contains(&w)
            || !(1..=4320).contains(&h)
            || u64::from(w) * u64::from(h) > 3840 * 2160
            || !(0.25..=8.).contains(&scale)
            || !matches!(angle, 0. | 90. | 180. | 270.)
        {
            return Err(HostError::InvalidFrame);
        }
        Ok(self)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    layout: Layout,
    rect: [u32; 4],
}
impl Selection {
    pub fn new(layout: Layout, rect: [u32; 4]) -> Result<Self, HostError> {
        let [w, h] = layout.validate()?.size;
        let [x, y, width, height] = rect;
        if width < 32
            || height < 32
            || (width == w && height == h)
            || x.checked_add(width).is_none_or(|right| right > w)
            || y.checked_add(height).is_none_or(|bottom| bottom > h)
        {
            return Err(HostError::InvalidFrame);
        }
        Ok(Self { layout, rect })
    }
    pub fn rect(self) -> [u32; 4] {
        self.rect
    }
    pub fn check(self, current: Layout) -> Result<(), HostError> {
        if current != self.layout {
            return Err(HostError::DesktopUnavailable);
        }
        Ok(())
    }
}

pub trait AreaSource {
    fn layout(&self) -> Result<Layout, HostError>;
    fn read_area(&mut self, selection: Selection) -> Result<RawDesktop, HostError>;
}
pub struct AreaCapture<T>(pub Selection, pub T);
impl<T: AreaSource> AreaCapture<T> {
    fn read(&mut self) -> Result<RawDesktop, HostError> {
        self.0.check(self.1.layout()?)?;
        let pixels = self.1.read_area(self.0)?;
        self.0.check(self.1.layout()?)?;
        let [_, _, w, h] = self.0.rect;
        if (pixels.width, pixels.height) != (w, h)
            || pixels.rgba.len() != w as usize * h as usize * 4
        {
            return Err(HostError::InvalidFrame);
        }
        Ok(pixels)
    }
}
impl<T: AreaSource> CaptureBackend for AreaCapture<T> {
    fn capture_native(&mut self) -> Option<Result<RawDesktop, HostError>> {
        Some(self.read())
    }
    fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError> {
        let raw = self.read()?;
        Ok((
            raw.width,
            raw.height,
            encode::frame(raw.width, raw.height, &raw.rgba)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn layout() -> Layout {
        Layout {
            monitor: 4,
            size: [111, 91],
            origin: [0, 0],
            rotation_bits: 0,
            scale_bits: 1.25f32.to_bits(),
        }
    }
    #[test]
    fn invalid_or_whole_area_is_never_silently_clipped() {
        for rect in [
            [0, 0, 111, 91],
            [0, 0, 1, 91],
            [0, 0, 32, 0],
            [0, 0, 112, 90],
            [80, 0, 32, 32],
            [0, 60, 32, 32],
            [u32::MAX, 0, 32, 32],
            [0, 4, 32, u32::MAX],
        ] {
            assert!(Selection::new(layout(), rect).is_err());
        }
        for scale in [0., f32::NAN, f32::INFINITY] {
            assert!(Layout {
                scale_bits: scale.to_bits(),
                ..layout()
            }
            .validate()
            .is_err())
        }
    }
    struct Source {
        layout: Layout,
        reads: u32,
        rotate: bool,
        wrong_size: bool,
    }
    impl AreaSource for Source {
        fn layout(&self) -> Result<Layout, HostError> {
            Ok(self.layout)
        }
        fn read_area(&mut self, selection: Selection) -> Result<RawDesktop, HostError> {
            let [x, y, w, h] = selection.rect();
            self.reads += 1;
            if self.rotate {
                self.layout.rotation_bits = 90f32.to_bits();
            }
            let rgba = (y..y + h)
                .flat_map(|j| (x..x + w).flat_map(move |i| [i as u8, j as u8, 1, 255]))
                .collect();
            Ok(RawDesktop {
                width: w + u32::from(self.wrong_size),
                height: h,
                rgba,
            })
        }
    }
    fn area() -> AreaCapture<Source> {
        AreaCapture(
            Selection::new(layout(), [41, 39, 70, 52]).unwrap(),
            Source {
                layout: layout(),
                reads: 0,
                rotate: false,
                wrong_size: false,
            },
        )
    }
    #[test]
    fn physical_pixels_survive_fractional_dpi_without_reapplying_scale() {
        let mut area = area();
        let p = area.capture_native().unwrap().unwrap();
        assert_eq!(p.rgba.len(), 70 * 52 * 4);
        for (i, pixel) in p.rgba.as_chunks::<4>().0.iter().enumerate() {
            assert_eq!(*pixel, [(41 + i % 70) as u8, (39 + i / 70) as u8, 1, 255]);
        }
        let (w, h, png) = area.capture_png().unwrap();
        assert_eq!((w, h), (70, 52));
        assert_eq!(&png[16..24], &[0, 0, 0, 70, 0, 0, 0, 52]);
    }
    #[test]
    fn display_changes_before_or_during_capture_end_both_paths() {
        for layout in [
            Layout {
                monitor: 5,
                ..layout()
            },
            Layout {
                origin: [1, 0],
                ..layout()
            },
            Layout {
                size: [112, 91],
                ..layout()
            },
            Layout {
                scale_bits: 1f32.to_bits(),
                ..layout()
            },
            Layout {
                rotation_bits: 180f32.to_bits(),
                ..layout()
            },
        ] {
            let mut area = area();
            area.1.layout = layout;
            assert!(area.capture_native().unwrap().is_err());
            assert!(area.capture_png().is_err());
            assert_eq!(area.1.reads, 0)
        }
        let mut a = area();
        a.1.rotate = true;
        assert!(a.capture_native().unwrap().is_err());
        let mut b = area();
        b.1.wrong_size = true;
        assert!(b.capture_png().is_err());
    }
}
