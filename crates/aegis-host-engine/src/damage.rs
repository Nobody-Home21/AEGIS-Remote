//! One previous capture per approved session. No global cache or disk writes.
//! A patch is an exact physical rectangle relative to its predecessor.
use super::{encode, HostError};
#[derive(Default)]
pub struct RawDesktop {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}
impl Drop for RawDesktop {
    fn drop(&mut self) {
        self.rgba.fill(0);
    }
}
pub struct Damage {
    pub width: u32,
    pub height: u32,
    /// None means an unchanged image. An image with a zero area is invalid.
    pub rect: Option<[u32; 4]>,
    pub png: Vec<u8>,
}
impl RawDesktop {
    pub fn changes(&self, prev: Option<&Self>) -> Result<Damage, HostError> {
        let rect = self.bounds(prev)?;
        Ok(Damage {
            width: self.width,
            height: self.height,
            rect,
            png: match rect {
                None => Vec::new(),
                Some(r) => encode_rect(self, r)?,
            },
        })
    }
    pub(super) fn bounds(&self, prev: Option<&Self>) -> Result<Option<[u32; 4]>, HostError> {
        let (w, h) = (self.width, self.height);
        if w == 0
            || h == 0
            || w > 7680
            || h > 4320
            || u64::from(w) * u64::from(h) > 3840 * 2160
            || self.rgba.len() != w as usize * h as usize * 4
        {
            return Err(HostError::InvalidFrame);
        }
        let full = [0, 0, w, h];
        let rect = match prev {
            Some(old) if old.width == w && old.height == h && old.rgba.len() == self.rgba.len() => {
                changed_bounds(w, h, &old.rgba, &self.rgba)
            }
            _ => Some(full),
        };
        Ok(rect)
    }
}
pub(super) fn encode_rect(image: &RawDesktop, rect: [u32; 4]) -> Result<Vec<u8>, HostError> {
    let [x, y, rw, rh] = rect;
    if rect == [0, 0, image.width, image.height] {
        return encode::frame(rw, rh, &image.rgba);
    }
    let stride = image.width as usize * 4;
    let mut part = Vec::with_capacity(rw as usize * rh as usize * 4);
    let left = x as usize * 4;
    for row in image
        .rgba
        .chunks_exact(stride)
        .skip(y as usize)
        .take(rh as usize)
    {
        part.extend_from_slice(&row[left..left + rw as usize * 4]);
    }
    let result = encode::frame(rw, rh, &part);
    part.fill(0);
    result
}
fn changed_bounds(w: u32, h: u32, old: &[u8], new: &[u8]) -> Option<[u32; 4]> {
    let stride = w as usize * 4;
    let (mut top, mut left, mut bottom, mut right) = (h, w, 0, 0);
    for (row, (a, b)) in old
        .chunks_exact(stride)
        .zip(new.chunks_exact(stride))
        .enumerate()
    {
        if a == b {
            continue;
        }
        top = top.min(row as u32);
        bottom = row as u32 + 1;
        // Regions already inside the current horizontal bounds cannot expand them.
        let a = a.as_chunks::<4>().0;
        let b = b.as_chunks::<4>().0;
        if left > 0 {
            if let Some(i) = a[..left as usize].iter().zip(b).position(|(x, y)| x != y) {
                left = i as u32;
            }
        }
        if right < w {
            let start = right as usize;
            if let Some(i) = a[start..]
                .iter()
                .zip(&b[start..])
                .rposition(|(x, y)| x != y)
            {
                right += i as u32 + 1;
            }
        }
    }
    if top == h {
        return None;
    }
    let (rw, rh) = (right - left, bottom - top);
    if u64::from(rw) * u64::from(rh) * 4 >= u64::from(w) * u64::from(h) * 3 {
        return Some([0, 0, w, h]);
    }
    Some([left, top, rw, rh])
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_changed_pixels_are_covered_even_on_odd_edges() {
        let mut seed = 37u32;
        for size in [1, 2, 13, 65] {
            let old = vec![7; size * 7 * 4];
            for n in 1..48 {
                let mut new = old.clone();
                for _ in 0..n {
                    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    new[seed as usize % old.len()] = 123;
                }
                let [x, y, w, h] = changed_bounds(size as u32, 7, &old, &new).unwrap();
                assert!(x + w <= size as u32 && y + h <= 7);
                for (idx, &v) in new.iter().enumerate() {
                    if v != 7 {
                        assert!((x..x + w).contains(&((idx / 4 % size) as u32)));
                        assert!((y..y + h).contains(&((idx / 4 / size) as u32)));
                    }
                }
            }
        }
    }
    #[test]
    fn static_resize_and_off_center_patch() {
        let mut old = RawDesktop {
            width: 21,
            height: 11,
            rgba: vec![0; 21 * 11 * 4],
        };
        assert_eq!(old.changes(None).unwrap().rect, Some([0, 0, 21, 11]));
        assert_eq!(old.changes(Some(&old)).unwrap().rect, None);
        let mut changed = RawDesktop {
            width: 21,
            height: 11,
            rgba: old.rgba.clone(),
        };
        changed.rgba[(21 * 10 + 20) * 4] = 255;
        changed.rgba[(21 * 8 + 19) * 4 + 1] = 127;
        let patch = changed.changes(Some(&old)).unwrap();
        assert_eq!(patch.rect, Some([19, 8, 2, 3]));
        let mut decoder = png::Decoder::new(std::io::Cursor::new(patch.png))
            .read_info()
            .unwrap();
        let mut colors = [0; 18];
        decoder.next_frame(&mut colors).unwrap();
        assert_eq!((colors[1], colors[15]), (127, 255));
        old.width = 11;
        old.height = 21;
        assert_eq!(
            old.changes(Some(&changed)).unwrap().rect,
            Some([0, 0, 11, 21])
        );
        old.rgba.pop();
        assert!(old.changes(None).is_err());
    }
}
