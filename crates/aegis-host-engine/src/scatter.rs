//! Prefer small separated areas over a large rectangle containing unchanged pixels.
//! Only run for large deltas. Dense screens and older peers use the ordinary encoder.
use super::{damage::encode_rect, HostError, RawDesktop};
use aegis_wire::MAX_REGIONS;
type Rect = [u32; 4];

#[derive(Debug)]
pub struct EncodedRegion {
    pub rect: Rect,
    pub bytes: Vec<u8>,
}
pub struct ChangeSet {
    pub width: u32,
    pub height: u32,
    /// Empty for an unchanged screen. All entries apply to the same baseline.
    pub regions: Vec<EncodedRegion>,
}

const TILE: u32 = 96;

// Identify connected horizontal runs and join equal runs in neighboring rows.
// Stop early when the frame is busy or fragmented. Never truncate a running list.
fn runs(w: u32, h: u32, old: &[u8], new: &[u8]) -> Option<Vec<Rect>> {
    let stride = w as usize * 4;
    let mut rects: Vec<Rect> = Vec::with_capacity(MAX_REGIONS);
    let mut occupied = 0u32;
    for top in (0..h).step_by(TILE as usize) {
        let height = TILE.min(h - top);
        let mut start = None;
        for left in (0..w).step_by(TILE as usize).chain([w]) {
            let width = TILE.min(w - left);
            let changed = width != 0
                && (top..top + height).any(|row| {
                    let offset = row as usize * stride + left as usize * 4;
                    let range = offset..offset + width as usize * 4;
                    old[range.clone()] != new[range]
                });
            if changed {
                occupied += width * height;
                if occupied > w * h / 2 {
                    return None;
                }
                start.get_or_insert(left);
            } else if let Some(x) = start.take() {
                if let Some(r) = rects
                    .iter_mut()
                    .find(|r| r[0] == x && r[2] == left - x && r[1] + r[3] == top)
                {
                    r[3] += height;
                } else {
                    if rects.len() == MAX_REGIONS {
                        return None;
                    }
                    rects.push([x, top, left - x, height]);
                }
            }
        }
    }
    (rects.len() > 1).then_some(rects)
}

fn trim(old: &[u8], new: &[u8], stride: usize, [x, y, w, h]: Rect) -> Option<Rect> {
    let (mut l, mut t, mut r, mut b) = (w, h, 0u32, 0u32);
    for row in 0..h {
        let pos = (y + row) as usize * stride + x as usize * 4;
        let range = pos..pos + w as usize * 4;
        let (a, z) = (&old[range.clone()], &new[range]);
        if a == z {
            continue;
        }
        t = t.min(row);
        b = row + 1;
        let mut pairs = a.as_chunks::<4>().0.iter().zip(z.as_chunks::<4>().0);
        if l != 0 {
            l = l.min(pairs.clone().position(|(u, v)| u != v)? as u32);
        }
        if r < w {
            r = r.max(1 + pairs.rposition(|(u, v)| u != v)? as u32);
        }
    }
    (l < r && t < b).then(|| [x + l, y + t, r - l, b - t])
}

impl RawDesktop {
    pub fn updates(
        &self,
        prev: Option<&Self>,
        allow_regions: bool,
    ) -> Result<ChangeSet, HostError> {
        let width = self.width;
        let height = self.height;
        let mut regions = Vec::new();
        if let Some(rect) = self.bounds(prev)? {
            if let Some(old) = prev.filter(|o| {
                allow_regions
                    && rect[2] * rect[3] >= 32768
                    && o.width == width
                    && o.height == height
                    && o.rgba.len() == self.rgba.len()
            }) {
                if let Some(parts) = self.scattered(old, rect)? {
                    return Ok(ChangeSet {
                        width,
                        height,
                        regions: parts,
                    });
                }
            }
            regions.push(EncodedRegion {
                rect,
                bytes: encode_rect(self, rect)?,
            });
        }
        Ok(ChangeSet {
            width,
            height,
            regions,
        })
    }
    fn scattered(&self, old: &Self, outer: Rect) -> Result<Option<Vec<EncodedRegion>>, HostError> {
        let Some(rects) = runs(self.width, self.height, &old.rgba, &self.rgba) else {
            return Ok(None);
        };
        let mut result = Vec::with_capacity(rects.len());
        let mut pixels = 0;
        let mut size = 0;
        for r in rects {
            let Some(rect) = trim(&old.rgba, &self.rgba, self.width as usize * 4, r) else {
                return Ok(None);
            };
            pixels += rect[2] * rect[3];
            // Require at least a twofold pixel advantage after allowing for
            // individual PNG and envelope headers, otherwise use one image.
            if (pixels + 1024 * (result.len() as u32 + 1)) * 2 >= outer[2] * outer[3] {
                return Ok(None);
            }
            result.push(EncodedRegion {
                rect,
                bytes: Vec::new(),
            });
        }
        for part in &mut result {
            part.bytes = encode_rect(self, part.rect)?;
            size += part.bytes.len();
            // Leave room for per-image base64 padding under the wire cap.
            if size > 4 * 1024 * 1024 - 64 {
                return Ok(None);
            }
        }
        Ok(Some(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn image(w: u32, h: u32, fill: u8) -> RawDesktop {
        RawDesktop {
            width: w,
            height: h,
            rgba: vec![fill; w as usize * h as usize * 4],
        }
    }
    fn edit(d: &mut RawDesktop, x: u32, y: u32) {
        d.rgba[((y * d.width + x) * 4) as usize] = 22;
    }
    #[test]
    fn disabled_resize_and_rapid_motion_use_one_ordinary_image() {
        let old = image(701, 300, 0);
        let mut next = image(701, 300, 0);
        assert!(next.updates(Some(&old), true).unwrap().regions.is_empty());
        edit(&mut next, 0, 0);
        edit(&mut next, 700, 299);
        let classic = next.updates(Some(&old), false).unwrap();
        assert_eq!(classic.regions.len(), 1);
        assert_eq!(
            classic.regions[0].bytes,
            next.changes(Some(&old)).unwrap().png
        );
        let areas = next.updates(Some(&old), true).unwrap();
        assert_eq!(areas.regions.len(), 2);
        assert_eq!(areas.regions[1].rect, [700, 299, 1, 1]);
        for prev in [None, Some(&image(300, 701, 0)), Some(&image(701, 300, 9))] {
            let delta = next.updates(prev, true).unwrap();
            assert_eq!(delta.regions.len(), 1);
            assert_eq!(delta.regions[0].rect, [0, 0, 701, 300]);
        }
    }
    #[test]
    fn scattered_corners_survive_fragmentation_or_fall_back_without_loss() {
        let old = image(2503, 311, 0);
        for n in [2, 7, 12, 13] {
            let mut next = image(2503, 311, 0);
            for i in 0..n {
                edit(&mut next, 192 * i, if i % 2 == 0 { 0 } else { 310 });
            }
            let regions = next.updates(Some(&old), true).unwrap().regions;
            assert_eq!(regions.len(), if n > 12 { 1 } else { n as usize });
            for i in 0..n {
                let (a, b) = (192 * i, if i % 2 == 0 { 0 } else { 310 });
                assert!(regions.iter().any(|part| {
                    let [x, y, w, h] = part.rect;
                    (x..x + w).contains(&a) && (y..y + h).contains(&b)
                }));
            }
        }
    }
    #[test]
    fn odd_rows_columns_and_sparse_random_bands_cover_every_change() {
        let mut seed = 17u32;
        for (w, h) in [
            (1, 1),
            (600, 110),
            (383, 192),
            (193, 463),
            (514, 301),
            (1133, 577),
        ] {
            let old = image(w, h, 255);
            for n in 1..18 {
                let mut next = image(w, h, 255);
                let mut points = vec![];
                for _ in 0..n {
                    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    let (x, y) = (seed % w, (seed >> 12) % h);
                    edit(&mut next, x, y);
                    points.push((x, y));
                }
                let parts = next.updates(Some(&old), true).unwrap().regions;
                assert!(!parts.is_empty() && parts.len() <= MAX_REGIONS);
                for (a, b) in points {
                    assert_eq!(
                        parts
                            .iter()
                            .filter(|p| {
                                let [x, y, w, h] = p.rect;
                                (x..x + w).contains(&a) && (y..y + h).contains(&b)
                            })
                            .count(),
                        1
                    );
                }
            }
        }
    }
}
