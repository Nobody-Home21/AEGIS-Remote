//! Keep native pixel coordinates even on displays with very detailed backgrounds.
//! Try true colour first. Fall back to a bounded palette, never exceed the wire cap.
use super::HostError;
use png::{BitDepth, ColorType, Compression, Encoder, Filter};

const LIMIT: usize = 4 * 1024 * 1024;
struct Bounded(Vec<u8>);
impl std::io::Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > LIMIT - self.0.len() {
            return Err(std::io::Error::other("PNG exceeds the frame budget"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encode(
    w: u32,
    h: u32,
    data: &[u8],
    palette: Option<&[u8]>,
    depth: BitDepth,
) -> Result<Vec<u8>, png::EncodingError> {
    let mut out = Bounded(Vec::new());
    let mut encoder = Encoder::new(&mut out, w, h);
    encoder.set_depth(depth);
    if let Some(colors) = palette {
        encoder.set_color(ColorType::Indexed);
        encoder.set_palette(colors);
        encoder.set_compression(if depth == BitDepth::Four {
            Compression::NoCompression
        } else {
            Compression::Fast
        });
        encoder.set_filter(Filter::NoFilter);
    } else {
        encoder.set_color(ColorType::Rgb);
        encoder.set_compression(Compression::Fast);
        encoder.set_filter(Filter::Sub);
    }
    let mut writer = encoder.write_header()?;
    writer.write_image_data(data)?;
    writer.finish()?;
    Ok(out.0)
}

pub fn frame(w: u32, h: u32, rgba: &[u8]) -> Result<Vec<u8>, HostError> {
    if w == 0
        || h == 0
        || w > 7680
        || h > 4320
        || u64::from(w) * u64::from(h) > 3840 * 2160
        || rgba.len() != w as usize * h as usize * 4
    {
        return Err(HostError::InvalidFrame);
    }
    let mut rgb = Vec::with_capacity(rgba.len() / 4 * 3);
    for p in rgba.as_chunks::<4>().0 {
        rgb.extend_from_slice(&p[..3]);
    }
    if let Ok(bytes) = encode(w, h, &rgb, None, BitDepth::Eight) {
        return Ok(bytes);
    }
    drop(rgb);
    // Reserve 32 neutral levels for text and fine antialiasing, plus 224 colours.
    let mut palette = Vec::with_capacity(768);
    for n in 0..32 {
        palette.extend_from_slice(&[(n * 255 / 31) as u8; 3]);
    }
    for r in 0..7 {
        for g in 0..8 {
            for b in 0..4 {
                palette.extend_from_slice(&[
                    (r * 255 / 6) as u8,
                    (g * 255 / 7) as u8,
                    (b * 85) as u8,
                ]);
            }
        }
    }
    let index: Vec<_> = rgba
        .as_chunks::<4>()
        .0
        .iter()
        .map(|p| {
            let (r, g, b) = (p[0], p[1], p[2]);
            if r.abs_diff(g) < 6 && b.abs_diff(g) < 6 {
                g >> 3
            } else {
                32 + ((u16::from(r) * 7 / 256) as u8) * 32 + (g >> 5) * 4 + (b >> 6)
            }
        })
        .collect();
    if let Ok(bytes) = encode(w, h, &index, Some(&palette), BitDepth::Eight) {
        return Ok(bytes);
    }
    // Worst case, e.g. 4K full-screen video. Preserve layout and all pointer
    // coordinates. Pack each scanline independently, including odd widths.
    let mut low = Vec::with_capacity((w as usize).div_ceil(2) * h as usize);
    let level =
        |p: &[u8]| ((u16::from(p[0]) * 3 + u16::from(p[1]) * 6 + u16::from(p[2])) / 160) as u8;
    for row in rgba.chunks_exact(w as usize * 4) {
        for pair in row.chunks(8) {
            low.push(
                (level(pair) << 4)
                    | if pair.len() == 8 {
                        level(&pair[4..])
                    } else {
                        0
                    },
            );
        }
    }
    let gray: Vec<u8> = (0..16).flat_map(|n| [n * 17; 3]).collect();
    encode(w, h, &low, Some(&gray), BitDepth::Four).map_err(|_| HostError::InvalidFrame)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rgb_is_exact_and_dimensions_are_checked() {
        assert!(frame(0, 1, &[]).is_err());
        assert!(frame(5000, 2500, &[]).is_err());
        assert!(frame(1, 1, &[1, 2, 3]).is_err());
        let data = frame(2, 1, &[0, 1, 2, 255, 254, 253, 252, 255]).unwrap();
        let mut reader = png::Decoder::new(std::io::Cursor::new(data))
            .read_info()
            .unwrap();
        let mut out = [0; 6];
        reader.next_frame(&mut out).unwrap();
        assert_eq!(out, [0, 1, 2, 254, 253, 252]);
    }
    #[test]
    fn high_entropy_4k_stays_inside_existing_wire_budget() {
        let mut seed = 1u32;
        let pixels: Vec<_> = (0..3840 * 2160 * 4)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect();
        let data = frame(3840, 2160, &pixels).unwrap();
        assert!(data.len() <= LIMIT);
        let mut reader = png::Decoder::new(std::io::Cursor::new(data))
            .read_info()
            .unwrap();
        let mut out = vec![0; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut out).unwrap();
        assert_eq!((info.width, info.height), (3840, 2160));
    }
}
