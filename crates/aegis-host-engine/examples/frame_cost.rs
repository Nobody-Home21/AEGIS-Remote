//! Repeatable encoder comparison. Test pixels only, no OS capture or network.
//! Run with cargo run --release --locked -p aegis-host-engine --example frame_cost
use aegis_host_engine::RawDesktop;
use std::time::{Duration, Instant};
const W: usize = 1920;
const H: usize = 1080;
const STEPS: usize = 120;

fn dashboard() -> Vec<u8> {
    let mut out = Vec::with_capacity(W * H * 4);
    for y in 0..H {
        for x in 0..W {
            let stripe = (x / 186) % 3;
            let c = if y < 84 {
                [14, 40, 65, 255]
            } else if x < 264 {
                [233, 242, 249, 255]
            } else if y % 54 < 2 {
                [208, 218, 232, 255]
            } else if y % 54 > 20 && y % 54 < 31 && x % 186 < 124 && x % 9 < 7 {
                [34, 62, 70 + stripe as u8 * 27, 255]
            } else {
                [255, 255, 255, 255]
            };
            out.extend_from_slice(&c);
        }
    }
    out
}
fn test(
    incremental: bool,
    image: &[u8],
    every: usize,
    full_change: bool,
) -> (u64, usize, usize, Duration) {
    let mut previous = None;
    let (mut size, mut patches, mut static_frames, mut elapsed) = (0u64, 0, 0, Duration::ZERO);
    for i in 0..STEPS {
        let mut rgba = image.to_vec();
        let red = (i / every) as u8 * 2;
        for y in 182..214 {
            for x in 368..432 {
                let offset = (y * W + x) * 4;
                rgba[offset..offset + 4].copy_from_slice(&[red, 120, 138, 255]);
            }
        }
        // Negative control. Every pixel changes while the pattern stays compressible.
        if full_change {
            for pixel in rgba.as_chunks_mut::<4>().0 {
                pixel[2] ^= if i % 2 == 0 { 0 } else { 0x40 };
            }
        }
        let raw = RawDesktop {
            width: W as u32,
            height: H as u32,
            rgba,
        };
        let start = Instant::now();
        let delta = raw
            .changes(if incremental { previous.as_ref() } else { None })
            .expect("encode fixture");
        elapsed += start.elapsed();
        match delta.rect {
            None => static_frames += 1,
            Some([368, 182, 64, 32]) => patches += 1,
            Some(full) => assert_eq!(full, [0, 0, W as u32, H as u32]),
        }
        size += delta.png.len() as u64;
        previous = Some(raw);
    }
    (size, patches, static_frames, elapsed)
}
fn main() {
    let image = dashboard();
    compare_corners(&image);
    println!("Synthetic 1920 x 1080 dashboard, {STEPS} refreshes per workload. PNG bytes and time inside the image encoder only.");
    for (name, every) in [
        ("still", STEPS),
        ("small edit every sixth refresh", 6),
        ("small edit each refresh", 1),
    ] {
        let (full, _, _, old) = test(false, &image, every, false);
        let (patch, count, empty, new) = test(true, &image, every, false);
        assert_eq!(count, (STEPS - 1) / every);
        assert_eq!(empty + count, STEPS - 1);
        assert!(patch < full);
        println!("{name} | full {full} bytes, {:.1} ms | incremental {patch} bytes, {:.1} ms | {count} patches | {empty} unchanged | {:.2}% fewer PNG bytes",old.as_secs_f64()*1000.,new.as_secs_f64()*1000.,100.*(1.-patch as f64/full as f64));
    }
    let (full, _, _, old) = test(false, &image, 1, true);
    let (delta, patches, empty, new) = test(true, &image, 1, true);
    assert_eq!((delta, patches, empty), (full, 0, 0));
    println!("every pixel changes | full {full} bytes, {:.1} ms | incremental {delta} bytes, {:.1} ms | {patches} patches | {empty} unchanged | 0.00% fewer PNG bytes", old.as_secs_f64()*1000., new.as_secs_f64()*1000.);
    println!("Excludes capture, network, encryption, base64, heartbeat and decoding costs. Large changing areas can still require full images.");
}

fn corners(image: &[u8], multiple: bool) -> (u64, usize, Duration) {
    let mut prev = None;
    let (mut total, mut count, mut elapsed) = (0u64, 0, Duration::ZERO);
    for i in 0..STEPS {
        let mut rgba = image.to_owned();
        if i % 2 == 1 {
            for (x, y) in [(14, 12), (W - 78, H - 44)] {
                for row in y..y + 32 {
                    for col in x..x + 64 {
                        rgba[(row * W + col) * 4] ^= 0x40;
                    }
                }
            }
        }
        let raw = RawDesktop {
            width: W as u32,
            height: H as u32,
            rgba,
        };
        let start = Instant::now();
        let delta = raw
            .updates(prev.as_ref(), multiple)
            .expect("encode separated edits");
        elapsed += start.elapsed();
        if i > 0 && multiple {
            assert_eq!(delta.regions.len(), 2)
        } else {
            assert_eq!(delta.regions.len(), 1)
        }
        count += delta.regions.len();
        total += delta
            .regions
            .iter()
            .map(|p| p.bytes.len() as u64)
            .sum::<u64>();
        prev = Some(raw);
    }
    (total, count, elapsed)
}

fn compare_corners(image: &[u8]) {
    let (a, one, t) = corners(image, false);
    let (b, many, u) = corners(image, true);
    assert!(b < a && many == 2 * STEPS - 1 && one == STEPS);
    println!("two opposite 64x32 edits | single {a} bytes, {:.1} ms | grouped {b} bytes, {:.1} ms | {many} PNGs | {:.2}% fewer PNG bytes",t.as_secs_f64()*1000.,u.as_secs_f64()*1000.,100.*(1.-b as f64/a as f64));
}
