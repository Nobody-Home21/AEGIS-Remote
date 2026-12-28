//! Shared streaming content checks for approved web transfers. No rendering or path handling.
pub const FILE_BYTES: u64 = 5_000_000_000;
pub const TEXT_BYTES: usize = 20_000_000;
pub const BLOCK_BYTES: usize = 128 * 1024;
// 768 KiB becomes one MiB in Base64, leaving room for the picture and
// bounded message metadata inside the existing encrypted response limit.
pub const FAST_BLOCK_BYTES: usize = 768 * 1024;

pub fn plain(text: &str) -> bool {
    text.chars().all(|c| {
        matches!(c, '\r' | '\n' | '\t')
            || (!c.is_control() && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
    })
}

// A file is an opaque byte stream. The session checks the declared length and
// digest. Text validation is reserved for the clipboard, which is rendered.
#[derive(Default)]
pub struct Format {
    count: u64,
}
impl Format {
    pub fn push(&mut self, _name: &str, bytes: &[u8]) -> bool {
        self.count = self.count.saturating_add(bytes.len() as u64);
        self.count <= FILE_BYTES
    }
    pub fn finish(&self, name: &str) -> bool {
        (1..=FILE_BYTES).contains(&self.count) && crate::valid_filename(name)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binary_streams_and_limits() {
        for n in ["archive.7z", "driver.msi", "README", "a.b.csv", "x.log"] {
            let mut f = Format::default();
            assert!(!f.finish(n));
            assert!(f.push(n, &[0, 255, 0, 1]));
            assert!(f.finish(n));
            assert!(!f.finish("../escape"));
            assert!(!plain("x\u{0}"));
            f.count = FILE_BYTES;
            assert!(!f.push(n, &[1]));
            assert!(!f.finish(n));
        }
    }
}
