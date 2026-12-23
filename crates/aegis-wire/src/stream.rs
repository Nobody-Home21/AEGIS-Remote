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

#[derive(Default)]
pub struct Format {
    head: Vec<u8>,
    tail: Vec<u8>,
    pending: Vec<u8>,
    count: u64,
}
impl Format {
    pub fn push(&mut self, name: &str, bytes: &[u8]) -> bool {
        self.count += bytes.len() as u64;
        if self.count > FILE_BYTES {
            return false;
        }
        let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        if matches!(ext.as_str(), "txt" | "log") {
            let mut prior = std::mem::take(&mut self.pending);
            let data = if prior.is_empty() {
                bytes
            } else {
                prior.extend_from_slice(bytes);
                prior.as_slice()
            };
            return match std::str::from_utf8(data) {
                Ok(t) => plain(t),
                Err(e) if e.error_len().is_none() => {
                    let n = e.valid_up_to();
                    self.pending.extend_from_slice(&data[n..]);
                    std::str::from_utf8(&data[..n]).is_ok_and(plain)
                }
                _ => false,
            };
        }
        self.head
            .extend_from_slice(&bytes[..bytes.len().min(24 - self.head.len())]);
        let keep = 1024usize.saturating_sub(bytes.len());
        self.tail.drain(..self.tail.len().saturating_sub(keep));
        self.tail
            .extend_from_slice(&bytes[bytes.len().saturating_sub(1024)..]);
        true
    }
    pub fn finish(&self, name: &str) -> bool {
        if self.count == 0 || self.count > FILE_BYTES || !self.pending.is_empty() {
            return false;
        }
        let b = &self.head;
        match name
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "txt" | "log" => true,
            "pdf" => b.starts_with(b"%PDF-") && self.tail.windows(5).any(|w| w == b"%%EOF"),
            "jpg" | "jpeg" => b.starts_with(b"\xff\xd8\xff") && self.tail.ends_with(b"\xff\xd9"),
            "png"
                if self.count >= 57
                    && b.len() == 24
                    && b.starts_with(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR")
                    && self.tail.ends_with(b"\x00\x00\x00\x00IEND\xaeB\x60\x82") =>
            {
                let w = u32::from_be_bytes(b[16..20].try_into().unwrap());
                let h = u32::from_be_bytes(b[20..24].try_into().unwrap());
                (1..=8192).contains(&w)
                    && (1..=8192).contains(&h)
                    && u64::from(w) * u64::from(h) <= 16_777_216
            }
            _ => false,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn text_boundary_and_incomplete_sequences() {
        let mut fmt = Format::default();
        assert!(fmt.push("x.txt", &[b'Q', 0xf0, 0x9f]));
        assert!(!fmt.finish("x.txt"));
        assert!(fmt.push("x.txt", &[0x92, 0xaa]));
        assert!(fmt.finish("x.txt"));
        assert!(!fmt.push("x.txt", &[0]));
        let mut pdf = Format::default();
        assert!(pdf.push("file.pdf", b"%PDF-example\n%%E"));
        assert!(!pdf.finish("file.pdf"));
        assert!(pdf.push("file.pdf", b"OF"));
        assert!(pdf.finish("file.pdf"));
    }
}
