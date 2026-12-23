//! Optional M31 records. Negotiated inside the authenticated channel.
//! File offers contain a display name, never a filesystem path.
use serde::{Deserialize, Serialize};
pub const TOOLS_CAPABILITY: &str = "alive:attended_lab:screen_v1:tools_v1";
pub const CHUNK: usize = 32 * 1024;
pub const FILE_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tools {
    pub epoch: u64,
    pub browser: bool,
    // Only sent after the authenticated M34 capability exchange.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub regions: bool,
    pub parcel: Option<Parcel>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exchange: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub large: bool,
    // Report only after an authenticated peer has asked for larger blocks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fast_blocks: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Parcel {
    StreamOffer {
        id: u64,
        name: String,
        length: u64,
        sha256: String,
        clipboard: bool,
    },
    Block {
        id: u64,
        offset: u64,
        data: String,
    },
    Offer {
        id: u64,
        name: String,
        length: u32,
        sha256: String,
    },
    Accept {
        id: u64,
    },
    Cancel {
        id: u64,
    },
    Chunk {
        id: u64,
        offset: u32,
        data: String,
    },
    Received {
        id: u64,
    },
}
impl Parcel {
    pub fn id(&self) -> u64 {
        match self {
            Self::StreamOffer { id, .. }
            | Self::Block { id, .. }
            | Self::Offer { id, .. }
            | Self::Accept { id }
            | Self::Cancel { id }
            | Self::Chunk { id, .. }
            | Self::Received { id } => *id,
        }
    }
    pub fn extended(&self) -> bool {
        matches!(self, Self::StreamOffer { .. } | Self::Block { .. })
    }
    pub fn valid(&self) -> bool {
        self.id() != 0
            && self.id() < 1u64 << 53
            && match self {
                Self::StreamOffer {
                    name,
                    length,
                    sha256,
                    clipboard,
                    ..
                } => {
                    let size = if *clipboard {
                        name == "clipboard.txt"
                            && (4097..=crate::stream::TEXT_BYTES as u64).contains(length)
                    } else {
                        valid_filename(name)
                            && (FILE_LIMIT as u64 + 1..=crate::stream::FILE_BYTES).contains(length)
                    };
                    size && sha256.len() == 64
                        && sha256
                            .bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                }
                Self::Block { offset, data, .. } => {
                    *offset < crate::stream::FILE_BYTES
                        && !data.is_empty()
                        && data.len() <= crate::stream::FAST_BLOCK_BYTES.div_ceil(3) * 4
                        && data.len().is_multiple_of(4)
                        && data
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
                }
                Self::Offer {
                    name,
                    length,
                    sha256,
                    ..
                } => {
                    valid_filename(name)
                        && (1..=FILE_LIMIT).contains(&(*length as usize))
                        && sha256.len() == 64
                        && sha256
                            .bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                }
                Self::Chunk { offset, data, .. } => {
                    (*offset as usize) < FILE_LIMIT
                        && !data.is_empty()
                        && data.len() <= CHUNK.div_ceil(3) * 4
                        && data.len().is_multiple_of(4)
                        && data
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                }
                _ => true,
            }
    }
}
pub fn valid_clip(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 4096
        && text.chars().all(|c| {
            matches!(c, '\n' | '\t' | '\r')
                || (!c.is_control() && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
        })
}
pub fn valid_filename(name: &str) -> bool {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    if name.len() > 96
        || stem.is_empty()
        || stem.trim() != stem
        || !stem
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" -_()".contains(&c))
        || !["txt", "log", "png", "pdf", "jpg", "jpeg"]
            .iter()
            .any(|x| ext.eq_ignore_ascii_case(x))
    {
        return false;
    }
    let stem = stem.to_ascii_uppercase();
    !matches!(stem.as_str(), "AUX" | "CON" | "PRN" | "NUL")
        && !(stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clipboard_scope_and_size() {
        assert!(valid_clip("Ping\nΔ\t→"));
        for s in ["", "a\0", "b\u{202e}", "a\u{2067}", &"x".repeat(4097)] {
            assert!(!valid_clip(s));
        }
    }
    #[test]
    fn safe_names_only() {
        for n in ["status.txt", "Machine 10 (2).LOG", "Product_1-2.png"] {
            assert!(valid_filename(n))
        }
        for n in [
            "CON.log",
            "..",
            "com7.TXT",
            "file.exe.txt",
            "a:stream.txt",
            "../foo.txt",
            "photo.txt.exe",
            "x. LOG",
            "x .png",
            ".txt",
            "a\n.txt",
            "PRN.PNG",
        ] {
            assert!(!valid_filename(n), "{n}")
        }
    }
    #[test]
    fn large_sizes_round_trip_without_truncation() {
        for (size, text, good) in [
            (5_000_000_000u64, false, true),
            (5_000_000_001, false, false),
            (20_000_000, true, true),
            (20_000_001, true, false),
        ] {
            let p = Parcel::StreamOffer {
                id: 1,
                length: size,
                name: "clipboard.txt".into(),
                sha256: "d".repeat(64),
                clipboard: text,
            };
            assert_eq!(p.valid(), good);
            let encoded = serde_json::to_vec(&p).unwrap();
            assert_eq!(serde_json::from_slice::<Parcel>(&encoded).unwrap(), p);
        }
        assert!(Parcel::Block {
            id: 1,
            offset: 4_294_967_296,
            data: "QQ==".into()
        }
        .valid());
    }
    #[test]
    fn reject_bad_record_bounds() {
        let chunk = |offset, data: &str| Parcel::Chunk {
            id: 1,
            offset,
            data: data.into(),
        };
        assert!(chunk(0, "QQ==").valid());
        for p in [
            chunk(FILE_LIMIT as u32, "QQ=="),
            chunk(0, "@#%="),
            chunk(0, ""),
            chunk(0, &"A".repeat(CHUNK.div_ceil(3) * 4 + 4)),
            Parcel::Accept { id: 0 },
        ] {
            assert!(!p.valid())
        }
    }
}
