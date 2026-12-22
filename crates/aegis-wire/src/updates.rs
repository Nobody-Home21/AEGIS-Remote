//! Optional, encrypted screen updates negotiated inside the attended channel.
//! Rectangles use physical coordinates and always reference the last composed image.
use super::{invalid, io};
use serde::{Deserialize, Serialize};

pub const UPDATES_CAPABILITY: &str = "alive:attended_lab:screen_v1";

pub const REGIONS_CAPABILITY: &str = "alive:attended_lab:screen_v1:tools_v1:regions_v1";
pub const MAX_REGIONS: usize = 12;
const MAX_ENCODED: usize = (4_usize * 1024 * 1024).div_ceil(3) * 4;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Region {
    pub rect: [u32; 4],
    pub data_base64: String,
}

// Bound the list before allocating more than MAX_REGIONS items, even for
// maliciously small records inside an otherwise valid encrypted envelope.
fn read_regions<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Region>, D::Error> {
    struct Bounded;
    impl<'de> serde::de::Visitor<'de> for Bounded {
        type Value = Vec<Region>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a bounded sequence of image regions")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut result = Vec::with_capacity(MAX_REGIONS);
            while result.len() < MAX_REGIONS {
                let Some(part) = seq.next_element()? else {
                    return Ok(result);
                };
                result.push(part);
            }
            if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom("too many image regions"));
            }
            Ok(result)
        }
    }
    d.deserialize_seq(Bounded)
}

fn valid_regions(width: u32, height: u32, parts: &[Region]) -> bool {
    let pixels = u64::from(width) * u64::from(height);
    if width > 7680
        || height > 4320
        || pixels > 3840 * 2160
        || !(2..=MAX_REGIONS).contains(&parts.len())
    {
        return false;
    }
    let (mut area, mut encoded) = (0u64, 0usize);
    for (i, part) in parts.iter().enumerate() {
        let [x, y, w, h] = part.rect;
        if w == 0
            || h == 0
            || x.checked_add(w).is_none_or(|v| v > width)
            || y.checked_add(h).is_none_or(|v| v > height)
            || part.data_base64.is_empty()
            || part.data_base64.len() > MAX_ENCODED
        {
            return false;
        }
        encoded += part.data_base64.len();
        area += u64::from(w) * u64::from(h);
        if encoded > MAX_ENCODED || area > pixels / 2 {
            return false;
        }
        for prior in &parts[..i] {
            let [a, b, c, d] = prior.rect;
            if x < a + c && a < x + w && y < b + d && b < y + h {
                return false;
            }
        }
    }
    true
}

pub fn valid_note(text: &str) -> bool {
    !text.trim().is_empty()
        && text.len() <= 768
        && text.chars().count() <= 240
        && !text.chars().any(|c| {
            c.is_control()
                || matches!(c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' |
            '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScreenUpdate {
    Regions {
        base: u64,
        index: u64,
        width: u32,
        height: u32,
        #[serde(deserialize_with = "read_regions")]
        parts: Vec<Region>,
    },
    Paused,
    Unchanged {
        base: u64,
        index: u64,
    },
    Image {
        base: u64,
        index: u64,
        width: u32,
        height: u32,
        rect: [u32; 4],
        data_base64: String,
    },
}

impl ScreenUpdate {
    pub fn validate(&self) -> io::Result<()> {
        match self {
            Self::Paused => Ok(()),
            Self::Regions {
                base,
                index,
                width,
                height,
                parts,
            } if *base > 0
                && base.checked_add(1) == Some(*index)
                && valid_regions(*width, *height, parts) =>
            {
                Ok(())
            }
            Self::Unchanged { base, index } if *base > 0 && base.checked_add(1) == Some(*index) => {
                Ok(())
            }
            Self::Image {
                base,
                index,
                width,
                height,
                rect: [x, y, w, h],
                data_base64,
            } if *index > 0
                && *width <= 7680
                && *height <= 4320
                && u64::from(*width) * u64::from(*height) <= 3840 * 2160
                && *w > 0
                && *h > 0
                && x.checked_add(*w).is_some_and(|right| right <= *width)
                && y.checked_add(*h).is_some_and(|bottom| bottom <= *height)
                && (if *base == 0 {
                    *w == *width && *h == *height
                } else {
                    base.checked_add(1) == Some(*index)
                })
                && !data_base64.is_empty()
                && data_base64.len() <= (4_usize * 1024 * 1024).div_ceil(3) * 4 =>
            {
                Ok(())
            }
            _ => Err(invalid("invalid desktop update")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sparse_updates_are_bounded_disjoint_and_tied_to_a_base() {
        let part = |rect| Region {
            rect,
            data_base64: "AAAA".into(),
        };
        let msg = |base, parts| ScreenUpdate::Regions {
            base,
            index: 9,
            width: 300,
            height: 200,
            parts,
        };
        let a = part([0, 0, 10, 10]);
        let b = part([299, 199, 1, 1]);
        let good = msg(8, vec![a.clone(), b.clone()]);
        good.validate().unwrap();
        let round: ScreenUpdate =
            serde_json::from_slice(&serde_json::to_vec(&good).unwrap()).unwrap();
        assert_eq!(round, good);
        for base in [0, 6, u64::MAX] {
            assert!(msg(base, vec![a.clone(), b.clone()]).validate().is_err());
        }
        for bad in [
            [9, 9, 2, 2],
            [u32::MAX, 0, 2, 1],
            [0, 0, 0, 2],
            [0, 10, 300, 140],
            [299, 0, 2, 1],
        ] {
            assert!(msg(8, vec![a.clone(), part(bad)]).validate().is_err());
        }
        assert!(msg(8, vec![a.clone()]).validate().is_err());
        let mut huge = b;
        huge.data_base64 = "A".repeat(MAX_ENCODED);
        assert!(msg(8, vec![a.clone(), huge]).validate().is_err());
        let too_many = serde_json::to_vec(&msg(8, vec![a; MAX_REGIONS + 1])).unwrap();
        assert!(serde_json::from_slice::<ScreenUpdate>(&too_many).is_err());
    }
    #[test]
    fn notes_are_bounded_plain_text() {
        for good in ["I can see it", "Sí, funciona", "完成"] {
            assert!(valid_note(good))
        }
        for bad in [
            "   ",
            "abc\n",
            "test\u{202e}xyz",
            "a\u{0}b",
            &"x".repeat(241),
            &"😀".repeat(240),
        ] {
            assert!(!valid_note(bad))
        }
    }
    #[test]
    fn rectangles_must_fit_and_have_a_predecessor() {
        let image = |base, rect| ScreenUpdate::Image {
            base,
            index: 10,
            width: 130,
            height: 42,
            rect,
            data_base64: "AQ==".into(),
        };
        assert!(image(0, [0, 0, 130, 42]).validate().is_ok());
        assert!(image(9, [129, 41, 1, 1]).validate().is_ok());
        assert!(image(8, [129, 41, 1, 1]).validate().is_err());
        assert!(image(0, [0, 0, 129, 42]).validate().is_err());
        for rect in [
            [0, 0, 0, 0],
            [0, 1, 130, 42],
            [u32::MAX, 0, 2, 1],
            [1, 0, 130, 42],
        ] {
            assert!(image(9, rect).validate().is_err());
        }
        assert!(ScreenUpdate::Unchanged { base: 0, index: 1 }
            .validate()
            .is_err());
        assert!(ScreenUpdate::Unchanged {
            base: u64::MAX,
            index: 0
        }
        .validate()
        .is_err());
    }
}
