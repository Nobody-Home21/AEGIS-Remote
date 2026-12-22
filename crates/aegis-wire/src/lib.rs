//! AEGIS Remote M10 framed, versioned wire messages. Never trust peer lengths.
//! This codec does not grant permission or authenticate peers. It is a framing
//! primitive used *inside* the authenticated, encrypted session.
pub mod stream;
mod tools;
mod updates;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
pub use tools::{valid_clip, valid_filename, Parcel, Tools, CHUNK, FILE_LIMIT, TOOLS_CAPABILITY};
pub use updates::{
    valid_note, Region, ScreenUpdate, MAX_REGIONS, REGIONS_CAPABILITY, UPDATES_CAPABILITY,
};

pub const PROTOCOL_VERSION: u16 = 1;
/// M11 encrypted key-confirmation payloads. Never send outside an AEAD frame.
pub const CLIENT_KEY_CONFIRM: &[u8] = b"AEGIS-M11-CLIENT-KEY-CONFIRM-v1";
pub const SERVER_KEY_CONFIRM: &[u8] = b"AEGIS-M11-SERVER-KEY-CONFIRM-v1";
pub const MAX_BODY: usize = 8 * 1024 * 1024;
pub const HEADER_SIZE: usize = 20;
const MAGIC: &[u8; 4] = b"AGRX";

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    ClientHello = 1,
    ServerHello = 2,
    KeyConfirm = 3,
    Encrypted = 4,
    Terminate = 5,
}
impl TryFrom<u8> for Kind {
    type Error = io::Error;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::ClientHello),
            2 => Ok(Self::ServerHello),
            3 => Ok(Self::KeyConfirm),
            4 => Ok(Self::Encrypted),
            5 => Ok(Self::Terminate),
            _ => Err(invalid("unknown frame kind")),
        }
    }
}
fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: Kind,
    pub sequence: u64,
    pub payload: Vec<u8>,
}
impl Frame {
    pub fn write_to(&self, writer: &mut impl Write) -> io::Result<()> {
        if self.payload.len() > MAX_BODY {
            return Err(invalid("oversized frame"));
        }
        let mut header = [0u8; HEADER_SIZE];
        header[..4].copy_from_slice(MAGIC);
        header[4..6].copy_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        header[6] = self.kind as u8;
        header[7] = 0;
        header[8..16].copy_from_slice(&self.sequence.to_be_bytes());
        header[16..20].copy_from_slice(&(self.payload.len() as u32).to_be_bytes());
        writer.write_all(&header)?;
        writer.write_all(&self.payload)
    }
    pub fn read_from(reader: &mut impl Read) -> io::Result<Self> {
        Self::read_with_limit(reader, MAX_BODY)
    }
    /// Enforce the caller's much smaller payload limit before allocating.
    /// Handshakes, key confirms and control records have different budgets.
    pub fn read_with_limit(reader: &mut impl Read, limit: usize) -> io::Result<Self> {
        if limit > MAX_BODY {
            return Err(invalid("invalid caller frame limit"));
        }
        let mut header = [0u8; HEADER_SIZE];
        reader.read_exact(&mut header)?;
        if &header[..4] != MAGIC {
            return Err(invalid("invalid magic"));
        }
        if u16::from_be_bytes([header[4], header[5]]) != PROTOCOL_VERSION {
            return Err(invalid("unsupported protocol version"));
        }
        if header[7] != 0 {
            return Err(invalid("reserved field must be zero"));
        }
        let kind = Kind::try_from(header[6])?;
        let sequence = u64::from_be_bytes(header[8..16].try_into().expect("fixed header"));
        let len = u32::from_be_bytes(header[16..20].try_into().expect("fixed header")) as usize;
        if len > limit {
            return Err(invalid("oversized peer frame"));
        }
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload)?;
        Ok(Self {
            kind,
            sequence,
            payload,
        })
    }
}

/// Bounded actions in a locally authorized interactive browser session.
/// There are no raw key codes, modifier holds, paste or arbitrary shortcuts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Gesture {
    Move,
    Click { button: String },
    Drag { to_x: i32, to_y: i32 },
    Scroll { lines: i32 },
    Type { text: String },
    Key { key: String },
}
impl Gesture {
    fn valid(&self) -> bool {
        match self {
            Self::Move => true,
            Self::Click { button } => matches!(button.as_str(), "left" | "right"),
            Self::Drag { to_x, to_y } => (0..=16384).contains(to_x) && (0..=16384).contains(to_y),
            Self::Scroll { lines } => *lines != 0 && (-8..=8).contains(lines),
            Self::Type { text } => {
                !text.is_empty() && text.len() <= 128 && !text.chars().any(char::is_control)
            }
            Self::Key { key } => matches!(
                key.as_str(),
                "Enter"
                    | "Backspace"
                    | "Tab"
                    | "Delete"
                    | "ArrowLeft"
                    | "ArrowRight"
                    | "ArrowUp"
                    | "ArrowDown"
                    | "Home"
                    | "End"
                    | "PageUp"
                    | "PageDown"
            ),
        }
    }
}
/// Typed operations shared by Windows and the browser. These are never
/// implicitly authorized; receiving side must check session grant and consent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Ping,
    ViewFrame,
    Refresh {
        after: u64,
        note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tools: Option<Tools>,
    },
    Report {
        screen: ScreenUpdate,
        note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tools: Option<Tools>,
        pointer: bool,
        seconds_left: u16,
    },
    /// Signed coordinator grant, sent only as the first encrypted control
    /// command after pairing proof and before local UI approval.
    AuthorizationGrant {
        signed_grant_json: String,
    },
    Frame {
        width: u32,
        height: u32,
        frame_index: u64,
        format: String,
        data_base64: String,
    },
    DesktopInput {
        x: i32,
        y: i32,
        gesture: Gesture,
        frame_index: u64,
        input_index: u64,
        generation: u64,
    },
    Pointer {
        x: i32,
        y: i32,
        frame_index: u64,
        input_index: u64,
        generation: u64,
    },
    Click {
        button: String,
        frame_index: u64,
        input_index: u64,
        generation: u64,
    },
    Text {
        text: String,
        frame_index: u64,
        input_index: u64,
        generation: u64,
    },
    Stop,
    Status {
        state: String,
    },
    Error {
        code: String,
    },
}
impl Command {
    pub fn validate(&self) -> io::Result<()> {
        if let Self::Refresh { tools: Some(t), .. } | Self::Report { tools: Some(t), .. } = self {
            if t.clipboard
                .as_ref()
                .is_some_and(|c| !t.exchange || t.parcel.is_some() || !valid_clip(c))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid clipboard",
                ));
            }
            if t.parcel
                .as_ref()
                .is_some_and(|p| !p.valid() || (!t.exchange && p.extended()))
            {
                return Err(invalid("invalid transfer envelope"));
            }
        }
        match self {
            Self::Refresh { note, .. } | Self::Report { note, .. }
                if note.as_deref().is_some_and(|s| !valid_note(s)) =>
            {
                return Err(invalid("invalid session message"))
            }
            Self::Report {
                screen,
                seconds_left,
                pointer,
                ..
            } => {
                // u16::MAX is the M36 no-fixed-expiry marker. Short signed grants retain their own deadline.
                if (*seconds_left != u16::MAX && *seconds_left > 300)
                    || (*pointer && matches!(screen, ScreenUpdate::Paused))
                {
                    return Err(invalid("invalid session state"));
                }
                screen.validate()?;
            }
            Self::AuthorizationGrant { signed_grant_json } => {
                if signed_grant_json.is_empty() || signed_grant_json.len() > 8192 {
                    return Err(invalid("invalid signed-grant length"));
                }
            }
            Self::Frame {
                width,
                height,
                format,
                data_base64,
                frame_index,
            } => {
                if *width == 0
                    || *height == 0
                    || *width > 7680
                    || *height > 4320
                    || *frame_index == 0
                    || format != "png"
                    || data_base64.len() > MAX_BODY - 4096
                {
                    return Err(invalid("invalid video frame metadata"));
                }
            }
            Self::DesktopInput {
                x,
                y,
                gesture,
                frame_index,
                input_index,
                generation,
            } if !(0..=16384).contains(x)
                || !(0..=16384).contains(y)
                || !gesture.valid()
                || *frame_index == 0
                || *input_index == 0
                || *generation == 0 =>
            {
                return Err(invalid("invalid desktop input"))
            }
            Self::Pointer {
                x,
                y,
                frame_index,
                input_index,
                generation,
            } => {
                if *x < -16384
                    || *x > 16384
                    || *y < -16384
                    || *y > 16384
                    || *frame_index == 0
                    || *input_index == 0
                    || *generation == 0
                {
                    return Err(invalid("invalid pointer"));
                }
            }
            Self::Click {
                button,
                frame_index,
                input_index,
                generation,
            } => {
                if !["left", "right"].contains(&button.as_str())
                    || *frame_index == 0
                    || *input_index == 0
                    || *generation == 0
                {
                    return Err(invalid("invalid mouse click"));
                }
            }
            Self::Text {
                text,
                frame_index,
                input_index,
                generation,
            } if text.len() > 256
                || text.chars().any(char::is_control)
                || *frame_index == 0
                || *input_index == 0
                || *generation == 0 =>
            {
                return Err(invalid("invalid text command"));
            }
            _ => {}
        }
        Ok(())
    }
    pub fn from_json(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_BODY {
            return Err(invalid("oversized control message"));
        }
        let cmd: Self = serde_json::from_slice(bytes).map_err(invalid_json)?;
        cmd.validate()?;
        Ok(cmd)
    }
    pub fn to_json(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self).map_err(invalid_json)
    }
}
fn invalid_json(e: serde_json::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

#[test]
fn desktop_input_is_typed_and_bounded() {
    let action = |gesture| {
        Command::DesktopInput {
            x: 1,
            y: 2,
            gesture,
            frame_index: 1,
            input_index: 1,
            generation: 1,
        }
        .to_json()
    };
    for g in [
        Gesture::Type {
            text: "Hello 世界".into(),
        },
        Gesture::Move,
        Gesture::Key {
            key: "Enter".into(),
        },
        Gesture::Scroll { lines: -1 },
        Gesture::Drag { to_x: 2, to_y: 3 },
    ] {
        assert!(Command::from_json(&action(g).unwrap()).is_ok());
    }
    for g in [
        Gesture::Type {
            text: "x".repeat(129),
        },
        Gesture::Type {
            text: "a\nb".into(),
        },
        Gesture::Key {
            key: "Control".into(),
        },
        Gesture::Scroll { lines: i32::MIN },
        Gesture::Drag { to_x: -1, to_y: 0 },
    ] {
        assert!(action(g).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_and_big_endian_header() {
        let original = Frame {
            kind: Kind::Encrypted,
            sequence: 0x0102030405060708,
            payload: b"not-plaintext-on-the-wire".to_vec(),
        };
        let mut bytes = Vec::new();
        original.write_to(&mut bytes).unwrap();
        assert_eq!(&bytes[..4], b"AGRX");
        assert_eq!(&bytes[8..16], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(Frame::read_from(&mut bytes.as_slice()).unwrap(), original);
    }
    #[test]
    fn rejects_bad_version_reserved_and_kind() {
        let mut buf = Vec::new();
        Frame {
            kind: Kind::ClientHello,
            sequence: 0,
            payload: vec![],
        }
        .write_to(&mut buf)
        .unwrap();
        for (at, val) in [(4, 255), (7, 1), (6, 255), (0, 0)] {
            let mut bad = buf.clone();
            bad[at] = val;
            assert!(Frame::read_from(&mut bad.as_slice()).is_err());
        }
    }
    #[test]
    fn refuses_oversized_frames_before_allocating() {
        let mut buf = Vec::new();
        Frame {
            kind: Kind::Encrypted,
            sequence: 1,
            payload: vec![],
        }
        .write_to(&mut buf)
        .unwrap();
        buf[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            Frame::read_from(&mut buf.as_slice()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    #[test]
    fn rejects_payload_above_small_handshake_budget_before_body_read() {
        let header = Frame {
            kind: Kind::ClientHello,
            sequence: 0,
            payload: vec![0; 9000],
        };
        let mut encoded = Vec::new();
        header.write_to(&mut encoded).unwrap();
        let mut reader = &encoded[..HEADER_SIZE];
        assert_eq!(
            Frame::read_with_limit(&mut reader, 8192)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
    #[test]
    fn accepts_payload_at_requested_frame_limit() {
        let frame = Frame {
            kind: Kind::KeyConfirm,
            sequence: 0,
            payload: vec![7; 128],
        };
        let mut bytes = Vec::new();
        frame.write_to(&mut bytes).unwrap();
        assert_eq!(
            Frame::read_with_limit(&mut bytes.as_slice(), 128).unwrap(),
            frame
        );
        assert!(Frame::read_with_limit(&mut bytes.as_slice(), 127).is_err());
        assert!(Frame::read_with_limit(&mut bytes.as_slice(), MAX_BODY + 1).is_err());
    }
    #[test]
    fn rejects_truncated_header_and_body() {
        let mut buf = Vec::new();
        Frame {
            kind: Kind::Encrypted,
            sequence: 1,
            payload: vec![1, 2, 3],
        }
        .write_to(&mut buf)
        .unwrap();
        for n in 0..buf.len() {
            let mut partial = &buf[..n];
            assert!(Frame::read_from(&mut partial).is_err());
        }
    }
    #[test]
    fn coordinator_grant_command_is_bounded() {
        assert!(Command::AuthorizationGrant {
            signed_grant_json: String::new()
        }
        .validate()
        .is_err());
        assert!(Command::AuthorizationGrant {
            signed_grant_json: "a".repeat(8193)
        }
        .validate()
        .is_err());
        let valid = Command::AuthorizationGrant {
            signed_grant_json: "{\"claims\":{}}".into(),
        };
        assert_eq!(
            Command::from_json(&valid.to_json().unwrap()).unwrap(),
            valid
        );
    }
    #[test]
    fn input_is_bounded_and_consented_by_other_layer() {
        assert!(Command::Text {
            text: "a".repeat(257),
            frame_index: 1,
            input_index: 1,
            generation: 1
        }
        .validate()
        .is_err());
        assert!(Command::Click {
            button: "middle".into(),
            frame_index: 1,
            input_index: 1,
            generation: 1
        }
        .validate()
        .is_err());
        assert!(Command::from_json(b"{\"op\":\"pointer\",\"x\":1,\"y\":1,\"frame_index\":1,\"input_index\":1,\"generation\":1,\"extra\":true}").is_err());
    }
    #[test]
    fn text_match_guard_keeps_valid_input_and_rejects_stale_input() {
        let valid = Command::Text {
            text: "hello".into(),
            frame_index: 1,
            input_index: 1,
            generation: 1,
        };
        assert!(valid.validate().is_ok());
        let invalid_generation = Command::Text {
            text: "hello".into(),
            frame_index: 1,
            input_index: 1,
            generation: 0,
        };
        assert!(invalid_generation.validate().is_err());
        let invalid_control_character = Command::Text {
            text: "line\nfeed".into(),
            frame_index: 1,
            input_index: 1,
            generation: 1,
        };
        assert!(invalid_control_character.validate().is_err());
    }
}
