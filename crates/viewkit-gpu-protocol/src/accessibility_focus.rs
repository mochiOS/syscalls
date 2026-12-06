//! Focus metadata shared by an application surface and the privileged desktop shell.
//! Editable text values are deliberately outside this protocol.

pub const PUBLISH: u32 = 126;
pub const QUERY: u32 = 127;
pub const LABEL_LIMIT: usize = 192;
const HEADER: usize = 20;
const RANGE_PRESENT: u8 = 1;
const RANGE_BYTES: usize = 12;
pub const MAX_MESSAGE: usize = HEADER + LABEL_LIMIT + RANGE_BYTES;

#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Version {
    V1 = 1,
    V2 = 2,
}

impl Version {
    fn decode(bytes: &[u8]) -> Option<Self> {
        match u16::from_le_bytes(bytes.try_into().ok()?) {
            1 => Some(Self::V1),
            2 => Some(Self::V2),
            _ => None,
        }
    }
}

pub const ENABLED: u8 = 1;
pub const CHECKABLE: u8 = 2;
pub const CHECKED: u8 = 4;
pub const SELECTED: u8 = 8;
pub const INVALID: u8 = 16;
pub const EXPANDABLE: u8 = 32;
pub const EXPANDED: u8 = 64;
const FLAGS: u8 = ENABLED | CHECKABLE | CHECKED | SELECTED | INVALID | EXPANDABLE | EXPANDED;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Control = 1,
    Button,
    Checkbox,
    ComboBox,
    MenuItem,
    ListItem,
    RadioButton,
    Slider,
    Switch,
    Tab,
    TextField,
    SpinButton,
    TreeItem,
    Separator,
}

impl Role {
    fn from_byte(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Control,
            2 => Self::Button,
            3 => Self::Checkbox,
            4 => Self::ComboBox,
            5 => Self::MenuItem,
            6 => Self::ListItem,
            7 => Self::RadioButton,
            8 => Self::Slider,
            9 => Self::Switch,
            10 => Self::Tab,
            11 => Self::TextField,
            12 => Self::SpinButton,
            13 => Self::TreeItem,
            14 => Self::Separator,
            _ => return None,
        })
    }
}

/// Finite numeric bounds and current position of a non-editable control.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NumericRange {
    minimum: f32,
    maximum: f32,
    value: f32,
}

// Construction excludes NaN, so equality is reflexive.
impl Eq for NumericRange {}

impl NumericRange {
    pub fn new(minimum: f32, maximum: f32, value: f32) -> Option<Self> {
        (minimum.is_finite()
            && maximum.is_finite()
            && value.is_finite()
            && minimum <= value
            && value <= maximum)
            .then_some(Self {
                minimum,
                maximum,
                value,
            })
    }

    pub fn minimum(self) -> f32 {
        self.minimum
    }
    pub fn maximum(self) -> f32 {
        self.maximum
    }
    pub fn value(self) -> f32 {
        self.value
    }

    fn encode(self, bytes: &mut [u8]) {
        for (slot, value) in bytes
            .chunks_exact_mut(4)
            .zip([self.minimum, self.maximum, self.value])
        {
            slot.copy_from_slice(&value.to_le_bytes());
        }
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Self::new(
            f32::from_le_bytes(bytes.get(..4)?.try_into().ok()?),
            f32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?),
            f32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?),
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Focus<'a> {
    pub role: Role,
    pub flags: u8,
    pub label: &'a str,
    pub range: Option<NumericRange>,
}

impl Focus<'_> {
    pub fn version(self) -> Version {
        if self.role == Role::Separator || self.range.is_some() {
            Version::V2
        } else {
            Version::V1
        }
    }

    fn valid(&self) -> bool {
        self.label.len() <= LABEL_LIMIT
            && !self.label.chars().any(char::is_control)
            && self.flags & !FLAGS == 0
            && (self.range.is_none() || matches!(self.role, Role::Slider | Role::Separator))
            && (self.flags & CHECKED == 0 || self.flags & CHECKABLE != 0)
            && (self.flags & EXPANDED == 0 || self.flags & EXPANDABLE != 0)
    }
}

/// Content of a versioned publish request or query reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message<'a> {
    pub token: u64,
    pub focus: Option<Focus<'a>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Packet {
    bytes: [u8; MAX_MESSAGE],
    length: usize,
}

impl Packet {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }

    pub fn publish(token: u64, focus: Option<Focus<'_>>) -> Option<Self> {
        let version = focus.map_or(Version::V1, Focus::version);
        Self::publish_for(version, token, focus)
    }

    pub fn publish_for(version: Version, token: u64, focus: Option<Focus<'_>>) -> Option<Self> {
        (token != 0).then_some(())?;
        Self::encode(version, PUBLISH, Message { token, focus })
    }

    pub fn reply(version: Version, status: u32, focus: Option<(u64, Focus<'_>)>) -> Option<Self> {
        let message = match focus {
            Some((token, focus)) if token != 0 && status == 0 => Message {
                token,
                focus: Some(focus),
            },
            Some(_) => return None,
            None => Message {
                token: 0,
                focus: None,
            },
        };
        Self::encode(version, status, message)
    }

    fn encode(version: Version, prefix: u32, message: Message<'_>) -> Option<Self> {
        let mut packet = Self {
            bytes: [0; MAX_MESSAGE],
            length: HEADER,
        };
        packet.bytes[0..4].copy_from_slice(&prefix.to_le_bytes());
        packet.bytes[4..6].copy_from_slice(&(version as u16).to_le_bytes());
        packet.bytes[8..16].copy_from_slice(&message.token.to_le_bytes());
        if let Some(focus) = message.focus {
            if !focus.valid() {
                return None;
            }
            let size = focus.label.len();
            let role = match (version, focus.role) {
                (Version::V1, Role::Separator) => Role::Control,
                (_, role) => role,
            };
            packet.bytes[16] = role as u8;
            packet.bytes[17] = focus.flags;
            packet.bytes[18..20].copy_from_slice(&(size as u16).to_le_bytes());
            packet.length += size;
            packet.bytes[HEADER..packet.length].copy_from_slice(focus.label.as_bytes());
            if version == Version::V2
                && let Some(range) = focus.range
            {
                packet.bytes[6] = RANGE_PRESENT;
                range.encode(&mut packet.bytes[packet.length..packet.length + RANGE_BYTES]);
                packet.length += RANGE_BYTES;
            }
        }
        Some(packet)
    }
}

pub fn query(version: Version) -> [u8; 8] {
    let mut bytes = [0; 8];
    bytes[0..4].copy_from_slice(&QUERY.to_le_bytes());
    bytes[4..6].copy_from_slice(&(version as u16).to_le_bytes());
    bytes
}

pub fn read_query(bytes: &[u8]) -> Option<Version> {
    let version = Version::decode(bytes.get(4..6)?)?;
    (bytes == query(version)).then_some(version)
}

pub fn read_publish(bytes: &[u8]) -> Option<Message<'_>> {
    let (prefix, message) = decode(bytes)?;
    (prefix == PUBLISH && message.token != 0).then_some(message)
}

pub fn read_reply(bytes: &[u8]) -> Option<(u32, Option<(u64, Focus<'_>)>)> {
    let (status, message) = decode(bytes)?;
    Some(match message.focus {
        Some(focus) if status == 0 && message.token != 0 => (status, Some((message.token, focus))),
        None if message.token == 0 => (status, None),
        _ => return None,
    })
}

fn decode(bytes: &[u8]) -> Option<(u32, Message<'_>)> {
    if !(HEADER..=MAX_MESSAGE).contains(&bytes.len()) || bytes[7] != 0 {
        return None;
    }
    let version = Version::decode(&bytes[4..6])?;
    let has_range = match (version, bytes[6]) {
        (_, 0) => false,
        (Version::V2, RANGE_PRESENT) => true,
        _ => return None,
    };
    let prefix = u32::from_le_bytes(bytes[..4].try_into().ok()?);
    let token = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let length = u16::from_le_bytes(bytes[18..20].try_into().ok()?) as usize;
    let end = HEADER + length;
    if length > LABEL_LIMIT || bytes.len() != end + if has_range { RANGE_BYTES } else { 0 } {
        return None;
    }
    let focus = if bytes[16] == 0 {
        if length != 0 || bytes[17] != 0 || has_range {
            return None;
        }
        None
    } else {
        let role = Role::from_byte(bytes[16])?;
        if version == Version::V1 && role == Role::Separator {
            return None;
        }
        let focus = Focus {
            role,
            flags: bytes[17],
            label: core::str::from_utf8(&bytes[HEADER..end]).ok()?,
            range: if has_range {
                Some(NumericRange::decode(&bytes[end..])?)
            } else {
                None
            },
        };
        if !focus.valid() {
            return None;
        }
        Some(focus)
    };
    Some((prefix, Message { token, focus }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_localized_focused_label_and_clear() {
        let focus = Focus {
            role: Role::Switch,
            flags: ENABLED | CHECKABLE | CHECKED,
            label: "ボタンの輪郭",
            range: None,
        };
        let packet = Packet::publish(19, Some(focus)).unwrap();
        assert_eq!(
            read_publish(packet.as_bytes()),
            Some(Message {
                token: 19,
                focus: Some(focus)
            })
        );
        let reply = Packet::reply(Version::V1, 0, Some((19, focus))).unwrap();
        assert_eq!(read_reply(reply.as_bytes()), Some((0, Some((19, focus)))));
        assert_eq!(
            read_publish(Packet::publish(19, None).unwrap().as_bytes()),
            Some(Message {
                token: 19,
                focus: None
            })
        );
        assert_eq!(
            read_reply(Packet::reply(Version::V1, 0, None).unwrap().as_bytes()),
            Some((0, None))
        );
        assert_eq!(read_query(&query(Version::V1)), Some(Version::V1));
        assert_eq!(read_query(&query(Version::V2)), Some(Version::V2));
    }

    #[test]
    fn range_round_trips_without_changing_legacy_queries() {
        let focus = Focus {
            role: Role::Separator,
            flags: ENABLED,
            label: "サイドバー",
            range: NumericRange::new(160.0, 380.0, 242.5),
        };
        let packet = Packet::publish(8, Some(focus)).unwrap();
        assert_eq!(read_publish(packet.as_bytes()).unwrap().focus, Some(focus));
        assert_eq!(
            read_reply(
                Packet::reply(Version::V2, 0, Some((8, focus)))
                    .unwrap()
                    .as_bytes()
            ),
            Some((0, Some((8, focus)))),
        );
        let legacy = Focus {
            role: Role::Control,
            range: None,
            ..focus
        };
        assert_eq!(
            read_reply(
                Packet::reply(Version::V1, 0, Some((8, focus)))
                    .unwrap()
                    .as_bytes()
            ),
            Some((0, Some((8, legacy)))),
        );
        let downgraded = Packet::publish_for(Version::V1, 8, Some(focus)).unwrap();
        assert_eq!(
            read_publish(downgraded.as_bytes()).unwrap().focus,
            Some(legacy)
        );
        assert!(
            Packet::publish(
                8,
                Some(Focus {
                    role: Role::TextField,
                    ..focus
                })
            )
            .is_none()
        );

        let mut damaged = packet.bytes;
        damaged[packet.length - 4..packet.length].copy_from_slice(&f32::NAN.to_le_bytes());
        assert!(read_publish(&damaged[..packet.length]).is_none());
        damaged[packet.length - 4..packet.length].copy_from_slice(&500.0_f32.to_le_bytes());
        assert!(read_publish(&damaged[..packet.length]).is_none());
        assert!(read_publish(&packet.as_bytes()[..packet.length - 1]).is_none());
    }

    #[test]
    fn rejects_unsupported_packets_and_inconsistent_states() {
        let focus = Focus {
            role: Role::TextField,
            flags: ENABLED,
            label: "Search",
            range: None,
        };
        let packet = Packet::publish(8, Some(focus)).unwrap();
        for length in 0..packet.as_bytes().len() {
            assert!(read_publish(&packet.as_bytes()[..length]).is_none());
        }
        assert!(Packet::publish(0, Some(focus)).is_none());
        assert!(
            Packet::publish(
                8,
                Some(Focus {
                    flags: CHECKED,
                    ..focus
                })
            )
            .is_none()
        );
        assert!(
            Packet::publish(
                8,
                Some(Focus {
                    label: "\nSearch",
                    ..focus
                })
            )
            .is_none()
        );
        let oversize = "字".repeat(LABEL_LIMIT);
        assert!(
            Packet::publish(
                8,
                Some(Focus {
                    label: &oversize,
                    ..focus
                })
            )
            .is_none()
        );
        let mut wrong_version = packet.bytes;
        wrong_version[4] = 9;
        assert!(read_publish(&wrong_version[..packet.length]).is_none());
        let mut duplicate_tail = packet.bytes;
        duplicate_tail[packet.length] = b'x';
        assert!(read_publish(&duplicate_tail[..packet.length + 1]).is_none());
    }
}
