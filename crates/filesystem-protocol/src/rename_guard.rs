//! Optional compare-and-rename precondition. The namespace owner checks both
//! entries after path resolution, before publishing an update. Replacement
//! requires regular files. A move to an absent name also accepts a directory
//! or symlink source without following the final component.
//! Access time is deliberately excluded: merely reading is not a revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revision {
    pub node_id: u64,
    pub size: u64,
    pub modified: (i64, u32),
    pub changed: (i64, u32),
}

impl Revision {
    fn encode(self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.node_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.size.to_le_bytes());
        out[16..24].copy_from_slice(&self.modified.0.to_le_bytes());
        out[24..28].copy_from_slice(&self.modified.1.to_le_bytes());
        out[28..36].copy_from_slice(&self.changed.0.to_le_bytes());
        out[36..40].copy_from_slice(&self.changed.1.to_le_bytes());
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let revision = Self {
            node_id: u64::from_le_bytes(bytes[..8].try_into().ok()?),
            size: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            modified: (
                i64::from_le_bytes(bytes[16..24].try_into().ok()?),
                u32::from_le_bytes(bytes[24..28].try_into().ok()?),
            ),
            changed: (
                i64::from_le_bytes(bytes[28..36].try_into().ok()?),
                u32::from_le_bytes(bytes[36..40].try_into().ok()?),
            ),
        };
        (revision.node_id as u32 != 0
            && revision.modified.1 < 1_000_000_000
            && revision.changed.1 < 1_000_000_000).then_some(revision)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenameGuard {
    pub source: Revision,
    /// None means the destination must still be absent.
    pub destination: Option<Revision>,
}

impl RenameGuard {
    // Invalid as a POSIX OpenBase, so older servers reject guarded requests.
    pub const TAG: u8 = 0xff;
    pub const LEN: usize = 84;

    pub fn encode(self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..4].copy_from_slice(&[Self::TAG, 1, self.destination.is_some() as u8, 0]);
        self.source.encode(&mut out[4..44]);
        if let Some(destination) = self.destination {
            destination.encode(&mut out[44..]);
        }
        out
    }

    pub fn split(input: &[u8]) -> Option<(Self, &[u8])> {
        let (bytes, paths) = input.split_at_checked(Self::LEN)?;
        if bytes[0] != Self::TAG || bytes[1] != 1 || bytes[3] != 0 {
            return None;
        }
        let source = Revision::decode(&bytes[4..44])?;
        let destination = match bytes[2] {
            0 if bytes[44..] == [0; 40] => None,
            1 => Some(Revision::decode(&bytes[44..])?),
            _ => return None,
        };
        Some((Self { source, destination }, paths))
    }
}
