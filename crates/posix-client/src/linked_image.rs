//! Startup fields for a broker-linked image. The executable bytes travel in
//! a separate read-only object. Arguments, descriptors and stack randomization
//! remain local to the process being replaced.
use crate::process_image::{Executable, Identity, Process};

pub const HEADER: usize = 8 + 6 * 8 + 4 * 4 + 4 * 4;
pub const MAX_BYTES: usize = HEADER + crate::startup_metadata::MAX_BYTES;

fn fields(process: Process<'_>) -> [&[u8]; 4] {
    [
        process.lifecycle,
        process.tls,
        process.indirect,
        process.loaded_objects,
    ]
}

pub fn encoded_len(process: Process<'_>) -> Option<usize> {
    fields(process).iter().try_fold(HEADER, |n, part| {
        n.checked_add(part.len()).filter(|n| *n <= MAX_BYTES)
    })
}

pub fn encode(process: Process<'_>, out: &mut [u8]) -> Option<()> {
    if encoded_len(process)? != out.len() {
        return None;
    }
    out[..4].copy_from_slice(b"XLI1");
    out[4..8].copy_from_slice(&u32::from(process.image.is_some()).to_le_bytes());
    out[8..56].fill(0);
    if let Some(i) = process.image {
        for (word, n) in out[8..56].chunks_exact_mut(8).zip([
            i.entry,
            i.program_headers,
            i.program_header_size,
            i.program_header_count,
            i.interpreter_base,
            i.load_bias,
        ]) {
            word.copy_from_slice(&n.to_le_bytes());
        }
    }
    let id = process.identity;
    for (word, n) in out[56..72].chunks_exact_mut(4).zip([
        id.real_uid,
        id.effective_uid,
        id.real_gid,
        id.effective_gid,
    ]) {
        word.copy_from_slice(&n.to_le_bytes());
    }
    let (header, mut rest) = out.split_at_mut(HEADER);
    for (word, part) in header[72..].chunks_exact_mut(4).zip(fields(process)) {
        word.copy_from_slice(&(part.len() as u32).to_le_bytes());
        let (dst, tail) = rest.split_at_mut(part.len());
        dst.copy_from_slice(part);
        rest = tail;
    }
    Some(())
}

pub fn decode(bytes: &[u8]) -> Option<Process<'_>> {
    if !(HEADER..=MAX_BYTES).contains(&bytes.len()) || &bytes[..4] != b"XLI1" {
        return None;
    }
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let wide = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let image = match word(4) {
        0 if bytes[8..56] == [0; 48] => None,
        1 => Some(Executable {
            entry: wide(8),
            program_headers: wide(16),
            program_header_size: wide(24),
            program_header_count: wide(32),
            interpreter_base: wide(40),
            load_bias: wide(48),
        }),
        _ => return None,
    };
    let identity = Identity {
        real_uid: word(56),
        effective_uid: word(60),
        real_gid: word(64),
        effective_gid: word(68),
    };
    let mut rest = &bytes[HEADER..];
    let mut parts = [&[][..]; 4];
    for (i, part) in parts.iter_mut().enumerate() {
        let (head, tail) = rest.split_at_checked(word(72 + i * 4) as usize)?;
        *part = head;
        rest = tail;
    }
    if !rest.is_empty() {
        return None;
    }
    let [lifecycle, tls, indirect, loaded_objects] = parts;
    Some(Process {
        image,
        identity,
        lifecycle,
        tls,
        indirect,
        loaded_objects,
    })
}

/// Validate the whole reply before transferring any ownership to the runtime.
pub fn references(reply: &mnu_abi::IpcObjectHandles, borrowed: u32) -> Option<[u32; 4]> {
    use mnu_abi::{
        HANDLE_RIGHT_DUPLICATE, HANDLE_RIGHT_READ as READ, HANDLE_RIGHT_SEND, HANDLE_RIGHT_TRANSFER,
    };
    let token = HANDLE_RIGHT_DUPLICATE | HANDLE_RIGHT_TRANSFER;
    if reply.count != 4 || !reply.is_user_delivery() {
        return None;
    }
    let mut result = [0; 4];
    for (i, rights) in [READ, READ, token, token | HANDLE_RIGHT_SEND]
        .into_iter()
        .enumerate()
    {
        let object = reply.handles[i];
        if object.handle == borrowed
            || object.handle == 0
            || object.reserved != 0
            || object.rights != rights
            || result[..i].contains(&object.handle)
        {
            return None;
        }
        result[i] = object.handle;
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reply_requires_four_distinct_attenuated_references() {
        use mnu_abi::*;
        let token = HANDLE_RIGHT_DUPLICATE | HANDLE_RIGHT_TRANSFER;
        let mut good = IpcObjectHandles::default();
        good.count = 4;
        for (i, rights) in [
            HANDLE_RIGHT_READ,
            HANDLE_RIGHT_READ,
            token,
            token | HANDLE_RIGHT_SEND,
        ]
        .into_iter()
        .enumerate()
        {
            good.handles[i] = IpcObjectHandle {
                handle: i as u32 + 1,
                reserved: 0,
                rights,
            };
        }
        assert_eq!(references(&good, 9), Some([1, 2, 3, 4]));
        for i in 0..4 {
            assert!(references(&good, i as u32 + 1).is_none());
            let mut bad = good;
            bad.handles[i].rights |= HANDLE_RIGHT_WRITE;
            assert!(references(&bad, 9).is_none());
            let mut bad = good;
            bad.handles[i].reserved = 1;
            assert!(references(&bad, 9).is_none());
        }
        let mut bad = good;
        bad.handles[1].handle = 1;
        assert!(references(&bad, 9).is_none());
        bad = good;
        bad.count = 3;
        assert!(references(&bad, 9).is_none());
        good.delivery_flags = IPC_DELIVERY_NATIVE_OBJECT;
        assert!(references(&good, 9).is_none());
    }
    #[test]
    fn round_trip_all_loader_fields_and_reject_bad_lengths() {
        let process = Process {
            image: Some(Executable {
                entry: u64::MAX,
                program_headers: 2,
                program_header_size: 3,
                program_header_count: 4,
                interpreter_base: 5,
                load_bias: 6,
            }),
            identity: Identity {
                real_uid: 7,
                effective_uid: 8,
                real_gid: 9,
                effective_gid: 10,
            },
            lifecycle: b"l",
            tls: b"tl",
            indirect: b"ind",
            loaded_objects: b"objs",
        };
        let mut bytes = [0; HEADER + 11];
        let n = encoded_len(process).unwrap();
        encode(process, &mut bytes[..n]).unwrap();
        let got = decode(&bytes[..n]).unwrap();
        assert_eq!(got.image, process.image);
        assert_eq!(got.identity, process.identity);
        assert_eq!(fields(got), fields(process));
        for i in 0..n {
            assert!(decode(&bytes[..i]).is_none());
        }
        assert!(decode(&bytes).is_none());
        bytes[72..76].fill(255);
        assert!(decode(&bytes[..n]).is_none());
    }
    #[test]
    fn untransformed_root_has_no_auxiliary_executable_fields() {
        let mut bytes = [255; HEADER];
        encode(Process::default(), &mut bytes).unwrap();
        assert!(decode(&bytes).unwrap().image.is_none());
        bytes[8] = 1;
        assert!(decode(&bytes).is_none());
        bytes[4] = 2;
        assert!(decode(&bytes).is_none());
    }
}
