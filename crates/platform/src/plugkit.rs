//! The signed binary declares what it can serve. The manager chooses the
//! instance and generation. No handle value appears in the declaration.
use crate::{handle, ipc};
use alloc::vec::Vec;

pub mod relay;

pub const HELLO: u64 = 0x504c_5547_0002_0001;
pub const CHALLENGE: [u64; 2] = [HELLO + 1, HELLO + 2];
pub const MAX_HELLO: usize = 1024;
pub const PROOF_BYTES: usize = 16;

pub fn declaration(protocol: &str, major: u32, provides: &[impl AsRef<str>]) -> Option<Vec<u8>> {
    fn field(out: &mut Vec<u8>, value: &str) -> Option<()> {
        if value.is_empty()
            || value.as_bytes().contains(&0)
            || out.len() + value.len() + 1 > MAX_HELLO
        {
            return None;
        }
        out.extend_from_slice(value.as_bytes());
        out.push(0);
        Some(())
    }
    if major == 0 || provides.is_empty() {
        return None;
    }
    let mut bytes = Vec::from(2u32.to_le_bytes());
    bytes.extend_from_slice(&major.to_le_bytes());
    field(&mut bytes, protocol)?;
    for (index, name) in provides.iter().enumerate() {
        if provides[..index]
            .iter()
            .any(|previous| previous.as_ref() == name.as_ref())
        {
            return None;
        }
        field(&mut bytes, name.as_ref())?;
    }
    Some(bytes)
}

pub struct Assignment {
    pub instance: u64,
    pub service: u32,
    pub connection: crate::domain::Connection,
}

/// Called by a v2 PlugKit child before invoking its driver. The connection
/// must prove the same generation as the assignment returned by the manager.
pub fn accept(protocol: &str, major: u32, provides: &[&str]) -> Option<Assignment> {
    let mut bytes = declaration(protocol, major, provides)?;
    for key in CHALLENGE {
        bytes.extend_from_slice(&handle::inherited_value(key).ok()?.to_le_bytes());
    }
    let hello = handle::inherited(HELLO).ok()?;
    let mut reply = [0; 16];
    let mut handles = ipc::IpcObjectHandles::default();
    let service = ipc::create_handle().ok()?;
    handles.count = 1;
    handles.handles[0] = ipc::IpcObjectHandle {
        handle: service,
        rights: handle::HANDLE_RIGHT_SEND,
        reserved: 0,
    };
    let result = ipc::call_object_handles(hello, &bytes, &mut reply, &mut handles);

    let instance = u64::from_le_bytes(reply[..8].try_into().ok()?);
    let generation = u64::from_le_bytes(reply[8..].try_into().ok()?);
    let grant = handles.handles[0];
    if handles.count == 1
        && grant.rights == handle::HANDLE_RIGHT_SEND
        && result.is_ok_and(|n| n as u32 == 16)
        && instance != 0
    {
        if let Ok(connection) = crate::domain::Connection::connect(grant.handle) {
            if generation == connection.generation() {
                return Some(Assignment {
                    instance,
                    service,
                    connection,
                });
            }
        }
    }
    let _ = handle::close(hello);
    let _ = handle::close(service);
    if result.is_ok() {
        for grant in handles.handles.iter().take(handles.count as usize) {
            let _ = handle::close(grant.handle);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hello_binds_version_protocol_and_all_interfaces() {
        let bytes = declaration("test", 1, &["a", "b"]).unwrap();
        assert_ne!(declaration("test", 2, &["a", "b"]).unwrap(), bytes);
        assert_ne!(declaration("test", 1, &["a"]).unwrap(), bytes);
        assert_ne!(declaration("other", 1, &["a", "b"]).unwrap(), bytes);
        assert!(declaration("test", 0, &["a"]).is_none());
        assert!(declaration("test", 1, &["a", "a"]).is_none());
        assert!(declaration("test", 1, &["a\0b"]).is_none());
        assert!(declaration("test", 1, &["a".repeat(MAX_HELLO)]).is_none());
    }
}

pub use mnu_abi::domain::{DeviceOffer, IDENTIFY_DEVICE as IDENTIFY, OFFER_BYTES};

/// Read metadata only from the connection selected by the platform.
pub fn identify<'a>(
    connection: &crate::domain::Connection,
    frame: &'a mut [u8; OFFER_BYTES],
) -> Option<DeviceOffer<'a>> {
    frame.fill(0);
    let instance = connection.exchange(IDENTIFY, 0, frame).ok()?;
    DeviceOffer::decode(instance, frame)
}

pub fn inherited() -> impl Iterator<Item = (u64, u32)> {
    use mnu_abi::domain::{DEVICE_BASE, DEVICE_SLOTS};
    (DEVICE_BASE..DEVICE_BASE + DEVICE_SLOTS)
        .filter_map(|key| handle::inherited(key).ok().map(|endpoint| (key, endpoint)))
}

pub struct Forwarded(Vec<u32>);
impl Drop for Forwarded {
    fn drop(&mut self) {
        for endpoint in self.0.drain(..) {
            let _ = handle::close(endpoint);
        }
    }
}

pub fn forward(args: &mut Vec<alloc::string::String>, prefix: &str) -> Forwarded {
    let rights = handle::HANDLE_RIGHT_SEND | handle::HANDLE_RIGHT_TRANSFER;
    let mut links = Vec::new();
    for (key, endpoint) in inherited() {
        args.push(alloc::format!("{prefix}{key}:{endpoint}:{rights}"));
        links.push(endpoint);
    }
    Forwarded(links)
}

impl Assignment {
    pub fn ready(&self) -> bool {
        let Ok(hello) = handle::inherited(HELLO) else {
            return false;
        };
        let mut proof = [0; 16];
        proof[..8].copy_from_slice(&self.instance.to_le_bytes());
        proof[8..].copy_from_slice(&self.connection.generation().to_le_bytes());
        let mut reply = [0; 1];
        let result = ipc::call(u64::from(hello), &proof, &mut reply);
        let _ = handle::close(hello);
        result.is_ok_and(|n| n as u32 == 1) && reply == [1]
    }
}
