//! The native launcher has four attachment slots. Give the driver manager
//! a launch SEND handle and let it collect the supervisor's grants before HELLO.
use crate::{handle, ipc, syscall::SysError};
use mnu_abi::domain::{DEVICE_BASE, DEVICE_SLOTS};

pub const PORT: u64 = super::HELLO + 3;
const RIGHTS: u64 = handle::HANDLE_RIGHT_SEND | handle::HANDLE_RIGHT_TRANSFER;
const BATCH: usize = mnu_abi::IPC_MAX_OBJECT_HANDLES;

pub struct Port(u32);

impl Port {
    pub fn open() -> Result<Option<Self>, SysError> {
        if super::inherited().next().is_none() {
            return Ok(None);
        }
        ipc::create_handle().map(Self).map(Some)
    }

    pub fn handle(&self) -> u32 {
        self.0
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        let _ = handle::close(self.0);
    }
}

fn request(token: u64, offset: u8) -> [u8; 9] {
    let mut bytes = [0; 9];
    bytes[..8].copy_from_slice(&token.to_le_bytes());
    bytes[8] = offset;
    bytes
}

/// The receiver must have obtained the launch port and the session token.
/// Only advance the cursor after a successful reply.
pub struct Grants {
    endpoints: alloc::vec::Vec<(u64, u32)>,
    cursor: usize,
}

impl Grants {
    pub fn inherited() -> Self {
        Self {
            endpoints: super::inherited().collect(),
            cursor: 0,
        }
    }

    pub fn complete(&self) -> bool {
        self.cursor == self.endpoints.len()
    }

    pub fn reply(&mut self, sender: u64, token: u64, bytes: &[u8]) -> bool {
        if self.complete() || bytes != request(token, self.cursor as u8) {
            return false;
        }
        let mut handles = ipc::IpcObjectHandles::default();
        let mut reply = [0; BATCH + 1];
        let batch = &self.endpoints[self.cursor..];
        reply[0] = u8::from(batch.len() > BATCH);
        for (i, &(key, endpoint)) in batch.iter().take(BATCH).enumerate() {
            reply[i + 1] = (key - DEVICE_BASE) as u8;
            handles.handles[i] = ipc::IpcObjectHandle {
                handle: endpoint,
                rights: RIGHTS,
                reserved: 0,
            };
            handles.count += 1;
        }
        if ipc::reply_object_handles(sender, &reply, &handles).is_err() {
            return false;
        }
        self.cursor += handles.count as usize;
        true
    }
}

/// Called once at bootstrap. A failed handoff aborts the driver process,
/// including all handles installed by preceding batches.
pub fn receive(token: u64) -> bool {
    let Ok(port) = handle::inherited(PORT) else {
        return true;
    };
    let port = Port(port);
    let mut offset = 0;
    let mut next_slot = 0;
    loop {
        let mut handles = ipc::IpcObjectHandles::default();
        let mut reply = [0; BATCH + 1];
        let result = ipc::call_object_handles(
            port.handle(),
            &request(token, offset),
            &mut reply,
            &mut handles,
        );
        let count = handles.count as usize;
        if !result.is_ok_and(|n| n as u32 as usize == reply.len())
            || !handles.is_user_delivery()
            || !(1..=BATCH).contains(&count)
            || reply[0] > 1
            || (reply[0] == 1 && count != BATCH)
        {
            return false;
        }
        for (i, grant) in handles.handles[..count].iter().enumerate() {
            let slot = u64::from(reply[i + 1]);
            if !(next_slot..DEVICE_SLOTS).contains(&slot)
                || grant.rights != RIGHTS
                || grant.reserved != 0
                || handle::set_context_handle(DEVICE_BASE + slot, grant.handle).is_err()
            {
                return false;
            }
            next_slot = slot + 1;
        }
        offset += handles.count as u8;
        if reply[0] == 0 {
            return true;
        }
    }
}
