//! 接続済みの相手とのコピー転送。呼び出し元による宛先の再指定は受け付けない。
use crate::{handle::Handle, ipc};
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};
use mnu_abi::domain::{HEADER, Header, MAX_FRAME, MAX_PAYLOAD};

/// Fixed launch grant. No authority is inferred from this key by IPM.
pub const PROTECTED: u64 = 0x4d43_5803_0000_0001;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Rejected(i32),
    Unknown,
}

pub struct Connection {
    endpoint: Handle,
    generation: u64,
    maximum: usize,
    next: AtomicU64,
}

impl Connection {
    pub fn connect(endpoint: Handle) -> Result<Self, Failure> {
        let mut link = Self {
            endpoint,
            generation: 0,
            maximum: 0,
            next: AtomicU64::new(1),
        };
        let reply = link.call(0, 0, &mut [])?;
        if reply.generation == 0 || reply.argument == 0 || reply.argument > MAX_PAYLOAD as u64 {
            return Err(Failure::Invalid);
        }
        link.generation = reply.generation;
        link.maximum = reply.argument as usize;
        Ok(link)
    }

    pub fn maximum(&self) -> usize {
        self.maximum
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn exchange(
        &self,
        operation: u64,
        argument: u64,
        payload: &mut [u8],
    ) -> Result<u64, Failure> {
        if operation == 0 {
            return Err(Failure::Invalid);
        }
        self.call(operation, argument, payload)
            .map(|reply| reply.argument)
    }

    fn call(&self, operation: u64, argument: u64, payload: &mut [u8]) -> Result<Header, Failure> {
        if payload.len() > self.maximum {
            return Err(Failure::Invalid);
        }
        let request = self
            .next
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Failure::Invalid)?;
        let mut frame = vec![0; HEADER + payload.len()];
        let mut response = vec![0; frame.len()];
        Header {
            generation: self.generation,
            request,
            operation,
            argument,
            status: 0,
        }
        .write(&mut frame)
        .ok_or(Failure::Invalid)?;
        frame[HEADER..].copy_from_slice(payload);
        let count = ipc::call(u64::from(self.endpoint), &frame, &mut response)
            .map_err(|_| Failure::Unknown)?;
        if count as u32 as usize != frame.len() {
            return Err(Failure::Unknown);
        }
        let reply = Header::read(&response).ok_or(Failure::Unknown)?;
        if reply.request != request
            || reply.operation != operation
            || (self.generation != 0 && self.generation != reply.generation)
            || reply.status == mnu_abi::cext::OUTCOME_UNKNOWN
        {
            return Err(Failure::Unknown);
        }
        if reply.status != 0 {
            return Err(Failure::Rejected(reply.status));
        }
        payload.copy_from_slice(&response[HEADER..]);
        Ok(reply)
    }
}

fn dispatch(
    bytes: &mut [u8],
    generation: u64,
    handler: &mut impl FnMut(u64, u64, &mut [u8]) -> Result<u64, Failure>,
) -> Option<()> {
    let mut request = Header::read(bytes)?;
    if request.request == 0
        || request.status != 0
        || request.generation
            != if request.operation == 0 {
                0
            } else {
                generation
            }
    {
        return None;
    }
    request.generation = generation;
    let data = &mut bytes[HEADER..];
    match handler(request.operation, request.argument, data) {
        Ok(value) => request.argument = value,
        Err(failure) => {
            data.fill(0);
            request.status = match failure {
                Failure::Invalid => mnu_abi::status::Error::InvalidArgument.into_raw() as i32,
                Failure::Rejected(status) => status,
                Failure::Unknown => mnu_abi::cext::OUTCOME_UNKNOWN,
            };
        }
    }
    request.write(bytes)
}

/// Serve one connection on the current thread. Only handle-addressed requests
/// are delivered to the protocol and no attached authority is retained.
pub fn serve(
    endpoint: u32,
    generation: u64,
    mut handler: impl FnMut(u64, u64, u64, &mut [u8]) -> Result<u64, Failure>,
) -> ! {
    let mut frame = vec![0; MAX_FRAME];
    loop {
        let mut attached = crate::ipc::IpcObjectHandles::default();
        let Ok(message) =
            crate::ipc::wait_object_handles(u64::from(endpoint), &mut frame, &mut attached)
        else {
            crate::process::exit(1);
        };
        let from = message >> 32;
        let length = message as u32 as usize;
        for attachment in attached.handles.iter().take(attached.count as usize) {
            let _ = crate::handle::close(attachment.handle);
        }
        let accepted = attached.count == 0
            && attached.delivery_flags == mnu_abi::IPC_DELIVERY_ENDPOINT_HANDLE
            && length <= frame.len()
            && dispatch(
                &mut frame[..length],
                generation,
                &mut |op, argument, bytes| handler(from, op, argument, bytes),
            )
            .is_some();
        let reply = if accepted { &frame[..length] } else { &[] };
        let _ = crate::ipc::reply(from, reply);
    }
}
