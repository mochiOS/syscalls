//! A code token is the only authority sent to the broker. No loader or
//! transcript runs in this child. Keep every returned object callback-owned
//! until the kernel has verified and installed the measured image.
use super::*;
use exec_image::Runtime;
use mochios_posix_client::linked_image;

#[derive(Default)]
struct Linked {
    image: Reference,
    metadata: Reference,
    resources: exec_handle::ExecResources,
}

fn acquire(token: u32, inputs: &exec_inputs::Inputs, owner: &mut Linked) -> Result<(), c_int> {
    let endpoint = syscall_errno(syscall::raw_syscall2(
        syscall::SyscallNumber::FindProcessByName,
        CAPABILITY_SERVICE_NAME.as_ptr() as u64,
        CAPABILITY_SERVICE_NAME.len() as u64,
    ))?;
    if endpoint == 0 {
        return Err(ENOENT);
    }
    // The complete exec text, including the names and terminators, is bounded.
    const _: () =
        assert!(mnu_abi::process_image::MAX_STACK_BYTES + wire::HEADER_LEN <= wire::MAX_BYTES);
    let mut request = [0; wire::MAX_BYTES];
    let n = wire::encode_link(
        [
            inputs.environment(b"LD_LIBRARY_PATH"),
            inputs.environment(b"LD_PRELOAD"),
            inputs.environment(b"LD_AUDIT"),
        ],
        &mut request,
    )
    .map_err(|_| EINVAL)?;
    let mut reply = [0; 8];
    let mut handles = mnu_abi::IpcObjectHandles::default();
    handles.count = 1;
    handles.handles[0] = mnu_abi::IpcObjectHandle {
        handle: token,
        reserved: 0,
        rights: syscall::HANDLE_RIGHT_TRANSFER,
    };
    let _delivery = defer_native_delivery();
    let received = syscall_errno(syscall::raw_syscall6(
        syscall::SyscallNumber::IpcCallObjectHandles,
        endpoint,
        request.as_ptr() as u64,
        n as u64,
        reply.as_mut_ptr() as u64,
        reply.len() as u64,
        &mut handles as *mut _ as u64,
    ));
    let complete =
        matches!(received, Ok(message) if message as u32 == 8) && handles.delivery_flags == 0;
    if complete && reply == [0; 8] {
        if let Some([image, metadata, root, control]) = linked_image::references(&handles, token) {
            owner.image.0 = image;
            owner.metadata.0 = metadata;
            owner.resources.handles = [root, control];
            return Ok(());
        }
    }
    // A failed syscall can leave the original borrowed token in the array.
    for (i, object) in handles
        .handles
        .iter()
        .take(handles.count as usize)
        .enumerate()
    {
        if object.handle != 0
            && object.handle != token
            && !handles.handles[..i]
                .iter()
                .any(|h| h.handle == object.handle)
        {
            close_object_handle(object.handle);
        }
    }
    received?;
    let status = u64::from_le_bytes(reply);
    if complete && handles.count == 0 && status != 0 {
        return Err(i64::try_from(status).map(map_kernel_errno).unwrap_or(EIO));
    }
    Err(EIO)
}

struct Buffer(*mut u8);
impl Drop for Buffer {
    fn drop(&mut self) {
        Runtime::critical(|| unsafe { Runtime::deallocate(self.0) });
    }
}

pub(super) fn replace(
    token: u32,
    inputs: &exec_inputs::Inputs,
    fds: &FdTable<FdObject>,
    ceiling: u64,
) -> Result<(), c_int> {
    io_resources::with(
        || Ok(Linked::default()),
        |owner| {
            acquire(token, inputs, owner)?;
            let length = syscall_errno(syscall::raw_syscall1(
                syscall::SyscallNumber::MemoryObjectLength,
                u64::from(owner.metadata.0),
            ))?;
            let length = usize::try_from(length)
                .ok()
                .filter(|n| (linked_image::HEADER..=linked_image::MAX_BYTES).contains(n))
                .ok_or(EIO)?;
            io_resources::with(
                || {
                    let ptr = Runtime::allocate(length);
                    if ptr.is_null() {
                        return Err(ENOMEM);
                    }
                    Ok(Buffer(ptr))
                },
                |buffer| {
                    // SAFETY: private allocation of exactly length bytes, tracked
                    // before initialization and live through the startup callback.
                    let bytes = unsafe {
                        core::ptr::write_bytes(buffer.0, 0, length);
                        core::slice::from_raw_parts_mut(buffer.0, length)
                    };
                    let mut at = 0;
                    while at < length {
                        let count = Runtime.read_at(owner.metadata.0, &mut bytes[at..], at)?;
                        if count == 0 || count > length - at {
                            return Err(EIO);
                        }
                        at += count;
                    }
                    let process = linked_image::decode(bytes).ok_or(EIO)?;
                    exec_handle::with_startup(
                        inputs,
                        wire::LINK_KEY.as_bytes(),
                        false,
                        process,
                        |startup, size| {
                            let length = attach_fd_launch_context(
                                fds,
                                startup,
                                size,
                                &owner.resources.updates(),
                            )?;
                            match syscall::image::replace_bounded(
                                owner.image.0,
                                wire::LINK_KEY,
                                &startup[..length],
                                ceiling,
                            ) {
                                Ok(never) => match never {},
                                Err(error) => {
                                    Err(mochios_posix_client::image_error::errno(error.raw()))
                                }
                            }
                        },
                    )
                },
            )
        },
    )
}
