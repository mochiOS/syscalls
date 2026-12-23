//! Execute retained image objects. Neither authorization nor loading reopens a path.
use super::*;
use mochios_posix_client::image_preparation::Backend;
use sha2::{Digest, Sha256};

pub(super) fn with_startup(
    inputs: &exec_inputs::Inputs,
    execfn: &[u8],
    fresh: bool,
    process: mochios_posix_client::process_image::Process<'_>,
    operation: impl FnOnce(&mut [u8], usize) -> Result<(), c_int>,
) -> Result<(), c_int> {
    let mut arguments = [&[][..]; MAX_EXEC_VECTOR_ENTRIES];
    let mut environment = [&[][..]; MAX_EXEC_VECTOR_ENTRIES];
    let (mut argument_count, environment_count) = inputs.vectors(&mut arguments, &mut environment);
    if argument_count == 0 {
        arguments[0] = execfn;
        argument_count = 1;
    }
    let mut random = [0; 16];
    let count = syscall_errno(syscall::raw_syscall2(
        syscall::SyscallNumber::RandomFill,
        random.as_mut_ptr() as u64,
        random.len() as u64,
    ))?;
    if count != random.len() as u64 {
        return Err(EIO);
    }
    // The policy-page reference must also be reclaimed if a signal handler
    // abandons exec preparation rather than unwinding this Rust frame.
    io_resources::with(
        || image_startup::Plan::new(random, fresh),
        |plan| {
            io_resources::with(
                || {
                    Ok(mochios_posix_client::startup_metadata::Owner::<
                        exec_image::Runtime,
                    >::default())
                },
                |metadata| {
                    let mut startup = [0; MAX_STARTUP_IMAGE_BYTES];
                    let length = metadata.encode(
                        &exec_image::Runtime,
                        &arguments[..argument_count],
                        &environment[..environment_count],
                        execfn,
                        random,
                        &plan.auxiliary()[usize::from(fresh)..],
                        process,
                        &mut startup,
                    )?;
                    let length = metadata.attach(
                        &mut startup,
                        length,
                        &plan.mappings()[usize::from(fresh)..],
                    )?;
                    operation(&mut startup, length)
                },
            )
        },
    )
}

pub(super) fn replace(
    fd: c_int,
    argv: *const *const c_char,
    envp: *const *const c_char,
    fds: &FdTable<FdObject>,
) -> Result<(), c_int> {
    // The enclosing exec snapshot pins every original native reference. A
    // concurrent close/reuse cannot substitute another file for this entry.
    let entry = fds.get(fd).ok_or(EBADF)?;
    if entry.handle.kind != FdKind::ObjectFile {
        return Err(EACCES);
    }
    if !mochios_posix_client::fd::access_allows_read(entry.handle.open_flags as u32) {
        return Err(EBADF);
    }
    if entry.rights & posix_protocol::CHECK_EXECUTABLE_RIGHTS
        != posix_protocol::CHECK_EXECUTABLE_RIGHTS
    {
        return Err(EACCES);
    }
    let image = u32::try_from(entry.handle.lower_handle).map_err(|_| EBADF)?;
    let mut inputs = exec_inputs::Inputs::new();
    inputs.capture_fd(argv, envp)?;
    let client = posix_client().map_err(map_posix_client_error)?;
    client
        .check_executable(ObjectHandleAttachment {
            handle: image,
            rights: entry.rights,
        })
        .map_err(map_posix_client_error)?;
    // An opaque execution key, not a reconstructed pathname or FD number.
    const IDENTITY: &str = "fexecve";
    let ceiling = address_space::snapshot()?.byte_ceiling();
    replace_image(image, IDENTITY, IDENTITY.as_bytes(), &inputs, fds, ceiling)
}

/// Own the newly opened image through callbacks that may abandon the C call.
/// The descriptor variant instead borrows the surrounding exec FD snapshot.
struct OpenImage(u32);
impl Drop for OpenImage {
    fn drop(&mut self) {
        let _delivery = defer_native_delivery();
        close_object_handle(self.0);
    }
}

pub(super) fn replace_path(
    inputs: &exec_inputs::Inputs,
    fds: &FdTable<FdObject>,
) -> Result<(), c_int> {
    let ceiling = address_space::snapshot()?.byte_ceiling();
    with_path(inputs, |image| {
        replace_image(image, "execve", inputs.path(), inputs, fds, ceiling)
    })
}

pub(super) fn with_path(
    inputs: &exec_inputs::Inputs,
    operation: impl FnOnce(u32) -> Result<(), c_int>,
) -> Result<(), c_int> {
    let client = posix_client().map_err(map_posix_client_error)?;
    let path = inputs.path();
    io_resources::with(
        || {
            let opened = client
                .open_at(
                    if path.first() == Some(&b'/') {
                        OpenAtBase::ProcessRoot
                    } else {
                        OpenAtBase::ProcessCwd
                    },
                    posix_protocol::OPEN_READ | posix_protocol::OPEN_EXECUTE,
                    0,
                    path,
                )
                .map_err(map_posix_client_error)?;
            let image = OpenImage(opened.handle);
            // Positional reads and explicit broker transfer; no cursor authority.
            let required = posix_protocol::CHECK_EXECUTABLE_RIGHTS;
            if opened.rights & required != required {
                return Err(EACCES);
            }
            Ok(image)
        },
        |image| operation(image.0),
    )
}

fn replace_image(
    image: u32,
    identity: &str,
    execfn: &[u8],
    inputs: &exec_inputs::Inputs,
    fds: &FdTable<FdObject>,
    ceiling: u64,
) -> Result<(), c_int> {
    with_authorized_image(
        image,
        identity,
        execfn,
        inputs,
        false,
        |image, startup, length, authorization| {
            let length = attach_fd_launch_context(fds, startup, length, &authorization.updates())?;
            __mochios_spawn_mark(7);
            match syscall::image::replace_bounded(image, identity, &startup[..length], ceiling) {
                Ok(never) => match never {},
                Err(error) => Err(mochios_posix_client::image_error::errno(error.raw())),
            }
        },
    )
}

pub(super) fn with_authorized_image(
    image: u32,
    identity: &str,
    execfn: &[u8],
    inputs: &exec_inputs::Inputs,
    fresh: bool,
    operation: impl FnOnce(u32, &mut [u8], usize, &ExecResources) -> Result<(), c_int>,
) -> Result<(), c_int> {
    __mochios_spawn_mark(3);
    let credentials = mochios_posix_client::process_image::Identity::from(
        posix_client()
            .map_err(map_posix_client_error)?
            .session_info()
            .map_err(map_posix_client_error)?,
    );
    exec_image::with_image(image, inputs, credentials, |prepared, record| {
        __mochios_spawn_mark(4);
        with_startup(
            inputs,
            execfn,
            fresh,
            mochios_posix_client::process_image::Process {
                image: prepared.executable,
                identity: credentials,
                lifecycle: prepared.lifecycle,
                tls: prepared.tls,
                indirect: prepared.indirect,
                loaded_objects: prepared.loaded_objects,
            },
            |startup, length| {
                io_resources::with(
                    || Ok(ExecResources::default()),
                    |authorization| {
                        // Measure the exact retained output, rather than reading
                        // either the mutable original or a newly prepared object
                        // again across callback-capable I/O.
                        let digest: [u8; 32] = Sha256::digest(prepared.bytes).into();
                        if prepared.source == prepared.bytes {
                            authorize(prepared.image, identity, &digest, None, authorization)?;
                        } else {
                            io_resources::with(
                                || {
                                    exec_image::Runtime::critical(|| {
                                        Ok(OpenImage(
                                            exec_image::Runtime.create_image(record.len())?,
                                        ))
                                    })
                                },
                                |bundle| {
                                    let mut at = 0;
                                    while at < record.len() {
                                        let n = exec_image::Runtime.write_at(
                                            bundle.0,
                                            &record[at..],
                                            at,
                                        )?;
                                        if n == 0 || n > record.len() - at {
                                            return Err(EIO);
                                        }
                                        at += n;
                                    }
                                    {
                                        let _delivery = defer_native_delivery();
                                        let readonly =
                                            exec_image::Runtime.readonly_image(bundle.0)?;
                                        close_object_handle(core::mem::replace(
                                            &mut bundle.0,
                                            readonly,
                                        ));
                                    }
                                    authorize(
                                        bundle.0,
                                        identity,
                                        &digest,
                                        Some(record.len()),
                                        authorization,
                                    )
                                },
                            )?;
                        }
                        __mochios_spawn_mark(6);
                        operation(prepared.image, startup, length, authorization)
                    },
                )
            },
        )
    })
}

#[derive(Default)]
pub(super) struct ExecResources {
    pub(super) handles: [u32; 2],
}
impl Drop for ExecResources {
    fn drop(&mut self) {
        let _delivery = defer_native_delivery();
        for handle in self.handles {
            if handle != 0 {
                close_object_handle(handle);
            }
        }
    }
}
impl ExecResources {
    pub(super) fn updates(&self) -> [mnu_abi::process_image::ContextUpdate; 2] {
        use mnu_abi::process_image::ContextUpdate as U;
        use mochios_capability_protocol::resources::{CONTROL_KEY, ROOT_KEY};
        core::array::from_fn(|index| U {
            kind: if self.handles[index] == 0 {
                U::REMOVE_HANDLE
            } else {
                U::SET_HANDLE
            },
            key: [ROOT_KEY, CONTROL_KEY][index],
            value: self.handles[index] as u64,
        })
    }
}

fn authorize(
    image: u32,
    identity: &str,
    digest: &[u8; 32],
    transcript: Option<usize>,
    resources: &mut ExecResources,
) -> Result<(), c_int> {
    __mochios_spawn_mark(5);
    let endpoint = syscall_errno(syscall::raw_syscall2(
        syscall::SyscallNumber::FindProcessByName,
        CAPABILITY_SERVICE_NAME.as_ptr() as u64,
        CAPABILITY_SERVICE_NAME.len() as u64,
    ))?;
    if endpoint == 0 {
        return Err(ENOENT);
    }
    let mut request = [0; mochios_capability_protocol::prepared_exec::MAX_REQUEST];
    let length = match transcript {
        Some(length) => mochios_capability_protocol::prepared_exec::encode_with_resources(
            identity,
            length as u64,
            digest,
            &mut request,
        ),
        None => mochios_capability_protocol::encode_authorize_exec_object_request(
            identity,
            digest,
            &mut request,
        ),
    }
    .map_err(|_| EINVAL)?;
    let mut handles = mnu_abi::IpcObjectHandles::default();
    handles.count = 1;
    handles.handles[0] = mnu_abi::IpcObjectHandle {
        handle: image,
        reserved: 0,
        rights: syscall::HANDLE_RIGHT_READ,
    };
    let mut reply = [0; 8];
    // Reply ownership must be drained before asynchronous callbacks reopen.
    // This broker performs no Provider I/O, and the borrowed image stays pinned.
    let _delivery = defer_native_delivery();
    let received = syscall_errno(syscall::raw_syscall6(
        syscall::SyscallNumber::IpcCallObjectHandles,
        endpoint,
        request.as_ptr() as u64,
        length as u64,
        reply.as_mut_ptr() as u64,
        reply.len() as u64,
        &mut handles as *mut _ as u64,
    ));
    let token_rights = syscall::HANDLE_RIGHT_DUPLICATE | syscall::HANDLE_RIGHT_TRANSFER;
    let expected = [token_rights, token_rights | syscall::HANDLE_RIGHT_SEND];
    let valid = transcript.is_some()
        // IPC results include sender/delivery metadata above the byte count.
        && matches!(received, Ok(message) if message as u32 == 8)
        && reply == [0; 8]
        && handles.delivery_flags == 0
        && handles.count == 2
        && handles.handles[..2]
            .iter()
            .zip(expected)
            .all(|(object, rights)| {
                object.handle != 0
                    && object.handle != image
                    && object.reserved == 0
                    && object.rights == rights
            })
        && handles.handles[0].handle != handles.handles[1].handle;
    if valid {
        for (index, object) in handles.handles[..2].iter().enumerate() {
            resources.handles[index] = object.handle;
        }
        return Ok(());
    }
    let unexpected = handles.count != 0 || transcript.is_some();
    let count = (handles.count as usize).min(handles.handles.len());
    for (index, attached) in handles.handles[..count].iter().enumerate() {
        if attached.handle != 0
            && attached.handle != image
            && !handles.handles[..index]
                .iter()
                .any(|old| old.handle == attached.handle)
        {
            close_object_handle(attached.handle);
        }
    }
    let message = received?;
    if message as u32 as usize != reply.len() || handles.delivery_flags != 0 {
        return Err(EIO);
    }
    let status = u64::from_le_bytes(reply);
    if status != 0 {
        return Err(i64::try_from(status).map(map_kernel_errno).unwrap_or(EIO));
    }
    if unexpected {
        return Err(EIO);
    }
    Ok(())
}
