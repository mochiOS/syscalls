//! Create a stopped image in the caller's security domain. The service owns
//! parentage and inherited policy. No parent address space is captured.
use super::*;
use mnu_abi::process_create::{self, HandleGrant, Value};
use mnu_abi::process_image::ContextUpdate as Update;
use mochios_capability_protocol::SPAWN_IMAGE_KEY;

struct Child {
    handle: u64,
    registration_attempted: bool,
}

impl Child {
    fn start(
        &mut self,
        preparation: &mut fork_policy::Preparation,
        defaults: u64,
        pid: *mut c_int,
    ) -> Result<c_int, c_int> {
        let handle = u32::try_from(self.handle).map_err(|_| EOVERFLOW)?;
        let mut status = syscall::ProcessStatus::default();
        let result = syscall_errno(syscall::raw_syscall2(
            syscall::SyscallNumber::ProcessHandleStatus,
            self.handle,
            (&mut status as *mut syscall::ProcessStatus) as u64,
        ))?;
        if result != 0
            || status.reserved != 0
            || status.process_id == 0
            || status.state != syscall::PROCESS_STATE_RUNNING
            || status.image_revision != 0
        {
            return Err(EIO);
        }
        c_int::try_from(status.process_id).map_err(|_| EOVERFLOW)?;

        let client = posix_client().map_err(map_posix_client_error)?;
        let attachment = ObjectHandleAttachment {
            handle,
            rights: syscall::HANDLE_RIGHT_WAIT | syscall::HANDLE_RIGHT_SIGNAL,
        };
        self.registration_attempted = true;
        preparation.commit_with(|token| {
            client
                .commit_spawn(token, attachment, defaults)
                .map_err(map_posix_client_error)
        })?;
        syscall_errno(syscall::raw_syscall1(
            syscall::SyscallNumber::ProcessHandleResume,
            self.handle,
        ))?;

        let _delivery = defer_native_delivery();
        self.handle = 0;
        Ok(spawn_output::publish_created(status.process_id, handle, pid))
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if self.handle != 0 {
            let _delivery = defer_native_delivery();
            cleanup_failed_child(self.handle, self.registration_attempted);
        }
    }
}

fn create(
    image: u32,
    startup: &[u8],
    fds: &FdTable<FdObject>,
    resources: &exec_handle::ExecResources,
) -> Result<u64, c_int> {
    let mut grants = [HandleGrant {
        key: 0,
        source: 0,
        target: 0,
        rights: 0,
    }; MAX_FDS + 3];
    let mut values = [Value { key: 0, value: 0 }; MAX_FDS + 1];
    let mut updates = [Update {
        kind: Update::REMOVE_VALUE,
        key: 0,
        value: 0,
    }; MAX_FDS * 2 + 1];
    let count = plan_launch_context(
        fds,
        MAX_FDS,
        &mut updates,
        |object| {
            Some(LaunchFdDescription {
                kind: inherited_fd_kind(object.kind)?,
                open_flags: object.open_flags as u32,
                has_handle: object.close_owned,
            })
        },
        |object| Some(object.lower_handle),
    )
    .map_err(|_| EIO)?;

    let mut handles = 0;
    let mut entries = 0;
    let mut grant = |key, source: u64, rights| -> Result<(), c_int> {
        *grants.get_mut(handles).ok_or(E2BIG)? = HandleGrant {
            key,
            source: u32::try_from(source).map_err(|_| EBADF)?,
            target: 0,
            rights,
        };
        handles += 1;
        Ok(())
    };
    let endpoint = syscall_errno(syscall::raw_syscall1(
        syscall::SyscallNumber::LaunchHandleGet,
        posix_protocol::CONTROL_HANDLE_KEY,
    ))?;
    let rights = syscall_errno(syscall::raw_syscall1(
        syscall::SyscallNumber::HandleRightsGet,
        endpoint,
    ))?;
    grant(posix_protocol::CONTROL_HANDLE_KEY, endpoint, rights)?;
    for (index, update) in updates[..count].iter().enumerate() {
        match update.kind {
            Update::SET_HANDLE => {
                let fd = (index / 2) as c_int;
                let entry = fds.get(fd).ok_or(EBADF)?;
                if posix_protocol::fd_handle_key(fd) != Some(update.key) {
                    return Err(EIO);
                }
                grant(update.key, update.value, entry.rights)?;
            }
            Update::SET_VALUE => {
                *values.get_mut(entries).ok_or(E2BIG)? = Value {
                    key: update.key,
                    value: update.value,
                };
                entries += 1;
            }
            Update::REMOVE_HANDLE | Update::REMOVE_VALUE => {}
            _ => return Err(EIO),
        }
    }
    for update in resources.updates() {
        if update.kind == Update::SET_HANDLE {
            let rights = syscall_errno(syscall::raw_syscall1(
                syscall::SyscallNumber::HandleRightsGet,
                update.value,
            ))?;
            grant(update.key, update.value, rights)?;
        }
    }

    let mut request = [0; process_create::MAX_REQUEST_BYTES];
    let length = process_create::encode(
        SPAWN_IMAGE_KEY,
        "spawn",
        startup,
        &grants[..handles],
        &values[..entries],
        &mut request,
    )
    .map_err(|_| E2BIG)?;
    __mochios_spawn_mark(7);
    syscall_errno(syscall::raw_syscall3(
        syscall::SyscallNumber::ProcessCreate,
        u64::from(image),
        request.as_ptr() as u64,
        length as u64,
    ))
}

pub(super) fn try_spawn(
    pid: *mut c_int,
    path: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
    defaults: u64,
) -> Result<Option<c_int>, c_int> {
    let (_, control) = register_current_thread().ok_or(EAGAIN)?;
    if control.signal_mask.load(Ordering::Acquire) != 0 {
        return Ok(None);
    }
    let client = posix_client().map_err(map_posix_client_error)?;
    io_resources::with(
        || fork_policy::Preparation::new(client),
        |preparation| {
            __mochios_spawn_mark(1);
            if address_space::snapshot()?.is_finite() {
                return Ok(None);
            }
            let mut inputs = exec_inputs::Inputs::new();
            inputs.capture(path, argv, envp)?;
            io_resources::with(clone_current_fd_table, |(fds, _leases)| {
                for fd in 0..MAX_FDS {
                    if let Some(entry) = fds.get(fd as c_int)
                        && entry.handle.close_owned
                        && entry.rights & syscall::HANDLE_RIGHT_TRANSFER == 0
                    {
                        return Ok(None);
                    }
                }
                __mochios_spawn_mark(2);
                let mut result = None;
                let mut creating = false;
                let prepared = exec_handle::with_path(&inputs, |image| {
                    exec_handle::with_authorized_image(
                        image,
                        SPAWN_IMAGE_KEY,
                        inputs.path(),
                        &inputs,
                        true,
                        |image, startup, length, resources| {
                            creating = true;
                            result = Some(io_resources::with(
                                || {
                                    Ok(Child {
                                        handle: create(image, &startup[..length], fds, resources)?,
                                        registration_attempted: false,
                                    })
                                },
                                |child| child.start(preparation, defaults, pid),
                            )?);
                            Ok(())
                        },
                    )
                });
                // Consent that installs new grants requires the replacement
                // path. Never retry a denial or an attempted creation.
                match prepared {
                    Err(ENOTSUP) if !creating => Ok(None),
                    Err(error) => Err(error),
                    Ok(()) => result.map(Some).ok_or(EIO),
                }
            })
        },
    )
}
