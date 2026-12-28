#![no_std]

use core::sync::atomic::{AtomicU64, Ordering};

use mochios_posix_protocol as protocol;
pub use mochios_filesystem_protocol::rename_guard::{RenameGuard, Revision as FileRevision};

/// Convert a regular file stat into the same scoped identity used by the filesystem.
pub fn file_revision(status: protocol::FileStatus) -> Option<FileRevision> {
    if status.mode & 0o170000 != 0o100000 {
        return None;
    }
    entry_revision(status)
}

// A non-replacing move may also rename a directory or the link itself.
// Keep file_revision strictly regular-file-only for document publication.
fn entry_revision(status: protocol::FileStatus) -> Option<FileRevision> {
    if !matches!(status.mode & 0o170000, 0o100000 | 0o040000 | 0o120000) {
        return None;
    }
    let volume = u32::try_from(status.device).ok()?;
    let inode = u32::try_from(status.inode).ok()?;
    Some(FileRevision {
        node_id: (u64::from(volume) << 32) | u64::from(inode),
        size: status.size.try_into().ok()?,
        modified: (status.modification_time_seconds, status.modification_time_nanoseconds.try_into().ok()?),
        changed: (status.change_time_seconds, status.change_time_nanoseconds.try_into().ok()?),
    })
}

pub mod configuration;
pub mod system_identity;
mod path_limits;
mod volume_status;
mod read_scope;
mod readonly_tree;
mod process_domain;
pub mod file_size_limit;
pub mod file_admission;
pub mod fifo;
pub mod atfork;
pub mod thread_lifecycle;
pub mod accounting;
pub mod inheritance;
pub mod directory;
pub mod io_vector;
#[cfg(feature = "launch-arguments")]
pub mod launch_arguments;
#[cfg(feature = "native-launch")]
pub mod native_launch;
#[cfg(feature = "fd-table")]
pub mod fd;
#[cfg(feature = "fd-table")]
pub mod handle_borrow;
pub mod memory;
pub mod multiplex;
pub mod newlib_errno;
pub mod image_error;
pub mod elf_launch;
pub mod elf_mapping;
pub mod pie;
pub mod image_preparation;
pub mod startup_metadata;
pub mod relocation_protection;
pub mod process_image;
pub mod linked_image;
pub mod lifecycle_image;
pub mod indirect_image;
pub mod process_creation;
mod fork;
mod resource_policy;
pub mod random;
pub mod signal;
pub mod signal_context;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub mod snapshot;
pub mod signal_checkpoint;
pub mod signal_stack;
pub mod upcall_guard;
pub mod spawn;
pub mod stream;
pub mod terminal_read;
#[cfg(feature = "syscall-endpoint")]
pub mod synchronization;
pub mod pthread_mutex;
pub mod pthread_once;
pub mod pthread_rwlock;
pub mod pthread_barrier;
pub mod pthread_spin;
pub mod semaphore;
pub mod named_semaphore;
pub mod shared_memory;
pub mod socket;
pub mod network;
pub mod internet;
pub mod resolver;
pub mod resolver_packet;
pub mod netdb;
pub mod interfaces;
pub mod account;
pub mod socket_control;
pub mod socket_record;
pub mod socket_transfer;
pub mod pthread_cond;
pub mod thread;
pub mod thread_stack;
pub mod static_tls;
pub mod time;
pub mod thread_clock;
pub mod process_clock;
pub mod process_timer;
mod record_lock_exec;
pub mod cpu_sleep;
pub mod timer_value;
pub mod wait;

pub trait Transport {
    type Error;

    fn call(&self, request: &[u8], response: &mut [u8]) -> Result<usize, Self::Error>;
}

pub const MAX_OBJECT_HANDLES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectHandleAttachment<H> {
    pub handle: H,
    pub rights: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtyPair<H> {
    pub master: ObjectHandleAttachment<H>,
    pub slave: ObjectHandleAttachment<H>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectHandles<H> {
    entries: [Option<ObjectHandleAttachment<H>>; MAX_OBJECT_HANDLES],
    count: usize,
}

impl<H: Copy> ObjectHandles<H> {
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; MAX_OBJECT_HANDLES],
            count: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn get(&self, index: usize) -> Option<ObjectHandleAttachment<H>> {
        (index < self.count).then(|| self.entries[index]).flatten()
    }

    pub fn push(&mut self, attachment: ObjectHandleAttachment<H>) -> Result<(), ()> {
        if self.count == MAX_OBJECT_HANDLES {
            return Err(());
        }
        self.entries[self.count] = Some(attachment);
        self.count += 1;
        Ok(())
    }

    pub fn clear(&mut self) {
        self.entries.fill(None);
        self.count = 0;
    }

    pub fn iter(&self) -> impl Iterator<Item = ObjectHandleAttachment<H>> + '_ {
        self.entries[..self.count].iter().filter_map(|entry| *entry)
    }
}

impl<H: Copy> Default for ObjectHandles<H> {
    fn default() -> Self {
        Self::new()
    }
}

fn drain_received_handles<H: Copy + Default + Eq>(
    handles: &mut ObjectHandles<H>,
    borrowed: &ObjectHandles<H>,
    mut close: impl FnMut(H),
) {
    for (index, attached) in handles.iter().enumerate() {
        if attached.handle != H::default()
            && !borrowed.iter().any(|source| source.handle == attached.handle)
            && !handles
                .iter()
                .take(index)
                .any(|old| old.handle == attached.handle)
        {
            close(attached.handle);
        }
    }
    handles.clear();
}

pub trait ObjectTransport: Transport {
    /// Default denotes an invalid Handle, never an owned resource.
    type Handle: Copy + Default + Eq;

    /// Releases one owned receiver-local Handle. Borrowed outgoing Handles
    /// must never be passed here. A failed release must not replay the request.
    fn close_received_handle(&self, handle: Self::Handle);

    /// Performs one request while replacing outgoing attachments with the
    /// receiver-local handles attached to the response.
    /// Outgoing Handles are borrowed. On every return, including errors,
    /// `handles` contains only owned received Handles (or is empty), never the
    /// borrowed outgoing entries. Callers may therefore clean up failed replies.
    fn call_with_handles(
        &self,
        request: &[u8],
        response: &mut [u8],
        handles: &mut ObjectHandles<Self::Handle>,
    ) -> Result<usize, Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenAtBase<H> {
    ProcessRoot,
    ProcessCwd,
    Directory(ObjectHandleAttachment<H>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatAtBase<H> {
    ProcessRoot,
    ProcessCwd,
    Directory(ObjectHandleAttachment<H>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessAtBase<H> {
    ProcessRoot,
    ProcessCwd,
    Directory(ObjectHandleAttachment<H>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientError<E> {
    Transport(E),
    Protocol(protocol::ProtocolError),
    RequestTooLarge,
    ResponseTooLarge,
    MismatchedResponse,
    Remote(i32),
}

pub struct Client<T> {
    transport: T,
    next_request_id: AtomicU64,
}

impl<T: Transport> Client<T> {
    pub const fn new(transport: T) -> Self {
        Self {
            transport,
            next_request_id: AtomicU64::new(1),
        }
    }

    pub fn ping(&self) -> Result<(), ClientError<T::Error>> {
        let mut response = [];
        self.request(protocol::OP_PING, 0, &[], &mut response)
            .map(|_| ())
    }

    /// Registers the calling process using the peer identity authenticated by
    /// the IPC transport. No PID or credentials are supplied by the client.
    pub fn register_session(&self) -> Result<(), ClientError<T::Error>> {
        let mut response = [];
        self.request(protocol::OP_SESSION_REGISTER, 0, &[], &mut response)
            .map(|_| ())
    }

    pub fn session_info(&self) -> Result<protocol::SessionInfo, ClientError<T::Error>> {
        let mut response = [0u8; protocol::SESSION_INFO_LEN];
        let length = self.request(protocol::OP_SESSION_INFO, 0, &[], &mut response)?;
        protocol::decode_session_info(&response[..length]).map_err(ClientError::Protocol)
    }

    pub fn wait_child(
        &self,
        selector: i64,
        options: u32,
    ) -> Result<protocol::WaitResult, ClientError<T::Error>> {
        let mut request = [0u8; protocol::WAIT_REQUEST_LEN];
        protocol::encode_wait_request(protocol::WaitRequest { selector, options }, &mut request)
            .map_err(ClientError::Protocol)?;
        let mut response = [0u8; protocol::WAIT_RESULT_LEN];
        let length = self.request(protocol::OP_WAIT_CHILD, 0, &request, &mut response)?;
        protocol::decode_wait_result(&response[..length]).map_err(ClientError::Protocol)
    }

    pub fn waited_child_cpu_usage(&self) -> Result<protocol::WaitedChildCpuUsage, ClientError<T::Error>> {
        let mut response = [0; protocol::WAITED_CHILD_CPU_USAGE_LEN];
        let length = self.request(protocol::OP_WAITED_CHILD_CPU_USAGE, 0, &[], &mut response)?;
        protocol::decode_waited_child_cpu_usage(&response[..length]).map_err(ClientError::Protocol)
    }

    pub fn waited_child_usage(&self) -> Result<protocol::wait_usage::Usage, ClientError<T::Error>> {
        let mut response = [0; protocol::wait_usage::USAGE_LEN];
        let length = self.request(protocol::OP_WAITED_CHILD_USAGE, 0, &[], &mut response)?;
        protocol::wait_usage::decode_usage(&response[..length]).map_err(ClientError::Protocol)
    }

    pub fn thread_signal_epoch(&self) -> Result<u64, ClientError<T::Error>> {
        let mut response = [0; protocol::SIGNAL_MASK_LEN];
        let length = self.request(protocol::OP_SIGNAL_THREAD_EPOCH, 0, &[], &mut response)?;
        protocol::decode_signal_mask(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Waits for and accepts one signal without running its handler. The
    /// service retains a blocked request; unrelated async delivery returns
    /// EINTR so the runtime can dispatch it and retry with a fresh epoch.
    pub fn wait_thread_signal_since(
        &self,
        mask: u64,
        epoch: u64,
    ) -> Result<u32, ClientError<T::Error>> {
        self.wait_thread_signal_info_since(mask, epoch)
            .map(|accepted| accepted.signal)
    }

    /// Accepts provenance in the same transaction as the signal; no second
    /// lookup or handler completion token is required.
    pub fn wait_thread_signal_info_since(
        &self,
        mask: u64,
        epoch: u64,
    ) -> Result<protocol::signal_wait::Accepted, ClientError<T::Error>> {
        self.wait_thread_signal_info(mask, epoch, None)
    }

    pub fn wait_thread_signal_info_until(
        &self,
        mask: u64,
        epoch: u64,
        deadline: u64,
    ) -> Result<protocol::signal_wait::Accepted, ClientError<T::Error>> {
        self.wait_thread_signal_info(mask, epoch, Some(deadline))
    }

    fn wait_thread_signal_info(
        &self,
        mask: u64,
        epoch: u64,
        deadline: Option<u64>,
    ) -> Result<protocol::signal_wait::Accepted, ClientError<T::Error>> {
        let mut request = [0; protocol::signal_wait::TIMED_REQUEST_LEN];
        let (opcode, length) = if let Some(deadline) = deadline {
            protocol::signal_wait::encode_timed_request(mask, epoch, deadline, &mut request)
                .map_err(ClientError::Protocol)?;
            (
                protocol::OP_SIGNAL_THREAD_TIMED_WAIT,
                protocol::signal_wait::TIMED_REQUEST_LEN,
            )
        } else {
            protocol::encode_signal_wait_request(mask, epoch, &mut request)
                .map_err(ClientError::Protocol)?;
            (
                protocol::OP_SIGNAL_THREAD_WAIT_INFO,
                protocol::SIGNAL_WAIT_REQUEST_LEN,
            )
        };
        let mut response = [0; protocol::signal_wait::MAX_LEN];
        let length = self.request(
            opcode,
            0,
            &request[..length],
            &mut response,
        )?;
        let accepted =
            protocol::signal_wait::decode(&response[..length]).map_err(ClientError::Protocol)?;
        if mask & (1u64 << (accepted.signal - 1)) == 0 {
            return Err(ClientError::Protocol(protocol::ProtocolError::InvalidLength));
        }
        Ok(accepted)
    }

    pub fn wait_child_since(
        &self,
        selector: i64,
        options: u32,
        epoch: u64,
    ) -> Result<protocol::WaitResult, ClientError<T::Error>> {
        let mut request = [0; protocol::WAIT_GUARDED_REQUEST_LEN];
        protocol::encode_guarded_wait_request(
            protocol::WaitRequest { selector, options },
            epoch,
            &mut request,
        )
        .map_err(ClientError::Protocol)?;
        let mut response = [0; protocol::WAIT_RESULT_LEN];
        let length = self.request(protocol::OP_WAIT_CHILD_GUARDED, 0, &request, &mut response)?;
        protocol::decode_wait_result(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Detailed child event and UID from the same server transaction. No
    /// caller PID, identity or address is serialized in this guarded request.
    pub fn wait_child_info_since(
        &self,
        selector: i64,
        options: u32,
        epoch: u64,
    ) -> Result<protocol::WaitInfo, ClientError<T::Error>> {
        let mut request = [0; protocol::WAIT_GUARDED_REQUEST_LEN];
        protocol::encode_guarded_wait_request(
            protocol::WaitRequest { selector, options },
            epoch,
            &mut request,
        )
        .map_err(ClientError::Protocol)?;
        let mut response = [0; protocol::WAIT_INFO_LEN];
        let length = self.request(protocol::OP_WAIT_CHILD_INFO, 0, &request, &mut response)?;
        protocol::decode_wait_info(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Selected child event and CPU accounting from one authenticated wait.
    pub fn wait_child_usage_since(
        &self,
        selector: i64,
        options: u32,
        epoch: u64,
    ) -> Result<protocol::wait_usage::Observation, ClientError<T::Error>> {
        let mut request = [0; protocol::WAIT_GUARDED_REQUEST_LEN];
        protocol::encode_guarded_wait_request(
            protocol::WaitRequest { selector, options }, epoch, &mut request,
        ).map_err(ClientError::Protocol)?;
        let mut response = [0; protocol::wait_usage::LEN];
        let length = self.request(protocol::OP_WAIT_CHILD_USAGE, 0, &request, &mut response)?;
        protocol::wait_usage::decode(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Reports a default job-control stop for the authenticated calling
    /// process. The request intentionally carries no process identifier.
    pub fn report_process_stopped(
        &self,
        delivery: protocol::SignalDelivery,
    ) -> Result<(), ClientError<T::Error>> {
        self.signal_delivery_request(protocol::OP_PROCESS_STOPPED, delivery)
    }

    /// Completes a signal delivery which did not change process lifecycle.
    pub fn complete_signal_delivery(
        &self,
        delivery: protocol::SignalDelivery,
    ) -> Result<(), ClientError<T::Error>> {
        self.signal_delivery_request(protocol::OP_SIGNAL_DELIVERY_COMPLETE, delivery)
    }

    /// Applies the default terminating action to the authenticated calling
    /// process. The request contains no process identifier.
    pub fn report_process_signaled(
        &self,
        delivery: protocol::SignalDelivery,
    ) -> Result<(), ClientError<T::Error>> {
        self.signal_delivery_request(protocol::OP_PROCESS_SIGNALED, delivery)
    }

    fn signal_delivery_request(
        &self,
        opcode: u16,
        delivery: protocol::SignalDelivery,
    ) -> Result<(), ClientError<T::Error>> {
        let mut request = [0u8; protocol::SIGNAL_DELIVERY_LEN];
        protocol::encode_signal_delivery(delivery, &mut request).map_err(ClientError::Protocol)?;
        self.request(opcode, 0, &request, &mut []).map(|_| ())
    }

    pub fn process_info(
        &self,
        process_id: i64,
    ) -> Result<protocol::ProcessInfo, ClientError<T::Error>> {
        let mut request = [0u8; protocol::PROCESS_ID_REQUEST_LEN];
        protocol::encode_process_id_request(process_id, &mut request)
            .map_err(ClientError::Protocol)?;
        let mut response = [0u8; protocol::PROCESS_INFO_LEN];
        let length = self.request(protocol::OP_PROCESS_INFO, 0, &request, &mut response)?;
        protocol::decode_process_info(&response[..length]).map_err(ClientError::Protocol)
    }

    pub fn set_process_group(
        &self,
        process_id: i64,
        process_group_id: i64,
    ) -> Result<(), ClientError<T::Error>> {
        let mut request = [0u8; protocol::PROCESS_GROUP_REQUEST_LEN];
        protocol::encode_process_group_request(process_id, process_group_id, &mut request)
            .map_err(ClientError::Protocol)?;
        self.request(protocol::OP_SET_PROCESS_GROUP, 0, &request, &mut [])
            .map(|_| ())
    }

    pub fn create_session(&self) -> Result<u64, ClientError<T::Error>> {
        let mut response = [0u8; protocol::PROCESS_INFO_LEN];
        let length = self.request(protocol::OP_CREATE_SESSION, 0, &[], &mut response)?;
        protocol::decode_process_info(&response[..length])
            .map(|info| info.session_id)
            .map_err(ClientError::Protocol)
    }

    pub fn send_signal(&self, selector: i64, signal: u32) -> Result<(), ClientError<T::Error>> {
        let mut request = [0u8; protocol::SIGNAL_SEND_REQUEST_LEN];
        protocol::encode_signal_send_request(
            protocol::SignalSendRequest { selector, signal },
            &mut request,
        )
        .map_err(ClientError::Protocol)?;
        self.request(protocol::OP_SIGNAL_SEND, 0, &request, &mut [])
            .map(|_| ())
    }

    pub fn pending_signals(&self) -> Result<u64, ClientError<T::Error>> {
        let mut response = [0u8; protocol::SIGNAL_MASK_LEN];
        let length = self.request(protocol::OP_SIGNAL_PENDING, 0, &[], &mut response)?;
        protocol::decode_signal_mask(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Commits exec's disposition reset after the new image has started.
    /// Caught handlers reset to default; SIG_IGN survives. A failed exec must
    /// not call this operation or change the original image's signal state.
    pub fn signal_image_started(&self) -> Result<u64, ClientError<T::Error>> {
        let mut response = [0; protocol::SIGNAL_MASK_LEN];
        let length = self.request(protocol::OP_SIGNAL_IMAGE_STARTED, 0, &[], &mut response)?;
        protocol::decode_signal_mask(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Read both startup values from the same authenticated image observation.
    pub fn image_start_state(&self) -> Result<(u64, protocol::SessionInfo), ClientError<T::Error>> {
        let mut response = [0; protocol::SIGNAL_MASK_LEN + protocol::SESSION_INFO_LEN];
        match self.request(
            protocol::OP_SIGNAL_IMAGE_STARTED,
            protocol::IMAGE_STARTED_WITH_SESSION,
            &[],
            &mut response,
        ) {
            // Earlier services reject all nonzero flags with EINVAL.
            Err(ClientError::Remote(-22)) => {
                return Ok((self.signal_image_started()?, self.session_info()?));
            }
            Err(error) => return Err(error),
            Ok(length) if length != response.len() => {
                return Err(ClientError::Protocol(protocol::ProtocolError::InvalidLength));
            }
            Ok(_) => {}
        }

        let (mask, session) = response.split_at(protocol::SIGNAL_MASK_LEN);
        Ok((
            protocol::decode_signal_mask(mask).map_err(ClientError::Protocol)?,
            protocol::decode_session_info(session).map_err(ClientError::Protocol)?,
        ))
    }

    /// Returns this authenticated thread's previous mask. Initialize returns
    /// the inherited/current mask, including its seed on first use.
    pub fn thread_signal_mask(&self, operation: u32, mask: u64) -> Result<u64, ClientError<T::Error>> {
        let mut request = [0; protocol::SIGNAL_THREAD_MASK_LEN];
        protocol::encode_signal_mask_request(
            protocol::SignalMaskRequest { operation, mask },
            &mut request,
        )
        .map_err(ClientError::Protocol)?;
        let mut response = [0; protocol::SIGNAL_MASK_LEN];
        let length = self.request(protocol::OP_SIGNAL_THREAD_MASK, 0, &request, &mut response)?;
        protocol::decode_signal_mask(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Generates a signal for the authenticated calling thread only.
    pub fn raise_signal(&self, signal: u32) -> Result<(), ClientError<T::Error>> {
        let mut request = [0; protocol::SIGNAL_SEND_REQUEST_LEN];
        protocol::encode_signal_send_request(
            protocol::SignalSendRequest {
                selector: 0,
                signal,
            },
            &mut request,
        )
        .map_err(ClientError::Protocol)?;
        self.request(protocol::OP_SIGNAL_THREAD_RAISE, 0, &request, &mut [])
            .map(|_| ())
    }

    /// Creates an immediate synchronous fault delivery for this authenticated
    /// thread. The service chooses handler versus fatal default from its state.
    pub fn fault_signal_delivery(
        &self,
        signal: u32,
    ) -> Result<protocol::fault_signal::Delivery, ClientError<T::Error>> {
        let mut request = [0; protocol::SIGNAL_SEND_REQUEST_LEN];
        protocol::encode_signal_send_request(
            protocol::SignalSendRequest { selector: 0, signal },
            &mut request,
        )
        .map_err(ClientError::Protocol)?;
        let mut response = [0; protocol::fault_signal::DELIVERY_LEN];
        let length = self.request(protocol::OP_SIGNAL_THREAD_FAULT, 0, &request, &mut response)?;
        protocol::fault_signal::decode(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Reads the immutable origin recorded for this thread's active delivery.
    /// Neither the process ID nor UID is supplied by the requesting client.
    pub fn signal_delivery_origin(
        &self,
        delivery: protocol::SignalDelivery,
    ) -> Result<protocol::signal_origin::Origin, ClientError<T::Error>> {
        let mut request = [0; protocol::SIGNAL_DELIVERY_LEN];
        protocol::encode_signal_delivery(delivery, &mut request).map_err(ClientError::Protocol)?;
        let mut response = [0; protocol::signal_origin::MAX_LEN];
        let length = self.request(protocol::OP_SIGNAL_DELIVERY_ORIGIN, 0, &request, &mut response)?;
        protocol::signal_origin::decode(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Reads pending signals intersected with this thread's service-owned mask.
    pub fn thread_pending_signals(&self) -> Result<u64, ClientError<T::Error>> {
        let mut response = [0; protocol::SIGNAL_MASK_LEN];
        let length = self.request(protocol::OP_SIGNAL_THREAD_PENDING, 0, &[], &mut response)?;
        protocol::decode_signal_mask(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Selects delivery using this thread's service-owned mask. The request
    /// cannot substitute a mask or another thread's identity.
    pub fn thread_dequeue_signal_delivery(
        &self,
    ) -> Result<protocol::SignalDelivery, ClientError<T::Error>> {
        let mut response = [0; protocol::SIGNAL_DELIVERY_LEN];
        let length = self.request(protocol::OP_SIGNAL_THREAD_DEQUEUE, 0, &[], &mut response)?;
        protocol::decode_signal_delivery(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Atomically replaces service-owned metadata, returning the previous
    /// disposition. No handler pointer is transmitted over IPC.
    pub fn set_signal_disposition(
        &self,
        disposition: protocol::SignalDisposition,
    ) -> Result<protocol::SignalDisposition, ClientError<T::Error>> {
        self.signal_disposition_request(disposition, protocol::SIGNAL_DISPOSITION_SET)
    }

    pub fn signal_disposition(
        &self,
        signal: u32,
    ) -> Result<protocol::SignalDisposition, ClientError<T::Error>> {
        self.signal_disposition_request(
            protocol::SignalDisposition {
                signal,
                ..Default::default()
            },
            0,
        )
    }

    fn signal_disposition_request(
        &self,
        disposition: protocol::SignalDisposition,
        flags: u32,
    ) -> Result<protocol::SignalDisposition, ClientError<T::Error>> {
        let mut request = [0; protocol::SIGNAL_DISPOSITION_LEN];
        protocol::encode_signal_disposition(disposition, &mut request)
            .map_err(ClientError::Protocol)?;
        let mut response = [0; protocol::SIGNAL_DISPOSITION_LEN];
        let length = self.request(
            protocol::OP_SIGNAL_DISPOSITION,
            flags,
            &request,
            &mut response,
        )?;
        protocol::decode_signal_disposition(&response[..length]).map_err(ClientError::Protocol)
    }

    pub fn set_signal_child_options(
        &self,
        options: u32,
    ) -> Result<(), ClientError<T::Error>> {
        let mut request = [0u8; protocol::SIGNAL_CHILD_OPTIONS_LEN];
        protocol::encode_signal_child_options(options, &mut request)
            .map_err(ClientError::Protocol)?;
        self.request(protocol::OP_SIGNAL_CHILD_OPTIONS, 0, &request, &mut [])
            .map(|_| ())
    }

    /// Reads a resource limit and optionally replaces it atomically. A
    /// process ID of zero selects the calling process. The returned value is
    /// always the limit that was installed before this request.
    pub fn resource_limit(
        &self,
        process_id: i64,
        resource: u32,
        replacement: Option<protocol::ResourceLimit>,
    ) -> Result<protocol::ResourceLimit, ClientError<T::Error>> {
        let mut request = [0u8; protocol::RESOURCE_LIMIT_REQUEST_LEN];
        protocol::encode_resource_limit_request(
            protocol::ResourceLimitRequest {
                process_id,
                resource,
                flags: if replacement.is_some() {
                    protocol::RESOURCE_LIMIT_SET
                } else {
                    0
                },
                limit: replacement.unwrap_or_default(),
            },
            &mut request,
        )
        .map_err(ClientError::Protocol)?;
        let mut response = [0u8; protocol::RESOURCE_LIMIT_LEN];
        let length = self.request(protocol::OP_RESOURCE_LIMIT, 0, &request, &mut response)?;
        protocol::decode_resource_limit(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Updates the process umask and returns its previous value, matching the
    /// atomic state transition required by POSIX `umask()`.
    pub fn set_umask(&self, mask: u32) -> Result<u32, ClientError<T::Error>> {
        let mut request = [0u8; protocol::UMASK_PAYLOAD_LEN];
        protocol::encode_umask(mask, &mut request).map_err(ClientError::Protocol)?;
        let mut response = [0u8; protocol::UMASK_PAYLOAD_LEN];
        let length = self.request(protocol::OP_UMASK_SET, 0, &request, &mut response)?;
        protocol::decode_umask(&response[..length]).map_err(ClientError::Protocol)
    }

    pub fn set_uid(&self, uid: u32) -> Result<(), ClientError<T::Error>> {
        self.set_credential_id(protocol::OP_SET_UID, uid)
    }

    pub fn set_gid(&self, gid: u32) -> Result<(), ClientError<T::Error>> {
        self.set_credential_id(protocol::OP_SET_GID, gid)
    }

    pub fn set_effective_uid(&self, uid: u32) -> Result<(), ClientError<T::Error>> {
        self.set_credential_id(protocol::OP_SET_EFFECTIVE_UID, uid)
    }

    pub fn set_effective_gid(&self, gid: u32) -> Result<(), ClientError<T::Error>> {
        self.set_credential_id(protocol::OP_SET_EFFECTIVE_GID, gid)
    }

    /// Atomically updates IDs and the saved ID according to `setreuid`.
    /// `CREDENTIAL_ID_UNCHANGED` leaves the corresponding ID unchanged.
    pub fn set_real_effective_uid(
        &self,
        real: u32,
        effective: u32,
    ) -> Result<(), ClientError<T::Error>> {
        self.set_credential_pair(protocol::OP_SET_REAL_EFFECTIVE_UID, real, effective)
    }

    /// Atomically updates IDs and the saved ID according to `setregid`.
    pub fn set_real_effective_gid(
        &self,
        real: u32,
        effective: u32,
    ) -> Result<(), ClientError<T::Error>> {
        self.set_credential_pair(protocol::OP_SET_REAL_EFFECTIVE_GID, real, effective)
    }

    fn set_credential_pair(
        &self,
        opcode: u16,
        real: u32,
        effective: u32,
    ) -> Result<(), ClientError<T::Error>> {
        let mut request = [0; protocol::CREDENTIAL_PAIR_PAYLOAD_LEN];
        protocol::encode_credential_pair(real, effective, &mut request)
            .map_err(ClientError::Protocol)?;
        self.request(opcode, 0, &request, &mut []).map(|_| ())
    }

    /// Atomically restores the effective UID and GID from the calling
    /// process's real IDs, as required by `POSIX_SPAWN_RESETIDS`.
    pub fn reset_effective_ids(&self) -> Result<(), ClientError<T::Error>> {
        self.request(protocol::OP_RESET_EFFECTIVE_IDS, 0, &[], &mut [])
            .map(|_| ())
    }

    /// Returns the calling process's supplementary groups.
    pub fn get_groups(&self, output: &mut [u32]) -> Result<usize, ClientError<T::Error>> {
        let mut response = [0u8; protocol::GROUP_LIST_MAX_LEN];
        let length = self.request(protocol::OP_GROUPS_GET, 0, &[], &mut response)?;
        protocol::decode_group_list(&response[..length], output).map_err(ClientError::Protocol)
    }

    /// Replaces the calling process's supplementary groups atomically.
    pub fn set_groups(&self, groups: &[u32]) -> Result<(), ClientError<T::Error>> {
        let mut request = [0u8; protocol::GROUP_LIST_MAX_LEN];
        let length =
            protocol::encode_group_list(groups, &mut request).map_err(ClientError::Protocol)?;
        self.request(protocol::OP_GROUPS_SET, 0, &request[..length], &mut [])
            .map(|_| ())
    }

    fn set_credential_id(&self, opcode: u16, id: u32) -> Result<(), ClientError<T::Error>> {
        let mut request = [0u8; protocol::CREDENTIAL_ID_PAYLOAD_LEN];
        protocol::encode_credential_id(id, &mut request).map_err(ClientError::Protocol)?;
        self.request(opcode, 0, &request, &mut []).map(|_| ())
    }

    /// Writes the current working directory without a trailing NUL and
    /// returns the number of bytes written.
    pub fn getcwd(&self, output: &mut [u8]) -> Result<usize, ClientError<T::Error>> {
        self.request(protocol::OP_GETCWD, 0, &[], output)
    }

    /// Set or cancel the process-wide elapsed-time alarm. The returned
    /// remaining duration is rounded upward to whole seconds.
    pub fn alarm(&self, seconds: u32) -> Result<u32, ClientError<T::Error>> {
        let mut response = [0; 4];
        let length = self.request(
            protocol::OP_ALARM,
            0,
            &seconds.to_le_bytes(),
            &mut response,
        )?;
        if length != response.len() {
            return Err(ClientError::Protocol(protocol::ProtocolError::InvalidLength));
        }
        Ok(u32::from_le_bytes(response))
    }

    /// Query the caller's elapsed-time timer; no process-local C ABI crosses IPC.
    pub fn real_timer(&self) -> Result<protocol::interval_timer::Value, ClientError<T::Error>> {
        let mut output = [0; protocol::interval_timer::LEN];
        let length = self.request(protocol::OP_REAL_TIMER_GET, 0, &[], &mut output)?;
        protocol::interval_timer::decode(&output[..length]).map_err(ClientError::Protocol)
    }

    /// Atomically replace the elapsed-time timer shared with `alarm()`.
    /// A zero remainder disarms it without discarding its configured interval.
    pub fn set_real_timer(
        &self,
        value: protocol::interval_timer::Value,
    ) -> Result<protocol::interval_timer::Value, ClientError<T::Error>> {
        let mut input = [0; protocol::interval_timer::LEN];
        protocol::interval_timer::encode(value, &mut input).map_err(ClientError::Protocol)?;
        let mut output = [0; protocol::interval_timer::LEN];
        let length = self.request(protocol::OP_REAL_TIMER_SET, 0, &input, &mut output)?;
        protocol::interval_timer::decode(&output[..length]).map_err(ClientError::Protocol)
    }

    /// Query the caller's user-only or user-plus-kernel CPU interval timer.
    pub fn cpu_timer(
        &self,
        clock: protocol::interval_timer::CpuClock,
    ) -> Result<protocol::interval_timer::Value, ClientError<T::Error>> {
        let mut output = [0; protocol::interval_timer::LEN];
        let length = self.request(
            protocol::OP_CPU_TIMER_GET,
            0,
            &(clock as u32).to_le_bytes(),
            &mut output,
        )?;
        protocol::interval_timer::decode(&output[..length]).map_err(ClientError::Protocol)
    }

    pub fn set_cpu_timer(
        &self,
        clock: protocol::interval_timer::CpuClock,
        value: protocol::interval_timer::Value,
    ) -> Result<protocol::interval_timer::Value, ClientError<T::Error>> {
        let mut input = [0; 4 + protocol::interval_timer::LEN];
        input[..4].copy_from_slice(&(clock as u32).to_le_bytes());
        protocol::interval_timer::encode(value, &mut input[4..]).map_err(ClientError::Protocol)?;
        let mut output = [0; protocol::interval_timer::LEN];
        let length = self.request(protocol::OP_CPU_TIMER_SET, 0, &input, &mut output)?;
        protocol::interval_timer::decode(&output[..length]).map_err(ClientError::Protocol)
    }

    pub fn request(
        &self,
        opcode: u16,
        flags: u32,
        payload: &[u8],
        response_payload: &mut [u8],
    ) -> Result<usize, ClientError<T::Error>> {
        if payload.len() > protocol::MAX_CONTROL_PAYLOAD_LEN {
            return Err(ClientError::RequestTooLarge);
        }
        // Signal control and other fixed-size RPCs must fit a minimum signal
        // stack without allocating or taking the process allocator's lock.
        const SMALL: usize = 256;
        if payload.len() <= SMALL - protocol::HEADER_LEN
            && response_payload.len() <= SMALL - protocol::HEADER_LEN
        {
            self.request_frame::<SMALL>(opcode, flags, payload, response_payload)
        } else {
            self.request_frame::<{ protocol::CONTROL_MESSAGE_LEN }>(
                opcode, flags, payload, response_payload,
            )
        }
    }

    // Keep both concrete buffer sizes in separate frames. Inlining a large
    // branch would reserve the path-sized buffers even for an eight-byte RPC.
    #[inline(never)]
    fn request_frame<const SIZE: usize>(
        &self,
        opcode: u16,
        flags: u32,
        payload: &[u8],
        response_payload: &mut [u8],
    ) -> Result<usize, ClientError<T::Error>> {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let mut request_bytes = [0u8; SIZE];
        let request_len = protocol::encode(
            protocol::Header {
                opcode,
                request_id,
                flags,
                payload_len: payload.len() as u32,
                status: protocol::STATUS_OK,
            },
            payload,
            &mut request_bytes,
        )
        .map_err(ClientError::Protocol)?;

        let mut response_bytes = [0u8; SIZE];
        let response_len = self
            .transport
            .call(&request_bytes[..request_len], &mut response_bytes)
            .map_err(ClientError::Transport)?;
        let response_bytes = response_bytes
            .get(..response_len)
            .ok_or(ClientError::ResponseTooLarge)?;
        let (header, payload) = protocol::decode(response_bytes).map_err(ClientError::Protocol)?;
        if header.opcode != protocol::OP_STATUS || header.request_id != request_id {
            return Err(ClientError::MismatchedResponse);
        }
        if header.status == protocol::STATUS_MEMORY_ADMISSION_BUSY {
            return Err(ClientError::MismatchedResponse);
        }
        if header.status != protocol::STATUS_OK {
            return Err(ClientError::Remote(header.status));
        }
        if payload.len() > response_payload.len() {
            return Err(ClientError::ResponseTooLarge);
        }
        response_payload[..payload.len()].copy_from_slice(payload);
        Ok(payload.len())
    }

    pub fn into_transport(self) -> T {
        self.transport
    }

    /// Borrow the caller-owned transport without transferring its Handle.
    pub fn transport(&self) -> &T {
        &self.transport
    }
}

impl<T: ObjectTransport> Client<T> {
    /// Own one master of a new, locked PTY. The caller must grant/unlock its
    /// named slave before opening it. Never return an unrequested slave.
    pub fn open_pty_master(
        &self,
    ) -> Result<ObjectHandleAttachment<T::Handle>, ClientError<T::Error>> {
        let mut handles = ObjectHandles::new();
        let result = self.request_with_handles(
            protocol::OP_PTY_OPEN_MASTER,
            0,
            &[],
            &mut [],
            &mut handles,
        );
        if result.is_ok()
            && handles.len() == 1
            && let Some(master) = handles.get(0)
            && master.handle != T::Handle::default()
        {
            handles.clear();
            return Ok(master);
        }
        self.discard_received_handles(&mut handles, &ObjectHandles::new());
        result?;
        Err(ClientError::MismatchedResponse)
    }

    /// Returns ownership of two distinct valid endpoints. Failed or malformed
    /// replies release received references without replaying PTY creation.
    pub fn open_pty(&self) -> Result<PtyPair<T::Handle>, ClientError<T::Error>> {
        let mut handles = ObjectHandles::new();
        let result = self.request_with_handles(protocol::OP_PTY_OPEN, 0, &[], &mut [], &mut handles);
        if result.is_ok()
            && handles.len() == 2
            && let (Some(master), Some(slave)) = (handles.get(0), handles.get(1))
            && master.handle != T::Handle::default()
            && slave.handle != T::Handle::default()
            && master.handle != slave.handle
        {
            handles.clear();
            return Ok(PtyPair { master, slave });
        }
        self.discard_received_handles(&mut handles, &ObjectHandles::new());
        result?;
        Err(ClientError::MismatchedResponse)
    }

    pub fn grant_pty_master(
        &self,
        master: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        self.terminal_request(protocol::OP_PTY_GRANT_MASTER, &[], master, &mut [])
            .map(|_| ())
    }

    pub fn acquire_controlling_terminal(
        &self,
        terminal: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        self.terminal_request(protocol::OP_TERMINAL_ACQUIRE, &[], terminal, &mut [])
            .map(|_| ())
    }

    pub fn release_controlling_terminal(
        &self,
        terminal: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        self.terminal_request(protocol::OP_TERMINAL_RELEASE, &[], terminal, &mut [])
            .map(|_| ())
    }

    pub fn terminal_foreground_process_group(
        &self,
        terminal: ObjectHandleAttachment<T::Handle>,
    ) -> Result<u64, ClientError<T::Error>> {
        let mut response = [0u8; protocol::PROCESS_ID_REQUEST_LEN];
        let length = self.terminal_request(
            protocol::OP_TERMINAL_GET_FOREGROUND,
            &[],
            terminal,
            &mut response,
        )?;
        let group = protocol::decode_process_id_request(&response[..length])
            .map_err(ClientError::Protocol)?;
        u64::try_from(group)
            .ok()
            .filter(|group| *group != 0)
            .ok_or(ClientError::MismatchedResponse)
    }

    pub fn terminal_session_id(
        &self,
        terminal: ObjectHandleAttachment<T::Handle>,
    ) -> Result<u64, ClientError<T::Error>> {
        let mut response = [0u8; protocol::PROCESS_ID_REQUEST_LEN];
        let length = self.terminal_request(
            protocol::OP_TERMINAL_GET_SESSION,
            &[],
            terminal,
            &mut response,
        )?;
        let session = protocol::decode_process_id_request(&response[..length])
            .map_err(ClientError::Protocol)?;
        u64::try_from(session)
            .ok()
            .filter(|session| *session != 0)
            .ok_or(ClientError::MismatchedResponse)
    }

    /// Match only explicitly delegated terminal/controller and process objects.
    /// No PID, local FD or terminal number supplies authority.
    pub fn terminal_process_foreground(
        &self,
        master: ObjectHandleAttachment<T::Handle>,
        process: ObjectHandleAttachment<T::Handle>,
    ) -> Result<bool, ClientError<T::Error>> {
        let mut handles = ObjectHandles::new();
        for (object, rights) in [
            (
                master,
                mnu_abi::HANDLE_RIGHT_CONTROL | mnu_abi::HANDLE_RIGHT_TRANSFER,
            ),
            (process, mnu_abi::HANDLE_RIGHT_WAIT),
        ] {
            if object.handle == T::Handle::default() || object.rights & rights != rights {
                return Err(ClientError::Remote(-13));
            }
            handles
                .push(ObjectHandleAttachment { rights, ..object })
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        let mut response = [0; 1];
        let length = self.request_without_reply_handles(
            protocol::OP_TERMINAL_PROCESS_FOREGROUND,
            &[],
            &mut response,
            &mut handles,
        )?;
        protocol::process_domain::decode_membership(&response[..length])
            .map_err(ClientError::Protocol)
    }

    pub fn process_has_terminal(
        &self,
        process: ObjectHandleAttachment<T::Handle>,
    ) -> Result<bool, ClientError<T::Error>> {
        if process.handle == T::Handle::default() || process.rights != mnu_abi::HANDLE_RIGHT_WAIT {
            return Err(ClientError::Remote(-13));
        }
        let mut handles = ObjectHandles::new();
        handles
            .push(process)
            .map_err(|_| ClientError::RequestTooLarge)?;
        let mut reply = [0; 1];
        let length = self.request_without_reply_handles(
            protocol::OP_PROCESS_HAS_TERMINAL,
            &[],
            &mut reply,
            &mut handles,
        )?;
        protocol::process_domain::decode_membership(&reply[..length]).map_err(ClientError::Protocol)
    }

    pub fn set_terminal_foreground_process_group(
        &self,
        terminal: ObjectHandleAttachment<T::Handle>,
        process_group: u64,
    ) -> Result<(), ClientError<T::Error>> {
        let process_group = i64::try_from(process_group)
            .ok()
            .filter(|group| *group != 0)
            .ok_or(ClientError::RequestTooLarge)?;
        let mut payload = [0u8; protocol::PROCESS_ID_REQUEST_LEN];
        protocol::encode_process_id_request(process_group, &mut payload)
            .map_err(ClientError::Protocol)?;
        self.terminal_request(
            protocol::OP_TERMINAL_SET_FOREGROUND,
            &payload,
            terminal,
            &mut [],
        )
        .map(|_| ())
    }

    fn terminal_request(
        &self,
        opcode: u16,
        payload: &[u8],
        terminal: ObjectHandleAttachment<T::Handle>,
        response: &mut [u8],
    ) -> Result<usize, ClientError<T::Error>> {
        let mut handles = ObjectHandles::new();
        handles
            .push(terminal)
            .map_err(|_| ClientError::RequestTooLarge)?;
        self.request_without_reply_handles(opcode, payload, response, &mut handles)
    }

    pub fn register_signal_thread(
        &self,
        thread: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        let mut handles = ObjectHandles::new();
        handles
            .push(thread)
            .map_err(|_| ClientError::RequestTooLarge)?;
        self.request_without_reply_handles(
            protocol::OP_SIGNAL_THREAD_REGISTER,
            &[],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    pub fn send_thread_signal(
        &self,
        signal: u32,
        thread: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        let mut request = [0; protocol::SIGNAL_SEND_REQUEST_LEN];
        protocol::encode_signal_send_request(
            protocol::SignalSendRequest {
                selector: 0,
                signal,
            },
            &mut request,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        handles
            .push(thread)
            .map_err(|_| ClientError::RequestTooLarge)?;
        self.request_without_reply_handles(
            protocol::OP_SIGNAL_THREAD_SEND,
            &request,
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    /// Initializes a running boot process through an explicit ProcessHandle.
    /// Only the inherited userspace bootstrap authority may make this request.
    pub fn initialize_process(
        &self,
        process: ObjectHandleAttachment<T::Handle>,
        uid: u32,
        gid: u32,
        groups: &[u32],
    ) -> Result<(), ClientError<T::Error>> {
        let mut payload = [0; 8 + protocol::GROUP_LIST_MAX_LEN];
        let length = protocol::encode_spawn_credentials(uid, gid, groups, &mut payload)
            .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        handles
            .push(process)
            .map_err(|_| ClientError::RequestTooLarge)?;
        self.request_without_reply_handles(
            protocol::OP_PROCESS_INITIALIZE,
            &payload[..length],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    /// Registers fresh-image POSIX state before the creator resumes the child.
    pub fn register_spawned_child(
        &self,
        process: ObjectHandleAttachment<T::Handle>,
        uid: u32,
        gid: u32,
        groups: &[u32],
    ) -> Result<(), ClientError<T::Error>> {
        let mut payload = [0; 8 + protocol::GROUP_LIST_MAX_LEN];
        let length = protocol::encode_spawn_credentials(uid, gid, groups, &mut payload)
            .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        handles
            .push(process)
            .map_err(|_| ClientError::RequestTooLarge)?;
        self.request_without_reply_handles(
            protocol::OP_PROCESS_SPAWNED,
            &payload[..length],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    /// Registers a broker-created image as the requester's POSIX child. Both
    /// identities come from explicit ProcessHandle attachments, not PID bytes.
    /// The broker must have userspace POSIX initialization authority; possession
    /// of these handles never creates or expands native capabilities.
    pub fn register_launched_child(
        &self,
        requester: ObjectHandleAttachment<T::Handle>,
        child: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        let mut handles = ObjectHandles::new();
        handles
            .push(requester)
            .map_err(|_| ClientError::RequestTooLarge)?;
        handles
            .push(child)
            .map_err(|_| ClientError::RequestTooLarge)?;
        self.request_without_reply_handles(protocol::OP_PROCESS_LAUNCHED, &[], &mut [], &mut handles)?;
        Ok(())
    }

    /// Terminates and reclaims a failed fork or launch registered by this creator.
    /// The child's PID is authenticated from the explicit ProcessHandle.
    /// Retry after transport failure while retaining the native process owner.
    /// ESRCH is completed cleanup only when that owner confirms native exit.
    pub fn abort_launched_child(
        &self,
        child: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        let mut handles = ObjectHandles::new();
        handles
            .push(child)
            .map_err(|_| ClientError::RequestTooLarge)?;
        self.request_without_reply_handles(
            protocol::OP_PROCESS_LAUNCH_ABORT,
            &[],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    /// Terminates a tree registered by this launcher, using its explicit root
    /// ProcessHandle with WAIT|SIGNAL rights. No PID or credentials are sent.
    /// Delayed exits return EAGAIN; callers must retain their root reference
    /// until successful completion and may retry the same request. Success
    /// confirms all exits, but retains server references until reclaim.
    pub fn terminate_launched_tree(
        &self,
        root: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        self.tree_request(protocol::OP_PROCESS_TREE_TERMINATE, root)
    }

    /// Reclaims an exited tree after a successful termination confirmation.
    /// A caller may treat ESRCH as an already completed reclaim ONLY if it
    /// previously received that confirmation for this same owned root object.
    pub fn reclaim_launched_tree(
        &self,
        root: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        self.tree_request(protocol::OP_PROCESS_TREE_RECLAIM, root)
    }

    fn tree_request(
        &self,
        opcode: u16,
        root: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        let mut handles = ObjectHandles::new();
        handles
            .push(root)
            .map_err(|_| ClientError::RequestTooLarge)?;
        self.request_without_reply_handles(opcode, &[], &mut [], &mut handles)?;
        Ok(())
    }

    /// Inspects POSIX credentials through an explicitly attached WAIT-only
    /// ProcessHandle. The service authenticates the object, not a supplied PID.
    pub fn presentation_images(
        &self,
        process: ObjectHandleAttachment<T::Handle>,
        output: &mut [u8; protocol::MAX_PRESENTATION_IMAGES * 32],
    ) -> Result<usize, ClientError<T::Error>> {
        let mut handles = ObjectHandles::new();
        handles.push(process).map_err(|_| ClientError::RequestTooLarge)?;
        let len = self.request_without_reply_handles(
            protocol::OP_PRESENTATION_IMAGES, &[], output, &mut handles,
        )?;
        if len % 32 != 0 { return Err(ClientError::MismatchedResponse); }
        Ok(len)
    }

    pub fn process_session_info(
        &self,
        process: ObjectHandleAttachment<T::Handle>,
    ) -> Result<protocol::SessionInfo, ClientError<T::Error>> {
        let mut handles = ObjectHandles::new();
        handles
            .push(process)
            .map_err(|_| ClientError::RequestTooLarge)?;
        let mut response = [0; protocol::SESSION_INFO_LEN];
        let length = self.request_without_reply_handles(
            protocol::OP_PROCESS_SESSION_INFO,
            &[],
            &mut response,
            &mut handles,
        )?;
        protocol::decode_session_info(&response[..length]).map_err(ClientError::Protocol)
    }

    /// Transfers one newly owned Handle to the caller. Failed or malformed
    /// replies are drained without closing the borrowed base or retrying here:
    /// a failed response may follow an already completed creation. A caller
    /// may use file_admission::retry for the explicit pre-mutation status only.
    pub fn open_at(
        &self,
        base: OpenAtBase<T::Handle>,
        options: u32,
        mode: u32,
        path: impl AsRef<[u8]>,
    ) -> Result<ObjectHandleAttachment<T::Handle>, ClientError<T::Error>> {
        let (base, directory) = match base {
            OpenAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            OpenAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            OpenAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::OPEN_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let payload_len = protocol::encode_open_at(
            protocol::OpenAtRequest {
                base,
                options,
                mode,
                path: path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        let borrowed = handles.clone();
        let result = self.request_with_handles(
            protocol::OP_OPEN_AT,
            0,
            &payload[..payload_len],
            &mut [],
            &mut handles,
        );
        if result.is_ok()
            && handles.len() == 1
            && let Some(opened) = handles.get(0)
            && opened.handle != T::Handle::default()
            && !borrowed.iter().any(|source| source.handle == opened.handle)
        {
            handles.clear();
            return Ok(opened);
        }
        self.discard_received_handles(&mut handles, &borrowed);
        result?;
        Err(ClientError::MismatchedResponse)
    }

    pub fn canonical_path_at(
        &self,
        base: StatAtBase<T::Handle>,
        path: impl AsRef<[u8]>,
        output: &mut [u8],
    ) -> Result<usize, ClientError<T::Error>> {
        let (base, directory) = match base {
            StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            StatAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::STAT_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let length = protocol::encode_stat_at(
            protocol::StatAtRequest {
                base,
                flags: 0,
                path: path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            protocol::OP_CANONICAL_PATH_AT,
            &payload[..length],
            output,
            &mut handles,
        )
    }

    pub fn stat_at(
        &self,
        base: StatAtBase<T::Handle>,
        flags: u32,
        path: impl AsRef<[u8]>,
    ) -> Result<protocol::FileStatus, ClientError<T::Error>> {
        let (base, directory) = match base {
            StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            StatAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::STAT_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let payload_len = protocol::encode_stat_at(
            protocol::StatAtRequest {
                base,
                flags,
                path: path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        let mut response = [0u8; protocol::FILE_STATUS_LEN];
        let response_len = self.request_without_reply_handles(
            protocol::OP_STAT_AT,
            &payload[..payload_len],
            &mut response,
            &mut handles,
        )?;
        protocol::decode_file_status(&response[..response_len]).map_err(ClientError::Protocol)
    }

    pub fn fstat(
        &self,
        file: ObjectHandleAttachment<T::Handle>,
    ) -> Result<protocol::FileStatus, ClientError<T::Error>> {
        let mut response = [0u8; protocol::FILE_STATUS_LEN];
        let response_len = self.file_request(protocol::OP_FSTAT, &[], file, &mut response)?;
        protocol::decode_file_status(&response[..response_len]).map_err(ClientError::Protocol)
    }

    /// Nonblocking process-owned record locks. The attached object selects
    /// the file; the kernel-authenticated sender selects its lock owner.
    pub fn record_lock(
        &self,
        file: ObjectHandleAttachment<T::Handle>,
        request: protocol::record_lock::Request,
    ) -> Result<protocol::record_lock::Reply, ClientError<T::Error>> {
        use protocol::record_lock::{self as wire, Operation, Reply};
        let mut payload = [0; wire::REQUEST_LEN];
        wire::encode_request(request, &mut payload).map_err(ClientError::Protocol)?;
        let rights = wire::required_rights(request);
        if file.rights & rights != rights {
            return Err(ClientError::Remote(-13));
        }
        let file = ObjectHandleAttachment {
            handle: file.handle,
            rights,
        };
        let mut response = [0; wire::REPLY_LEN];
        let length = self.file_request(protocol::OP_RECORD_LOCK, &payload, file, &mut response)?;
        let reply = wire::decode_reply(&response[..length]).map_err(ClientError::Protocol)?;
        match (request.operation, reply) {
            (Operation::Query(_), Reply::Unlocked | Reply::Conflict { .. })
            | (Operation::Set(_) | Operation::Unlock | Operation::ReleaseFile, Reply::Done) => {
                Ok(reply)
            }
            _ => Err(ClientError::MismatchedResponse),
        }
    }

    /// One blocking lock call. The server defers its reply while conflicts
    /// remain; epoch changes return EINTR without acquiring the lock.
    pub fn wait_record_lock_since(
        &self,
        file: ObjectHandleAttachment<T::Handle>,
        lock: protocol::record_lock::Request,
        epoch: u64,
    ) -> Result<(), ClientError<T::Error>> {
        use protocol::{record_lock as locks, record_lock_wait as wire};
        let mut payload = [0; wire::LEN];
        wire::encode(wire::Request { lock, epoch }, &mut payload).map_err(ClientError::Protocol)?;
        let rights = locks::required_rights(lock);
        if file.rights & rights != rights {
            return Err(ClientError::Remote(-13));
        }
        let file = ObjectHandleAttachment {
            handle: file.handle,
            rights,
        };
        let mut response = [0; locks::REPLY_LEN];
        let length =
            self.file_request(protocol::OP_RECORD_LOCK_WAIT, &payload, file, &mut response)?;
        match locks::decode_reply(&response[..length]).map_err(ClientError::Protocol)? {
            locks::Reply::Done => Ok(()),
            _ => Err(ClientError::MismatchedResponse),
        }
    }

    /// Advance a same-process thread's wait epoch without an application
    /// signal. Target identity comes only from its explicitly attached Handle.
    pub fn interrupt_thread_waits(
        &self,
        thread: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        let rights = protocol::THREAD_WAIT_INTERRUPT_RIGHTS;
        if thread.rights & rights != rights {
            return Err(ClientError::Remote(-13));
        }
        let thread = ObjectHandleAttachment {
            handle: thread.handle,
            rights,
        };
        self.file_request(protocol::OP_THREAD_WAIT_INTERRUPT, &[], thread, &mut [])
            .and_then(|length| {
                if length == 0 {
                    Ok(())
                } else {
                    Err(ClientError::MismatchedResponse)
                }
            })
    }

    pub fn access_at(
        &self,
        base: AccessAtBase<T::Handle>,
        flags: u32,
        modes: u32,
        path: impl AsRef<[u8]>,
    ) -> Result<(), ClientError<T::Error>> {
        let (base, directory) = match base {
            AccessAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            AccessAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            AccessAtBase::Directory(handle) => {
                (protocol::OpenBase::AttachedDirectory, Some(handle))
            }
        };
        let mut payload = [0u8; protocol::ACCESS_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let payload_len = protocol::encode_access_at(
            protocol::AccessAtRequest {
                base,
                flags,
                modes,
                path: path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            protocol::OP_ACCESS_AT,
            &payload[..payload_len],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    pub fn chdir_at(
        &self,
        base: StatAtBase<T::Handle>,
        path: impl AsRef<[u8]>,
    ) -> Result<(), ClientError<T::Error>> {
        let (base, directory) = match base {
            StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            StatAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::STAT_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let payload_len = protocol::encode_stat_at(
            protocol::StatAtRequest {
                base,
                flags: 0,
                path: path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            protocol::OP_CHDIR_AT,
            &payload[..payload_len],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    pub fn chroot_at(
        &self,
        base: StatAtBase<T::Handle>,
        path: impl AsRef<[u8]>,
    ) -> Result<(), ClientError<T::Error>> {
        let (base, directory) = match base {
            StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            StatAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::STAT_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let payload_len = protocol::encode_stat_at(
            protocol::StatAtRequest {
                base,
                flags: 0,
                path: path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            protocol::OP_CHROOT_AT,
            &payload[..payload_len],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    pub fn fchdir(
        &self,
        directory: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        let mut handles = ObjectHandles::new();
        handles
            .push(directory)
            .map_err(|_| ClientError::RequestTooLarge)?;
        self.request_without_reply_handles(protocol::OP_FCHDIR, &[], &mut [], &mut handles)?;
        Ok(())
    }

    pub fn ftruncate(
        &self,
        file: ObjectHandleAttachment<T::Handle>,
        length: u64,
    ) -> Result<(), ClientError<T::Error>> {
        let mut payload = [0u8; protocol::FILE_LENGTH_PAYLOAD_LEN];
        protocol::encode_file_length(length, &mut payload).map_err(ClientError::Protocol)?;
        self.file_operation(protocol::OP_FTRUNCATE, &payload, file)
    }

    pub fn fsync(
        &self,
        file: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        self.file_operation(protocol::OP_FSYNC, &[], file)
    }

    pub fn mkdir_at(
        &self,
        base: OpenAtBase<T::Handle>,
        mode: u32,
        path: impl AsRef<[u8]>,
    ) -> Result<(), ClientError<T::Error>> {
        self.create_node_at(protocol::OP_MKDIR_AT, base, mode, path.as_ref())
    }

    pub fn mkfifo_at(
        &self,
        base: OpenAtBase<T::Handle>,
        mode: u32,
        path: impl AsRef<[u8]>,
    ) -> Result<(), ClientError<T::Error>> {
        self.create_node_at(protocol::OP_MKFIFO_AT, base, mode, path.as_ref())
    }

    fn create_node_at(
        &self,
        opcode: u16,
        base: OpenAtBase<T::Handle>,
        mode: u32,
        path: &[u8],
    ) -> Result<(), ClientError<T::Error>> {
        let (base, directory) = match base {
            OpenAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            OpenAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            OpenAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::OPEN_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let payload_len = protocol::encode_open_at(
            protocol::OpenAtRequest {
                base,
                options: 0,
                mode,
                path: path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            opcode,
            &payload[..payload_len],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    pub fn unlink_at(
        &self,
        base: StatAtBase<T::Handle>,
        flags: u32,
        path: impl AsRef<[u8]>,
    ) -> Result<(), ClientError<T::Error>> {
        self.unlink_at_checked(base, flags, path, None)
    }

    /// Remove a staging name only while it still identifies the retained file.
    pub fn unlink_at_checked(
        &self,
        base: StatAtBase<T::Handle>,
        flags: u32,
        path: impl AsRef<[u8]>,
        node: Option<u64>,
    ) -> Result<(), ClientError<T::Error>> {
        let (base, directory) = match base {
            StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            StatAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::UNLINK_NODE_LEN + protocol::STAT_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let prefix = if let Some(node) = node {
            payload[..4].copy_from_slice(&protocol::UNLINK_NODE_TAG);
            payload[4..protocol::UNLINK_NODE_LEN].copy_from_slice(&node.to_le_bytes());
            protocol::UNLINK_NODE_LEN
        } else {
            0
        };
        let payload_len = prefix + protocol::encode_stat_at(
            protocol::StatAtRequest {
                base,
                flags,
                path: path.as_ref(),
            },
            &mut payload[prefix..],
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            protocol::OP_UNLINK_AT,
            &payload[..payload_len],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    pub fn rename_at(
        &self,
        old_base: StatAtBase<T::Handle>,
        old_path: impl AsRef<[u8]>,
        new_base: StatAtBase<T::Handle>,
        new_path: impl AsRef<[u8]>,
    ) -> Result<(), ClientError<T::Error>> {
        self.rename_at_checked(old_base, old_path, new_base, new_path, None).map(|_| ())
    }

    /// Observe an entry for guarded moves, including a directory or the link itself.
    pub fn entry_revision_at(
        &self,
        base: StatAtBase<T::Handle>,
        path: impl AsRef<[u8]>,
    ) -> Result<FileRevision, ClientError<T::Error>> {
        let status = self.stat_at(base, protocol::STAT_NOFOLLOW, path)?;
        entry_revision(status).ok_or(ClientError::Remote(-22))
    }

    /// Apply optional revision checks in the same filesystem operation as rename.
    /// The returned revision is captured before the next filesystem mutation.
    /// A guard consumes RenameGuard::LEN bytes of the combined path budget;
    /// prefer directory handles and basenames. Oversized requests fail closed.
    pub fn rename_at_checked(
        &self,
        old_base: StatAtBase<T::Handle>,
        old_path: impl AsRef<[u8]>,
        new_base: StatAtBase<T::Handle>,
        new_path: impl AsRef<[u8]>,
        guard: Option<RenameGuard>,
    ) -> Result<Option<FileRevision>, ClientError<T::Error>> {
        fn split_base<H: Copy>(
            base: StatAtBase<H>,
        ) -> (protocol::OpenBase, Option<ObjectHandleAttachment<H>>) {
            match base {
                StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
                StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
                StatAtBase::Directory(handle) => {
                    (protocol::OpenBase::AttachedDirectory, Some(handle))
                }
            }
        }
        let (old_base, old_directory) = split_base(old_base);
        let (new_base, new_directory) = split_base(new_base);
        let mut payload = [0u8; protocol::RENAME_AT_HEADER_LEN + protocol::MAX_PATH_LEN * 2];
        let prefix = if let Some(guard) = guard {
            payload[..RenameGuard::LEN].copy_from_slice(&guard.encode());
            RenameGuard::LEN
        } else {
            0
        };
        let payload_len = prefix + protocol::encode_rename_at(
            protocol::RenameAtRequest {
                old_base,
                new_base,
                old_path: old_path.as_ref(),
                new_path: new_path.as_ref(),
            },
            &mut payload[prefix..],
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        for directory in [old_directory, new_directory].into_iter().flatten() {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        let mut response = [0; protocol::FILE_STATUS_LEN];
        let len = self.request_without_reply_handles(
            protocol::OP_RENAME_AT,
            &payload[..payload_len],
            &mut response,
            &mut handles,
        )?;
        if let Some(guard) = guard {
            let status = protocol::decode_file_status(&response[..len]).map_err(ClientError::Protocol)?;
            let revision = if guard.destination.is_none() {
                entry_revision(status)
            } else {
                file_revision(status)
            }.ok_or(ClientError::MismatchedResponse)?;
            if revision.node_id != guard.source.node_id {
                return Err(ClientError::MismatchedResponse);
            }
            Ok(Some(revision))
        } else if len == 0 {
            Ok(None)
        } else {
            Err(ClientError::MismatchedResponse)
        }
    }

    pub fn link_at(
        &self,
        old_base: StatAtBase<T::Handle>,
        old_path: impl AsRef<[u8]>,
        new_base: StatAtBase<T::Handle>,
        new_path: impl AsRef<[u8]>,
        flags: u32,
    ) -> Result<(), ClientError<T::Error>> {
        fn split_base<H: Copy>(
            base: StatAtBase<H>,
        ) -> (protocol::OpenBase, Option<ObjectHandleAttachment<H>>) {
            match base {
                StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
                StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
                StatAtBase::Directory(handle) => {
                    (protocol::OpenBase::AttachedDirectory, Some(handle))
                }
            }
        }
        let (old_base, old_directory) = split_base(old_base);
        let (new_base, new_directory) = split_base(new_base);
        let mut payload = [0u8; protocol::LINK_AT_HEADER_LEN + protocol::MAX_PATH_LEN * 2];
        let payload_len = protocol::encode_link_at(
            protocol::LinkAtRequest {
                old_base,
                new_base,
                flags,
                old_path: old_path.as_ref(),
                new_path: new_path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        for directory in [old_directory, new_directory].into_iter().flatten() {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            protocol::OP_LINK_AT,
            &payload[..payload_len],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    pub fn truncate_at(
        &self,
        base: StatAtBase<T::Handle>,
        path: impl AsRef<[u8]>,
        length: u64,
    ) -> Result<(), ClientError<T::Error>> {
        let (base, directory) = match base {
            StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            StatAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::TRUNCATE_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let payload_len = protocol::encode_truncate_at(
            protocol::TruncateAtRequest {
                base,
                length,
                path: path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            protocol::OP_TRUNCATE_AT,
            &payload[..payload_len],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    pub fn symlink_at(
        &self,
        target: impl AsRef<[u8]>,
        base: StatAtBase<T::Handle>,
        link_path: impl AsRef<[u8]>,
    ) -> Result<(), ClientError<T::Error>> {
        let (base, directory) = match base {
            StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            StatAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::SYMLINK_AT_HEADER_LEN + protocol::MAX_PATH_LEN * 2];
        let payload_len = protocol::encode_symlink_at(
            protocol::SymlinkAtRequest {
                base,
                target: target.as_ref(),
                link_path: link_path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            protocol::OP_SYMLINK_AT,
            &payload[..payload_len],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    /// Reads a symbolic-link target without appending a trailing NUL byte.
    pub fn readlink_at(
        &self,
        base: StatAtBase<T::Handle>,
        path: impl AsRef<[u8]>,
        output: &mut [u8],
    ) -> Result<usize, ClientError<T::Error>> {
        let (base, directory) = match base {
            StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            StatAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::STAT_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let payload_len = protocol::encode_stat_at(
            protocol::StatAtRequest {
                base,
                flags: 0,
                path: path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        let mut target = [0u8; protocol::MAX_PATH_LEN];
        let length = self.request_without_reply_handles(
            protocol::OP_READLINK_AT,
            &payload[..payload_len],
            &mut target,
            &mut handles,
        )?;
        let copied = core::cmp::min(length, output.len());
        output[..copied].copy_from_slice(&target[..copied]);
        Ok(copied)
    }

    pub fn chmod_at(
        &self,
        base: StatAtBase<T::Handle>,
        path: impl AsRef<[u8]>,
        mode: u32,
    ) -> Result<(), ClientError<T::Error>> {
        let (base, directory) = match base {
            StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            StatAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::OPEN_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let payload_len = protocol::encode_open_at(
            protocol::OpenAtRequest {
                base,
                options: 0,
                mode,
                path: path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            protocol::OP_CHMOD_AT,
            &payload[..payload_len],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    pub fn chown_at(
        &self,
        base: StatAtBase<T::Handle>,
        path: impl AsRef<[u8]>,
        uid: u32,
        gid: u32,
        flags: u32,
    ) -> Result<(), ClientError<T::Error>> {
        let (base, directory) = match base {
            StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            StatAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0u8; protocol::CHOWN_AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let payload_len = protocol::encode_chown_at(
            protocol::ChownAtRequest {
                base,
                flags,
                uid,
                gid,
                path: path.as_ref(),
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            protocol::OP_CHOWN_AT,
            &payload[..payload_len],
            &mut [],
            &mut handles,
        )?;
        Ok(())
    }

    /// Update times using authenticated POSIX credentials and retained path authority.
    pub fn utimens_at(
        &self,
        base: StatAtBase<T::Handle>,
        path: impl AsRef<[u8]>,
        times: protocol::file_time::Update,
        flags: u32,
    ) -> Result<(), ClientError<T::Error>> {
        let (base, directory) = match base {
            StatAtBase::ProcessRoot => (protocol::OpenBase::ProcessRoot, None),
            StatAtBase::ProcessCwd => (protocol::OpenBase::ProcessCwd, None),
            StatAtBase::Directory(handle) => (protocol::OpenBase::AttachedDirectory, Some(handle)),
        };
        let mut payload = [0; protocol::file_time::AT_HEADER_LEN + protocol::MAX_PATH_LEN];
        let length = protocol::file_time::encode_at(
            protocol::file_time::AtRequest {
                target: protocol::StatAtRequest { base, path: path.as_ref(), flags },
                times,
            },
            &mut payload,
        )
        .map_err(ClientError::Protocol)?;
        let mut handles = ObjectHandles::new();
        if let Some(directory) = directory {
            handles
                .push(directory)
                .map_err(|_| ClientError::RequestTooLarge)?;
        }
        self.request_without_reply_handles(
            protocol::OP_UTIMENS_AT, &payload[..length], &mut [], &mut handles,
        )?;
        Ok(())
    }

    pub fn futimens(
        &self,
        file: ObjectHandleAttachment<T::Handle>,
        times: protocol::file_time::Update,
    ) -> Result<(), ClientError<T::Error>> {
        let mut payload = [0; protocol::file_time::UPDATE_LEN];
        protocol::file_time::encode(times, &mut payload).map_err(ClientError::Protocol)?;
        self.file_operation(protocol::OP_FUTIMENS, &payload, file)
    }

    /// Check a retained file using current POSIX credentials, without resolving
    /// a pathname or changing its cursor. This does not grant native authority
    /// or authorize image replacement.
    pub fn check_executable(
        &self,
        file: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        let rights = protocol::CHECK_EXECUTABLE_RIGHTS;
        if file.rights & rights != rights {
            return Err(ClientError::Remote(-13));
        }
        self.file_operation(
            protocol::OP_CHECK_EXECUTABLE,
            &[],
            ObjectHandleAttachment {
                handle: file.handle,
                rights,
            },
        )
    }

    pub fn fchmod(
        &self,
        file: ObjectHandleAttachment<T::Handle>,
        mode: u32,
    ) -> Result<(), ClientError<T::Error>> {
        self.file_operation(protocol::OP_FCHMOD, &mode.to_le_bytes(), file)
    }

    pub fn fchown(
        &self,
        file: ObjectHandleAttachment<T::Handle>,
        uid: u32,
        gid: u32,
    ) -> Result<(), ClientError<T::Error>> {
        let mut payload = [0; protocol::FILE_OWNER_PAYLOAD_LEN];
        protocol::encode_file_owner(uid, gid, &mut payload).map_err(ClientError::Protocol)?;
        self.file_operation(protocol::OP_FCHOWN, &payload, file)
    }

    fn file_operation(
        &self,
        opcode: u16,
        payload: &[u8],
        file: ObjectHandleAttachment<T::Handle>,
    ) -> Result<(), ClientError<T::Error>> {
        self.file_request(opcode, payload, file, &mut [])
            .map(|_| ())
    }

    /// These operations never return objects. Drain unexpected owned replies
    /// before returning on every outcome, retaining the original error.
    fn file_request(
        &self,
        opcode: u16,
        payload: &[u8],
        file: ObjectHandleAttachment<T::Handle>,
        response: &mut [u8],
    ) -> Result<usize, ClientError<T::Error>> {
        let file = if let Some(required) = protocol::file_mutation_rights(opcode) {
            if file.rights & required != required {
                return Err(ClientError::Remote(-13));
            }
            ObjectHandleAttachment {
                handle: file.handle,
                rights: required,
            }
        } else {
            file
        };
        let mut handles = ObjectHandles::new();
        handles
            .push(file)
            .map_err(|_| ClientError::RequestTooLarge)?;
        self.request_without_reply_handles(opcode, payload, response, &mut handles)
    }

    /// Scalar/path replies cannot return objects. Keep all outgoing borrows
    /// separate from newly owned replies, including two-anchor operations.
    fn request_without_reply_handles(
        &self,
        opcode: u16,
        payload: &[u8],
        response: &mut [u8],
        handles: &mut ObjectHandles<T::Handle>,
    ) -> Result<usize, ClientError<T::Error>> {
        let borrowed = handles.clone();
        let result = self.request_with_handles(opcode, 0, payload, response, handles);
        let unexpected = !handles.is_empty();
        self.discard_received_handles(handles, &borrowed);
        let length = result?;
        if unexpected {
            return Err(ClientError::MismatchedResponse);
        }
        Ok(length)
    }

    fn discard_received_handles(
        &self,
        handles: &mut ObjectHandles<T::Handle>,
        borrowed: &ObjectHandles<T::Handle>,
    ) {
        drain_received_handles(handles, borrowed, |handle| {
            self.transport.close_received_handle(handle)
        });
    }

    pub fn request_with_handles(
        &self,
        opcode: u16,
        flags: u32,
        payload: &[u8],
        response_payload: &mut [u8],
        handles: &mut ObjectHandles<T::Handle>,
    ) -> Result<usize, ClientError<T::Error>> {
        if payload.len() > protocol::MAX_CONTROL_PAYLOAD_LEN {
            handles.clear();
            return Err(ClientError::RequestTooLarge);
        }
        const SMALL: usize = 256;
        if payload.len() <= SMALL - protocol::HEADER_LEN
            && response_payload.len() <= SMALL - protocol::HEADER_LEN
        {
            self.object_request_frame::<SMALL>(opcode, flags, payload, response_payload, handles)
        } else {
            self.object_request_frame::<{ protocol::CONTROL_MESSAGE_LEN }>(
                opcode, flags, payload, response_payload, handles,
            )
        }
    }

    // Handle discovery can run while libc's allocator is locked. Keep it
    // allocation-free and keep path-sized buffers out of the small RPC frame.
    #[inline(never)]
    fn object_request_frame<const SIZE: usize>(
        &self,
        opcode: u16,
        flags: u32,
        payload: &[u8],
        response_payload: &mut [u8],
        handles: &mut ObjectHandles<T::Handle>,
    ) -> Result<usize, ClientError<T::Error>> {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let mut request_bytes = [0u8; SIZE];
        let request_len = protocol::encode(
            protocol::Header {
                opcode,
                request_id,
                flags,
                payload_len: payload.len() as u32,
                status: protocol::STATUS_OK,
            },
            payload,
            &mut request_bytes,
        )
        .map_err(|error| {
            handles.clear();
            ClientError::Protocol(error)
        })?;

        let mut response_bytes = [0u8; SIZE];
        let response_len = self
            .transport
            .call_with_handles(&request_bytes[..request_len], &mut response_bytes, handles)
            .map_err(ClientError::Transport)?;
        let response_bytes = response_bytes
            .get(..response_len)
            .ok_or(ClientError::ResponseTooLarge)?;
        let (header, payload) = protocol::decode(response_bytes).map_err(ClientError::Protocol)?;
        if header.opcode != protocol::OP_STATUS || header.request_id != request_id {
            return Err(ClientError::MismatchedResponse);
        }
        if matches!(
            opcode,
            protocol::OP_FIFO_WAIT
                | protocol::OP_VOLUME_STATUS_AT
                | protocol::OP_VOLUME_STATUS_HANDLE
                | protocol::OP_CHECK_EXECUTABLE
                | protocol::OP_TERMINAL_PROCESS_FOREGROUND
                | protocol::OP_PROCESS_HAS_TERMINAL
                | protocol::read_scope::OP_CREATE
                | protocol::read_scope::OP_INFO
                | protocol::read_scope::OP_OPEN
                | protocol::read_scope::OP_REGISTER_CHILD
                | protocol::read_scope::OP_SOURCE_INFO
                | protocol::process_domain::OP_CREATE
                | protocol::process_domain::OP_CONTAINS
                | protocol::process_domain::OP_SPAWN
        ) && header.flags != 0
        {
            return Err(ClientError::MismatchedResponse);
        }
        if header.status == protocol::STATUS_MEMORY_ADMISSION_BUSY
            && (!matches!(
                opcode,
                protocol::OP_OPEN_AT | protocol::OP_FTRUNCATE | protocol::OP_TRUNCATE_AT
            )
                || header.flags != 0
                || !payload.is_empty()
                || !handles.is_empty())
        {
            return Err(ClientError::MismatchedResponse);
        }
        if header.status != protocol::STATUS_OK {
            return Err(ClientError::Remote(header.status));
        }
        if payload.len() > response_payload.len() {
            return Err(ClientError::ResponseTooLarge);
        }
        response_payload[..payload.len()].copy_from_slice(payload);
        Ok(payload.len())
    }
}

#[cfg(feature = "endpoint")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointTransport {
    endpoint: mochi_user_platform::handle::Handle,
}

#[cfg(feature = "endpoint")]
impl EndpointTransport {
    pub const fn new(endpoint: mochi_user_platform::handle::Handle) -> Self {
        Self { endpoint }
    }

    pub fn from_launch_context() -> Result<Self, mochi_user_platform::syscall::SysError> {
        mochi_user_platform::handle::inherited(protocol::CONTROL_HANDLE_KEY).map(Self::new)
    }

    pub const fn endpoint(self) -> mochi_user_platform::handle::Handle {
        self.endpoint
    }
}

#[cfg(feature = "endpoint")]
impl Client<EndpointTransport> {
    /// Connects to the inherited POSIX endpoint and registers this process's
    /// authenticated session before returning it to libc/runtime code.
    pub fn from_launch_context() -> Result<Self, ClientError<mochi_user_platform::syscall::SysError>>
    {
        let transport = EndpointTransport::from_launch_context().map_err(ClientError::Transport)?;
        let client = Self::new(transport);
        client.register_session()?;
        Ok(client)
    }
}

#[cfg(feature = "endpoint")]
impl Transport for EndpointTransport {
    type Error = mochi_user_platform::syscall::SysError;

    fn call(&self, request: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        let received = mochi_user_platform::ipc::call(self.endpoint as u64, request, response)?;
        let length = (received & 0xffff_ffff) as usize;
        if length > response.len() {
            return Err(mochi_user_platform::syscall::SysError::from_raw(
                mochi_user_platform::syscall::NativeError::LimitExceeded.into_raw() as i64,
            ));
        }
        Ok(length)
    }
}

#[cfg(feature = "endpoint")]
impl ObjectTransport for EndpointTransport {
    type Handle = mochi_user_platform::handle::Handle;

    fn close_received_handle(&self, handle: Self::Handle) {
        let _ = mochi_user_platform::handle::close(handle);
    }

    fn call_with_handles(
        &self,
        request: &[u8],
        response: &mut [u8],
        handles: &mut ObjectHandles<Self::Handle>,
    ) -> Result<usize, Self::Error> {
        let mut native = mochi_user_platform::ipc::IpcObjectHandles::default();
        native.count = handles.len() as u32;
        for (index, attachment) in handles.iter().enumerate() {
            native.handles[index].handle = attachment.handle;
            native.handles[index].rights = attachment.rights;
        }
        handles.clear();
        let received = mochi_user_platform::ipc::call_object_handles(
            self.endpoint,
            request,
            response,
            &mut native,
        )?;
        let count = usize::try_from(native.count).map_err(|_| {
            mochi_user_platform::syscall::SysError::from_raw(
                mochi_user_platform::syscall::NativeError::LimitExceeded.into_raw() as i64,
            )
        })?;
        if count > MAX_OBJECT_HANDLES || native.delivery_flags != 0 {
            for attachment in native.handles.iter().take(count.min(MAX_OBJECT_HANDLES)) {
                if attachment.handle != 0 {
                    let _ = mochi_user_platform::handle::close(attachment.handle);
                }
            }
            return Err(mochi_user_platform::syscall::SysError::from_raw(
                mochi_user_platform::syscall::EINVAL as i64,
            ));
        }
        for attachment in native.handles.iter().take(count) {
            if attachment.handle == 0 || attachment.reserved != 0 {
                for received in native.handles.iter().take(count) {
                    if received.handle != 0 {
                        let _ = mochi_user_platform::handle::close(received.handle);
                    }
                }
                return Err(mochi_user_platform::syscall::SysError::from_raw(
                    mochi_user_platform::syscall::EINVAL as i64,
                ));
            }
        }
        handles.clear();
        for attachment in native.handles.iter().take(count) {
            handles
                .push(ObjectHandleAttachment {
                    handle: attachment.handle,
                    rights: attachment.rights,
                })
                .map_err(|_| {
                    mochi_user_platform::syscall::SysError::from_raw(
                        mochi_user_platform::syscall::NativeError::LimitExceeded.into_raw() as i64,
                    )
                })?;
        }
        let length = (received & 0xffff_ffff) as usize;
        if length > response.len() {
            return Err(mochi_user_platform::syscall::SysError::from_raw(
                mochi_user_platform::syscall::NativeError::LimitExceeded.into_raw() as i64,
            ));
        }
        Ok(length)
    }
}

/// Minimal endpoint transport for runtimes which cannot depend on the full
/// user platform crate (notably the newlib compatibility runtime).
#[cfg(feature = "syscall-endpoint")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyscallEndpointTransport {
    endpoint: u32,
}

#[cfg(feature = "syscall-endpoint")]
impl SyscallEndpointTransport {
    pub const fn new(endpoint: u32) -> Self {
        Self { endpoint }
    }

    pub fn from_launch_context() -> Result<Self, mochi_user_syscall::SysError> {
        let raw = mochi_user_syscall::call1(
            mochi_user_syscall::SyscallNumber::LaunchHandleGet,
            protocol::CONTROL_HANDLE_KEY,
        )?;
        let endpoint = u32::try_from(raw).map_err(|_| {
            mochi_user_syscall::SysError::from_raw(
                mochi_user_syscall::NativeError::LimitExceeded.into_raw() as i64,
            )
        })?;
        Ok(Self::new(endpoint))
    }

    pub const fn endpoint(self) -> u32 {
        self.endpoint
    }
}

#[cfg(feature = "syscall-endpoint")]
impl Client<SyscallEndpointTransport> {
    /// Connects using only the raw mnu syscall crate, then creates the
    /// authenticated POSIX session for this process.
    pub fn from_syscall_launch_context() -> Result<Self, ClientError<mochi_user_syscall::SysError>>
    {
        let transport =
            SyscallEndpointTransport::from_launch_context().map_err(ClientError::Transport)?;
        let client = Self::new(transport);
        client.register_session()?;
        Ok(client)
    }
}

#[cfg(feature = "syscall-endpoint")]
impl Transport for SyscallEndpointTransport {
    type Error = mochi_user_syscall::SysError;

    fn call(&self, request: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        let received = mochi_user_syscall::call5(
            mochi_user_syscall::SyscallNumber::IpcCall,
            self.endpoint as u64,
            request.as_ptr() as u64,
            request.len() as u64,
            response.as_mut_ptr() as u64,
            response.len() as u64,
        )?;
        let length = (received & 0xffff_ffff) as usize;
        if length > response.len() {
            return Err(mochi_user_syscall::SysError::from_raw(
                mochi_user_syscall::NativeError::LimitExceeded.into_raw() as i64,
            ));
        }
        Ok(length)
    }
}

#[cfg(feature = "syscall-endpoint")]
impl ObjectTransport for SyscallEndpointTransport {
    type Handle = u32;

    fn close_received_handle(&self, handle: Self::Handle) {
        let _ = mochi_user_syscall::call1(
            mochi_user_syscall::SyscallNumber::HandleClose,
            u64::from(handle),
        );
    }

    fn call_with_handles(
        &self,
        request: &[u8],
        response: &mut [u8],
        handles: &mut ObjectHandles<Self::Handle>,
    ) -> Result<usize, Self::Error> {
        let mut native = mochi_user_syscall::IpcObjectHandles::default();
        native.count = handles.len() as u32;
        for (index, attachment) in handles.iter().enumerate() {
            native.handles[index].handle = attachment.handle;
            native.handles[index].rights = attachment.rights;
        }
        handles.clear();
        let received = mochi_user_syscall::call6(
            mochi_user_syscall::SyscallNumber::IpcCallObjectHandles,
            self.endpoint as u64,
            request.as_ptr() as u64,
            request.len() as u64,
            response.as_mut_ptr() as u64,
            response.len() as u64,
            (&mut native as *mut mochi_user_syscall::IpcObjectHandles) as u64,
        )?;
        let count = usize::try_from(native.count).map_err(|_| {
            mochi_user_syscall::SysError::from_raw(
                mochi_user_syscall::NativeError::LimitExceeded.into_raw() as i64,
            )
        })?;
        if count > MAX_OBJECT_HANDLES || native.delivery_flags != 0 {
            close_syscall_attachments(&native, count);
            return Err(mochi_user_syscall::SysError::from_raw(
                mochi_user_syscall::EINVAL as i64,
            ));
        }
        if native
            .handles
            .iter()
            .take(count)
            .any(|attachment| attachment.handle == 0 || attachment.reserved != 0)
        {
            close_syscall_attachments(&native, count);
            return Err(mochi_user_syscall::SysError::from_raw(
                mochi_user_syscall::EINVAL as i64,
            ));
        }
        handles.clear();
        for attachment in native.handles.iter().take(count) {
            handles
                .push(ObjectHandleAttachment {
                    handle: attachment.handle,
                    rights: attachment.rights,
                })
                .map_err(|_| {
                    mochi_user_syscall::SysError::from_raw(
                        mochi_user_syscall::NativeError::LimitExceeded.into_raw() as i64,
                    )
                })?;
        }
        let length = (received & 0xffff_ffff) as usize;
        if length > response.len() {
            return Err(mochi_user_syscall::SysError::from_raw(
                mochi_user_syscall::NativeError::LimitExceeded.into_raw() as i64,
            ));
        }
        Ok(length)
    }
}

#[cfg(feature = "syscall-endpoint")]
fn close_syscall_attachments(native: &mochi_user_syscall::IpcObjectHandles, count: usize) {
    for attachment in native.handles.iter().take(count.min(MAX_OBJECT_HANDLES)) {
        if attachment.handle != 0 {
            let _ = mochi_user_syscall::call1(
                mochi_user_syscall::SyscallNumber::HandleClose,
                attachment.handle as u64,
            );
        }
    }
}

/// Native fast-path backend for descriptors that already contain an object
/// handle. No request is sent to `posix.service` for these operations.
#[cfg(all(feature = "endpoint", feature = "fd-table"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeFileOps;

#[cfg(all(feature = "endpoint", feature = "fd-table"))]
impl fd::HandleOps<mochi_user_platform::handle::Handle> for NativeFileOps {
    type Error = mochi_user_platform::syscall::SysError;

    fn clone_handle(
        &mut self,
        handle: mochi_user_platform::handle::Handle,
        rights: u64,
    ) -> Result<mochi_user_platform::handle::Handle, Self::Error> {
        mochi_user_platform::handle::duplicate(handle, rights)
    }

    fn close_handle(&mut self, handle: mochi_user_platform::handle::Handle) {
        let _ = mochi_user_platform::handle::close(handle);
    }
}

#[cfg(all(feature = "endpoint", feature = "fd-table"))]
impl fd::FileOps<mochi_user_platform::handle::Handle> for NativeFileOps {
    type Error = mochi_user_platform::syscall::SysError;

    fn read(
        &mut self,
        handle: mochi_user_platform::handle::Handle,
        buffer: &mut [u8],
    ) -> Result<usize, Self::Error> {
        mochi_user_platform::handle::read(handle, buffer)
    }

    fn write(
        &mut self,
        handle: mochi_user_platform::handle::Handle,
        buffer: &[u8],
    ) -> Result<usize, Self::Error> {
        mochi_user_platform::handle::write(handle, buffer)
    }

    fn seek(
        &mut self,
        handle: mochi_user_platform::handle::Handle,
        offset: i64,
        basis: fd::SeekBasis,
    ) -> Result<u64, Self::Error> {
        let basis = match basis {
            fd::SeekBasis::Start => mochi_user_platform::handle::HANDLE_SEEK_START,
            fd::SeekBasis::Current => mochi_user_platform::handle::HANDLE_SEEK_CURRENT,
            fd::SeekBasis::End => mochi_user_platform::handle::HANDLE_SEEK_END,
        };
        mochi_user_platform::handle::seek(handle, offset, basis)
    }
}

pub mod loaded_objects;
