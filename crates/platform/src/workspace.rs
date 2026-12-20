use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use mochios_workspace_protocol as protocol;

use crate::syscall::{self, SysError, SysResult};

mod response;

const SERVICE_NAME: &str = "workspace.service";
const TEXT_CONTENT_TYPE: &str = "text/plain;charset=utf-8";
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

pub const ASSOCIATION_ROLE_VIEW: u16 = protocol::ASSOCIATION_ROLE_VIEW;
pub const ASSOCIATION_ROLE_EDIT: u16 = protocol::ASSOCIATION_ROLE_EDIT;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssociationHandler {
    pub bundle_id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlCenterCardRow {
    pub label: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlCenterCard {
    pub bundle_id: String,
    pub item_id: String,
    pub title: String,
    pub rows: Vec<ControlCenterCardRow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notification {
    pub id: u64,
    pub created_at: u64,
    pub read: bool,
    pub bundle_id: String,
    pub title: String,
    pub body: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotificationSettings {
    pub focus_enabled: bool,
    pub disabled_bundle_ids: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilePanelMode {
    Open,
    Edit,
    Save,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilePanelOptions<'a> {
    pub mode: FilePanelMode,
    pub title: &'a str,
    pub initial_directory: &'a str,
    pub suggested_name: &'a str,
    pub allowed_content_types: &'a [&'a str],
    pub executable: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilePanelSelection {
    pub token: [u8; protocol::FILE_PANEL_TOKEN_LEN],
    pub path: String,
}

/// Owns the exact selected file. Dropping a selection closes its native Handle.
/// It grants no authority over a pathname, parent directory or sibling file.
#[derive(Debug)]
pub struct FilePanelObject {
    pub token: [u8; protocol::FILE_PANEL_TOKEN_LEN],
    pub path: String,
    pub handle: crate::handle::Handle,
    pub rights: u64,
    pub target: Option<FileTarget>,
}

/// A file returned by a save transaction; it owns no pathname authority.
#[derive(Debug)]
pub struct NativeFile { pub handle: crate::handle::Handle, pub rights: u64 }
impl Drop for NativeFile { fn drop(&mut self) { if self.handle != 0 { let _ = crate::handle::close(self.handle); } } }

/// Native authority for replacing one selected directory entry. Requests carry
/// this object as an IPC attachment, never as an inline ID or path string.
#[derive(Debug)]
pub struct FileTarget { handle: crate::handle::Handle, broker: u32 }
impl Drop for FileTarget { fn drop(&mut self) { let _ = crate::handle::close(self.handle); } }
impl FileTarget {
    pub fn begin(&self) -> SysResult<NativeFile> { self.request(protocol::OP_FILE_TARGET_BEGIN)?.ok_or_else(invalid) }
    pub fn commit(&self) -> SysResult<()> { self.request(protocol::OP_FILE_TARGET_COMMIT).map(|_| ()) }
    pub fn abort(&self) -> SysResult<()> { self.request(protocol::OP_FILE_TARGET_ABORT).map(|_| ()) }
    fn request(&self, opcode: u16) -> SysResult<Option<NativeFile>> {
        let id = request_id();
        let mut request = [0; protocol::HEADER_LEN];
        protocol::encode(opcode, id, 0, &[], &mut request).map_err(|_| invalid())?;
        let mut reply = [0; protocol::HEADER_LEN + 24];
        let mut objects = crate::ipc::IpcObjectHandles::default();
        objects.count = 1;
        objects.handles[0] = crate::ipc::IpcObjectHandle { handle: self.handle, reserved: 0, rights: crate::handle::HANDLE_RIGHT_CONTROL };
        let received = crate::ipc::call_object_handles(self.broker, &request, &mut reply, &mut objects);
        // On a failed exchange the original attachment is still borrowed.
        if received.is_err() && objects.handles[0].handle == self.handle {
            objects = Default::default();
        }
        let result = (|| {
            let size = received? as u32 as usize;
            let message = protocol::decode(reply.get(..size).ok_or_else(invalid)?).map_err(|_| invalid())?;
            if message.request_id != id || !objects.is_user_delivery() { return Err(invalid()); }
            if opcode != protocol::OP_FILE_TARGET_BEGIN {
                if objects.count != 0 { return Err(invalid()); }
                status(message)?;
                return Ok(None);
            }
            if message.opcode == protocol::OP_STATUS { status(message)?; return Err(invalid()); }
            let file = objects.handles[0];
            let required = crate::handle::HANDLE_RIGHT_READ | crate::handle::HANDLE_RIGHT_WRITE | crate::handle::HANDLE_RIGHT_SEEK | crate::handle::HANDLE_RIGHT_DUPLICATE | crate::handle::HANDLE_RIGHT_TRANSFER;
            if message.opcode != protocol::OP_FILE_TARGET_FILE || !message.payload.is_empty() || objects.count != 1 || file.handle == 0 || file.reserved != 0 || file.rights != required { return Err(invalid()); }
            objects.handles[0].handle = 0;
            Ok(Some(NativeFile { handle: file.handle, rights: file.rights }))
        })();
        for object in objects.handles.iter().take((objects.count as usize).min(objects.handles.len())) {
            if object.handle != 0 { let _ = crate::handle::close(object.handle); }
        }
        result
    }
}

impl Drop for FilePanelObject {
    fn drop(&mut self) {
        if self.handle != 0 {
            let _ = crate::handle::close(self.handle);
        }
    }
}

/// Show the existing system picker and receive an owned file, without an
/// ambient filesystem capability. Cancel and error replies must contain no
/// Handles; malformed replies reclaim every received reference.
pub fn file_panel_object(options: FilePanelOptions<'_>) -> SysResult<Option<FilePanelObject>> {
    let mut payload = vec![0u8; protocol::MAX_MESSAGE_LEN - protocol::HEADER_LEN];
    if options.allowed_content_types.iter().any(|s| s.is_empty() || s.len() > protocol::MAX_CONTENT_TYPE_LEN || s.as_bytes().contains(&0x1f)) {
        return Err(invalid());
    }
    let content_types = options.allowed_content_types.join("\x1f");
    let length = protocol::encode_file_panel_request(protocol::FilePanelRequest {
        mode: match options.mode { FilePanelMode::Open => protocol::FILE_PANEL_MODE_OPEN, FilePanelMode::Edit => protocol::FILE_PANEL_MODE_EDIT, FilePanelMode::Save => protocol::FILE_PANEL_MODE_SAVE },
        title: options.title, initial_directory: options.initial_directory,
        suggested_name: options.suggested_name, allowed_content_types: &content_types,
        executable: options.executable,
    }, &mut payload).map_err(|_| invalid())?;
    let id = request_id();
    let mut request = vec![0; protocol::HEADER_LEN + length];
    protocol::encode(protocol::OP_FILE_PANEL_OBJECT, id, 0, &payload[..length], &mut request).map_err(|_| invalid())?;
    let mut reply = vec![0; protocol::MAX_MESSAGE_LEN];
    let mut handles = crate::ipc::IpcObjectHandles::default();
    let broker = u32::try_from(service()?).map_err(|_| invalid())?;
    let result = (|| {
        let size = crate::ipc::call_object_handles(broker, &request, &mut reply, &mut handles)? as u32 as usize;
        let message = protocol::decode(reply.get(..size).ok_or_else(invalid)?).map_err(|_| invalid())?;
        if message.request_id != id || !handles.is_user_delivery() { return Err(invalid()); }
        if message.opcode == protocol::OP_STATUS { status(message)?; return Err(invalid()); }
        if message.opcode != protocol::OP_FILE_PANEL_RESULT { return Err(invalid()); }
        let selection = protocol::decode_file_panel_result(message.payload).map_err(|_| invalid())?;
        if selection.status != 0 {
            if handles.count != 0 { return Err(invalid()); }
            return if selection.status == 1 { Ok(None) } else { Err(response::status_error(selection.status)) };
        }
        let has_target = response::panel_handles(options.mode, &handles)?;
        let object = handles.handles[0];
        let target = if has_target {
            let target = handles.handles[1];
            Some(FileTarget { handle: target.handle, broker })
        } else { None };
        handles.handles[0].handle = 0;
        if has_target { handles.handles[1].handle = 0; }
        Ok(Some(FilePanelObject { token: selection.token, path: selection.path.into(), handle: object.handle, rights: object.rights, target }))
    })();
    for object in handles.handles.iter().take((handles.count as usize).min(handles.handles.len())) {
        if object.handle != 0 { let _ = crate::handle::close(object.handle); }
    }
    result
}

fn invalid() -> SysError {
    SysError::from_raw(syscall::EINVAL as i64)
}

fn request_id() -> u64 {
    NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed).max(1)
}

fn service() -> SysResult<u64> {
    for _ in 0..32 {
        if let Ok(service) = crate::process::find_by_name(SERVICE_NAME) {
            return Ok(service);
        }
        crate::thread::yield_now();
    }
    crate::process::find_by_name(SERVICE_NAME)
}

fn call<'a>(opcode: u16, payload: &[u8], reply: &'a mut [u8]) -> SysResult<protocol::Message<'a>> {
    let id = request_id();
    let mut request = vec![0u8; protocol::HEADER_LEN + payload.len()];
    let length = protocol::encode(opcode, id, 0, payload, &mut request).map_err(|_| invalid())?;
    // IPC call results pack the sender endpoint into the upper 32 bits and
    // the copied byte count into the lower 32 bits. Treating the whole value
    // as a length makes every successful service reply look out of bounds.
    let received =
        (crate::ipc::call(service()?, &request[..length], reply)? & 0xffff_ffff) as usize;
    let message =
        protocol::decode(reply.get(..received).ok_or_else(invalid)?).map_err(|_| invalid())?;
    if message.request_id != id {
        return Err(invalid());
    }
    Ok(message)
}

fn call_with_object_handle<'a>(
    opcode: u16,
    payload: &[u8],
    reply: &'a mut [u8],
    handle: crate::handle::Handle,
    rights: u64,
) -> SysResult<protocol::Message<'a>> {
    let id = request_id();
    let mut request = vec![0u8; protocol::HEADER_LEN + payload.len()];
    let length = protocol::encode(opcode, id, 0, payload, &mut request).map_err(|_| invalid())?;
    let mut handles = crate::ipc::IpcObjectHandles::default();
    handles.count = 1;
    handles.handles[0] = crate::ipc::IpcObjectHandle {
        handle,
        reserved: 0,
        rights,
    };
    let endpoint = u32::try_from(service()?).map_err(|_| invalid())?;
    let received =
        (crate::ipc::call_object_handles(endpoint, &request[..length], reply, &mut handles)?
            & 0xffff_ffff) as usize;
    let message =
        protocol::decode(reply.get(..received).ok_or_else(invalid)?).map_err(|_| invalid())?;
    if message.request_id != id {
        return Err(invalid());
    }
    Ok(message)
}

fn status(message: protocol::Message<'_>) -> SysResult<(u64, u64)> {
    let (status, generation, value) = protocol::decode_status(message).map_err(|_| invalid())?;
    if status != 0 {
        return Err(response::status_error(status));
    }
    Ok((generation, value))
}

pub fn register_application(endpoint: u64) -> SysResult<()> {
    let mut reply = [0u8; protocol::HEADER_LEN + 24];
    status(call(
        protocol::OP_APPLICATION_REGISTER,
        &endpoint.to_le_bytes(),
        &mut reply,
    )?)?;
    Ok(())
}

pub fn activate_application(process_id: u64) -> SysResult<()> {
    let mut reply = [0u8; protocol::HEADER_LEN + 24];
    status(call(
        protocol::OP_APPLICATION_ACTIVATE,
        &process_id.to_le_bytes(),
        &mut reply,
    )?)?;
    Ok(())
}

/// Resolve an installed application through the current user's Workspace and
/// launch it through the common capability authorization path.
pub fn launch_application(package_id: &str) -> SysResult<u64> {
    if package_id.is_empty() || package_id.len() > protocol::MAX_BUNDLE_ID_LEN
        || !package_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    { return Err(invalid()); }
    launch_request(protocol::OP_APPLICATION_LAUNCH, package_id.as_bytes())
}

pub fn refresh_control_center_card(bundle: &str, item: &str) -> SysResult<u64> {
    if bundle.is_empty() || bundle.len() > protocol::MAX_BUNDLE_ID_LEN
        || item.is_empty() || item.len() > protocol::MAX_CONTROL_CENTER_ITEM_ID_LEN
        || !bundle.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        || !item.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    { return Err(invalid()); }
    let mut request = bundle.as_bytes().to_vec();
    request.push(0);
    request.extend_from_slice(item.as_bytes());
    launch_request(protocol::OP_CONTROL_CENTER_CARD_REFRESH, &request)
}

fn launch_request(opcode: u16, payload: &[u8]) -> SysResult<u64> {
    let endpoint = service()?;
    let before = crate::execution_peer::capture_builtin(endpoint, b"org.mochios.workspace")?;
    let id = request_id();
    let mut request = vec![0; protocol::HEADER_LEN + payload.len()];
    let length = protocol::encode(opcode, id, 0, payload, &mut request)
        .map_err(|_| invalid())?;
    let mut reply = [0; protocol::HEADER_LEN + 24];
    let received = crate::ipc::call(endpoint, &request[..length], &mut reply)?;
    let after = crate::execution_peer::capture_builtin(endpoint, b"org.mochios.workspace")?;
    if before.image != after.image || received >> 32 != endpoint { return Err(invalid()); }
    let message = protocol::decode(reply.get(..received as u32 as usize).ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    if message.request_id != id { return Err(invalid()); }
    status(message).map(|(_, pid)| pid)
}

pub fn register_control_center_card(card: &ControlCenterCard) -> SysResult<()> {
    let body = card
        .rows
        .iter()
        .map(|row| {
            if row
                .label
                .chars()
                .any(|character| matches!(character, '\n' | '\x1f'))
                || row
                    .value
                    .chars()
                    .any(|character| matches!(character, '\n' | '\x1f'))
            {
                return Err(invalid());
            }
            Ok(alloc::format!("{}\x1f{}", row.label, row.value))
        })
        .collect::<SysResult<Vec<_>>>()?
        .join("\n");
    let mut payload = vec![0u8; protocol::MAX_MESSAGE_LEN - protocol::HEADER_LEN];
    let length = protocol::encode_control_center_card(
        protocol::ControlCenterCard {
            bundle_id: &card.bundle_id,
            item_id: &card.item_id,
            title: &card.title,
            body: &body,
        },
        &mut payload,
    )
    .map_err(|_| invalid())?;
    let mut reply = [0u8; protocol::HEADER_LEN + 24];
    status(call(
        protocol::OP_CONTROL_CENTER_CARD_REGISTER,
        &payload[..length],
        &mut reply,
    )?)?;
    Ok(())
}

pub fn control_center_cards() -> SysResult<Vec<ControlCenterCard>> {
    let mut reply = vec![0u8; protocol::MAX_MESSAGE_LEN];
    let message = call(protocol::OP_CONTROL_CENTER_CARD_SNAPSHOT, &[], &mut reply)?;
    if message.opcode != protocol::OP_CONTROL_CENTER_CARD_SNAPSHOT_RESULT
        || message.payload.len() < 4
    {
        return Err(invalid());
    }
    let count = protocol::read_u16(message.payload, 0).map_err(|_| invalid())? as usize;
    if count > protocol::MAX_CONTROL_CENTER_CARDS
        || protocol::read_u16(message.payload, 2).map_err(|_| invalid())? != 0
    {
        return Err(invalid());
    }
    let mut cards = Vec::with_capacity(count);
    let mut offset = 4;
    for _ in 0..count {
        let length = protocol::read_u32(message.payload, offset).map_err(|_| invalid())? as usize;
        offset = offset.checked_add(4).ok_or_else(invalid)?;
        let end = offset.checked_add(length).ok_or_else(invalid)?;
        let wire = protocol::decode_control_center_card(
            message.payload.get(offset..end).ok_or_else(invalid)?,
        )
        .map_err(|_| invalid())?;
        let rows = wire
            .body
            .lines()
            .map(|line| {
                let (label, value) = line.split_once('\x1f').ok_or_else(invalid)?;
                if label.is_empty() || value.is_empty() {
                    return Err(invalid());
                }
                Ok(ControlCenterCardRow {
                    label: label.to_string(),
                    value: value.to_string(),
                })
            })
            .collect::<SysResult<Vec<_>>>()?;
        cards.push(ControlCenterCard {
            bundle_id: wire.bundle_id.to_string(),
            item_id: wire.item_id.to_string(),
            title: wire.title.to_string(),
            rows,
        });
        offset = end;
    }
    if offset != message.payload.len() {
        return Err(invalid());
    }
    Ok(cards)
}

pub fn post_notification(bundle_id: &str, title: &str, body: &str) -> SysResult<u64> {
    let mut payload = vec![0u8; protocol::MAX_MESSAGE_LEN - protocol::HEADER_LEN];
    let length = protocol::encode_notification(
        protocol::Notification {
            id: 0,
            created_at: 0,
            read: false,
            bundle_id,
            title,
            body,
        },
        &mut payload,
    )
    .map_err(|_| invalid())?;
    let mut reply = [0u8; protocol::HEADER_LEN + 24];
    let (_, id) = status(call(
        protocol::OP_NOTIFICATION_POST,
        &payload[..length],
        &mut reply,
    )?)?;
    Ok(id)
}

pub fn notifications() -> SysResult<Vec<Notification>> {
    let mut reply = vec![0u8; protocol::MAX_MESSAGE_LEN];
    let message = call(protocol::OP_NOTIFICATION_SNAPSHOT, &[], &mut reply)?;
    if message.opcode != protocol::OP_NOTIFICATION_SNAPSHOT_RESULT || message.payload.len() < 4 {
        return Err(invalid());
    }
    let count = protocol::read_u16(message.payload, 0).map_err(|_| invalid())? as usize;
    if count > protocol::MAX_NOTIFICATIONS
        || protocol::read_u16(message.payload, 2).map_err(|_| invalid())? != 0
    {
        return Err(invalid());
    }
    let mut notifications = Vec::with_capacity(count);
    let mut offset = 4;
    for _ in 0..count {
        let length = protocol::read_u32(message.payload, offset).map_err(|_| invalid())? as usize;
        offset = offset.checked_add(4).ok_or_else(invalid)?;
        let end = offset.checked_add(length).ok_or_else(invalid)?;
        let wire =
            protocol::decode_notification(message.payload.get(offset..end).ok_or_else(invalid)?)
                .map_err(|_| invalid())?;
        notifications.push(Notification {
            id: wire.id,
            created_at: wire.created_at,
            read: wire.read,
            bundle_id: wire.bundle_id.to_string(),
            title: wire.title.to_string(),
            body: wire.body.to_string(),
        });
        offset = end;
    }
    if offset != message.payload.len() {
        return Err(invalid());
    }
    Ok(notifications)
}

pub fn notification_settings() -> SysResult<NotificationSettings> {
    let mut reply = vec![0u8; protocol::HEADER_LEN + protocol::MAX_NOTIFICATION_SETTINGS_LEN];
    let message = call(protocol::OP_NOTIFICATION_SETTINGS_SNAPSHOT, &[], &mut reply)?;
    if message.opcode != protocol::OP_NOTIFICATION_SETTINGS_SNAPSHOT_RESULT {
        return Err(invalid());
    }
    let settings =
        protocol::decode_notification_settings(message.payload).map_err(|_| invalid())?;
    Ok(NotificationSettings {
        focus_enabled: settings.focus_enabled,
        disabled_bundle_ids: settings
            .disabled_bundle_ids
            .lines()
            .map(ToString::to_string)
            .collect(),
    })
}

pub fn set_notification_focus_enabled(enabled: bool) -> SysResult<()> {
    let mut reply = [0u8; protocol::HEADER_LEN + 24];
    status(call(
        protocol::OP_NOTIFICATION_FOCUS_SET,
        &[u8::from(enabled)],
        &mut reply,
    )?)?;
    Ok(())
}

pub fn set_application_notifications_enabled(bundle_id: &str, enabled: bool) -> SysResult<()> {
    let mut payload = vec![0u8; 1 + protocol::MAX_BUNDLE_ID_LEN];
    let length = protocol::encode_notification_application_setting(
        protocol::NotificationApplicationSetting { enabled, bundle_id },
        &mut payload,
    )
    .map_err(|_| invalid())?;
    let mut reply = [0u8; protocol::HEADER_LEN + 24];
    status(call(
        protocol::OP_NOTIFICATION_APPLICATION_SET,
        &payload[..length],
        &mut reply,
    )?)?;
    Ok(())
}

fn notification_command(opcode: u16, id: Option<u64>) -> SysResult<()> {
    let payload = id.map(u64::to_le_bytes);
    let mut reply = [0u8; protocol::HEADER_LEN + 24];
    status(call(
        opcode,
        payload.as_ref().map_or(&[], |bytes| bytes.as_slice()),
        &mut reply,
    )?)?;
    Ok(())
}

pub fn mark_all_notifications_read() -> SysResult<()> {
    notification_command(protocol::OP_NOTIFICATION_MARK_ALL_READ, None)
}

pub fn remove_notification(id: u64) -> SysResult<()> {
    notification_command(protocol::OP_NOTIFICATION_REMOVE, Some(id))
}

pub fn clear_notifications() -> SysResult<()> {
    notification_command(protocol::OP_NOTIFICATION_CLEAR, None)
}

pub fn set_clipboard(content_type: &str, bytes: &[u8]) -> SysResult<()> {
    if content_type.is_empty()
        || content_type.len() > protocol::MAX_CONTENT_TYPE_LEN
        || bytes.len() > protocol::MAX_CLIPBOARD_BYTES
    {
        return Err(invalid());
    }
    let mut begin = Vec::with_capacity(16 + content_type.len());
    begin.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    begin.extend_from_slice(&(content_type.len() as u16).to_le_bytes());
    begin.extend_from_slice(&[0; 6]);
    begin.extend_from_slice(content_type.as_bytes());
    let mut small_reply = [0u8; protocol::HEADER_LEN + 24];
    let (_, transaction) = status(call(
        protocol::OP_CLIPBOARD_SET_BEGIN,
        &begin,
        &mut small_reply,
    )?)?;

    for (index, chunk) in bytes.chunks(protocol::MAX_CHUNK_BYTES).enumerate() {
        let offset = index.saturating_mul(protocol::MAX_CHUNK_BYTES);
        let mut payload = Vec::with_capacity(16 + chunk.len());
        payload.extend_from_slice(&transaction.to_le_bytes());
        payload.extend_from_slice(&(offset as u64).to_le_bytes());
        payload.extend_from_slice(chunk);
        status(call(
            protocol::OP_CLIPBOARD_SET_CHUNK,
            &payload,
            &mut small_reply,
        )?)?;
    }

    let transaction = transaction.to_le_bytes();
    status(call(
        protocol::OP_CLIPBOARD_SET_COMMIT,
        &transaction,
        &mut small_reply,
    )?)?;
    Ok(())
}

pub fn set_clipboard_text(text: &str) -> SysResult<()> {
    set_clipboard(TEXT_CONTENT_TYPE, text.as_bytes())
}

pub fn clipboard() -> SysResult<Option<(String, Vec<u8>)>> {
    let mut metadata_reply = vec![0u8; protocol::MAX_MESSAGE_LEN];
    let metadata = call(protocol::OP_CLIPBOARD_SNAPSHOT, &[], &mut metadata_reply)?;
    if metadata.opcode != protocol::OP_CLIPBOARD_METADATA || metadata.payload.len() < 24 {
        return Err(invalid());
    }
    let generation = protocol::read_u64(metadata.payload, 0).map_err(|_| invalid())?;
    let total = usize::try_from(protocol::read_u64(metadata.payload, 8).map_err(|_| invalid())?)
        .map_err(|_| invalid())?;
    let content_type_len =
        protocol::read_u16(metadata.payload, 16).map_err(|_| invalid())? as usize;
    if total > protocol::MAX_CLIPBOARD_BYTES || metadata.payload.len() != 24 + content_type_len {
        return Err(invalid());
    }
    if generation == 0 {
        return Ok(None);
    }
    let content_type = core::str::from_utf8(&metadata.payload[24..])
        .map_err(|_| invalid())?
        .to_string();
    let mut bytes = Vec::with_capacity(total);
    let mut reply = vec![0u8; protocol::MAX_MESSAGE_LEN];
    while bytes.len() < total {
        let wanted = (total - bytes.len()).min(protocol::MAX_CHUNK_BYTES);
        let mut payload = [0u8; 24];
        payload[..8].copy_from_slice(&generation.to_le_bytes());
        payload[8..16].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        payload[16..20].copy_from_slice(&(wanted as u32).to_le_bytes());
        let chunk = call(protocol::OP_CLIPBOARD_READ, &payload, &mut reply)?;
        if chunk.opcode != protocol::OP_CLIPBOARD_CHUNK || chunk.payload.len() < 16 {
            return Err(invalid());
        }
        if protocol::read_u64(chunk.payload, 0).map_err(|_| invalid())? != generation
            || protocol::read_u64(chunk.payload, 8).map_err(|_| invalid())? != bytes.len() as u64
            || chunk.payload.len() == 16
        {
            return Err(invalid());
        }
        bytes.extend_from_slice(&chunk.payload[16..]);
    }
    Ok(Some((content_type, bytes)))
}

pub fn clipboard_text() -> SysResult<Option<String>> {
    let Some((content_type, bytes)) = clipboard()? else {
        return Ok(None);
    };
    if !content_type.eq_ignore_ascii_case(TEXT_CONTENT_TYPE)
        && !content_type.eq_ignore_ascii_case("text/plain")
    {
        return Ok(None);
    }
    String::from_utf8(bytes).map(Some).map_err(|_| invalid())
}

pub fn set_association(
    extension: &str,
    content_type: &str,
    bundle_id: &str,
    roles: u16,
) -> SysResult<()> {
    validate_association_key(extension, content_type, roles)?;
    if bundle_id.is_empty() || bundle_id.len() > protocol::MAX_BUNDLE_ID_LEN {
        return Err(invalid());
    }
    let mut payload =
        Vec::with_capacity(8 + extension.len() + content_type.len() + bundle_id.len());
    payload.extend_from_slice(&roles.to_le_bytes());
    payload.extend_from_slice(&(extension.len() as u16).to_le_bytes());
    payload.extend_from_slice(&(content_type.len() as u16).to_le_bytes());
    payload.extend_from_slice(&(bundle_id.len() as u16).to_le_bytes());
    payload.extend_from_slice(extension.as_bytes());
    payload.extend_from_slice(content_type.as_bytes());
    payload.extend_from_slice(bundle_id.as_bytes());
    let mut reply = [0u8; protocol::HEADER_LEN + 24];
    status(call(protocol::OP_ASSOCIATION_REQUEST, &payload, &mut reply)?)?;
    Ok(())
}

pub fn remove_association(extension: &str, content_type: &str, roles: u16) -> SysResult<()> {
    validate_association_key(extension, content_type, roles)?;
    let payload = association_key(extension, content_type, roles);
    let mut reply = [0u8; protocol::HEADER_LEN + 24];
    status(call(protocol::OP_ASSOCIATION_REMOVE_REQUEST, &payload, &mut reply)?)?;
    Ok(())
}

pub fn resolve_association(extension: &str, content_type: &str, roles: u16) -> SysResult<String> {
    validate_association_key(extension, content_type, roles)?;
    let payload = association_key(extension, content_type, roles);
    let mut reply = vec![0u8; protocol::MAX_MESSAGE_LEN];
    let result = call(protocol::OP_ASSOCIATION_RESOLVE, &payload, &mut reply)?;
    if result.opcode == protocol::OP_STATUS {
        status(result)?;
        return Err(invalid());
    }
    if result.opcode != protocol::OP_ASSOCIATION_RESULT || result.payload.len() < 8 {
        return Err(invalid());
    }
    let bundle_len = protocol::read_u16(result.payload, 2).map_err(|_| invalid())? as usize;
    if result.payload.len() != 8 + bundle_len {
        return Err(invalid());
    }
    core::str::from_utf8(&result.payload[8..])
        .map(str::to_string)
        .map_err(|_| invalid())
}

pub fn association_handlers(
    extension: &str,
    content_type: &str,
    roles: u16,
) -> SysResult<Vec<AssociationHandler>> {
    validate_association_key(extension, content_type, roles)?;
    let payload = association_key(extension, content_type, roles);
    let mut reply = vec![0u8; protocol::MAX_MESSAGE_LEN];
    let result = call(protocol::OP_ASSOCIATION_HANDLERS, &payload, &mut reply)?;
    if result.opcode == protocol::OP_STATUS {
        status(result)?;
        return Err(invalid());
    }
    if result.opcode != protocol::OP_ASSOCIATION_HANDLERS_RESULT || result.payload.len() < 8 {
        return Err(invalid());
    }
    let count = protocol::read_u16(result.payload, 0).map_err(|_| invalid())? as usize;
    if count > protocol::MAX_ASSOCIATION_HANDLERS {
        return Err(invalid());
    }
    let mut offset = 8usize;
    let mut handlers = Vec::with_capacity(count);
    for _ in 0..count {
        let bundle_len =
            protocol::read_u16(result.payload, offset).map_err(|_| invalid())? as usize;
        let name_len =
            protocol::read_u16(result.payload, offset + 2).map_err(|_| invalid())? as usize;
        offset = offset.checked_add(4).ok_or_else(invalid)?;
        let end = offset
            .checked_add(bundle_len)
            .and_then(|value| value.checked_add(name_len))
            .ok_or_else(invalid)?;
        let bytes = result.payload.get(offset..end).ok_or_else(invalid)?;
        let bundle_id = core::str::from_utf8(&bytes[..bundle_len])
            .map_err(|_| invalid())?
            .to_string();
        let name = core::str::from_utf8(&bytes[bundle_len..])
            .map_err(|_| invalid())?
            .to_string();
        if bundle_id.is_empty()
            || bundle_id.len() > protocol::MAX_BUNDLE_ID_LEN
            || name.is_empty()
            || name.len() > protocol::MAX_HANDLER_NAME_LEN
        {
            return Err(invalid());
        }
        handlers.push(AssociationHandler { bundle_id, name });
        offset = end;
    }
    if offset != result.payload.len() {
        return Err(invalid());
    }
    Ok(handlers)
}

pub fn open_document_object_with(
    path: &str,
    content_type: &str,
    bundle_id: &str,
    roles: u16,
    handle: crate::handle::Handle,
    rights: u64,
) -> SysResult<u64> {
    let required_rights = crate::handle::HANDLE_RIGHT_READ
        | crate::handle::HANDLE_RIGHT_SEEK
        | crate::handle::HANDLE_RIGHT_TRANSFER;
    if path.is_empty()
        || path.len() > protocol::MAX_PATH_LEN
        || content_type.is_empty()
        || content_type.len() > protocol::MAX_CONTENT_TYPE_LEN
        || bundle_id.len() > protocol::MAX_BUNDLE_ID_LEN
        || roles == 0
        || roles & !protocol::ASSOCIATION_ROLE_ALL != 0
        || handle == 0
        || rights & required_rights != required_rights
    {
        return Err(invalid());
    }
    let mut payload = Vec::with_capacity(8 + path.len() + content_type.len() + bundle_id.len());
    payload.extend_from_slice(&roles.to_le_bytes());
    payload.extend_from_slice(&(path.len() as u16).to_le_bytes());
    payload.extend_from_slice(&(content_type.len() as u16).to_le_bytes());
    payload.extend_from_slice(&(bundle_id.len() as u16).to_le_bytes());
    payload.extend_from_slice(path.as_bytes());
    payload.extend_from_slice(content_type.as_bytes());
    payload.extend_from_slice(bundle_id.as_bytes());
    let mut reply = [0u8; protocol::HEADER_LEN + 24];
    let (_, process_id) = status(call_with_object_handle(
        protocol::OP_DOCUMENT_OPEN,
        &payload,
        &mut reply,
        handle,
        required_rights,
    )?)?;
    Ok(process_id)
}

/// Starts a workspace-owned file-panel transaction. The returned selection
/// must be acknowledged with [`file_panel_finish`].
pub fn file_panel_begin(options: FilePanelOptions<'_>) -> SysResult<Option<FilePanelSelection>> {
    if options.allowed_content_types.iter().any(|value| {
        value.is_empty()
            || value.len() > protocol::MAX_CONTENT_TYPE_LEN
            || value.as_bytes().contains(&0x1f)
    }) {
        return Err(invalid());
    }
    let content_types = options.allowed_content_types.join("\x1f");
    let request = protocol::FilePanelRequest {
        mode: match options.mode {
            FilePanelMode::Open => protocol::FILE_PANEL_MODE_OPEN,
            FilePanelMode::Edit => protocol::FILE_PANEL_MODE_EDIT,
            FilePanelMode::Save => protocol::FILE_PANEL_MODE_SAVE,
        },
        title: options.title,
        initial_directory: options.initial_directory,
        suggested_name: options.suggested_name,
        allowed_content_types: &content_types,
        executable: options.executable,
    };
    let mut payload = vec![0u8; protocol::MAX_MESSAGE_LEN - protocol::HEADER_LEN];
    let length =
        protocol::encode_file_panel_request(request, &mut payload).map_err(|_| invalid())?;
    let mut reply = vec![0u8; protocol::MAX_MESSAGE_LEN];
    let result = call(protocol::OP_FILE_PANEL, &payload[..length], &mut reply)?;
    if result.opcode == protocol::OP_STATUS {
        status(result)?;
        return Err(invalid());
    }
    if result.opcode != protocol::OP_FILE_PANEL_RESULT {
        return Err(invalid());
    }
    let result = protocol::decode_file_panel_result(result.payload).map_err(|_| invalid())?;
    decode_file_panel_selection(result)
}

fn decode_file_panel_selection(
    result: protocol::FilePanelResult<'_>,
) -> SysResult<Option<FilePanelSelection>> {
    match result.status {
        0 => Ok(Some(FilePanelSelection {
            token: result.token,
            path: result.path.to_string(),
        })),
        1 => Ok(None),
        status => Err(response::status_error(status)),
    }
}

/// Waits for another selection from an existing panel after the application
/// rejected a previous selection.
pub fn file_panel_retry(
    token: [u8; protocol::FILE_PANEL_TOKEN_LEN],
) -> SysResult<Option<FilePanelSelection>> {
    let mut reply = vec![0u8; protocol::MAX_MESSAGE_LEN];
    let result = call(protocol::OP_FILE_PANEL_RETRY, &token, &mut reply)?;
    if result.opcode == protocol::OP_STATUS {
        status(result)?;
        return Err(invalid());
    }
    if result.opcode != protocol::OP_FILE_PANEL_RESULT {
        return Err(invalid());
    }
    decode_file_panel_selection(
        protocol::decode_file_panel_result(result.payload).map_err(|_| invalid())?,
    )
}

/// Reports whether the application operation for a selected path succeeded.
/// A failure keeps the picker open so the user can correct the destination.
pub fn file_panel_finish(
    token: [u8; protocol::FILE_PANEL_TOKEN_LEN],
    succeeded: bool,
) -> SysResult<()> {
    file_panel_finish_with_error(token, if succeeded { None } else { Some("") })
}

pub fn file_panel_finish_with_error(
    token: [u8; protocol::FILE_PANEL_TOKEN_LEN],
    error: Option<&str>,
) -> SysResult<()> {
    let failed = error.is_some();
    let mut error = error.unwrap_or_default();
    if error.len() > protocol::MAX_FILE_PANEL_ERROR_LEN {
        let mut end = protocol::MAX_FILE_PANEL_ERROR_LEN;
        while !error.is_char_boundary(end) {
            end -= 1;
        }
        error = &error[..end];
    }
    let finish = protocol::FilePanelFinish {
        token,
        status: if failed { 1 } else { 0 },
        error,
    };
    let mut payload = vec![0u8; protocol::FILE_PANEL_FINISH_PREFIX_LEN + finish.error.len()];
    let length = protocol::encode_file_panel_finish(finish, &mut payload).map_err(|_| invalid())?;
    let mut reply = [0u8; protocol::HEADER_LEN + 24];
    status(call(
        protocol::OP_FILE_PANEL_FINISH,
        &payload[..length],
        &mut reply,
    )?)?;
    Ok(())
}

/// Compatibility helper for clients that only select a path and do not run an
/// operation which can fail.
pub fn file_panel(options: FilePanelOptions<'_>) -> SysResult<Option<String>> {
    let Some(selection) = file_panel_begin(options)? else {
        return Ok(None);
    };
    file_panel_finish(selection.token, true)?;
    Ok(Some(selection.path))
}

fn validate_association_key(extension: &str, content_type: &str, roles: u16) -> SysResult<()> {
    if (extension.is_empty() && content_type.is_empty())
        || extension.len() > protocol::MAX_EXTENSION_LEN
        || content_type.len() > protocol::MAX_CONTENT_TYPE_LEN
        || roles == 0
        || roles & !protocol::ASSOCIATION_ROLE_ALL != 0
    {
        return Err(invalid());
    }
    Ok(())
}

fn association_key(extension: &str, content_type: &str, roles: u16) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8 + extension.len() + content_type.len());
    payload.extend_from_slice(&roles.to_le_bytes());
    payload.extend_from_slice(&(extension.len() as u16).to_le_bytes());
    payload.extend_from_slice(&(content_type.len() as u16).to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(extension.as_bytes());
    payload.extend_from_slice(content_type.as_bytes());
    payload
}
