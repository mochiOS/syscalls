//! 管理端点は通常のボリュームと独立して委譲する。機器 ID 単独で接続できない。
use crate::{
    domain::Connection,
    handle,
    syscall::{EINVAL, EIO, SysError, SysResult},
};
use alloc::vec;
use mnu_abi::{DeviceControlRequest, DeviceControlResponse};
pub use mnu_abi::{
    STORAGE_CONTROL_CLOSE_REGION, STORAGE_CONTROL_CREATE_PARTITION,
    STORAGE_CONTROL_DELETE_PARTITION, STORAGE_CONTROL_INSPECT, STORAGE_CONTROL_INSTALL_PARTITION,
    STORAGE_CONTROL_LIST_DEVICE, STORAGE_CONTROL_OPEN_REGION, STORAGE_QUERY_DEVICE_IDENTITY,
    STORAGE_QUERY_DISK, STORAGE_QUERY_PARTITION_GUIDS, STORAGE_QUERY_PARTITION_RANGE,
    STORAGE_STATUS_END, STORAGE_STATUS_OK,
};

pub const CATALOG: u64 = 0x424c_4b01_0000_0004;
pub const UPDATE: u64 = 0x424c_4b01_0000_0005;
pub const CONTROL: u64 = 16;
pub const REGION_READ: u64 = 17;
pub const REGION_WRITE: u64 = 18;
pub const REGION_FLUSH: u64 = 19;
pub const DESCRIBE: u64 = 20;
pub const STATE_READ: u64 = 21;
pub const STATE_WRITE: u64 = 22;
const RELEASE_UPDATE: u64 = 23;
const QUERY_UPDATE: u64 = 24;

pub fn outcome_unknown(error: SysError) -> bool {
    error.raw() == i64::from(mnu_abi::cext::OUTCOME_UNKNOWN)
}

fn transport(error: crate::domain::Failure) -> SysError {
    match error {
        crate::domain::Failure::Unknown => {
            SysError::from_raw(i64::from(mnu_abi::cext::OUTCOME_UNKNOWN))
        }
        _ => failed(),
    }
}

fn failed() -> SysError {
    SysError::from_raw(EIO as i64)
}

pub fn control(request: DeviceControlRequest) -> SysResult<DeviceControlResponse> {
    let key = match request.operation {
        STORAGE_CONTROL_CREATE_PARTITION
        | STORAGE_CONTROL_DELETE_PARTITION
        | STORAGE_CONTROL_INSTALL_PARTITION => crate::block::REGISTRATION,
        _ => CATALOG,
    };
    if request.reserved0 != 0 {
        return Err(SysError::from_raw(EINVAL as i64));
    }
    let connection = Connection::connect(handle::inherited(key)?).map_err(transport)?;
    let mut data = [0; 40];
    data[..2].copy_from_slice(&request.operation.to_le_bytes());
    data[4..8].copy_from_slice(&request.device_id.to_le_bytes());
    for (slot, argument) in data[8..].chunks_exact_mut(8).zip(request.arguments) {
        slot.copy_from_slice(&argument.to_le_bytes());
    }
    if connection
        .exchange(CONTROL, 0, &mut data)
        .map_err(transport)?
        != 0
    {
        return Err(failed());
    }
    let mut values = [0; 4];
    for (value, bytes) in values.iter_mut().zip(data[8..].chunks_exact(8)) {
        *value = u64::from_le_bytes(bytes.try_into().map_err(|_| failed())?);
    }
    Ok(DeviceControlResponse {
        status: u32::from_le_bytes(data[..4].try_into().map_err(|_| failed())?),
        device_id: u32::from_le_bytes(data[4..8].try_into().map_err(|_| failed())?),
        values,
    })
}

/// Explicit mutation RPC. A consent-only portal request cannot execute it.
/// The portal replaces the session ID with the manager's launch token when
/// forwarding the exact, approved operation to the registered controller.
pub mod management {
    use super::*;
    pub const MAGIC: &[u8; 8] = b"MOCHIM01";
    pub const LENGTH: usize = 56;

    pub fn decode(bytes: &[u8], session: u64) -> Option<DeviceControlRequest> {
        if bytes.len() != LENGTH
            || !bytes.starts_with(MAGIC)
            || session == 0
            || bytes[8..16] != session.to_le_bytes()
            || bytes[18..20] != [0; 2]
        {
            return None;
        }
        let operation = u16::from_le_bytes(bytes[16..18].try_into().ok()?);
        let device_id = u32::from_le_bytes(bytes[20..24].try_into().ok()?);
        let mut arguments = [0; 4];
        for (arg, field) in arguments.iter_mut().zip(bytes[24..].chunks_exact(8)) {
            *arg = u64::from_le_bytes(field.try_into().ok()?);
        }
        let [a, b, c, d] = arguments;
        let valid = match operation {
            STORAGE_CONTROL_CREATE_PARTITION => {
                b != 0 && a.checked_add(b).is_some() && (c | d) != 0
            }
            STORAGE_CONTROL_DELETE_PARTITION | STORAGE_CONTROL_INSTALL_PARTITION => {
                a <= u32::MAX as u64 && (b | c) != 0 && d == 0
            }
            _ => false,
        };
        (valid && device_id != 0).then_some(DeviceControlRequest {
            operation,
            reserved0: 0,
            device_id,
            arguments,
        })
    }

    pub fn call(endpoint: u64, session: u64, request: &DeviceControlRequest) -> SysResult<()> {
        let mut bytes = [0; LENGTH];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..16].copy_from_slice(&session.to_le_bytes());
        bytes[16..18].copy_from_slice(&request.operation.to_le_bytes());
        bytes[20..24].copy_from_slice(&request.device_id.to_le_bytes());
        for (field, value) in bytes[24..].chunks_exact_mut(8).zip(request.arguments) {
            field.copy_from_slice(&value.to_le_bytes());
        }
        if request.reserved0 != 0 || decode(&bytes, session).is_none() {
            return Err(SysError::from_raw(EINVAL as i64));
        }
        let mut reply = [0; 8];
        let unknown = || transport(crate::domain::Failure::Unknown);
        if crate::ipc::call(endpoint, &bytes, &mut reply).map_err(|_| unknown())? as u32 != 8 {
            return Err(unknown());
        }
        match i64::from_le_bytes(reply) {
            0 => Ok(()),
            status => Err(SysError::from_raw(status)),
        }
    }

    #[cfg(test)]
    #[test]
    fn exact_session_and_partition_identity_are_required() {
        let mut bytes = [0u8; LENGTH];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8] = 1;
        bytes[16] = STORAGE_CONTROL_DELETE_PARTITION as u8;
        bytes[20] = 1;
        assert!(decode(&bytes, 1).is_none());
        bytes[32] = 1;
        assert!(decode(&bytes, 1).is_some());
        assert!(decode(&bytes, 2).is_none());
        assert!(decode(&bytes[..55], 1).is_none());
        bytes[48] = 1;
        assert!(decode(&bytes, 1).is_none());
        bytes[16] = STORAGE_CONTROL_CREATE_PARTITION as u8;
        assert!(decode(&bytes, 1).is_some());
        bytes[24..32].fill(255);
        assert!(decode(&bytes, 1).is_none());
    }
}

/// A single grant covers the two inactive partitions and the state copies.
/// Its owner is an IPC endpoint in the current boot connection generation.
/// The boot disk is excluded from ordinary region opens and metadata changes.
#[derive(Default)]
pub struct UpdateReservation {
    owner: Option<u64>,
    serial: u32,
    copies: u8,
}

impl UpdateReservation {
    pub fn dispatch(
        &mut self,
        sender: u64,
        operation: u64,
        argument: u64,
        bytes: &mut [u8],
        alive: impl FnOnce(u64) -> bool,
        exchange: impl FnOnce(u64, u64, &mut [u8]) -> Result<u64, crate::domain::Failure>,
    ) -> Result<u64, crate::domain::Failure> {
        use crate::domain::Failure;
        if sender == 0 {
            return Err(Failure::Invalid);
        }
        if operation == QUERY_UPDATE && argument == 0 && bytes.is_empty() {
            return Ok(if self.owner == Some(sender) {
                u64::from(self.serial)
            } else {
                0
            });
        }
        if operation == DESCRIBE && argument == 0 {
            if self.owner.is_some_and(alive) {
                return Err(Failure::Invalid);
            }
            let next = self.serial.checked_add(1).ok_or(Failure::Invalid)?;
            // Only the backend can supply the verified, non-overlapping layout.
            if exchange(DESCRIBE, 0, bytes)? != 0 {
                return Err(Failure::Invalid);
            }
            self.serial = next;
            self.owner = Some(sender);
            self.copies = 0;
            return Ok(u64::from(next));
        }
        if self.owner != Some(sender) || (operation >> 32) as u32 != self.serial {
            return Err(Failure::Invalid);
        }
        let op = operation & u64::from(u32::MAX);
        match op {
            RELEASE_UPDATE if argument == 0 && bytes.is_empty() => {
                self.owner = None;
                return Ok(0);
            }
            STATE_READ if argument < 2 && bytes.len() == 512 => {}
            STATE_WRITE if self.copies == 3 && argument < 2 && bytes.len() == 512 => {}
            REGION_WRITE if self.copies != 3 => return Err(Failure::Invalid),
            REGION_READ | REGION_WRITE if !bytes.is_empty() && bytes.len() % 512 == 0 => {}
            REGION_FLUSH if argument == 0 && bytes.is_empty() => {}
            _ => return Err(Failure::Invalid),
        }
        let result = exchange(op, argument, bytes);
        match (op, result) {
            (STATE_READ, Ok(0)) => self.copies |= 1 << argument,
            (STATE_WRITE | REGION_FLUSH, Err(Failure::Unknown)) => self.copies = 0,
            _ => {}
        }
        result
    }
}

#[cfg(test)]
#[test]
fn update_grant_is_exclusive_and_uncertain_state_requires_both_copies() {
    use crate::domain::Failure;
    let mut reservation = UpdateReservation::default();
    let mut request = |owner, op, index, alive, result| {
        reservation.dispatch(owner, op, index, &mut [0; 512], |_| alive, |_, _, _| result)
    };
    let first = request(7, DESCRIBE, 0, true, Ok(0)).unwrap() << 32;
    assert!(request(8, DESCRIBE, 0, true, Ok(0)).is_err());
    assert!(request(8, first | STATE_READ, 0, true, Ok(0)).is_err());
    for copy in [0, 1] {
        assert!(request(7, first | STATE_WRITE, 0, true, Ok(0)).is_err());
        request(7, first | STATE_READ, copy, true, Ok(0)).unwrap();
    }
    assert_eq!(
        request(7, first | STATE_WRITE, 0, true, Err(Failure::Unknown)),
        Err(Failure::Unknown)
    );
    assert!(request(7, first | STATE_WRITE, 0, true, Ok(0)).is_err());
    let second = request(8, DESCRIBE, 0, false, Ok(0)).unwrap() << 32;
    assert_ne!(first, second);
    assert!(request(8, first | STATE_READ, 0, true, Ok(0)).is_err());
    assert!(request(8, second | REGION_WRITE, 0, true, Ok(0)).is_err());
}

#[cfg(test)]
#[test]
fn lost_reservation_and_release_replies_do_not_strand_the_owner() {
    let mut reservation = UpdateReservation::default();
    let mut call = |sender, operation| {
        reservation.dispatch(
            sender,
            operation,
            0,
            &mut [],
            |_| true,
            |op, _, _| {
                assert_eq!(op, DESCRIBE);
                Ok(0)
            },
        )
    };
    let _lost = call(7, DESCRIBE).unwrap();
    assert_eq!(call(8, QUERY_UPDATE), Ok(0));
    assert!(call(8, DESCRIBE).is_err());
    let abandoned = call(7, QUERY_UPDATE).unwrap();
    assert_ne!(abandoned, 0);
    let release = RELEASE_UPDATE | abandoned << 32;
    assert!(call(8, release).is_err());
    let _lost = call(7, release).unwrap();
    assert_eq!(call(7, QUERY_UPDATE), Ok(0));
    let fresh = call(7, DESCRIBE).unwrap();
    assert_ne!(fresh, abandoned);
    assert!(call(7, release).is_err());
    assert_eq!(call(7, QUERY_UPDATE), Ok(fresh));
}

// Only recover a grant when there is no live update Session in this process.
// A failed acquisition and Drop both release this local guard even if the
// remote side never delivered its reply.
struct UpdateGuard;
static ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
impl UpdateGuard {
    fn acquire() -> SysResult<Self> {
        use core::sync::atomic::Ordering;
        ACTIVE
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map(|_| Self)
            .map_err(|_| SysError::from_raw(crate::syscall::EAGAIN as i64))
    }
}
impl Drop for UpdateGuard {
    fn drop(&mut self) {
        ACTIVE.store(false, core::sync::atomic::Ordering::Release);
    }
}

pub struct Session {
    link: Connection,
    id: u32,
    update: Option<UpdateGuard>,
}

impl Session {
    pub fn open(key: u64, id: u32) -> SysResult<Self> {
        if key != CATALOG || id & 0x8000_0000 == 0 {
            return Err(SysError::from_raw(EINVAL as i64));
        }
        let link = Connection::connect(handle::inherited(key)?).map_err(transport)?;
        Ok(Self {
            link,
            id,
            update: None,
        })
    }

    pub fn reserve_update(layout: &mut [u8]) -> SysResult<Self> {
        let guard = UpdateGuard::acquire()?;
        let link = Connection::connect(handle::inherited(UPDATE)?).map_err(transport)?;
        let previous = link.exchange(QUERY_UPDATE, 0, &mut []).map_err(transport)?;
        if previous != 0 {
            let id = u32::try_from(previous).map_err(|_| failed())?;
            link.exchange(RELEASE_UPDATE | u64::from(id) << 32, 0, &mut [])
                .map_err(transport)?;
        }
        let grant = link.exchange(DESCRIBE, 0, layout).map_err(transport)?;
        let id = u32::try_from(grant)
            .ok()
            .filter(|id| *id != 0)
            .ok_or_else(failed)?;
        Ok(Self {
            link,
            id,
            update: Some(guard),
        })
    }

    pub fn update(&self, op: u64, index: u64, bytes: &mut [u8]) -> SysResult<()> {
        if self.update.is_none() || !matches!(op, STATE_READ | STATE_WRITE) {
            return Err(SysError::from_raw(EINVAL as i64));
        }
        match self
            .link
            .exchange(op | u64::from(self.id) << 32, index, bytes)
        {
            Ok(0) => Ok(()),
            Err(error) => Err(transport(error)),
            _ => Err(failed()),
        }
    }

    fn transfer(&self, first: u64, data: &mut [u8], write: bool) -> SysResult<()> {
        if data.is_empty()
            || data.len() % 512 != 0
            || first.checked_add((data.len() / 512) as u64).is_none()
        {
            return Err(SysError::from_raw(EINVAL as i64));
        }
        let chunk = self.link.maximum() / 512 * 512;
        if chunk == 0 {
            return Err(failed());
        }
        let op = if write { REGION_WRITE } else { REGION_READ };
        for (i, part) in data.chunks_mut(chunk).enumerate() {
            let offset = first + (i * chunk / 512) as u64;
            if self
                .link
                .exchange(op | u64::from(self.id) << 32, offset, part)
                .map_err(transport)?
                != 0
            {
                return Err(failed());
            }
        }
        Ok(())
    }

    pub fn read(&self, first: u64, data: &mut [u8]) -> SysResult<()> {
        let mut staged = vec![0; data.len()];
        self.transfer(first, &mut staged, false)?;
        data.copy_from_slice(&staged);
        Ok(())
    }

    pub fn write(&self, first: u64, data: &[u8]) -> SysResult<()> {
        self.transfer(first, &mut data.to_vec(), true)
    }

    pub fn flush(&self) -> SysResult<()> {
        match self
            .link
            .exchange(REGION_FLUSH | u64::from(self.id) << 32, 0, &mut [])
        {
            Ok(0) => Ok(()),
            Err(error) => Err(transport(error)),
            _ => Err(failed()),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.update.is_some() {
            let _ = self
                .link
                .exchange(RELEASE_UPDATE | u64::from(self.id) << 32, 0, &mut []);
        }
    }
}
