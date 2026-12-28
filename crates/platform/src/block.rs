//! storage.block.v1。すべての位置は貸し出された領域の先頭からの相対セクタ。
use crate::domain::{Connection, Failure};
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};

pub const SYSTEM: u64 = 0x424c_4b01_0000_0001;
pub const DATA: u64 = 0x424c_4b01_0000_0002;
pub const REGISTRATION: u64 = 0x424c_4b01_0000_0003;
pub const BOOT_KEYS: [u64; 5] = [
    SYSTEM,
    DATA,
    REGISTRATION,
    crate::storage::CATALOG,
    crate::storage::UPDATE,
];
pub const ORIGIN: u64 = mnu_abi::domain::block::ORIGIN;
pub const DIRECTORY_EPOCH: u64 = 9;
pub const DIRECTORY_SUBMIT: u64 = 10;
pub const DIRECTORY_REPLY_LIMIT: usize = 60;
pub const DIRECTORY_REFERENCE_REPLY_LIMIT: usize = 78;
pub const DIRECTORY_FRAME_LIMIT: usize = 512;
pub const INFO: u64 = mnu_abi::domain::block::INFO;
pub const READ: u64 = mnu_abi::domain::block::READ;
pub const WRITE: u64 = mnu_abi::domain::block::WRITE;
pub const FLUSH: u64 = mnu_abi::domain::block::FLUSH;
pub const RESERVE: u64 = 5;
pub const COMMIT: u64 = 6;
pub const QUERY: u64 = 7;
pub const READ_ONLY: u64 = mnu_abi::domain::block::READ_ONLY;
pub const SECTOR: usize = mnu_abi::boot_media::SECTOR_BYTES;
pub const MAX_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Region {
    pub sectors: u64,
    pub read_only: bool,
}

impl Region {
    pub fn permits(self, op: u64, first: u64, length: usize) -> bool {
        match op {
            INFO | ORIGIN => first == 0 && length == 0,
            DIRECTORY_EPOCH => !self.read_only && first == 0 && length == 8,
            DIRECTORY_SUBMIT => {
                !self.read_only && first != 0 && (DIRECTORY_REPLY_LIMIT..=DIRECTORY_FRAME_LIMIT).contains(&length)
            }
            FLUSH => !self.read_only && first == 0 && length == 0,
            READ | WRITE => {
                (op == READ || !self.read_only)
                    && length > 0
                    && length <= MAX_BYTES
                    && length % SECTOR == 0
                    && first
                        .checked_add((length / SECTOR) as u64)
                        .is_some_and(|end| end <= self.sectors)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interrupted {
    pub completed: usize,
    pub failure: Failure,
}

pub struct Device {
    connection: Connection,
    region: Region,
    origin: u64,
    chunk: usize,
}

impl Device {
    pub fn open(endpoint: u32, read_only: bool) -> Result<Self, Failure> {
        let connection = Connection::connect(endpoint)?;
        let info = connection.exchange(INFO, 0, &mut [])?;
        let region = Region {
            sectors: info & !READ_ONLY,
            read_only: info & READ_ONLY != 0,
        };
        let chunk = connection.maximum() / SECTOR * SECTOR;
        if region.read_only != read_only
            || region.sectors == 0
            || region.sectors > u64::MAX / SECTOR as u64
            || chunk == 0
        {
            return Err(Failure::Invalid);
        }
        let origin = connection.exchange(ORIGIN, 0, &mut [])?;
        if origin
            .checked_add(region.sectors)
            .is_none_or(|end| end > u64::MAX / SECTOR as u64)
        {
            return Err(Failure::Invalid);
        }
        Ok(Self {
            connection,
            origin,
            region,
            chunk,
        })
    }

    pub fn generation(&self) -> u64 {
        self.connection.generation()
    }
    pub fn origin(&self) -> u64 {
        self.origin
    }
    pub fn sectors(&self) -> u64 {
        self.region.sectors
    }

    /// 保護起動の専用領域だけが応答する。ディスクの世代とは別に扱う。
    pub fn directory_epoch(&self) -> Result<u64, Failure> {
        let mut bytes = [0; 8];
        if !self.region.permits(DIRECTORY_EPOCH, 0, bytes.len()) {
            return Err(Failure::Invalid);
        }
        let result = self.connection.exchange(DIRECTORY_EPOCH, 0, &mut bytes)?;
        let epoch = u64::from_le_bytes(bytes);
        if result != 0 || epoch == 0 {
            return Err(Failure::Invalid);
        }
        Ok(epoch)
    }

    /// 位置を受け取らず、申請した起動世代とフレームをそのまま仲介する。
    pub fn submit_directory(&self, epoch: u64, frame: &mut [u8]) -> Result<usize, Failure> {
        let limit = frame.len().min(DIRECTORY_REFERENCE_REPLY_LIMIT);
        self.directory_exchange(epoch, frame, limit)
    }

    /// 読み取り要求に限り、確定結果の後ろに一回分の内容を受け取る。
    pub fn submit_file(&self, epoch: u64, frame: &mut [u8; DIRECTORY_FRAME_LIMIT]) -> Result<usize, Failure> {
        let extra = if frame.starts_with(b"FIO\x02") { 256 } else { 0 };
        self.directory_exchange(epoch, frame, DIRECTORY_REPLY_LIMIT + extra)
    }

    fn directory_exchange(&self, epoch: u64, frame: &mut [u8], limit: usize) -> Result<usize, Failure> {
        if !self.region.permits(DIRECTORY_SUBMIT, epoch, frame.len()) {
            return Err(Failure::Invalid);
        }
        let size = self.connection.exchange(DIRECTORY_SUBMIT, epoch, frame)?;
        if size == 0 || size > limit as u64 {
            return Err(Failure::Unknown);
        }
        Ok(size as usize)
    }

    pub fn read(&self, first: u64, output: &mut [u8]) -> Result<(), Failure> {
        if !self.region.permits(READ, first, output.len()) {
            return Err(Failure::Invalid);
        }
        let mut staged = vec![0; output.len()];
        for (i, bytes) in staged.chunks_mut(self.chunk).enumerate() {
            let sector = first + (i * self.chunk / SECTOR) as u64;
            if self.connection.exchange(READ, sector, bytes)? != 0 {
                return Err(Failure::Unknown);
            }
        }
        output.copy_from_slice(&staged);
        Ok(())
    }

    pub fn write(&self, first: u64, input: &[u8]) -> Result<(), Interrupted> {
        if !self.region.permits(WRITE, first, input.len()) {
            return Err(Interrupted {
                completed: 0,
                failure: Failure::Invalid,
            });
        }
        let mut completed = 0;
        for bytes in input.chunks(self.chunk) {
            let sector = first + (completed / SECTOR) as u64;
            match self.connection.exchange(WRITE, sector, &mut bytes.to_vec()) {
                Ok(0) => completed += bytes.len(),
                result => {
                    return Err(Interrupted {
                        completed,
                        failure: result.err().unwrap_or(Failure::Unknown),
                    });
                }
            }
        }
        Ok(())
    }

    pub fn flush(&self) -> Result<(), Failure> {
        if self.region.read_only {
            return Err(Failure::Invalid);
        }
        if self.connection.exchange(FLUSH, 0, &mut [])? != 0 {
            return Err(Failure::Unknown);
        }
        Ok(())
    }
}

/// 管理引継ぎだけを行う。I/O ワーカーや実行中の要求には触れない。
#[derive(Default)]
pub struct Registration(AtomicU64);

impl Registration {
    /// The sender is the generation-checked IPC return endpoint. A replacement
    /// cannot take over until the previous endpoint is definitively gone.
    pub fn claim(&self, op: u64, sender: u64, alive: impl Fn(u64) -> bool) -> Result<u64, Failure> {
        let current = self.0.load(Ordering::Acquire);
        let owner = current & !(1 << 63);
        if sender == 0 || !alive(sender) {
            return Err(Failure::Invalid);
        }
        if op == RESERVE && owner != 0 && owner != sender && !alive(owner) {
            self.0
                .compare_exchange(current, 0, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| Failure::Invalid)?;
        }
        self.transition(op, sender)
    }

    pub fn transition(&self, op: u64, owner: u64) -> Result<u64, Failure> {
        const COMMITTED: u64 = 1 << 63;
        if owner == 0 || owner >= COMMITTED {
            return Err(Failure::Invalid);
        }
        let previous = match op {
            RESERVE => self
                .0
                .compare_exchange(0, owner, Ordering::AcqRel, Ordering::Acquire)
                .unwrap_or_else(|v| v),
            COMMIT => self
                .0
                .compare_exchange(
                    owner,
                    owner | COMMITTED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .unwrap_or_else(|v| v),
            QUERY => self.0.load(Ordering::Acquire),
            _ => return Err(Failure::Invalid),
        };
        if previous != 0 && previous & !COMMITTED != owner {
            return Err(Failure::Invalid);
        }
        match self.0.load(Ordering::Acquire) {
            0 => Ok(0),
            current if current == owner => Ok(1),
            current if current == owner | COMMITTED => Ok(2),
            _ => Err(Failure::Invalid),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_replaces_only_a_dead_owner() {
        let state = Registration::default();
        assert_eq!(state.claim(RESERVE, 1, |_| true), Ok(1));
        assert_eq!(state.claim(COMMIT, 1, |_| true), Ok(2));
        assert!(state.claim(RESERVE, 2, |_| true).is_err());
        assert_eq!(state.claim(RESERVE, 2, |owner| owner == 2), Ok(1));
        assert!(state.claim(COMMIT, 1, |owner| owner == 2).is_err());
        assert_eq!(state.claim(COMMIT, 2, |owner| owner == 2), Ok(2));
    }

    #[test]
    fn exclusive_registration_is_idempotent() {
        let state = Registration::default();
        assert_eq!(state.transition(QUERY, 2), Ok(0));
        assert_eq!(state.transition(RESERVE, 2), Ok(1));
        assert!(state.transition(RESERVE, 3).is_err());
        assert_eq!(state.transition(COMMIT, 2), Ok(2));
        assert_eq!(state.transition(QUERY, 2), Ok(2));
        assert_eq!(state.transition(COMMIT, 2), Ok(2));
        assert!(state.transition(WRITE, 2).is_err());
    }

    #[test]
    fn ranges_are_relative_and_checked_before_transfer() {
        let volume = Region {
            sectors: 512,
            read_only: false,
        };
        assert!(volume.permits(WRITE, 0, MAX_BYTES));
        assert!(volume.permits(READ, 511, 512));
        for (first, len) in [
            (1, MAX_BYTES),
            (u64::MAX, 512),
            (0, 0),
            (0, 511),
            (0, MAX_BYTES + 512),
        ] {
            assert!(!volume.permits(WRITE, first, len));
        }
        assert!(
            !Region {
                read_only: true,
                ..volume
            }
            .permits(WRITE, 0, 512)
        );
    }
}

/// 仲介役のプロセスが保持する起動時の委譲参照。子を作成し終えた時点で閉じる。
pub struct Relay(alloc::vec::Vec<(u64, u32)>);

impl Relay {
    pub fn receive(keys: &[u64]) -> crate::syscall::SysResult<Self> {
        let mut relay = Self(alloc::vec::Vec::new());
        for &key in keys {
            let handle = crate::handle::inherited(key)?;
            if relay.0.iter().any(|&(_, previous)| previous == handle) {
                return Err(crate::syscall::SysError::from_raw(
                    crate::syscall::EINVAL as i64,
                ));
            }
            relay.0.push((key, handle));
        }
        Ok(relay)
    }

    pub fn append(
        &self,
        args: &mut alloc::vec::Vec<alloc::string::String>,
        prefix: &str,
        forward: bool,
    ) {
        let mut rights = crate::handle::HANDLE_RIGHT_SEND;
        if forward {
            rights |= crate::handle::HANDLE_RIGHT_TRANSFER;
        }
        for (key, handle) in &self.0 {
            args.push(alloc::format!("{prefix}{key}:{handle}:{rights}"));
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        for &(_, handle) in &self.0 {
            let _ = crate::handle::close(handle);
        }
    }
}
