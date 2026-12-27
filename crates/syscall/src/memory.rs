//! Native VM operations with caller-supplied, per-operation bounds.
use super::{SysResult, SyscallNumber, call2};
pub use mnu_abi::memory_map::Request;

/// Approximate idle-loop sample. Unknown on earlier kernels and before sampling.
pub fn available_mib() -> Option<u64> {
    super::call0(SyscallNumber::MemoryAvailability).ok()?.checked_sub(1)
}

pub fn map_bounded(request: Request) -> SysResult<u64> {
    let bytes = request.encode();
    call2(
        SyscallNumber::MemoryMapBounded,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
    )
}
