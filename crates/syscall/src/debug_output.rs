use crate::{NativeError, SysError, SysResult, SyscallNumber, call0, call2};

// debug_write rejects larger requests and can release the UART between chunks.
const MAX_WRITE: usize = 4096;
const MAX_YIELDS: usize = 64;

pub fn write_all(fd: u64, bytes: &[u8]) -> SysResult<()> {
    if !matches!(fd, 1 | 2) {
        return Err(SysError::from(NativeError::InvalidArgument.into_raw()));
    }
    drain(
        bytes,
        |chunk| {
            call2(
                SyscallNumber::DebugWrite,
                chunk.as_ptr() as u64,
                chunk.len() as u64,
            )
        },
        || {
            let _ = call0(SyscallNumber::ThreadYield);
        },
    )
}

fn drain(
    mut bytes: &[u8],
    mut write: impl FnMut(&[u8]) -> SysResult<u64>,
    mut wait: impl FnMut(),
) -> SysResult<()> {
    let mut retries = 0;
    while !bytes.is_empty() {
        let chunk = &bytes[..bytes.len().min(MAX_WRITE)];
        match write(chunk) {
            Ok(n) if n > 0 && n <= chunk.len() as u64 => {
                bytes = &bytes[n as usize..];
                retries = 0;
            }
            Ok(_) => return Err(SysError::from(NativeError::BackingFailure.into_raw())),
            Err(e) if e.native_error() == Some(NativeError::NotReady) && retries < MAX_YIELDS => {
                retries += 1;
                wait();
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resumes_at_the_exact_unwritten_byte() {
        let input = core::array::from_fn::<_, 9001, _>(|i| i as u8);
        let mut output = std::vec::Vec::new();
        let mut waits = 0;
        let mut busy = true;
        drain(
            &input,
            |chunk| {
                assert!(chunk.len() <= MAX_WRITE);
                busy = !busy;
                if busy {
                    return Err(SysError::from(NativeError::NotReady.into_raw()));
                }
                let n = chunk.len().min(32);
                output.extend_from_slice(&chunk[..n]);
                Ok(n as u64)
            },
            || waits += 1,
        )
        .unwrap();
        assert_eq!(output, input);
        assert!(waits > MAX_YIELDS);
    }

    #[test]
    fn contention_is_bounded_and_other_errors_are_final() {
        let mut waits = 0;
        let busy = SysError::from(NativeError::NotReady.into_raw());
        assert_eq!(drain(b"x", |_| Err(busy), || waits += 1), Err(busy));
        assert_eq!(waits, MAX_YIELDS);
        let denied = SysError::from(NativeError::AccessDenied.into_raw());
        assert_eq!(drain(b"x", |_| Err(denied), || panic!()), Err(denied));
        for n in [0, 2] {
            assert!(drain(b"x", |_| Ok(n), || panic!()).is_err());
        }
        assert!(write_all(3, b"").is_err());
        assert!(write_all(1, b"").is_ok());
    }
}
