//! Opaque service-local tokens, never process IDs, native Handles or pointers.
use crate::ProtocolError;
pub const TOKEN_LEN: usize = 8;

pub fn encode_token(token: u64, output: &mut [u8]) -> Result<(), ProtocolError> {
    if token == 0 || output.len() != TOKEN_LEN {
        return Err(ProtocolError::InvalidLength);
    }
    output.copy_from_slice(&token.to_le_bytes());
    Ok(())
}

pub fn decode_token(input: &[u8]) -> Result<u64, ProtocolError> {
    let token = u64::from_le_bytes(input.try_into().map_err(|_| ProtocolError::InvalidLength)?);
    if token == 0 {
        return Err(ProtocolError::InvalidLength);
    }
    Ok(token)
}

/// The second word selects signal dispositions reset before first execution.
pub const SPAWN_LEN: usize = TOKEN_LEN + 8;

pub fn decode_spawn(input: &[u8]) -> Result<(u64, u64), ProtocolError> {
    if input.len() != SPAWN_LEN {
        return Err(ProtocolError::InvalidLength);
    }
    let token = decode_token(&input[..TOKEN_LEN])?;
    let defaults = u64::from_le_bytes(input[TOKEN_LEN..].try_into().unwrap());
    Ok((token, defaults))
}
