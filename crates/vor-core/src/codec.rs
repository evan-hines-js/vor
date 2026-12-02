//! The byte readers every vor-core encoding decodes with.
use vor_ids::{AuthorityKey, DeviceKey};

/// Bytes that end early or do not hold what an encoding says.
pub(crate) struct Malformed;

/// The next `N` bytes.
pub(crate) fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Malformed> {
    let (head, rest) = bytes.split_first_chunk::<N>().ok_or(Malformed)?;
    *bytes = rest;
    Ok(*head)
}

/// The next device key.
pub(crate) fn device(bytes: &mut &[u8]) -> Result<DeviceKey, Malformed> {
    DeviceKey::from_bytes(&take(bytes)?).map_err(|_| Malformed)
}

/// The next vault authority key.
pub(crate) fn authority(bytes: &mut &[u8]) -> Result<AuthorityKey, Malformed> {
    AuthorityKey::from_bytes(&take(bytes)?).map_err(|_| Malformed)
}
