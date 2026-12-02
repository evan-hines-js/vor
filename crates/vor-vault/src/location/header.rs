//! Decoding the plain header file each vault folder starts with, which a
//! person holding the drive may have written.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use super::{LocationError, HEADER_BYTES};
use borsh::{BorshDeserialize, BorshSerialize};
use std::{fs::File, io::Read, path::Path};
use vor_keys::header::VaultHeader;

/// One byte past a header, so a longer file reads as longer.
const READ_LIMIT: u64 = HEADER_BYTES + 1;

/// The plain header file each vault folder starts with, as the drive scan
/// reads it before unlock.
#[derive(BorshSerialize, BorshDeserialize)]
pub enum Header {
    V1 { keys: VaultHeader },
}

impl Header {
    /// The header in `bytes`, which a person with the drive may have
    /// written: exactly one header, or an error.
    ///
    /// # Errors
    /// Returns `InvalidMetadata` for a wrong byte length or malformed header.
    pub fn decode(bytes: &[u8]) -> Result<Self, LocationError> {
        if u64::try_from(bytes.len()).ok() != Some(HEADER_BYTES) {
            return Err(LocationError::InvalidMetadata);
        }
        borsh::from_slice::<Self>(bytes).map_err(|_| LocationError::InvalidMetadata)
    }
}

/// The header at `path`: a plain file of exactly the header's size, checked
/// before a byte of it is read.
pub(super) fn read_header(path: &Path) -> Result<Header, LocationError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() != HEADER_BYTES {
        return Err(LocationError::InvalidMetadata);
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(READ_LIMIT).read_to_end(&mut bytes)?;
    Header::decode(&bytes)
}
