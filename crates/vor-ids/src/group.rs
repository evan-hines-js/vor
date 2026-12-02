//! A vault's identifier.
use borsh::{BorshDeserialize, BorshSerialize};

/// A vault's identifier: 32 random bytes, fixed when the vault is created.
#[derive(
    Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, BorshSerialize, BorshDeserialize,
)]
pub struct GroupId([u8; 32]);

/// Bytes that are not exactly one 32-byte identifier long.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("an identifier is exactly 32 bytes")]
pub struct IdLength;

impl GroupId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl TryFrom<&[u8]> for GroupId {
    type Error = IdLength;
    fn try_from(bytes: &[u8]) -> Result<Self, IdLength> {
        bytes.try_into().map(Self).map_err(|_| IdLength)
    }
}

impl crate::hex_id::HexId for GroupId {
    fn from_id_bytes(bytes: [u8; 32]) -> Option<Self> {
        Some(Self(bytes))
    }
    fn id_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
