//! A device's signing identity.
use crate::Signature;
use borsh::{BorshDeserialize, BorshSerialize};
use ed25519_dalek::VerifyingKey;

/// A device's Ed25519 verifying key: the canonical encoding of a point of
/// the prime-order subgroup ([`crate::point::prime_order`]). Checked once at
/// the boundary, so every holder can verify with it.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DeviceKey([u8; 32]);

/// Bytes that are not a usable device key: off the curve, or a key with a
/// small-order component.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a valid device signing key")]
pub struct InvalidDeviceKey;

/// A signature that does not verify under the key and message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("signature does not verify")]
pub struct BadSignature;

impl DeviceKey {
    /// # Errors
    /// Returns [`InvalidDeviceKey`] unless `bytes` is a canonical,
    /// nonidentity point in the prime-order subgroup.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, InvalidDeviceKey> {
        crate::point::prime_order(bytes).map_err(|_| InvalidDeviceKey)?;
        Ok(Self(*bytes))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// # Panics
    /// Panics if the stored key violates the point-validity invariant
    /// enforced by its constructors.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from_bytes(&self.0).expect("a device key is a valid point")
    }

    /// The one strict Ed25519 verification of a device's signature.
    ///
    /// # Errors
    /// Returns [`BadSignature`] if the signature does not authenticate this
    /// statement under this device key.
    pub fn verify(
        &self,
        statement: &crate::sign::Statement,
        signature: &Signature,
    ) -> Result<(), BadSignature> {
        self.verifying_key()
            .verify_strict(
                statement.as_bytes(),
                &ed25519_dalek::Signature::from(*signature),
            )
            .map_err(|_| BadSignature)
    }
}

impl TryFrom<&[u8]> for DeviceKey {
    type Error = InvalidDeviceKey;
    fn try_from(bytes: &[u8]) -> Result<Self, InvalidDeviceKey> {
        Self::from_bytes(bytes.try_into().map_err(|_| InvalidDeviceKey)?)
    }
}

impl TryFrom<VerifyingKey> for DeviceKey {
    type Error = InvalidDeviceKey;
    fn try_from(key: VerifyingKey) -> Result<Self, InvalidDeviceKey> {
        Self::from_bytes(key.as_bytes())
    }
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceKey({})", hex::encode(self.as_bytes()))
    }
}

impl BorshSerialize for DeviceKey {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(self.as_bytes())
    }
}
impl BorshDeserialize for DeviceKey {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let bytes = <[u8; 32]>::deserialize_reader(reader)?;
        Self::from_bytes(&bytes).map_err(|_| std::io::ErrorKind::InvalidData.into())
    }
}

impl crate::hex_id::HexId for DeviceKey {
    fn from_id_bytes(bytes: [u8; 32]) -> Option<Self> {
        Self::from_bytes(&bytes).ok()
    }
    fn id_bytes(&self) -> &[u8; 32] {
        self.as_bytes()
    }
}
