//! A vault's authority key: the Ed25519 key that approves every membership
//! action, issues each writer's grant and signs each prune record.
use crate::{BadSignature, Signature};
use borsh::{BorshDeserialize, BorshSerialize};
use ed25519_dalek::VerifyingKey;

/// A vault's authority verifying key: the canonical encoding of a point of
/// the prime-order subgroup ([`crate::point::prime_order`]), fixed in the
/// vault's signed settings when the vault starts. Checked once at the
/// boundary, so every holder can verify with it.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AuthorityKey([u8; 32]);

/// Bytes that are not a usable authority key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a valid vault authority key")]
pub struct InvalidAuthorityKey;

impl AuthorityKey {
    /// # Errors
    /// Returns [`InvalidAuthorityKey`] unless `bytes` is a canonical,
    /// nonidentity point in the prime-order subgroup.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, InvalidAuthorityKey> {
        crate::point::prime_order(bytes).map_err(|_| InvalidAuthorityKey)?;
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

    /// The one strict Ed25519 verification of the authority's signature.
    ///
    /// # Errors
    /// Returns [`BadSignature`] if the signature does not authenticate this
    /// statement under this authority key.
    ///
    /// # Panics
    /// Panics if the stored key violates the point-validity invariant
    /// enforced by its constructors.
    pub fn verify(
        &self,
        statement: &crate::sign::Statement,
        signature: &Signature,
    ) -> Result<(), BadSignature> {
        VerifyingKey::from_bytes(&self.0)
            .expect("an authority key is a valid point")
            .verify_strict(
                statement.as_bytes(),
                &ed25519_dalek::Signature::from(*signature),
            )
            .map_err(|_| BadSignature)
    }
}

impl TryFrom<VerifyingKey> for AuthorityKey {
    type Error = InvalidAuthorityKey;
    fn try_from(key: VerifyingKey) -> Result<Self, InvalidAuthorityKey> {
        Self::from_bytes(key.as_bytes())
    }
}

impl From<&ed25519_dalek::SigningKey> for AuthorityKey {
    /// A signing key's public key, a secret scalar times the base point:
    /// a point of the prime-order subgroup.
    fn from(key: &ed25519_dalek::SigningKey) -> Self {
        Self::try_from(key.verifying_key())
            .expect("a key derived from a secret scalar lies in the prime-order subgroup")
    }
}

impl std::fmt::Debug for AuthorityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AuthorityKey({})", hex::encode(self.as_bytes()))
    }
}

impl BorshSerialize for AuthorityKey {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(self.as_bytes())
    }
}
impl BorshDeserialize for AuthorityKey {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let bytes = <[u8; 32]>::deserialize_reader(reader)?;
        Self::from_bytes(&bytes).map_err(|_| std::io::ErrorKind::InvalidData.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_authority_key_verifies_only_its_own_signature() {
        use crate::sign::{SignDomain, Statement};
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let authority = AuthorityKey::try_from(key.verifying_key()).unwrap();
        let statement = Statement::new(SignDomain::Approval, &[b"action"]);
        let signature = crate::sign::sign(&key, &statement).unwrap();
        assert!(authority.verify(&statement, &signature).is_ok());
        let other = Statement::new(SignDomain::Approval, &[b"another action"]);
        assert!(authority.verify(&other, &signature).is_err());
        assert!(AuthorityKey::from_bytes(&[0; 32]).is_err());
    }
}
