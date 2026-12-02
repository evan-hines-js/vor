//! Portable authority grants and the signer that authors entry versions.
//! Verification is independent of transport and MLS epochs, so current
//! members can relay versions written at earlier epochs.
use super::ClockError;
use crate::seal::SealProof;
use crate::EpochId;
use vor_ids::sign::{SignDomain, Statement};
use vor_ids::{device::DeviceKey, AuthorityKey, GroupId, Signature};

/// A grant the vault's authority key issued when it approved a device's
/// admission, naming the device as a signer of versions. It proves who signed a version, not
/// current access: the member's level is checked wherever a version is
/// accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriterGrant {
    group: GroupId,
    authority: AuthorityKey,
    writer: DeviceKey,
    signature: Signature,
}

impl WriterGrant {
    #[must_use]
    pub fn statement(group: GroupId, authority: AuthorityKey, writer: DeviceKey) -> Statement {
        Statement::new(
            SignDomain::WriterGrant,
            &[group.as_bytes(), authority.as_bytes(), writer.as_bytes()],
        )
    }

    /// A grant whose authority signature verifies.
    ///
    /// # Errors
    /// Returns [`ClockError::Signature`] if the authority signature does not
    /// verify for this vault and writer.
    pub fn from_signature(
        group: GroupId,
        authority: AuthorityKey,
        writer: DeviceKey,
        signature: Signature,
    ) -> Result<Self, ClockError> {
        authority
            .verify(&Self::statement(group, authority, writer), &signature)
            .map_err(|_| ClockError::Signature)?;
        Ok(Self {
            group,
            authority,
            writer,
            signature,
        })
    }

    /// A grant this device verified at ingest, reloaded from its sealed store.
    pub(super) fn verified_at_ingest(
        group: GroupId,
        authority: AuthorityKey,
        writer: DeviceKey,
        signature: Signature,
        _sealed: &SealProof,
    ) -> Self {
        Self {
            group,
            authority,
            writer,
            signature,
        }
    }

    #[must_use]
    pub fn group(&self) -> GroupId {
        self.group
    }
    #[must_use]
    pub fn authority(&self) -> AuthorityKey {
        self.authority
    }
    #[must_use]
    pub fn writer(&self) -> DeviceKey {
        self.writer
    }
    #[must_use]
    pub fn signature(&self) -> Signature {
        self.signature
    }
}

/// Where a signer stands: its verified grant, its membership epoch, and
/// the data-key generation the vault's roster names at that epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerContext {
    grant: WriterGrant,
    epoch: EpochId,
    generation: crate::keys::Generation,
}

impl SignerContext {
    #[must_use]
    pub fn new(grant: WriterGrant, epoch: EpochId, generation: crate::keys::Generation) -> Self {
        Self {
            grant,
            epoch,
            generation,
        }
    }
    #[must_use]
    pub fn generation(&self) -> crate::keys::Generation {
        self.generation
    }
    #[must_use]
    pub fn grant(&self) -> &WriterGrant {
        &self.grant
    }
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }
}

mod sealed {
    pub trait Sealed {}
}

/// A device signing the versions it writes.
pub trait WriteSigner: sealed::Sealed {
    fn context(&self) -> &SignerContext;
    fn device(&self) -> DeviceKey;
    /// `statement` signed by this device's key, verified.
    ///
    /// # Errors
    /// Returns [`ClockError::Signer`] if the signing port fails, or
    /// [`ClockError::Signature`] if its signature does not verify as this device.
    fn sign(&self, statement: &Statement) -> Result<Signature, ClockError>;
}

/// A device writing as itself.
#[derive(Clone)]
pub struct DeviceSigner<'k> {
    context: SignerContext,
    key: &'k dyn vor_ids::sign::SigningKey,
}

impl<'k> DeviceSigner<'k> {
    /// `key` signing as the device `context` grants.
    #[must_use]
    pub fn new(context: SignerContext, key: &'k dyn vor_ids::sign::SigningKey) -> Self {
        Self { context, key }
    }
}

impl sealed::Sealed for DeviceSigner<'_> {}
impl WriteSigner for DeviceSigner<'_> {
    fn context(&self) -> &SignerContext {
        &self.context
    }
    fn device(&self) -> DeviceKey {
        self.context.grant.writer()
    }
    fn sign(&self, statement: &Statement) -> Result<Signature, ClockError> {
        let signature = vor_ids::sign::sign(self.key, statement).map_err(|_| ClockError::Signer)?;
        self.device()
            .verify(statement, &signature)
            .map_err(|_| ClockError::Signature)?;
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> DeviceKey {
        DeviceKey::try_from(SigningKey::from_bytes(&[seed; 32]).verifying_key())
            .expect("fixture keys are valid")
    }

    #[test]
    fn a_grant_cannot_change_its_vault_authority_or_writer() {
        let root = SigningKey::from_bytes(&[7; 32]);
        let authority = AuthorityKey::try_from(root.verifying_key()).unwrap();
        let writer = key(8);
        let foreign = key(9);
        let foreign_authority =
            AuthorityKey::try_from(SigningKey::from_bytes(&[9; 32]).verifying_key()).unwrap();
        let group = GroupId::from_bytes([1; 32]);
        let signature =
            vor_ids::sign::sign(&root, &WriterGrant::statement(group, authority, writer)).unwrap();
        assert!(WriterGrant::from_signature(group, authority, writer, signature).is_ok());
        assert!(WriterGrant::from_signature(
            GroupId::from_bytes([2; 32]),
            authority,
            writer,
            signature
        )
        .is_err());
        assert!(WriterGrant::from_signature(group, foreign_authority, writer, signature).is_err());
        assert!(WriterGrant::from_signature(group, authority, foreign, signature).is_err());
    }
}
