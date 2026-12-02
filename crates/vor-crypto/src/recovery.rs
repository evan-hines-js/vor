//! The shared-vault portion of a private backup: credentials, never contents.
use crate::{addresses::AddressGeneration, onion::EpochAddressSecret};
use crate::{
    device::DeviceSecrets, CryptoError, GroupSession, GroupSessionSnapshot, Provider, SealedState,
};
use borsh::{BorshDeserialize, BorshSerialize};
use vor_keys::{MasterKey, SealPurpose, Sealed};
use zeroize::Zeroize;

#[derive(BorshSerialize, BorshDeserialize)]
struct GenerationSnapshot {
    epoch: vor_core::EpochId,
    secret: [u8; 32],
}

impl Drop for GenerationSnapshot {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(BorshSerialize, BorshDeserialize)]
struct Snapshot {
    session: GroupSessionSnapshot,
    transport: Vec<u8>,
    generation: GenerationSnapshot,
}

/// An authenticated MLS checkpoint paired with its transport identity.
/// Retaining it grants no access beyond normal current-membership checks.
pub struct MemberCheckpoint(SealedState);

/// Restored and locally validated material, not proof of remote authorization.
pub struct RecoveredMember {
    session: GroupSession,
    secrets: DeviceSecrets,
    generation: AddressGeneration,
}

impl RecoveredMember {
    #[must_use]
    pub fn into_parts(self) -> (GroupSession, DeviceSecrets, AddressGeneration) {
        (self.session, self.secrets, self.generation)
    }
}

impl MemberCheckpoint {
    ///
    /// # Errors
    /// Rejects transport secrets not bound to this session or an address
    /// generation outside this device's membership history. Propagates session
    /// snapshot, recovery-envelope, entropy, and checkpoint-sealing errors.
    pub fn capture(
        session: &GroupSession,
        secrets: &DeviceSecrets,
        generation: &AddressGeneration,
        backup_key: &MasterKey,
    ) -> Result<Self, CryptoError> {
        secrets.require_session(session)?;
        require_generation(session, generation.epoch())?;
        let snapshot = Snapshot {
            session: session.snapshot()?,
            transport: secrets
                .seal_recovery(backup_key, &mut session.provider().rng())?
                .into_vec(),
            generation: GenerationSnapshot {
                epoch: generation.epoch(),
                secret: *generation.secret().as_bytes(),
            },
        };
        crate::seal_borsh(
            backup_key,
            &snapshot,
            SealPurpose::MemberCheckpoint,
            session.provider(),
        )
        .map(Self)
    }

    ///
    /// # Errors
    /// Returns [`vor_keys::KeyError::Truncated`] if the envelope cannot hold
    /// its nonce and authentication tag. Authentication occurs on restore.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, vor_keys::KeyError> {
        SealedState::from_bytes(bytes).map(Self)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    ///
    /// # Errors
    /// Rejects a checkpoint that cannot be authenticated or decoded, an invalid
    /// restored session, a foreign transport identity, or an address generation
    /// outside this device's membership history.
    pub fn restore(
        &self,
        backup_key: &MasterKey,
        provider: Provider,
    ) -> Result<RecoveredMember, CryptoError> {
        let snapshot: Snapshot =
            crate::unseal_borsh(backup_key, &self.0, SealPurpose::MemberCheckpoint)?;
        let session = GroupSession::from_snapshot(snapshot.session, provider)?;
        require_generation(&session, snapshot.generation.epoch)?;
        let secrets =
            DeviceSecrets::restore(backup_key, &Sealed::new(snapshot.transport)?, &session)?;
        let generation = AddressGeneration::from_parts(
            snapshot.generation.epoch,
            EpochAddressSecret::from_bytes(&snapshot.generation.secret),
        );
        Ok(RecoveredMember {
            session,
            secrets,
            generation,
        })
    }
}

fn require_generation(session: &GroupSession, epoch: vor_core::EpochId) -> Result<(), CryptoError> {
    if !session.belonged_to(session.device_id()?, epoch) {
        return Err(CryptoError::InvalidDeviceIdentity);
    }
    Ok(())
}
