//! Credentials and protocol progress for recovery, never shared contents.
use crate::{store::vault::LastRefresh, Vault, VaultError, VaultMaterial};
use borsh::{BorshDeserialize, BorshSerialize};
use std::{path::Path, sync::Arc};
use vor_core::UnixSeconds;
use vor_crypto::{
    membership::{MembershipAction, MembershipReceipt, MembershipRequest},
    recovery::MemberCheckpoint,
    Provider,
};
use vor_keys::{MasterKey, SealPurpose, Sealed};
use zeroize::Zeroizing;

/// Upper bound shared by portable archives and retained offline checkpoints.
pub const MAX_RECOVERY_BYTES: usize = 16 * 1024 * 1024;

#[derive(BorshSerialize, BorshDeserialize)]
enum Refresh {
    Fresh {
        at: UnixSeconds,
    },
    Queued {
        at: UnixSeconds,
        request: Box<MembershipRequest>,
        receipt: Option<Box<MembershipReceipt>>,
    },
}
impl Refresh {
    fn at(&self) -> UnixSeconds {
        match self {
            Self::Fresh { at } | Self::Queued { at, .. } => *at,
        }
    }
}

#[derive(BorshSerialize, BorshDeserialize)]
struct Snapshot {
    checkpoint: Vec<u8>,
    refresh: Refresh,
}

/// Bounded sealed recovery material; it includes neither shared payloads nor a
/// storage key. Authentication against its private root happens when used.
pub struct MemberRecovery(Sealed);

/// Decoded credentials and their own protocol progress, ready for a staged install.
pub struct RecoveredVault {
    session: vor_crypto::GroupSession,
    secrets: vor_crypto::device::DeviceSecrets,
    generation: vor_crypto::addresses::AddressGeneration,
    refresh: Refresh,
}

impl MemberRecovery {
    /// Check the envelope without interpreting or installing the MLS state.
    pub(crate) fn authenticate(&self, key: &MasterKey) -> Result<(), vor_keys::KeyError> {
        key.unseal(SealPurpose::VaultRecovery, &self.0).map(drop)
    }

    /// # Errors
    /// Rejects a malformed sealed envelope or one exceeding
    /// [`MAX_RECOVERY_BYTES`]. Authentication is deferred until use.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, VaultError> {
        Self::from_sealed(Sealed::new(bytes).map_err(vor_crypto::CryptoError::from)?)
    }

    fn from_sealed(sealed: Sealed) -> Result<Self, VaultError> {
        if sealed.as_bytes().len() > MAX_RECOVERY_BYTES {
            return Err(VaultError::Invalid);
        }
        Ok(Self(sealed))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// # Errors
    /// Propagates authentication and checkpoint restoration errors. Rejects
    /// malformed protocol progress, refresh requests for another device or
    /// action, mismatched receipts, and unsupported authority-role recovery.
    pub fn restore(
        &self,
        key: &MasterKey,
        provider: Provider,
    ) -> Result<RecoveredVault, VaultError> {
        let bytes = key
            .unseal(SealPurpose::VaultRecovery, &self.0)
            .map_err(vor_crypto::CryptoError::from)?;
        let snapshot: Snapshot = borsh::from_slice(&bytes).map_err(|_| VaultError::Invalid)?;
        let member = MemberCheckpoint::from_bytes(snapshot.checkpoint)
            .map_err(vor_crypto::CryptoError::from)?
            .restore(key, provider)?;
        let (session, secrets, generation) = member.into_parts();
        require_member(&session)?;
        if let Refresh::Queued {
            request, receipt, ..
        } = &snapshot.refresh
        {
            if request.requester() != session.device_id()?
                || !matches!(request.action(), MembershipAction::Refresh(_))
                || receipt
                    .as_ref()
                    .is_some_and(|receipt| receipt.request_id() != request.id())
            {
                return Err(VaultError::Invalid);
            }
        }
        Ok(RecoveredVault {
            session,
            secrets,
            generation,
            refresh: snapshot.refresh,
        })
    }
}

impl Vault {
    /// Capture protocol progress alongside MLS so a pending refresh is retryable.
    ///
    /// # Errors
    /// Rejects unsupported authority-role recovery or an oversized checkpoint.
    /// Propagates storage, checkpoint capture, serialization, and sealing errors.
    pub fn recovery_checkpoint(
        &self,
        backup_key: &MasterKey,
    ) -> Result<MemberRecovery, VaultError> {
        require_member(&self.session)?;
        let checkpoint = MemberCheckpoint::capture(
            &self.session,
            &self.secrets,
            &self.store.current_generation()?,
            backup_key,
        )?;
        let refresh = match self.store.last_refresh()? {
            LastRefresh::Fresh { at } => Refresh::Fresh { at },
            LastRefresh::Queued { at, request } => {
                let (request, receipt) = self.store.membership_request(&request)?;
                Refresh::Queued {
                    at,
                    request: Box::new(request),
                    receipt: receipt.map(Box::new),
                }
            }
        };
        let snapshot = Snapshot {
            checkpoint: checkpoint.as_bytes().to_vec(),
            refresh,
        };
        let bytes = Zeroizing::new(borsh::to_vec(&snapshot).map_err(|_| VaultError::Invalid)?);
        MemberRecovery::from_sealed(
            backup_key
                .seal(
                    SealPurpose::VaultRecovery,
                    &bytes,
                    &mut self.session.provider().rng(),
                )
                .map_err(vor_crypto::CryptoError::from)?,
        )
    }

    /// Install in a new empty database. The caller stages it before publishing a home.
    /// Committer recovery is excluded because its catch-up archives are not backed up here.
    ///
    /// # Errors
    /// Propagates membership, clock, sealing, lock, and database errors. On
    /// failure the caller must discard the staged database before retrying.
    pub fn restore_member(
        path: &Path,
        master_key: Arc<MasterKey>,
        recovered: RecoveredVault,
    ) -> Result<Self, VaultError> {
        let RecoveredVault {
            session,
            secrets,
            generation,
            refresh,
        } = recovered;
        let start = crate::store::vault::GenerationStart::new(
            generation,
            crate::others_of(&session)?,
            session.provider().unix_seconds()?,
        );
        let sealed = crate::seal_member(&session, &secrets, start.generation(), &master_key)?;
        let lock = crate::lock::VaultLock::acquire(path)?;
        let mut store =
            crate::store::vault::EntryStore::create(path, session.group_id(), &master_key)?;
        store.initialize_member(session.epoch(), &sealed, refresh.at(), &start)?;
        if let Refresh::Queued {
            at,
            request,
            receipt,
        } = refresh
        {
            store.queue_refresh(session.epoch(), &sealed, &request, session.committer(), at)?;
            if let Some(receipt) = receipt {
                store.complete_membership(&receipt)?;
            }
        }
        let material = VaultMaterial {
            session,
            master_key,
            secrets,
        };
        Ok(Self::assemble(lock, store, material, None, start.epoch()))
    }
}

fn require_member(session: &vor_crypto::GroupSession) -> Result<(), VaultError> {
    if crate::authority::holds_role(session) {
        Err(VaultError::OwnerRecoveryUnsupported)
    } else {
        Ok(())
    }
}
