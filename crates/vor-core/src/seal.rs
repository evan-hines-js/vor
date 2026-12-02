//! The entry seal: how a device's store keeps every version it verified,
//! encrypted, so it can reload them without rechecking signatures and its
//! database never holds their plaintext.
use crate::vault::{RevisionId, SealedVersion, VaultError, MAX_ENTRY_BYTES};
use vor_ids::GroupId;
use vor_keys::{KeyError, MasterKey};
use zeroize::Zeroizing;

/// The key a device's store seals each version it verified at ingest with.
/// Only a version that passed full verification is sealed, and only this
/// device's master key derives the key, so nothing else opens or reloads.
pub struct EntryKey(vor_keys::EntrySealKey);

/// The encoding of a stored version, opened from its seal: an encoding this
/// device verified in full when it arrived. Its plaintext is wiped on drop.
pub struct Opened {
    encoded: Zeroizing<Vec<u8>>,
    proof: SealProof,
}

/// Proof that the bytes being decoded opened from this device's entry seal,
/// so their signatures were verified when they first arrived. Only
/// [`EntryKey::open`] makes one.
pub(crate) struct SealProof(());

/// How many bytes a stored version's seal holds at most.
const MAX_SEALED_ENTRY_BYTES: usize = MAX_ENTRY_BYTES + vor_keys::EntrySealKey::OVERHEAD;

impl EntryKey {
    /// The vault's entry seal key, derived from this device's master key
    /// and pinned in RAM.
    ///
    /// # Errors
    /// Returns [`KeyError::Mlock`] if the derived key cannot be pinned in RAM.
    pub fn derive(master: &MasterKey, vault: GroupId) -> Result<Self, KeyError> {
        master.entry_seal_key(vault).map(Self)
    }

    /// The seal a store keeps of this verified version: its encoding,
    /// encrypted under its revision's own key.
    #[must_use]
    ///
    /// # Panics
    /// Panics only if a verified version exceeds the AES-GCM input bound.
    /// Version construction and decoding enforce a smaller encoded-size bound.
    pub fn seal(&self, version: &SealedVersion) -> Vec<u8> {
        self.0
            .seal(version.revision().as_bytes(), &version.encode())
            .expect("an encoding of at most MAX_ENTRY_BYTES is within AES-GCM's bound")
    }

    /// The encoding `sealed` holds, when this key sealed exactly those bytes
    /// as the version `revision` names.
    ///
    /// # Errors
    /// Returns [`VaultError::SealMismatch`] if the seal exceeds the size
    /// bound or fails authentication under this key, vault, and revision.
    pub fn open(&self, revision: RevisionId, sealed: &[u8]) -> Result<Opened, VaultError> {
        if sealed.len() > MAX_SEALED_ENTRY_BYTES {
            return Err(VaultError::SealMismatch);
        }
        let encoded = self
            .0
            .open(revision.as_bytes(), sealed)
            .map_err(|_| VaultError::SealMismatch)?;
        Ok(Opened {
            encoded,
            proof: SealProof(()),
        })
    }
}

impl Opened {
    pub(crate) fn parts(&self) -> (&[u8], &SealProof) {
        (&self.encoded, &self.proof)
    }
}
