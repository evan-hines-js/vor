//! A shared vault's data keys: every entry version, its name included, is
//! sealed under one generation of the vault's data key, and entry names
//! become identifiers keyed under the first generation. On the computer
//! that holds the vault's authority, the vault's data keys are
//! `HKDF(root, "vor.vault.data_keys.v1", vault)` and each generation is
//! `HKDF(those, "vor.vault.data_key.v2", start)`, `start` naming the chain
//! of keys before it and the removal that began it; the authority wraps
//! each generation to every reader, and a reader holds only the
//! generations wrapped to it. AES-256-GCM under a 256-bit key keeps what is
//! stored safe from a quantum computer.
use super::{cipher, decrypt, derive_key, encrypt_onto, KeyError, SubKey, KEY_LEN, NONCE_LEN};
use vor_ids::{
    sign::{DeriveDomain, HashDomain},
    GroupId,
};
use zeroize::Zeroizing;

/// How many bytes a content seal adds to what it seals: the tag.
pub const CONTENT_TAG_BYTES: usize = super::TAG_LEN;
/// How many bytes one data key holds.
pub const DATA_KEY_BYTES: usize = KEY_LEN;

/// One generation of a vault's data key, wiped on drop.
pub struct DataKey(SubKey);

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKey([REDACTED])")
    }
}

/// The root of every generation of one vault's data key, held by the
/// device that holds the vault's authority key.
pub struct DataKeys(SubKey);

impl std::fmt::Debug for DataKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKeys([REDACTED])")
    }
}

impl DataKeys {
    /// The data key of the generation whose start `start` names: the
    /// vault's first, or one removal of a reader from one chain of
    /// earlier keys (`vor_core::keys::GenerationStart`). Two different
    /// starts give unrelated keys, so a removal approved and never
    /// committed seals nothing a later one does.
    #[must_use]
    pub fn key(&self, start: &[u8; 32]) -> DataKey {
        let mut key = SubKey(Box::new([0; KEY_LEN]));
        derive_key(
            self.0.as_slice(),
            DeriveDomain::DataKey,
            &[start],
            key.0.as_mut_slice(),
        );
        DataKey(key)
    }
}

impl DataKey {
    /// A data key unwrapped from the authority's key grant.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        let mut key = SubKey(Box::new([0; KEY_LEN]));
        key.0.copy_from_slice(bytes);
        Self(key)
    }

    /// The key's bytes, for the one wrapping of a generation to a reader
    /// (`vor_crypto::keys`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// The cipher of the one version whose seal starts from `seed`: a key of
    /// its own, so the zero nonce never seals two plaintexts.
    fn content_cipher(&self, seed: &[u8; 32]) -> aes_gcm::Aes256Gcm {
        let mut key = Zeroizing::new([0; KEY_LEN]);
        derive_key(
            self.0.as_slice(),
            DeriveDomain::ContentSeal,
            &[seed],
            key.as_mut_slice(),
        );
        cipher(&key)
    }

    /// `plaintext` sealed under the key `seed` names, with `associated`
    /// authenticated beside it: the ciphertext, then the tag.
    ///
    /// # Errors
    /// Returns [`KeyError::Encrypt`] if AES-GCM cannot seal the input.
    pub fn seal_content(
        &self,
        seed: &[u8; 32],
        associated: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyError> {
        let mut out = Vec::with_capacity(plaintext.len() + CONTENT_TAG_BYTES);
        encrypt_onto(
            &self.content_cipher(seed),
            &[0; NONCE_LEN],
            associated,
            plaintext,
            &mut out,
        )?;
        Ok(out)
    }

    /// The plaintext [`Self::seal_content`] sealed from `seed` with
    /// `associated`, in a wiped buffer of exactly its length.
    ///
    /// # Errors
    /// Returns [`KeyError::Truncated`] for a missing tag, or
    /// [`KeyError::WrongKeyOrTampered`] if the key, seed, associated data, or
    /// ciphertext does not authenticate.
    pub fn open_content(
        &self,
        seed: &[u8; 32],
        associated: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        decrypt(
            &self.content_cipher(seed),
            &[0; NONCE_LEN],
            associated,
            sealed,
        )
    }

    /// The key entry names are identified under. Only the first generation
    /// names entries, so an entry keeps its identifier for the vault's
    /// whole life.
    #[must_use]
    pub fn entry_ids(&self) -> EntryIdKey {
        let mut key = SubKey(Box::new([0; KEY_LEN]));
        derive_key(
            self.0.as_slice(),
            DeriveDomain::EntryIdKey,
            &[],
            key.0.as_mut_slice(),
        );
        EntryIdKey(key)
    }
}

/// The key that turns an entry's name into its opaque identifier.
pub struct EntryIdKey(SubKey);

impl std::fmt::Debug for EntryIdKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EntryIdKey([REDACTED])")
    }
}

impl EntryIdKey {
    /// The identifier of the entry named `name` in vault `vault`.
    #[must_use]
    pub fn id(&self, vault: GroupId, name: &[u8]) -> [u8; 32] {
        *HashDomain::EntryId.mac(self.0.as_slice(), &[vault.as_bytes(), name])
    }
}

impl super::AuthorityRoot<'_> {
    /// Vault `vault`'s data keys.
    #[must_use]
    pub fn data_keys(self, vault: GroupId) -> DataKeys {
        DataKeys(self.0.derive(DeriveDomain::DataKeys, vault, &[]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_content_seal_opens_only_under_its_key_seed_and_context() {
        let vault = GroupId::from_bytes([7; 32]);
        let key = DataKey::from_bytes(&[3; KEY_LEN]);
        let other = DataKey::from_bytes(&[4; KEY_LEN]);
        let sealed = key.seal_content(&[1; 32], b"context", b"secret").unwrap();
        assert_ne!(&sealed[..6], b"secret");
        assert_eq!(
            &*key.open_content(&[1; 32], b"context", &sealed).unwrap(),
            b"secret"
        );
        assert!(other.open_content(&[1; 32], b"context", &sealed).is_err());
        assert!(key.open_content(&[2; 32], b"context", &sealed).is_err());
        assert!(key.open_content(&[1; 32], b"another", &sealed).is_err());
        assert_ne!(
            key.entry_ids().id(vault, b"Work/GitHub"),
            other.entry_ids().id(vault, b"Work/GitHub")
        );
        assert_ne!(
            key.entry_ids().id(vault, b"Work/GitHub"),
            key.entry_ids()
                .id(GroupId::from_bytes([8; 32]), b"Work/GitHub")
        );
    }

    #[test]
    fn each_start_and_vault_derives_its_own_key() {
        let master = crate::MasterKey::for_test(b"data", b"keys").unwrap();
        let vault = GroupId::from_bytes([7; 32]);
        let key = |vault, start| master.authority_root().data_keys(vault).key(start);
        let first = key(vault, &[0; 32]);
        assert_eq!(first.as_bytes(), key(vault, &[0; 32]).as_bytes());
        assert_ne!(first.as_bytes(), key(vault, &[1; 32]).as_bytes());
        assert_ne!(
            first.as_bytes(),
            key(GroupId::from_bytes([8; 32]), &[0; 32]).as_bytes()
        );
    }
}
