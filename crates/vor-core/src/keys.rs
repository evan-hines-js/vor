//! The data keys a reader holds. Every entry version is sealed under one
//! generation of its vault's data key; a removal of a reader starts the
//! next generation, and the authority wraps every generation up to the
//! current one to each reader (`vor_crypto::keys`). A device with no data
//! key (the vault's mailbox) still verifies, stores and relays every
//! version, and reads none.
use crate::vault::{EntryId, EntryPath};
use vor_ids::{sign::HashDomain, GroupId};
use vor_keys::{DataKey, EntryIdKey};

/// One generation of a vault's data key, counted from the first.
#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
)]
pub struct Generation(u32);

impl Generation {
    /// The generation a vault starts with.
    pub const FIRST: Self = Self(0);

    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
    /// The generation a removal starts; `None` past the last.
    #[must_use]
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

/// The one identifier of an authority's key grant (`vor_crypto::keys`):
/// the digest of its encoding, an item of the vault's synchronized
/// inventory.
#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
)]
pub struct GrantId([u8; 32]);

impl GrantId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Why a keyring cannot be assembled.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KeyringError {
    #[error("a keyring holds every generation from the first")]
    Empty,
    #[error("the keyring exceeds the last representable generation")]
    TooManyGenerations,
}

fn last_generation(count: usize) -> Result<Generation, KeyringError> {
    let last = count.checked_sub(1).ok_or(KeyringError::Empty)?;
    u32::try_from(last)
        .map(Generation)
        .map_err(|_| KeyringError::TooManyGenerations)
}

/// Every generation of one vault's data key, from the first to the latest
/// wrapped to this device, so its reader reads the vault's whole history.
/// Constructed only with at least the first generation.
pub struct Keyring {
    group: GroupId,
    first: DataKey,
    rest: Vec<DataKey>,
    latest: Generation,
    ids: EntryIdKey,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("group", &self.group)
            .field("latest", &self.latest())
            .finish_non_exhaustive()
    }
}

impl Keyring {
    /// The keyring of vault `group` holding `keys`, the generations from the
    /// first in order.
    ///
    /// # Errors
    /// Rejects an empty keyring or a count beyond the generation range.
    pub fn new(group: GroupId, keys: Vec<DataKey>) -> Result<Self, KeyringError> {
        let latest = last_generation(keys.len())?;
        let mut keys = keys.into_iter();
        let first = keys.next().ok_or(KeyringError::Empty)?;
        let ids = first.entry_ids();
        Ok(Self {
            group,
            first,
            rest: keys.collect(),
            latest,
            ids,
        })
    }

    /// The keyring of vault `group` holding its first generation, `first`,
    /// alone.
    #[must_use]
    pub fn first(group: GroupId, first: DataKey) -> Self {
        let ids = first.entry_ids();
        Self {
            group,
            first,
            rest: Vec::new(),
            latest: Generation::FIRST,
            ids,
        }
    }

    #[must_use]
    pub fn group(&self) -> GroupId {
        self.group
    }

    /// The latest generation this keyring holds.
    #[must_use]
    pub fn latest(&self) -> Generation {
        self.latest
    }

    /// The key of `generation`, when this keyring holds it.
    #[must_use]
    pub fn key(&self, generation: Generation) -> Option<&DataKey> {
        match generation.0.checked_sub(1) {
            None => Some(&self.first),
            Some(index) => self.rest.get(usize::try_from(index).ok()?),
        }
    }

    /// Every key, from the first generation, for wrapping to a new reader.
    pub fn keys(&self) -> impl Iterator<Item = &DataKey> {
        std::iter::once(&self.first).chain(self.rest.iter())
    }

    /// The opaque identifier of the entry named `name`: the one way a name
    /// becomes the key every device indexes versions by.
    #[must_use]
    pub fn entry_id(&self, name: &EntryPath) -> EntryId {
        EntryId::from_bytes(self.ids.id(self.group, name.as_str().as_bytes()))
    }

    /// The commitment to every key this keyring holds, in order: what the
    /// vault's governance names for its current generation.
    #[must_use]
    pub fn chain(&self) -> KeyChain {
        let mut chain = KeyChain::first(self.group, &self.first);
        for (generation, key) in (1..=self.latest.get()).zip(&self.rest) {
            chain = chain.next(self.group, Generation(generation), key);
        }
        chain
    }

    /// This keyring with `key`, the next generation's, added.
    ///
    /// # Errors
    /// Returns [`KeyringError::TooManyGenerations`] when no next generation
    /// can be represented.
    pub fn with_next(mut self, key: DataKey) -> Result<Self, KeyringError> {
        let next = self.latest.next().ok_or(KeyringError::TooManyGenerations)?;
        self.rest.push(key);
        self.latest = next;
        Ok(self)
    }
}

/// The commitment to a vault's data keys up to one generation: each link
/// hashes the one before it with the next generation's key. The vault's
/// governance names the current generation's chain, so a reader uses only
/// keys every member agreed on, and a key granted for a removal that was
/// approved and never committed opens nothing.
#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
)]
pub struct KeyChain([u8; 32]);

impl KeyChain {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The chain of vault `group`'s first key.
    #[must_use]
    pub fn first(group: GroupId, key: &DataKey) -> Self {
        Self(HashDomain::DataKeyChain.digest(&[
            group.as_bytes(),
            &Generation::FIRST.0.to_le_bytes(),
            key.as_bytes(),
            &[],
        ]))
    }

    /// This chain followed by `key`, generation `generation`'s.
    #[must_use]
    pub fn next(self, group: GroupId, generation: Generation, key: &DataKey) -> Self {
        Self(HashDomain::DataKeyChain.digest(&[
            group.as_bytes(),
            &generation.0.to_le_bytes(),
            key.as_bytes(),
            &self.0,
        ]))
    }
}

/// What names one generation's key to the authority that derives it
/// (`vor_keys::DataKeys::key`): the vault itself for the first, and for
/// each later one the chain it extends with the removal that began it, so
/// two removals approved from one state derive different keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct GenerationStart([u8; 32]);

impl GenerationStart {
    /// The start of vault `group`'s first generation.
    #[must_use]
    pub fn first(group: GroupId) -> Self {
        Self(HashDomain::GenerationStart.digest(&[group.as_bytes()]))
    }

    /// The start of the generation the removal of `device`'s stay from
    /// epoch `admitted` begins after `chain`.
    #[must_use]
    pub fn after(
        group: GroupId,
        chain: KeyChain,
        device: vor_ids::DeviceKey,
        admitted: crate::EpochId,
    ) -> Self {
        Self(HashDomain::GenerationStart.digest(&[
            group.as_bytes(),
            chain.as_bytes(),
            device.as_bytes(),
            &admitted.get().to_le_bytes(),
        ]))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[cfg(test)]
mod keyring_bounds {
    use super::{last_generation, Generation, KeyringError};

    #[test]
    fn an_empty_keyring_has_no_generation() {
        assert_eq!(last_generation(0), Err(KeyringError::Empty));
    }

    #[test]
    fn keyring_counts_cover_exactly_the_generation_range() {
        assert_eq!(last_generation(1), Ok(Generation::FIRST));
        assert_eq!(last_generation(2), Ok(Generation::new(1)));
        if let Ok(last_count) = usize::try_from(u64::from(u32::MAX) + 1) {
            assert_eq!(last_generation(last_count), Ok(Generation::new(u32::MAX)));
            assert_eq!(
                last_generation(last_count + 1),
                Err(KeyringError::TooManyGenerations)
            );
        }
        assert_eq!(Generation::new(u32::MAX).next(), None);
    }
}
