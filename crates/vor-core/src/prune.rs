//! The vault authority's prune records: which versions leave one entry's
//! history, for every device. A prune record is the authority's approval
//! of that prune: its authority key signs it, and every device verifies it
//! against the vault's authority key before it applies. A record names each pruned version
//! with the device that signed it, the parents it named, so the graph
//! those versions held up stays whole, and how it left (`Ending`): as an
//! earlier version, or as the current deletion of an entry that leaves
//! with it. No device takes a pruned version back.
use crate::codec::{authority as decode_authority, device, take};
use crate::vault::{Ending, EntryId, PrunedVersion, RevisionId, SealedVersion};
use std::collections::BTreeMap;
use vor_ids::sign::{HashDomain, SignDomain, SigningKey, Statement};
use vor_ids::{AuthorityKey, GroupId, Signature};

/// The largest encoded prune record. A version naming the most parents
/// still fits one.
pub const MAX_PRUNE_BYTES: usize = 512 * 1024;
const _: () =
    assert!(HEADER_BYTES + PRUNED_BYTES + crate::version::MAX_PARENTS * 64 + 64 <= MAX_PRUNE_BYTES);
const FORMAT: u8 = 3;
/// Format, vault, authority, entry, and pruned-version count.
const HEADER_BYTES: usize = 1 + 32 + 32 + 32 + 2;
/// One pruned version before its parents: revision, writer, ending,
/// parent count.
const PRUNED_BYTES: usize = 32 + 32 + 1 + 2;

/// The one identifier of a prune record: the digest of its encoding.
#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
)]
pub struct PruneId([u8; 32]);

impl PruneId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// One item of a vault's synchronized inventory: an entry version, a
/// prune record, or a key grant.
#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
)]
pub enum InventoryId {
    Version(RevisionId),
    Prune(PruneId),
    Grant(crate::keys::GrantId),
}

impl InventoryId {
    /// The one encoding a query's proof binds: a tag and the identifier.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 33] {
        let (tag, id) = match self {
            Self::Version(revision) => (0, revision.to_bytes()),
            Self::Prune(prune) => (1, prune.0),
            Self::Grant(grant) => (2, *grant.as_bytes()),
        };
        let mut bytes = [0; 33];
        bytes[0] = tag;
        bytes[1..].copy_from_slice(&id);
        bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PruneError {
    #[error("invalid prune record encoding")]
    Encoding,
    #[error("the prune record's signature does not verify")]
    Signature,
    #[error("the signing key could not sign")]
    Signer,
    #[error("a pruned version belongs to another entry or vault")]
    Scope,
}

/// The authority's signed decision that `pruned` leave entry `entry`'s
/// history. It names the entry by its opaque identifier, so a device that
/// reads nothing (the vault's mailbox) applies it like every other.
/// Constructed only by [`PruneRecord::sign`] and [`PruneRecord::decode`],
/// both of which verify the signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PruneRecord {
    group: GroupId,
    authority: AuthorityKey,
    entry: EntryId,
    pruned: BTreeMap<RevisionId, PrunedVersion>,
    signature: Signature,
}

impl PruneRecord {
    /// The records pruning `versions` of `entry` from vault `group`, each
    /// leaving as its `Ending` says, signed with `key`, the private half of
    /// the vault's `authority` key: as few as fit `MAX_PRUNE_BYTES` each.
    ///
    /// # Errors
    /// Returns [`PruneError::Scope`] for a version from another entry or vault,
    /// [`PruneError::Signer`] if signing fails, or [`PruneError::Signature`]
    /// if the resulting signature does not verify as the authority.
    pub fn sign(
        group: GroupId,
        authority: AuthorityKey,
        key: &dyn SigningKey,
        entry: EntryId,
        versions: &[(&SealedVersion, Ending)],
    ) -> Result<Vec<Self>, PruneError> {
        let mut pruned = Vec::with_capacity(versions.len());
        for (version, ending) in versions {
            if version.entry() != entry || version.clock().group() != group {
                return Err(PruneError::Scope);
            }
            pruned.push((version.revision(), PrunedVersion::of(version, *ending)));
        }
        Self::sign_pruned(group, authority, key, entry, pruned)
    }

    /// The records pruning `pruned`, each revision of `entry` with what it
    /// leaves behind, from vault `group`, signed with `key` as
    /// [`Self::sign`] signs: what an authority that no longer holds a
    /// version, but kept what it leaves behind, signs.
    ///
    /// # Errors
    /// Returns [`PruneError::Signer`] if signing fails, or
    /// [`PruneError::Signature`] if the signature does not verify as the authority.
    pub fn sign_pruned(
        group: GroupId,
        authority: AuthorityKey,
        key: &dyn SigningKey,
        entry: EntryId,
        pruned: Vec<(RevisionId, PrunedVersion)>,
    ) -> Result<Vec<Self>, PruneError> {
        let mut records = Vec::new();
        let mut batch = BTreeMap::new();
        let mut size = HEADER_BYTES + 64;
        for (revision, pruned) in pruned {
            let bytes = PRUNED_BYTES + 64 * pruned.parents().count();
            if size + bytes > MAX_PRUNE_BYTES {
                records.push(Self::signed(
                    group,
                    authority,
                    key,
                    entry,
                    std::mem::take(&mut batch),
                )?);
                size = HEADER_BYTES + 64;
            }
            size += bytes;
            batch.insert(revision, pruned);
        }
        if !batch.is_empty() {
            records.push(Self::signed(group, authority, key, entry, batch)?);
        }
        Ok(records)
    }

    fn signed(
        group: GroupId,
        authority: AuthorityKey,
        key: &dyn SigningKey,
        entry: EntryId,
        pruned: BTreeMap<RevisionId, PrunedVersion>,
    ) -> Result<Self, PruneError> {
        let unsigned = encode_unsigned(group, authority, entry, &pruned);
        let statement = Statement::new(SignDomain::Prune, &[&unsigned]);
        let signature = vor_ids::sign::sign(key, &statement).map_err(|_| PruneError::Signer)?;
        authority
            .verify(&statement, &signature)
            .map_err(|_| PruneError::Signature)?;
        Ok(Self {
            group,
            authority,
            entry,
            pruned,
            signature,
        })
    }

    #[must_use]
    pub fn group(&self) -> GroupId {
        self.group
    }
    #[must_use]
    pub fn authority(&self) -> AuthorityKey {
        self.authority
    }
    /// The entry whose history this record prunes.
    #[must_use]
    pub fn entry(&self) -> EntryId {
        self.entry
    }
    /// The versions this record prunes, by revision.
    #[must_use]
    pub fn pruned(&self) -> &BTreeMap<RevisionId, PrunedVersion> {
        &self.pruned
    }

    #[must_use]
    pub fn id(&self) -> PruneId {
        PruneId(HashDomain::PruneRecord.digest(&[&self.encode()]))
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = encode_unsigned(self.group, self.authority, self.entry, &self.pruned);
        bytes.extend(self.signature.as_bytes());
        bytes
    }

    /// Decode a record from any source, verifying its authority's
    /// signature.
    ///
    /// # Errors
    /// Returns [`PruneError::Encoding`] for malformed, oversized, noncanonical,
    /// or empty records, or [`PruneError::Signature`] for an invalid signature.
    pub fn decode(bytes: &[u8]) -> Result<Self, PruneError> {
        if bytes.len() > MAX_PRUNE_BYTES {
            return Err(PruneError::Encoding);
        }
        let (unsigned, signature) = bytes.split_last_chunk::<64>().ok_or(PruneError::Encoding)?;
        let mut rest = unsigned;
        let [FORMAT] = take::<1>(&mut rest)? else {
            return Err(PruneError::Encoding);
        };
        let group = GroupId::from_bytes(take(&mut rest)?);
        let authority = decode_authority(&mut rest)?;
        let entry = EntryId::from_bytes(take(&mut rest)?);
        let count = u16::from_le_bytes(take(&mut rest)?);
        if count == 0 {
            return Err(PruneError::Encoding);
        }
        let mut pruned = BTreeMap::new();
        let mut last = None;
        for _ in 0..count {
            let revision = RevisionId::from_bytes(take(&mut rest)?);
            if last.is_some_and(|last| last >= revision) {
                return Err(PruneError::Encoding);
            }
            last = Some(revision);
            let writer = device(&mut rest)?;
            let [ending] = take::<1>(&mut rest)?;
            let ending = Ending::from_byte(ending).ok_or(PruneError::Encoding)?;
            let parents =
                crate::version::Parents::decode(&mut rest).map_err(|_| PruneError::Encoding)?;
            pruned.insert(revision, PrunedVersion::from_parts(writer, parents, ending));
        }
        if !rest.is_empty() {
            return Err(PruneError::Encoding);
        }
        let signature = Signature::from_bytes(*signature);
        authority
            .verify(&Statement::new(SignDomain::Prune, &[unsigned]), &signature)
            .map_err(|_| PruneError::Signature)?;
        Ok(Self {
            group,
            authority,
            entry,
            pruned,
            signature,
        })
    }
}

fn encode_unsigned(
    group: GroupId,
    authority: AuthorityKey,
    entry: EntryId,
    pruned: &BTreeMap<RevisionId, PrunedVersion>,
) -> Vec<u8> {
    let mut bytes = vec![FORMAT];
    bytes.extend(group.as_bytes());
    bytes.extend(authority.as_bytes());
    bytes.extend(entry.as_bytes());
    bytes.extend(
        u16::try_from(pruned.len())
            .expect("a record fits MAX_PRUNE_BYTES")
            .to_le_bytes(),
    );
    for (revision, version) in pruned {
        bytes.extend(revision.as_bytes());
        bytes.extend(version.writer().as_bytes());
        bytes.push(version.ending().to_byte());
        version.named().encode(&mut bytes);
    }
    bytes
}

impl From<crate::codec::Malformed> for PruneError {
    fn from(_: crate::codec::Malformed) -> Self {
        Self::Encoding
    }
}
