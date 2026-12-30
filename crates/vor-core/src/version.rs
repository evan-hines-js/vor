//! What each entry version replaced, named exactly: its parents, the
//! versions its writer reviewed, each by revision with the device that
//! signed it. Every saved version is kept, so "A supersedes B" is
//! reachability over the stored version graph (`vault::History`), and a
//! parent a device has not received yet is a known gap that never hides a
//! version.
use crate::codec::{authority as decode_authority, device as decode_device, take, Malformed};
use crate::seal::SealProof;
use crate::vault::{Capability, EntryId, RevisionId, SealedVersion};
use std::{collections::BTreeMap, num::NonZeroU64};
use vor_ids::sign::{SignDomain, Statement};
use vor_ids::{GroupId, Signature};
mod proof;
pub use proof::{DeviceSigner, SignerContext, WriteSigner, WriterGrant};
use vor_ids::DeviceKey;

/// The highest write sequence, so every sequence is storable as a signed
/// 64-bit integer.
pub const MAX_SEQUENCE: u64 = i64::MAX.unsigned_abs();
/// Parents one version names: every current version of a key fits, since
/// each of a vault's members holds at most `MAX_AUTHOR_VERSIONS` of them.
pub const MAX_PARENTS: usize = 4096;
const _: () = assert!(MAX_PARENTS <= u16::MAX as usize);
const SIGNATURE_BYTES: usize = 64;
/// A revision and its writer.
const PARENT_BYTES: usize = 32 + 32;
const OWN_BYTES: usize = 32 + SIGNATURE_BYTES + 8;
const SCOPE_BYTES: usize = 32 + 32 + 32;
/// Largest encoded clock, excluding the version's own claim signature.
pub const MAX_CLOCK_BYTES: usize = SCOPE_BYTES + 2 + MAX_PARENTS * PARENT_BYTES + OWN_BYTES;

/// A writer's per-vault write sequence: positive, never above `MAX_SEQUENCE`.
/// Every version a device writes takes the next one, across all keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct WriteSequence(NonZeroU64);
impl WriteSequence {
    /// A writer's first sequence.
    pub const FIRST: Self = Self(NonZeroU64::MIN);
    #[must_use]
    pub fn new(value: u64) -> Option<Self> {
        (value <= MAX_SEQUENCE)
            .then_some(NonZeroU64::new(value))
            .flatten()
            .map(Self)
    }
    #[must_use]
    pub fn get(self) -> u64 {
        self.0.get()
    }
    /// The sequence after this one; `None` past `MAX_SEQUENCE`.
    #[must_use]
    pub fn next(self) -> Option<Self> {
        self.get().checked_add(1).and_then(Self::new)
    }
    /// The sequence after `written`, or the first one.
    fn after(written: Option<Self>) -> Result<Self, ClockError> {
        match written {
            None => Ok(Self::FIRST),
            Some(highest) => highest.next().ok_or(ClockError::Exhausted),
        }
    }
}

/// Content digest of one entry version, covered by its author's claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct VersionDigest([u8; 32]);
impl VersionDigest {
    /// The digest of everything in a version but its author's signature.
    pub(crate) fn of(unsigned: &[u8]) -> Self {
        Self(vor_ids::sign::HashDomain::EntryVersion.digest(&[unsigned]))
    }
}

/// The versions one version replaced, each by revision with the device that
/// signed it: at most `MAX_PARENTS`, enforced by `Parents::new`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Parents(BTreeMap<RevisionId, DeviceKey>);

impl Parents {
    pub(crate) fn new(parents: BTreeMap<RevisionId, DeviceKey>) -> Result<Self, ClockError> {
        if parents.len() > MAX_PARENTS {
            return Err(ClockError::TooManyVersions);
        }
        Ok(Self(parents))
    }

    /// Each parent by revision with its writer, in revision order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (RevisionId, DeviceKey)> + '_ {
        self.0.iter().map(|(revision, writer)| (*revision, *writer))
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend(
            u16::try_from(self.0.len())
                .expect("a version names at most MAX_PARENTS parents")
                .to_le_bytes(),
        );
        for (revision, writer) in &self.0 {
            out.extend(revision.as_bytes());
            out.extend(writer.as_bytes());
        }
    }

    /// The one encoding: revisions ascending.
    pub(crate) fn decode(bytes: &mut &[u8]) -> Result<Self, ClockError> {
        let count = usize::from(u16::from_le_bytes(take(bytes)?));
        if count > MAX_PARENTS {
            return Err(ClockError::Encoding);
        }
        let mut parents = BTreeMap::new();
        let mut last = None;
        for _ in 0..count {
            let revision = RevisionId::from_bytes(take(bytes)?);
            if last.is_some_and(|last| last >= revision) {
                return Err(ClockError::Encoding);
            }
            last = Some(revision);
            parents.insert(revision, decode_device(bytes)?);
        }
        Ok(Self(parents))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Scope {
    group: GroupId,
    authority: vor_ids::AuthorityKey,
    entry: EntryId,
}
impl Scope {
    fn new(grant: &WriterGrant, entry: EntryId) -> Self {
        Self {
            group: grant.group(),
            authority: grant.authority(),
            entry,
        }
    }
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.group.as_bytes());
        out.extend(self.authority.as_bytes());
        out.extend(self.entry.as_bytes());
    }
}

/// The version's own claim, verified against the digest of its body.
#[derive(Clone, Debug)]
struct OwnClaim {
    grant: WriterGrant,
    count: WriteSequence,
    signature: Signature,
}

/// A version's scope, the versions it replaced, and its writer's signed
/// claim.
#[derive(Clone, Debug)]
pub struct VersionClock {
    scope: Scope,
    parents: Parents,
    own: OwnClaim,
}

/// Everything in a clock but its writer's claim signature. Constructed only
/// through `Unsigned::new`, which checks every clock bound.
#[derive(Clone, Debug)]
pub(crate) struct Unsigned {
    scope: Scope,
    parents: Parents,
    grant: WriterGrant,
    count: WriteSequence,
}

/// A clock its signer drafted for a version it is about to write, holding
/// that signer, so only it signs the version, at the epoch and data-key
/// generation the signer stands at.
#[derive(Clone)]
pub struct ClockDraft<'s> {
    clock: Unsigned,
    epoch: crate::EpochId,
    generation: crate::keys::Generation,
    signer: &'s dyn WriteSigner,
}

impl std::fmt::Debug for ClockDraft<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClockDraft")
            .field("clock", &self.clock)
            .field("epoch", &self.epoch)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// A clock decoded from bytes, before its version's digest is attached.
pub(crate) struct DecodedClock(Unsigned);

/// Why a clock cannot be built, decoded, or signed.
#[derive(Clone, Copy, Debug, thiserror::Error, Eq, PartialEq)]
pub enum ClockError {
    #[error("a clock signature does not verify")]
    Signature,
    #[error("the clock belongs to another vault, authority, or key")]
    Scope,
    #[error("the write sequence is exhausted")]
    Exhausted,
    #[error("the clock names more versions than one clock holds")]
    TooManyVersions,
    #[error("invalid clock encoding")]
    Encoding,
    #[error("the signing key could not sign")]
    Signer,
}

fn claim_statement(
    scope: &Scope,
    writer: DeviceKey,
    count: WriteSequence,
    digest: &VersionDigest,
) -> Statement {
    let mut encoded = Vec::new();
    scope.encode(&mut encoded);
    Statement::new(
        SignDomain::Counter,
        &[
            &encoded,
            writer.as_bytes(),
            &count.get().to_le_bytes(),
            &digest.0,
        ],
    )
}

impl VersionClock {
    /// Whether this version names `revision`, signed by `writer`, as a
    /// parent: the one edge of the version graph.
    #[must_use]
    pub fn names(&self, writer: DeviceKey, revision: &RevisionId) -> bool {
        self.parents.0.get(revision) == Some(&writer)
    }

    /// The versions this one replaced, by revision with the device that
    /// signed each, in revision order.
    pub fn parents(&self) -> impl Iterator<Item = (RevisionId, DeviceKey)> + '_ {
        self.parents.iter()
    }

    /// The versions this one replaced, as the one parents encoding holds them.
    pub(crate) fn named(&self) -> &Parents {
        &self.parents
    }

    /// What writing this version takes: adding a key that replaces nothing,
    /// editing only its own writer's versions, or replacing another
    /// writer's version.
    #[must_use]
    pub fn capability(&self) -> Capability {
        Capability::for_replacement(self.writer(), self.parents.0.values().copied())
    }

    /// The device whose signed claim names this version.
    #[must_use]
    pub fn writer(&self) -> DeviceKey {
        self.own.grant.writer()
    }

    /// The author's write sequence for this version.
    #[must_use]
    pub fn sequence(&self) -> WriteSequence {
        self.own.count
    }

    /// An edit of `entry` replacing exactly `reviewed`, at the sequence
    /// after `written`, the highest this writer has used.
    ///
    /// # Errors
    /// Returns a clock error if reviewed versions belong to another scope,
    /// the parent-count bound is exceeded, or the next write sequence cannot
    /// be represented.
    pub fn next<'a, 's>(
        signer: &'s dyn WriteSigner,
        entry: EntryId,
        reviewed: impl IntoIterator<Item = &'a SealedVersion>,
        written: Option<WriteSequence>,
    ) -> Result<ClockDraft<'s>, ClockError> {
        let grant = signer.context().grant();
        let scope = Scope::new(grant, entry);
        let mut parents = BTreeMap::new();
        for version in reviewed {
            if version.clock().scope != scope {
                return Err(ClockError::Scope);
            }
            parents.insert(version.revision(), version.clock().writer());
        }
        let clock = Unsigned::new(
            grant.clone(),
            scope,
            Parents::new(parents)?,
            WriteSequence::after(written)?,
        )?;
        Ok(ClockDraft {
            clock,
            epoch: signer.context().epoch(),
            generation: signer.context().generation(),
            signer,
        })
    }

    /// The entry this clock belongs to.
    #[must_use]
    pub fn entry(&self) -> EntryId {
        self.scope.entry
    }

    #[must_use]
    pub fn group(&self) -> GroupId {
        self.scope.group
    }
    #[must_use]
    pub fn authority(&self) -> vor_ids::AuthorityKey {
        self.scope.authority
    }

    pub(crate) fn signature(&self) -> Signature {
        self.own.signature
    }

    pub(crate) fn encode_unsigned(&self, out: &mut Vec<u8>) {
        encode_unsigned(
            &self.scope,
            &self.parents,
            (&self.own.grant, self.own.count),
            out,
        );
    }

    /// Decode a clock prefix. Without `sealed`, its grant is verified.
    pub(crate) fn decode_prefix<'b>(
        mut bytes: &'b [u8],
        sealed: Option<&SealProof>,
    ) -> Result<(DecodedClock, &'b [u8]), ClockError> {
        let scope = Scope {
            group: GroupId::from_bytes(take(&mut bytes)?),
            authority: decode_authority(&mut bytes)?,
            entry: EntryId::from_bytes(take(&mut bytes)?),
        };
        let parents = Parents::decode(&mut bytes)?;
        let writer = decode_device(&mut bytes)?;
        let signature = Signature::from_bytes(take(&mut bytes)?);
        let grant = match sealed {
            None => WriterGrant::from_signature(scope.group, scope.authority, writer, signature)?,
            Some(proof) => WriterGrant::verified_at_ingest(
                scope.group,
                scope.authority,
                writer,
                signature,
                proof,
            ),
        };
        let count = decode_sequence(&mut bytes)?;
        let clock = Unsigned::new(grant, scope, parents, count)?;
        Ok((DecodedClock(clock), bytes))
    }
}

impl Unsigned {
    /// The one check of every clock bound: a grant for this scope. The
    /// parents are bounded by their type.
    fn new(
        grant: WriterGrant,
        scope: Scope,
        parents: Parents,
        count: WriteSequence,
    ) -> Result<Self, ClockError> {
        if grant.group() != scope.group || grant.authority() != scope.authority {
            return Err(ClockError::Scope);
        }
        Ok(Self {
            scope,
            parents,
            grant,
            count,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        encode_unsigned(&self.scope, &self.parents, (&self.grant, self.count), out);
    }

    fn statement(&self, digest: &VersionDigest) -> Statement {
        claim_statement(&self.scope, self.grant.writer(), self.count, digest)
    }

    /// This clock carrying its writer's verified claim on `digest`.
    fn attach(
        self,
        digest: VersionDigest,
        signature: Signature,
        sealed: Option<&SealProof>,
    ) -> Result<VersionClock, ClockError> {
        if sealed.is_none() {
            self.grant
                .writer()
                .verify(&self.statement(&digest), &signature)
                .map_err(|_| ClockError::Signature)?;
        }
        Ok(VersionClock {
            scope: self.scope,
            parents: self.parents,
            own: OwnClaim {
                grant: self.grant,
                count: self.count,
                signature,
            },
        })
    }
}

impl ClockDraft<'_> {
    pub(crate) fn entry(&self) -> EntryId {
        self.clock.scope.entry
    }
    pub(crate) fn group(&self) -> GroupId {
        self.clock.scope.group
    }
    pub(crate) fn epoch(&self) -> crate::EpochId {
        self.epoch
    }
    pub(crate) fn generation(&self) -> crate::keys::Generation {
        self.generation
    }
    pub(crate) fn encode_unsigned(&self, out: &mut Vec<u8>) {
        self.clock.encode(out);
    }
    pub(crate) fn sign(self, digest: VersionDigest) -> Result<VersionClock, ClockError> {
        let signature = self.signer.sign(&self.clock.statement(&digest))?;
        self.clock.attach(digest, signature, None)
    }
}

impl DecodedClock {
    pub(crate) fn attach(
        self,
        digest: VersionDigest,
        signature: Signature,
        sealed: Option<&SealProof>,
    ) -> Result<VersionClock, ClockError> {
        self.0.attach(digest, signature, sealed)
    }
}

fn encode_unsigned(
    scope: &Scope,
    parents: &Parents,
    (grant, count): (&WriterGrant, WriteSequence),
    out: &mut Vec<u8>,
) {
    scope.encode(out);
    parents.encode(out);
    out.extend(grant.writer().as_bytes());
    out.extend(grant.signature().as_bytes());
    out.extend(count.get().to_le_bytes());
}

fn decode_sequence(bytes: &mut &[u8]) -> Result<WriteSequence, ClockError> {
    WriteSequence::new(u64::from_le_bytes(take(bytes)?)).ok_or(ClockError::Encoding)
}

impl From<Malformed> for ClockError {
    fn from(_: Malformed) -> Self {
        Self::Encoding
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(seed: u8) -> DeviceKey {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        DeviceKey::try_from(key.verifying_key()).expect("a valid key")
    }

    fn revision(index: usize) -> RevisionId {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
        RevisionId::from_bytes(bytes)
    }

    fn parents(count: usize) -> BTreeMap<RevisionId, DeviceKey> {
        (0..count)
            .map(|index| (revision(index), device(u8::try_from(index % 7).unwrap())))
            .collect()
    }

    #[test]
    fn a_version_names_at_most_max_parents() {
        assert!(Parents::new(parents(MAX_PARENTS)).is_ok());
        assert_eq!(
            Parents::new(parents(MAX_PARENTS + 1)).err(),
            Some(ClockError::TooManyVersions)
        );
    }

    #[test]
    fn parents_have_one_encoding() {
        let named = Parents::new(parents(4)).expect("parents");
        let mut encoded = Vec::new();
        named.encode(&mut encoded);
        let mut bytes = &encoded[..];
        assert_eq!(Parents::decode(&mut bytes), Ok(named));
        assert_eq!(bytes.len(), 0);
        let mut swapped = encoded.clone();
        let (a, b) = (2..2 + PARENT_BYTES, 2 + PARENT_BYTES..2 + 2 * PARENT_BYTES);
        let (low, high) = (swapped[a.clone()].to_vec(), swapped[b.clone()].to_vec());
        swapped[a].copy_from_slice(&high);
        swapped[b].copy_from_slice(&low);
        assert_eq!(
            Parents::decode(&mut &swapped[..]),
            Err(ClockError::Encoding)
        );
    }
}
