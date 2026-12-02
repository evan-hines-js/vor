//! Validated vault operations and a multi-value register with its full
//! history. Every saved version is kept until the vault's authority key
//! prunes it; a version supersedes what it names and, through them, every
//! version reachable from there, so concurrent writes remain current until
//! a later write names both.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use crate::keys::{Generation, Keyring};
pub use crate::seal::{EntryKey, Opened};
use crate::text::VisibleText;
use crate::time::UnixSeconds;
use crate::version::{ClockDraft, ClockError, VersionClock, VersionDigest};
use crate::EpochId;
use vor_ids::DeviceKey;

mod ancestry;
mod decode;
#[cfg(test)]
mod padding_tests;

/// The access an invitation grants a joining device: every level but
/// `AccessLevel::Admin`, which only the device that started the vault holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub enum MemberAccess {
    ReadOnly,
    ReadWrite,
    /// Adds entries, and edits or deletes only versions this device wrote.
    Contributor,
    /// The vault's blind mailbox: it holds the vault's membership state,
    /// its sealed versions and its encrypted files, syncs and serves them
    /// like any member, and is never given a data key, so it reads none
    /// of them. A vault has at most one.
    Mailbox,
}

/// A member's level in a vault. `Admin` is the level of the device that
/// started the vault, the owner's, and no admission grants it. What each level may do is the table in
/// [`AccessLevel::allows`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessLevel {
    Admin,
    Member(MemberAccess),
}

/// One thing a member may do in a vault, decided by its level alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    /// Read every entry and its history.
    Read,
    /// Write a version that supersedes nothing: a new key.
    Add,
    /// Write a version that supersedes only versions its own author wrote.
    EditOwn,
    /// Write a version that supersedes another author's version.
    EditAny,
    /// Remove old versions from an entry's history, and change the vault's
    /// settings.
    Administer,
    /// Hold every sealed version and stored file and pass them on to other
    /// members, reading none.
    Relay,
}

impl Capability {
    /// The permission required to replace exactly these current versions.
    /// Shared by signed-clock authorization and directory affordances.
    #[must_use]
    pub fn for_replacement(
        writer: DeviceKey,
        parents: impl IntoIterator<Item = DeviceKey>,
    ) -> Self {
        let mut required = Self::Add;
        for parent in parents {
            if parent != writer {
                return Self::EditAny;
            }
            required = Self::EditOwn;
        }
        required
    }
}

/// Bytes that are not one access level's encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("not an access level")]
pub struct InvalidAccessLevel;

impl AccessLevel {
    /// The one capability table, consulted by every authorization.
    #[must_use]
    pub const fn allows(self, capability: Capability) -> bool {
        use Capability::{Add, EditAny, EditOwn, Read, Relay};
        match self {
            Self::Admin => true,
            Self::Member(MemberAccess::ReadWrite) => {
                matches!(capability, Read | Add | EditOwn | EditAny | Relay)
            }
            Self::Member(MemberAccess::Contributor) => {
                matches!(capability, Read | Add | EditOwn | Relay)
            }
            Self::Member(MemberAccess::ReadOnly) => matches!(capability, Read),
            Self::Member(MemberAccess::Mailbox) => matches!(capability, Relay),
        }
    }

    /// Whether this level writes any version at all.
    #[must_use]
    pub const fn writes(self) -> bool {
        self.allows(Capability::Add)
    }

    /// Whether this level reads the vault, and so is given its data keys.
    #[must_use]
    pub const fn reads(self) -> bool {
        self.allows(Capability::Read)
    }

    /// The one-byte encoding.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Member(MemberAccess::ReadOnly) => 0,
            Self::Member(MemberAccess::Contributor) => 1,
            Self::Member(MemberAccess::ReadWrite) => 2,
            Self::Admin => 3,
            Self::Member(MemberAccess::Mailbox) => 4,
        }
    }

    ///
    /// # Errors
    /// Returns [`InvalidAccessLevel`] for an unknown encoding byte.
    pub const fn from_byte(byte: u8) -> Result<Self, InvalidAccessLevel> {
        match byte {
            0 => Ok(Self::Member(MemberAccess::ReadOnly)),
            1 => Ok(Self::Member(MemberAccess::Contributor)),
            2 => Ok(Self::Member(MemberAccess::ReadWrite)),
            3 => Ok(Self::Admin),
            4 => Ok(Self::Member(MemberAccess::Mailbox)),
            _ => Err(InvalidAccessLevel),
        }
    }
}

/// Largest opaque value. File descriptors stay fixed-size for any file length.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;
pub const MAX_SECRET_NAME_BYTES: usize = 256;
/// Largest encoded entry version: the format, the clock, the generation,
/// the epoch, the files it carries, the seal's seed and length, the sealed
/// body, and the author's claim signature.
pub const MAX_ENTRY_BYTES: usize = 1
    + crate::version::MAX_CLOCK_BYTES
    + 4
    + 8
    + 2
    + MAX_OBJECTS * OBJECT_BYTES
    + 32
    + 4
    + MAX_BODY_BYTES
    + 64;
/// Leading byte of every encoded entry version.
const ENTRY_FORMAT: u8 = 14;
/// Current versions of one key from one author. An honest device keeps one;
/// each copy of a device, such as one restored from a backup, keeps another
/// until the vault's committer stops the copies. Past this bound an
/// author's highest-ranked versions are never stored, the one bound on
/// ingesting a key's versions (`displaced`); past it with rooted versions
/// alone the author is flooding.
pub const MAX_AUTHOR_VERSIONS: usize = 8;

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum VaultError {
    #[error("invalid secret name: {0}")]
    InvalidName(NameProblem),
    #[error("value exceeds the size limit")]
    ValueTooLarge,
    #[error("invalid vault operation encoding")]
    InvalidEncoding,
    #[error("a stored version does not match its seal")]
    SealMismatch,
    #[error("a version's clock belongs to another key")]
    ScopeMismatch,
    #[error("entry version clock: {0}")]
    Clock(#[from] ClockError),
    #[error("secret revisions changed; read and resolve the current versions")]
    Conflict,
    #[error("selected revision is not a current version of this entry")]
    InvalidSelection,
    #[error("a version carries more files than one version holds")]
    TooManyObjects,
    #[error("a version names one file with two different sets of facts")]
    ConflictingObjects,
    #[error("This device has not received the key to read this yet. Sync to get it.")]
    MissingKey,
    #[error("a version does not open under its generation's key")]
    Unreadable,
}

/// What is wrong with a key path, so whoever typed it can be told.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum NameProblem {
    #[error("the key is empty")]
    Empty,
    #[error("the key is longer than {MAX_SECRET_NAME_BYTES} bytes")]
    TooLong,
    #[error("a segment between slashes is empty")]
    EmptySegment,
    #[error("a segment is `.` or `..`")]
    DotSegment,
    #[error("the key is not NFC or holds a character that does not render")]
    Hidden,
}

/// A key in the vault tree: one or more `/`-separated segments, each non-empty,
/// not `.` or `..`; at most 256 bytes of [`VisibleText`], so two keys that
/// render identically are the same key.
/// The tree is drawn rooted at `/`, so one `/` typed at either end is the root
/// and is dropped: `/Work/GitHub` and `Work/GitHub` are the same key.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct EntryPath {
    text: VisibleText,
}

impl EntryPath {
    ///
    /// # Errors
    /// Returns [`VaultError::InvalidName`] if the path, after removing one
    /// root slash at each end, violates the [`EntryPath`] naming rules.
    pub fn new(typed: String) -> Result<Self, VaultError> {
        let start = usize::from(typed.starts_with('/'));
        let end = typed.len() - usize::from(typed.len() > start && typed.ends_with('/'));
        let mut path = typed;
        path.truncate(end);
        path.drain(..start);
        Self::canonical(path)
    }
    /// A key already in its one spelling, as stored and signed: no root
    /// slash at either end.
    ///
    /// # Errors
    /// Returns [`VaultError::InvalidName`] for an empty or oversized path,
    /// empty or dot segments, non-NFC text, or hidden/control characters.
    pub fn canonical(path: String) -> Result<Self, VaultError> {
        let problem = if path.is_empty() {
            Some(NameProblem::Empty)
        } else if path.len() > MAX_SECRET_NAME_BYTES {
            Some(NameProblem::TooLong)
        } else if path.split('/').any(str::is_empty) {
            Some(NameProblem::EmptySegment)
        } else if path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        {
            Some(NameProblem::DotSegment)
        } else {
            None
        };
        if let Some(problem) = problem {
            return Err(VaultError::InvalidName(problem));
        }
        VisibleText::new(path)
            .map(|text| Self { text })
            .map_err(|_| VaultError::InvalidName(NameProblem::Hidden))
    }
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.text.as_str()
    }
    #[must_use]
    pub fn into_string(self) -> String {
        self.text.into_string()
    }
    /// The one encoding of a key: its length as two little-endian bytes,
    /// then its text.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(
            &u16::try_from(self.as_str().len())
                .expect("a key holds at most MAX_SECRET_NAME_BYTES bytes")
                .to_le_bytes(),
        );
        out.extend_from_slice(self.as_str().as_bytes());
    }
}

impl PartialEq<str> for EntryPath {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}
impl PartialEq<&str> for EntryPath {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}
impl PartialEq<String> for EntryPath {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other
    }
}

/// Opaque application payload, bounded at construction and wiped on drop.
/// The core never interprets it; extensions decode it at their own boundary.
#[derive(Clone, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct EntryValue(Vec<u8>);

impl EntryValue {
    ///
    /// # Errors
    /// Returns [`VaultError::ValueTooLarge`] if the payload exceeds
    /// [`MAX_VALUE_BYTES`]; rejected bytes are wiped.
    pub fn new(bytes: Vec<u8>) -> Result<Self, VaultError> {
        if bytes.len() > MAX_VALUE_BYTES {
            let mut bytes = bytes;
            bytes.zeroize();
            return Err(VaultError::ValueTooLarge);
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn encoded_len(&self) -> [u8; 4] {
        u32::try_from(self.0.len())
            .expect("a value holds at most MAX_VALUE_BYTES bytes")
            .to_le_bytes()
    }
}

impl std::fmt::Debug for EntryValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EntryValue([REDACTED])")
    }
}

/// What a version holds: a value, or a tombstone recording a deletion.
#[derive(Clone, Debug, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub enum EntryContent {
    Tombstone,
    Value(EntryValue),
}

impl EntryContent {
    #[must_use]
    pub fn value(&self) -> Option<&EntryValue> {
        match self {
            Self::Tombstone => None,
            Self::Value(value) => Some(value),
        }
    }
}

/// One current version; concurrent versions that agree on one content; or
/// concurrent versions that differ, awaiting a person's resolution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Selection {
    Single(RevisionId),
    Agreed(AgreedVersions),
    Conflict,
}

impl Selection {
    /// How a key's current versions show, from each one's revision and
    /// what it holds, or anything that is equal exactly where their
    /// contents are: one version is itself; several that all hold one
    /// content agree, shown through the lowest revision; any difference is
    /// a conflict until a later write names all of them.
    #[must_use]
    pub fn among<C: PartialEq>(current: impl IntoIterator<Item = (RevisionId, C)>) -> Option<Self> {
        let mut current: Vec<_> = current.into_iter().collect();
        current.sort_by_key(|(revision, _)| *revision);
        match current.as_slice() {
            [] => None,
            [(single, _)] => Some(Self::Single(*single)),
            [(shown, content), (second, _), remaining @ ..] => {
                Some(if current.iter().all(|(_, other)| other == content) {
                    Self::Agreed(AgreedVersions {
                        shown: *shown,
                        second: *second,
                        remaining: remaining.iter().map(|(revision, _)| *revision).collect(),
                    })
                } else {
                    Self::Conflict
                })
            }
        }
    }
}

/// At least two concurrent versions holding identical content, enforced by
/// construction. The lowest revision is the one shown; a write still
/// reviews every agreeing revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgreedVersions {
    shown: RevisionId,
    second: RevisionId,
    remaining: Vec<RevisionId>,
}

impl AgreedVersions {
    /// The revision shown for the agreed content: the lowest.
    #[must_use]
    pub fn shown(&self) -> RevisionId {
        self.shown
    }

    /// Every agreeing revision, in ascending order.
    pub fn revisions(&self) -> impl Iterator<Item = RevisionId> + '_ {
        [self.shown, self.second]
            .into_iter()
            .chain(self.remaining.iter().copied())
    }

    /// How many versions agree: at least two.
    #[must_use]
    pub fn count(&self) -> usize {
        2 + self.remaining.len()
    }
}

/// How a version reached this device. No device can tell an honest copy of
/// a removed device's version from one forged in its name with a current
/// member's help, so a version first stored here once its author was out of
/// this device's roster shows that it arrived after its author's removal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Arrival {
    /// Written on this device, or received while its author was a member.
    WhileMember,
    /// Received when its author was no longer a member here.
    AfterRemoval,
}

/// Where the author stood when it signed: its membership epoch, its
/// per-vault write sequence, and its clock's reading when it saved. The
/// author's claim signature covers all three; only a reader sees when it
/// saved, since that is sealed with the content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Authorship {
    epoch: EpochId,
    sequence: crate::version::WriteSequence,
    saved: UnixSeconds,
}
impl Authorship {
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }
    #[must_use]
    pub fn sequence(&self) -> crate::version::WriteSequence {
        self.sequence
    }
    /// When the author saved this version, by the author's own clock.
    #[must_use]
    pub fn saved(&self) -> UnixSeconds {
        self.saved
    }
}

/// The opaque identifier of one entry: its name keyed under the vault's
/// first data-key generation (`Keyring::entry_id`). Every device groups,
/// supersedes and prunes versions by it; only a reader learns the name.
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
pub struct EntryId([u8; 32]);

impl EntryId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl vor_ids::hex_id::HexId for EntryId {
    fn from_id_bytes(bytes: [u8; 32]) -> Option<Self> {
        Some(Self(bytes))
    }
    fn id_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The width of one file's facts as a version carries them.
pub const OBJECT_FACTS_BYTES: usize = 168;

/// What a version says of one file it carries, as every device sees it
/// without reading the version: bytes the file layer lays out and signs.
/// The core carries them for it and interprets none of them.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ObjectFacts([u8; OBJECT_FACTS_BYTES]);

impl ObjectFacts {
    #[must_use]
    pub const fn new(bytes: [u8; OBJECT_FACTS_BYTES]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; OBJECT_FACTS_BYTES] {
        &self.0
    }
}

/// One file a version carries: the file's identifier and the facts the
/// version names for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ObjectRef {
    id: [u8; 32],
    facts: ObjectFacts,
}

impl ObjectRef {
    #[must_use]
    pub const fn new(id: [u8; 32], facts: ObjectFacts) -> Self {
        Self { id, facts }
    }
    #[must_use]
    pub const fn id(&self) -> &[u8; 32] {
        &self.id
    }
    #[must_use]
    pub const fn facts(&self) -> &ObjectFacts {
        &self.facts
    }
}

/// The most files one version carries.
pub const MAX_OBJECTS: usize = 256;
/// One encoded file: its identifier, then its facts.
const OBJECT_BYTES: usize = 32 + OBJECT_FACTS_BYTES;

/// The files one version carries, at most `MAX_OBJECTS`, each identifier
/// naming one set of facts, enforced by [`Objects::new`]; one encoding, in
/// ascending order of identifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Objects(BTreeMap<[u8; 32], ObjectFacts>);

impl Objects {
    /// The files `objects` names. A file named twice with the same facts is
    /// one file; one identifier with two sets of facts is refused.
    ///
    /// # Errors
    /// Returns [`VaultError::ConflictingObjects`] for conflicting facts under
    /// one identifier, or [`VaultError::TooManyObjects`] above [`MAX_OBJECTS`].
    pub fn new(objects: impl IntoIterator<Item = ObjectRef>) -> Result<Self, VaultError> {
        let mut carried = BTreeMap::new();
        for object in objects {
            if let Some(facts) = carried.insert(object.id, object.facts) {
                if facts != object.facts {
                    return Err(VaultError::ConflictingObjects);
                }
            }
        }
        if carried.len() > MAX_OBJECTS {
            return Err(VaultError::TooManyObjects);
        }
        Ok(Self(carried))
    }
    /// What a version that carries no file carries.
    #[must_use]
    pub fn none() -> Self {
        Self(BTreeMap::new())
    }
    pub fn iter(&self) -> impl Iterator<Item = ObjectRef> + '_ {
        self.0.iter().map(|(id, facts)| ObjectRef::new(*id, *facts))
    }
    /// The facts this version names for the file `id`, when it carries it.
    #[must_use]
    pub fn get(&self, id: &[u8; 32]) -> Option<&ObjectFacts> {
        self.0.get(id)
    }
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(
            &u16::try_from(self.0.len())
                .expect("a version carries at most MAX_OBJECTS files")
                .to_le_bytes(),
        );
        for (id, facts) in &self.0 {
            out.extend_from_slice(id);
            out.extend_from_slice(facts.as_bytes());
        }
    }
}

#[cfg(test)]
mod object_tests {
    use super::*;

    fn object(id: u8, facts: u8) -> ObjectRef {
        ObjectRef::new([id; 32], ObjectFacts([facts; OBJECT_FACTS_BYTES]))
    }

    #[test]
    fn one_identifier_named_twice_does_not_decode() {
        let mut bytes = Vec::new();
        Objects::new([object(1, 1), object(2, 2)])
            .unwrap()
            .encode(&mut bytes);
        assert_eq!(
            Objects::decode(&mut bytes.as_slice()).unwrap().0.len(),
            2,
            "two files decode"
        );
        let second = 2 + OBJECT_BYTES;
        bytes[second..second + 32].copy_from_slice(&[1; 32]);
        assert_eq!(
            Objects::decode(&mut bytes.as_slice()),
            Err(VaultError::InvalidEncoding),
            "one file under two sets of facts"
        );
        bytes[second + 32..second + OBJECT_BYTES].copy_from_slice(&[1; OBJECT_FACTS_BYTES]);
        assert_eq!(
            Objects::decode(&mut bytes.as_slice()),
            Err(VaultError::InvalidEncoding),
            "one file named twice"
        );
    }

    #[test]
    fn one_identifier_with_two_sets_of_facts_is_refused() {
        assert_eq!(
            Objects::new([object(1, 1), object(1, 1)]).unwrap().0.len(),
            1
        );
        assert_eq!(
            Objects::new([object(1, 1), object(1, 2)]),
            Err(VaultError::ConflictingObjects)
        );
    }
}

/// What a version seals: its name, when its author saved it, and what it
/// holds. Only a reader opens it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct EntryBody {
    #[zeroize(skip)]
    name: EntryPath,
    #[zeroize(skip)]
    saved: UnixSeconds,
    content: EntryContent,
}

/// Largest body before padding: a name, save time, content kind and value.
const MAX_BODY_PLAINTEXT_BYTES: usize = 2 + MAX_SECRET_NAME_BYTES + 8 + 1 + 4 + MAX_VALUE_BYTES;
/// An upper bound for the sealed body: Padme adds at most an eighth above
/// the floor. Decoding also requires the body's exact canonical bucket.
const MAX_PADDED_BODY_BYTES: usize = MAX_BODY_PLAINTEXT_BYTES + MAX_BODY_PLAINTEXT_BYTES / 8;
const MAX_BODY_BYTES: usize = MAX_PADDED_BODY_BYTES + vor_keys::CONTENT_TAG_BYTES;
const BODY_FLOOR_BYTES: std::num::NonZeroU64 =
    std::num::NonZeroU64::new(1024).expect("the body floor is nonzero");

fn body_bucket(length: usize) -> Option<usize> {
    let length = u64::try_from(length).ok()?;
    usize::try_from(vor_keys::padding::bucket(length, BODY_FLOOR_BYTES).get()).ok()
}

/// One entry version as every member of the vault holds it, the mailbox
/// included: its clock, its data-key generation and epoch, the files it
/// carries, and its body sealed under that generation. Its author's claim
/// signs all of it, so any device checks authorship and access without a
/// data key. Only constructed after verifying the author's grant and claim.
#[derive(Clone)]
pub struct SealedVersion {
    clock: VersionClock,
    generation: Generation,
    epoch: EpochId,
    objects: Objects,
    seed: [u8; 32],
    sealed: Vec<u8>,
    /// The hash of the encoding, fixed at construction.
    revision: RevisionId,
}

impl std::fmt::Debug for SealedVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedVersion")
            .field("revision", &self.revision)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl SealedVersion {
    /// The entry this version belongs to.
    #[must_use]
    pub fn entry(&self) -> EntryId {
        self.clock.entry()
    }
    /// The device whose verified claim names this version.
    #[must_use]
    pub fn author(&self) -> DeviceKey {
        self.clock.writer()
    }
    /// The membership epoch its author signed it at.
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }
    /// The data-key generation its body is sealed under.
    #[must_use]
    pub fn generation(&self) -> Generation {
        self.generation
    }
    #[must_use]
    pub fn clock(&self) -> &VersionClock {
        &self.clock
    }
    #[must_use]
    pub fn revision(&self) -> RevisionId {
        self.revision
    }
    /// The files this version carries.
    #[must_use]
    pub fn objects(&self) -> &Objects {
        &self.objects
    }

    /// The one encoding: everything its author signed, then the claim.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = encode_unsigned(
            |out| self.clock.encode_unsigned(out),
            &Unsealed {
                generation: self.generation,
                epoch: self.epoch,
                objects: &self.objects,
                seed: &self.seed,
                sealed: &self.sealed,
            },
        );
        bytes.extend_from_slice(self.clock.signature().as_bytes());
        bytes
    }

    /// A version of these parts, with its revision computed once.
    fn assembled(
        clock: VersionClock,
        generation: Generation,
        epoch: EpochId,
        objects: Objects,
        seed: [u8; 32],
        sealed: Vec<u8>,
    ) -> Self {
        let mut version = Self {
            clock,
            generation,
            epoch,
            objects,
            seed,
            sealed,
            revision: RevisionId([0; 32]),
        };
        version.revision =
            RevisionId(vor_ids::sign::HashDomain::EntryRevision.digest(&[&version.encode()]));
        version
    }
}

/// What a version's encoding holds after its clock.
struct Unsealed<'a> {
    generation: Generation,
    epoch: EpochId,
    objects: &'a Objects,
    seed: &'a [u8; 32],
    sealed: &'a [u8],
}

/// The one unsigned encoding of a version: the format, the clock, then
/// what follows it.
fn encode_unsigned(clock: impl FnOnce(&mut Vec<u8>), unsealed: &Unsealed<'_>) -> Vec<u8> {
    let mut out = vec![ENTRY_FORMAT];
    clock(&mut out);
    out.extend_from_slice(&unsealed.generation.get().to_le_bytes());
    out.extend_from_slice(&unsealed.epoch.get().to_le_bytes());
    unsealed.objects.encode(&mut out);
    out.extend_from_slice(unsealed.seed);
    out.extend_from_slice(
        &u32::try_from(unsealed.sealed.len())
            .expect("a sealed body holds at most MAX_BODY_BYTES bytes")
            .to_le_bytes(),
    );
    out.extend_from_slice(unsealed.sealed);
    out
}

/// What a body's seal authenticates beside it: the vault, the entry and the
/// generation, so a seal opens only as the body it was made for.
fn body_context(
    group: vor_ids::GroupId,
    entry: EntryId,
    generation: Generation,
) -> Zeroizing<Vec<u8>> {
    vor_ids::sign::HashDomain::EntryId.frame(&[
        group.as_bytes(),
        entry.as_bytes(),
        &generation.get().to_le_bytes(),
    ])
}

/// A version a reader opened: its sealed form and what it seals. Only
/// [`EntryVersion::new`] and [`EntryVersion::open`] make one, each checking
/// that the name it seals is the entry its clock names.
#[derive(Clone)]
pub struct EntryVersion {
    sealed: SealedVersion,
    body: EntryBody,
}

impl std::fmt::Debug for EntryVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EntryVersion([REDACTED])")
    }
}

/// What a new version holds besides its clock: its name, its content,
/// when it was saved, and the files it carries.
pub struct NewVersion<'a> {
    pub name: &'a EntryPath,
    pub content: EntryContent,
    pub saved: UnixSeconds,
    pub objects: Objects,
}

impl EntryVersion {
    /// Seal and sign `version`, a new version of the key the draft names,
    /// under the generation the draft's signer stands at, with `seed` the
    /// fresh randomness its seal starts from.
    ///
    /// # Errors
    /// Returns [`VaultError::ScopeMismatch`] for a foreign keyring or entry,
    /// [`VaultError::MissingKey`] for an unavailable generation,
    /// [`VaultError::Unreadable`] if sealing fails, or a clock/signature error
    /// if the draft cannot be signed as its author.
    pub fn new(
        draft: ClockDraft<'_>,
        version: NewVersion<'_>,
        keyring: &Keyring,
        seed: [u8; 32],
    ) -> Result<Self, VaultError> {
        let NewVersion {
            name,
            content,
            saved,
            objects,
        } = version;
        if keyring.group() != draft.group() || keyring.entry_id(name) != draft.entry() {
            return Err(VaultError::ScopeMismatch);
        }
        let generation = draft.generation();
        let key = keyring.key(generation).ok_or(VaultError::MissingKey)?;
        let body = EntryBody {
            name: name.clone(),
            saved,
            content,
        };
        let sealed = key
            .seal_content(
                &seed,
                &body_context(draft.group(), draft.entry(), generation),
                &body.encode(),
            )
            .map_err(|_| VaultError::Unreadable)?;
        let epoch = draft.epoch();
        let unsigned = encode_unsigned(
            |out| draft.encode_unsigned(out),
            &Unsealed {
                generation,
                epoch,
                objects: &objects,
                seed: &seed,
                sealed: &sealed,
            },
        );
        let clock = draft.sign(VersionDigest::of(&unsigned))?;
        Ok(Self {
            sealed: SealedVersion::assembled(clock, generation, epoch, objects, seed, sealed),
            body,
        })
    }

    /// Open `sealed` with a reader's `keyring`: the one way a device reads a
    /// version. A version whose generation this keyring does not hold yet
    /// answers `MissingKey`; one whose seal does not open, or whose name is
    /// not the entry its clock names, answers what is wrong.
    ///
    /// # Errors
    /// Returns [`VaultError::ScopeMismatch`] for a foreign keyring or entry,
    /// [`VaultError::MissingKey`] for an unavailable generation,
    /// [`VaultError::Unreadable`] for a failed seal, or the decoded body
    /// validation error.
    pub fn open(sealed: SealedVersion, keyring: &Keyring) -> Result<Self, VaultError> {
        if keyring.group() != sealed.clock.group() {
            return Err(VaultError::ScopeMismatch);
        }
        let key = keyring
            .key(sealed.generation)
            .ok_or(VaultError::MissingKey)?;
        let plaintext = key
            .open_content(
                &sealed.seed,
                &body_context(sealed.clock.group(), sealed.entry(), sealed.generation),
                &sealed.sealed,
            )
            .map_err(|_| VaultError::Unreadable)?;
        let body = EntryBody::decode(&plaintext)?;
        if keyring.entry_id(&body.name) != sealed.entry() {
            return Err(VaultError::ScopeMismatch);
        }
        Ok(Self { sealed, body })
    }

    /// The device whose verified claim names this version.
    #[must_use]
    pub fn author(&self) -> DeviceKey {
        self.sealed.author()
    }

    #[must_use]
    pub fn authorship(&self) -> Authorship {
        Authorship {
            epoch: self.sealed.epoch,
            sequence: self.sealed.clock.sequence(),
            saved: self.body.saved,
        }
    }

    #[must_use]
    pub fn name(&self) -> &EntryPath {
        &self.body.name
    }

    #[must_use]
    pub fn content(&self) -> &EntryContent {
        &self.body.content
    }

    #[must_use]
    pub fn clock(&self) -> &VersionClock {
        &self.sealed.clock
    }

    #[must_use]
    pub fn revision(&self) -> RevisionId {
        self.sealed.revision
    }

    #[must_use]
    pub fn entry(&self) -> EntryId {
        self.sealed.entry()
    }

    /// The files this version carries.
    #[must_use]
    pub fn objects(&self) -> &Objects {
        &self.sealed.objects
    }

    /// The version as every device holds it.
    #[must_use]
    pub fn sealed(&self) -> &SealedVersion {
        &self.sealed
    }

    #[must_use]
    pub fn into_sealed(self) -> SealedVersion {
        self.sealed
    }
}

impl From<crate::codec::Malformed> for VaultError {
    fn from(_: crate::codec::Malformed) -> Self {
        Self::InvalidEncoding
    }
}

impl EntryBody {
    /// The one encoding of a body: its name, its save time, then a
    /// tombstone's zero or a value's one, length and bytes, in a wiped
    /// buffer with canonical zero padding to its size bucket.
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let content = match &self.content {
            EntryContent::Tombstone => 1,
            EntryContent::Value(value) => 1 + value.encoded_len().len() + value.as_bytes().len(),
        };
        let capacity = 2 + self.name.as_str().len() + std::mem::size_of::<u64>() + content;
        let padded = body_bucket(capacity).expect("a bounded entry body fits in memory");
        let mut out = Zeroizing::new(Vec::with_capacity(padded));
        self.name.encode(&mut out);
        out.extend_from_slice(&self.saved.as_secs().to_le_bytes());
        match &self.content {
            EntryContent::Tombstone => out.push(0),
            EntryContent::Value(value) => {
                out.push(1);
                out.extend_from_slice(&value.encoded_len());
                out.extend_from_slice(value.as_bytes());
            }
        }
        debug_assert_eq!(out.len(), capacity, "the buffer fits exactly");
        out.resize(padded, 0);
        out
    }
}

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
pub struct RevisionId([u8; 32]);

impl RevisionId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl vor_ids::hex_id::HexId for RevisionId {
    fn from_id_bytes(bytes: [u8; 32]) -> Option<Self> {
        Some(Self(bytes))
    }
    fn id_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// One stored version with its revision, computed once from the version.
#[derive(Debug, Clone, Copy)]
pub struct SecretVersion<'a> {
    revision: RevisionId,
    operation: &'a EntryVersion,
}

impl<'a> SecretVersion<'a> {
    #[must_use]
    pub fn of(operation: &'a EntryVersion) -> Self {
        Self {
            revision: operation.revision(),
            operation,
        }
    }
    #[must_use]
    pub fn revision(&self) -> RevisionId {
        self.revision
    }
    #[must_use]
    pub fn version(&self) -> &'a EntryVersion {
        self.operation
    }
}

/// How a pruned version left its entry's history.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Ending {
    /// Something replaced it, and it left as an earlier version.
    Replaced,
    /// It was a current deletion, and the deleted entry left with it: no
    /// device takes it back, current or not. A version that holds a value
    /// never leaves this way.
    Closed,
}

impl Ending {
    /// The one encoding of an ending, in prune records and the store.
    #[must_use]
    pub fn to_byte(self) -> u8 {
        match self {
            Self::Replaced => 0,
            Self::Closed => 1,
        }
    }
    #[must_use]
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Replaced),
            1 => Some(Self::Closed),
            _ => None,
        }
    }
}

/// A version the vault's authority key pruned from its history: the
/// device that signed it, the parents it named, which keep superseding
/// after the version itself leaves every device, and how it left. Only the
/// authority's signed prune records (`crate::prune`) name one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrunedVersion {
    writer: DeviceKey,
    parents: crate::version::Parents,
    ending: Ending,
}

impl PrunedVersion {
    /// What a pruned `version` leaves behind, leaving as `ending` says.
    #[must_use]
    pub fn of(version: &SealedVersion, ending: Ending) -> Self {
        Self {
            writer: version.author(),
            parents: version.clock().named().clone(),
            ending,
        }
    }
    /// A pruned version by `writer` that named `parents`, at most
    /// `MAX_PARENTS` of them, and left as `ending` says.
    ///
    /// # Errors
    /// Returns a clock error if `parents` exceeds the parent-count bound.
    pub fn new(
        writer: DeviceKey,
        parents: BTreeMap<RevisionId, DeviceKey>,
        ending: Ending,
    ) -> Result<Self, ClockError> {
        Ok(Self {
            writer,
            parents: crate::version::Parents::new(parents)?,
            ending,
        })
    }
    pub(crate) fn from_parts(
        writer: DeviceKey,
        parents: crate::version::Parents,
        ending: Ending,
    ) -> Self {
        Self {
            writer,
            parents,
            ending,
        }
    }
    #[must_use]
    pub fn writer(&self) -> DeviceKey {
        self.writer
    }
    #[must_use]
    pub fn ending(&self) -> Ending {
        self.ending
    }
    pub fn parents(&self) -> impl Iterator<Item = (RevisionId, DeviceKey)> + '_ {
        self.parents.iter()
    }
    pub(crate) fn named(&self) -> &crate::version::Parents {
        &self.parents
    }
}

/// Every version pruned from one vault's history, by revision.
pub type Pruned = BTreeMap<RevisionId, PrunedVersion>;

/// The edges of a history graph: every (revision, writer) a held or pruned
/// version names as its parent. A version is superseded exactly when an
/// edge names it, since whatever reaches it reaches it through one.
struct Named(BTreeSet<(RevisionId, DeviceKey)>);

impl Named {
    fn of<'a>(held: impl IntoIterator<Item = &'a EntryVersion>, pruned: &Pruned) -> Self {
        let mut named = BTreeSet::new();
        for version in held {
            named.extend(version.clock().parents());
        }
        for version in pruned.values() {
            named.extend(version.parents());
        }
        Self(named)
    }

    fn names(&self, version: &SecretVersion<'_>) -> bool {
        self.0
            .contains(&(version.revision, version.operation.author()))
    }
}

/// The distinct versions of `versions`, in revision order.
fn distinct<'a>(versions: impl IntoIterator<Item = &'a EntryVersion>) -> Vec<SecretVersion<'a>> {
    let mut all: BTreeMap<RevisionId, SecretVersion<'a>> = BTreeMap::new();
    for operation in versions {
        let version = SecretVersion::of(operation);
        all.entry(version.revision).or_insert(version);
    }
    all.into_values().collect()
}

/// What the ingest bound decides for one arriving version (`displaced`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Displaced {
    past: BTreeSet<RevisionId>,
    flooding: bool,
}

impl Displaced {
    /// The author's current versions past the bound, the arriving version
    /// among them when it is not kept; empty when the author holds no more
    /// than the bound.
    #[must_use]
    pub fn past(&self) -> &BTreeSet<RevisionId> {
        &self.past
    }

    #[must_use]
    pub fn into_past(self) -> BTreeSet<RevisionId> {
        self.past
    }

    /// Whether the author's rooted versions alone pass the bound, which an
    /// honest author never does: the one proof of flooding.
    #[must_use]
    pub fn flooding(&self) -> bool {
        self.flooding
    }
}

/// Whether a device holds or pruned everything a version names,
/// transitively. Rooted versions rank first under the ingest bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Rooting {
    Rooted,
    Unrooted,
}

impl Rooting {
    /// The rooting a yes-or-no record of it reads as.
    #[must_use]
    pub fn from_rooted(rooted: bool) -> Self {
        if rooted {
            Self::Rooted
        } else {
            Self::Unrooted
        }
    }
}

/// Where an arriving version stands among its key's versions on a device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Incoming {
    /// A held or pruned version of the key names it, so it never becomes
    /// current.
    Superseded,
    /// No version names it: it joins the current versions.
    Current(Rooting),
}

/// The one ingest bound. `current` holds the current versions of
/// `incoming`'s key its author already has, each with its rooting, and
/// `standing` says where `incoming` stands. Once `incoming` joins, its author
/// keeps at most `MAX_AUTHOR_VERSIONS` of the key's current versions:
/// rooted ones first, each kind by lowest revision. The kept versions
/// depend only on the versions a replica received, whatever order they
/// arrived in, and the bound never depends on what other authors hold. An
/// honest device holds at most one rooted current version of a key, so
/// only unrooted versions of an honest author, which a later sync brings
/// again, ever pass the bound.
#[must_use]
pub fn displaced(
    current: impl IntoIterator<Item = (RevisionId, Rooting)>,
    incoming: &SealedVersion,
    standing: Incoming,
) -> Displaced {
    let author = incoming.author();
    let replaced: BTreeSet<RevisionId> = incoming
        .clock()
        .parents()
        .filter(|(_, writer)| *writer == author)
        .map(|(revision, _)| revision)
        .collect();
    let joining = match standing {
        Incoming::Superseded => None,
        Incoming::Current(rooting) => Some((rooting, incoming.revision())),
    };
    let after: BTreeSet<(Rooting, RevisionId)> = current
        .into_iter()
        .filter(|(revision, _)| !replaced.contains(revision))
        .map(|(revision, rooting)| (rooting, revision))
        .chain(joining)
        .collect();
    let flooding = after
        .iter()
        .filter(|(rooting, _)| *rooting == Rooting::Rooted)
        .count()
        > MAX_AUTHOR_VERSIONS;
    Displaced {
        past: after
            .into_iter()
            .skip(MAX_AUTHOR_VERSIONS)
            .map(|(_, revision)| revision)
            .collect(),
        flooding,
    }
}

pub struct VaultView<'a> {
    entries: BTreeMap<&'a EntryPath, Vec<SecretVersion<'a>>>,
}

impl<'a> VaultView<'a> {
    /// The current versions of every key among the kept `versions`: each one
    /// no kept or `pruned` version names. A version whose superseder this
    /// device has not received yet stays current, so a gap in what a device
    /// holds can show a version again, never hide one.
    #[must_use]
    pub fn project(versions: impl IntoIterator<Item = &'a EntryVersion>, pruned: &Pruned) -> Self {
        let all = distinct(versions);
        let named = Named::of(all.iter().map(SecretVersion::version), pruned);
        let mut entries: BTreeMap<&EntryPath, Vec<SecretVersion<'a>>> = BTreeMap::new();
        for version in all {
            if !named.names(&version) {
                entries
                    .entry(version.operation.name())
                    .or_default()
                    .push(version);
            }
        }
        Self { entries }
    }

    #[must_use]
    pub fn versions(&self, name: &EntryPath) -> &[SecretVersion<'a>] {
        self.entries.get(name).map_or(&[], Vec::as_slice)
    }

    /// Superseded versions leave first. Remaining concurrent versions that
    /// all hold one content, two tombstones included, agree; any difference
    /// among them, including two versions one author signed at one write
    /// sequence, is a conflict until a later write names all of them.
    #[must_use]
    pub fn selection(&self, name: &EntryPath) -> Option<Selection> {
        Selection::among(
            self.versions(name)
                .iter()
                .map(|version| (version.revision, version.operation.content())),
        )
    }

    /// Call under the same lock as the local commit. Concurrent remote edits
    /// remain siblings and require another explicit user reconciliation.
    ///
    /// # Errors
    /// Returns [`VaultError::Conflict`] unless `expected` is exactly the
    /// current revision set for `name`.
    pub fn check_revisions(
        &self,
        name: &EntryPath,
        expected: &BTreeSet<RevisionId>,
    ) -> Result<(), VaultError> {
        let current = self.versions(name).iter().map(|v| v.revision).collect();
        if *expected == current {
            Ok(())
        } else {
            Err(VaultError::Conflict)
        }
    }
}

/// One kept version in its key's history.
#[derive(Clone, Debug)]
pub struct HistoryVersion<'a> {
    version: SecretVersion<'a>,
    current: bool,
    replaced: Vec<RevisionId>,
    missing: Vec<RevisionId>,
    clock: BTreeMap<DeviceKey, usize>,
}

impl<'a> HistoryVersion<'a> {
    #[must_use]
    pub fn version(&self) -> SecretVersion<'a> {
        self.version
    }
    /// Whether nothing kept or pruned supersedes this version.
    #[must_use]
    pub fn current(&self) -> bool {
        self.current
    }
    /// The versions this one replaced that this device holds or knows were
    /// pruned, in revision order.
    #[must_use]
    pub fn replaced(&self) -> &[RevisionId] {
        &self.replaced
    }
    /// The versions this one replaced that have not reached this device
    /// yet. Sync brings them; until then nothing they superseded is hidden.
    #[must_use]
    pub fn missing(&self) -> &[RevisionId] {
        &self.missing
    }
    /// For each writer, how many of this key's versions it signed at or
    /// before this one, kept or pruned: this version's vector clock, as far
    /// as this device has received.
    #[must_use]
    pub fn clock(&self) -> &BTreeMap<DeviceKey, usize> {
        &self.clock
    }
}

/// `held` oldest first: each version after the held versions it replaced,
/// and among the versions ready to place, the earliest saved, then the
/// lowest revision.
fn placed<'a>(held: &BTreeMap<RevisionId, SecretVersion<'a>>) -> Vec<SecretVersion<'a>> {
    let mut waiting: BTreeMap<RevisionId, usize> = BTreeMap::new();
    let mut replacing: BTreeMap<RevisionId, Vec<RevisionId>> = BTreeMap::new();
    let mut ready = BinaryHeap::new();
    for version in held.values() {
        let mut parents = 0;
        for (parent, _) in version.operation.clock().parents() {
            if held.contains_key(&parent) {
                replacing.entry(parent).or_default().push(version.revision);
                parents += 1;
            }
        }
        if parents == 0 {
            ready.push(Reverse((
                version.operation.authorship().saved(),
                version.revision,
            )));
        } else {
            waiting.insert(version.revision, parents);
        }
    }
    let mut ordered = Vec::with_capacity(held.len());
    while ordered.len() < held.len() {
        let Reverse((_, revision)) = ready
            .pop()
            .expect("a revision commits to its parents' revisions, so the graph has no cycle");
        let version = held[&revision];
        ordered.push(version);
        for child in replacing.remove(&revision).unwrap_or_default() {
            if let Some(parents) = waiting.get_mut(&child) {
                *parents -= 1;
                if *parents == 0 {
                    waiting.remove(&child);
                    let child = held[&child];
                    ready.push(Reverse((
                        child.operation.authorship().saved(),
                        child.revision,
                    )));
                }
            }
        }
    }
    ordered
}

/// One key's kept history, oldest first: every version comes after the
/// versions it replaced, and versions neither replaced come in the order
/// their authors saved them, then by revision.
pub struct History<'a> {
    versions: Vec<HistoryVersion<'a>>,
}

impl<'a> History<'a> {
    /// The history of `name` among the kept `versions`, with `pruned`
    /// filling in the graph the pruned versions leave behind.
    #[must_use]
    pub fn of(
        name: &EntryPath,
        versions: impl IntoIterator<Item = &'a EntryVersion>,
        pruned: &Pruned,
    ) -> Self {
        let held: BTreeMap<RevisionId, SecretVersion<'a>> = distinct(versions)
            .into_iter()
            .filter(|version| version.operation.name() == name)
            .map(|version| (version.revision, version))
            .collect();
        let named = Named::of(held.values().map(SecretVersion::version), pruned);
        let writer_of = |revision: &RevisionId| {
            held.get(revision)
                .map(|version| version.operation.author())
                .or_else(|| pruned.get(revision).map(PrunedVersion::writer))
        };
        let mut ancestry = ancestry::Ancestry::of(&held, pruned);
        let versions = placed(&held)
            .into_iter()
            .map(|version| {
                let (mut replaced, mut missing) = (Vec::new(), Vec::new());
                for (parent, writer) in version.operation.clock().parents() {
                    match writer_of(&parent) {
                        Some(known) if known == writer => replaced.push(parent),
                        Some(_) => {}
                        None => missing.push(parent),
                    }
                }
                HistoryVersion {
                    current: !named.names(&version),
                    clock: ancestry.take(&version.revision),
                    version,
                    replaced,
                    missing,
                }
            })
            .collect();
        Self { versions }
    }

    /// Every kept version, oldest first.
    #[must_use]
    pub fn versions(&self) -> &[HistoryVersion<'a>] {
        &self.versions
    }
}
