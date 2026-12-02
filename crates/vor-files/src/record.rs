//! Fixed-size AES-256-GCM records. A file is encrypted once, one record per
//! chunk under the file's own key ([`FileKey`]), and every holder stores and
//! serves those same records. Every record has the same length: its chunk
//! of file data, the last one filled with zeros. The records are padded to
//! a bucket ([`StoredRecords`]): records past the data are records of zeros
//! under the same key, which nobody without it tells from data, so the
//! stored copies and a download show the file's size only to its bucket.
//! The nonce is the record index and the associated data binds the file
//! size, so records cannot be reordered, dropped, or spliced between files.
//! The digests of the stored
//! records ([`RecordLeaves`]) are the leaves of a Merkle tree whose root,
//! with their count, is the commitment its sharer signs ([`RecordsRoot`]).
//! A holder sends each record with its path up the tree ([`RecordPath`]),
//! so anyone, holding the key or not, checks each record against the
//! commitment as it arrives, holding no other record's digest. A download
//! wraps each stored record and its path once more under its connection's
//! own key ([`ChannelKey`]), so the wire carries them inside the
//! per-connection channel.
use aes_gcm::{
    aead::{AeadInOut, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use std::num::NonZeroU64;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod decode;
pub use decode::RecordPath;

pub const CHUNK_BYTES: usize = 64 * 1024;
const TAG_BYTES: usize = 16;
pub const RECORD_BYTES: usize = CHUNK_BYTES + TAG_BYTES;
/// The most levels a tree of record digests has: the largest file's
/// 2^32 records.
const MAX_DEPTH: usize = 32;
/// A record's path as it travels: one digest per level, padded with zeros
/// to the largest file's depth, so every record message has one size.
const PATH_BYTES: usize = MAX_DEPTH * LEAF_BYTES;
/// One stored record as a download carries it inside its channel: the
/// record, its path, and the channel's tag.
pub const WIRE_RECORD_BYTES: usize = RECORD_BYTES + PATH_BYTES + TAG_BYTES;
/// Bound that keeps record arithmetic exact: 256 TiB.
pub const MAX_FILE_BYTES: u64 = 1 << 48;
/// The fewest records any file stores, 1 MiB of them: every file of this
/// size or smaller looks the same to whoever holds no key.
pub const FLOOR_RECORDS: NonZeroU64 = match NonZeroU64::new(16) {
    Some(floor) => floor,
    None => panic!("the floor is a positive count"),
};

/// A file length within the supported range.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, serde::Serialize)]
#[serde(transparent)]
pub struct FileSize(u64);

#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
#[error("file size is outside the supported range")]
pub struct FileSizeError;

impl FileSize {
    /// # Errors
    ///
    /// Returns an error if the size exceeds [`MAX_FILE_BYTES`].
    pub fn new(bytes: u64) -> Result<Self, FileSizeError> {
        if bytes > MAX_FILE_BYTES {
            return Err(FileSizeError);
        }
        Ok(Self(bytes))
    }
    #[must_use]
    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
pub enum RecordError {
    #[error("record index is outside the file")]
    Index,
    #[error("record failed authentication")]
    Authentication,
    #[error("chunk does not match its slot")]
    ChunkShape,
    #[error("encrypted record has the wrong length")]
    Length,
    #[error("record has nonzero bytes after its data")]
    Fill,
    #[error("records do not match the records their sharer signed")]
    Commitment,
    #[error("a file's stored record count is not a padded bucket")]
    Padding,
}

/// The sharer-signed commitment to a file's stored records: the digest of
/// their count and of the root of the Merkle tree over each record's
/// digest ([`RecordLeaves`]). Every record is checked against it by its
/// path as it arrives ([`RecordsRoot::admits`]), by whoever receives it,
/// the mailbox included, since it commits to the encrypted records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordsRoot([u8; 32]);

/// One node of the tree over a file's record digests.
fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    vor_ids::sign::HashDomain::FileRecordNode.digest(&[left, right])
}

/// The subtree of `level` levels past a file's last record: the zero digest
/// at the leaves, which no record's digest is.
fn empty(level: usize) -> [u8; 32] {
    (0..level).fold([0; 32], |below, _| node(&below, &below))
}

impl RecordsRoot {
    fn of(stored: StoredRecords, top: &[u8; 32]) -> Self {
        Self(
            vor_ids::sign::HashDomain::FileRecords
                .digest(&[&stored.count().get().to_le_bytes(), top]),
        )
    }

    /// Whether `record` is the stored record at `index` of the file this
    /// commits to, as `path` leads up from it: the one check of every
    /// record a download receives.
    #[must_use]
    pub fn admits(
        &self,
        stored: StoredRecords,
        index: RecordIndex,
        record: &[u8],
        path: &RecordPath,
    ) -> bool {
        if stored.index(index).is_err() {
            return false;
        }
        let mut at = index.get();
        let mut digest = RecordLeaves::leaf(index, record);
        for sibling in path.0.iter().take(stored.depth()) {
            digest = if at.is_multiple_of(2) {
                node(&digest, sibling)
            } else {
                node(sibling, &digest)
            };
            at /= 2;
        }
        Self::of(stored, &digest) == *self
    }

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The digest of every stored record of one file, in order: what a holder
/// sends before the records, and what each record is checked against.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordLeaves(Vec<[u8; 32]>);

impl RecordLeaves {
    /// The digests of no records yet.
    #[must_use]
    pub fn new() -> Self {
        Self(Vec::new())
    }

    /// The digest of the stored record at `index`.
    #[must_use]
    pub fn leaf(index: RecordIndex, record: &[u8]) -> [u8; 32] {
        vor_ids::sign::HashDomain::FileRecordLeaf.digest(&[&index.get().to_le_bytes(), record])
    }

    /// Add the digest of the next stored record, the one at `index`.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::Index`] unless `index` is the next record.
    pub fn push(&mut self, index: RecordIndex, record: &[u8]) -> Result<(), RecordError> {
        if index.get() != self.count().get() {
            return Err(RecordError::Index);
        }
        self.0.push(Self::leaf(index, record));
        Ok(())
    }

    /// How many records these digests cover.
    #[must_use]
    pub fn count(&self) -> RecordCount {
        RecordCount(self.0.len() as u64)
    }

    /// The commitment these digests make to every one of `stored`'s
    /// records; `None` unless they cover exactly those records.
    #[must_use]
    pub fn root(&self, stored: StoredRecords) -> Option<RecordsRoot> {
        self.clone().into_tree(stored).map(|tree| tree.root())
    }

    /// The tree over these digests, which gives each record its path;
    /// `None` unless they cover exactly `stored`'s records.
    #[must_use]
    pub fn into_tree(self, stored: StoredRecords) -> Option<RecordTree> {
        if self.count() != stored.count() {
            return None;
        }
        let mut levels = vec![self.0];
        for level in 0..stored.depth() {
            let above = levels[level]
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => node(left, right),
                    [left, ..] => node(left, &empty(level)),
                    [] => empty(level + 1),
                })
                .collect();
            levels.push(above);
        }
        Some(RecordTree { stored, levels })
    }

    /// The digests, each its 32 bytes in turn.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_flattened()
    }

    /// The digests [`Self::as_bytes`] gave, one for each of `stored`'s
    /// records.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::Length`] unless the bytes contain exactly
    /// one digest for each stored record.
    pub fn from_bytes(stored: StoredRecords, bytes: &[u8]) -> Result<Self, RecordError> {
        let (leaves, rest) = bytes.as_chunks::<32>();
        if !rest.is_empty() || leaves.len() as u64 != stored.count().get() {
            return Err(RecordError::Length);
        }
        Ok(Self(leaves.to_vec()))
    }
}

/// The bytes of one record's digest.
const LEAF_BYTES: usize = 32;

/// The tree over one file's record digests, every level of it, which a
/// holder keeps while it serves the file to give each record its path.
#[derive(Debug)]
pub struct RecordTree {
    stored: StoredRecords,
    levels: Vec<Vec<[u8; 32]>>,
}

impl RecordTree {
    /// The commitment the tree makes to its file's records.
    #[must_use]
    pub fn root(&self) -> RecordsRoot {
        let top = self
            .levels
            .last()
            .and_then(|level| level.first())
            .copied()
            .unwrap_or_else(|| empty(self.stored.depth()));
        RecordsRoot::of(self.stored, &top)
    }

    /// The path from the record at `index` up to the root: its sibling at
    /// each level, bottom first.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::Index`] if the index is outside this file or
    /// cannot be represented on this platform.
    pub fn path(&self, index: RecordIndex) -> Result<RecordPath, RecordError> {
        let mut at =
            usize::try_from(self.stored.index(index)?.get()).map_err(|_| RecordError::Index)?;
        let mut path = Box::new([[0; 32]; MAX_DEPTH]);
        for (level, digests) in self.levels.iter().take(self.stored.depth()).enumerate() {
            path[level] = digests.get(at ^ 1).copied().unwrap_or_else(|| empty(level));
            at /= 2;
        }
        Ok(RecordPath(path))
    }
}

impl Default for RecordLeaves {
    fn default() -> Self {
        Self::new()
    }
}

/// The records every holder stores and serves of one file: one per chunk
/// of its data, padded up to their bucket
/// ([`vor_keys::padding::bucket`] with [`FLOOR_RECORDS`]). The count is
/// all a holder without the file's key knows of its size: the facts every
/// holder reads carry it, and the exact size stays sealed with the key.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct StoredRecords(RecordCount);

impl StoredRecords {
    /// The records a file of `size` is stored as.
    #[must_use]
    pub fn of(size: FileSize) -> Self {
        let data = size.0.div_ceil(CHUNK_BYTES as u64);
        Self(RecordCount(
            vor_keys::padding::bucket(data, FLOOR_RECORDS).get(),
        ))
    }

    /// A stored record count as the facts carry it: a bucket, no larger
    /// than the largest supported file's.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::Padding`] unless the count is a supported padded bucket.
    pub fn new(count: u64) -> Result<Self, RecordError> {
        if count > Self::largest().0 .0
            || vor_keys::padding::bucket(count, FLOOR_RECORDS).get() != count
        {
            return Err(RecordError::Padding);
        }
        Ok(Self(RecordCount(count)))
    }

    /// The records of the largest supported file.
    fn largest() -> Self {
        Self::of(FileSize(MAX_FILE_BYTES))
    }

    #[must_use]
    pub fn count(self) -> RecordCount {
        self.0
    }

    /// The bytes these records take, at rest and on the wire alike.
    #[must_use]
    pub fn sealed_bytes(self) -> u64 {
        self.0.sealed_bytes()
    }

    /// `index`, when it is one of these records.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::Index`] if the index is outside these records.
    pub fn index(self, index: RecordIndex) -> Result<RecordIndex, RecordError> {
        if index.0 >= self.0 .0 {
            return Err(RecordError::Index);
        }
        Ok(index)
    }

    /// Every record past the first `held`.
    pub fn after(self, held: RecordCount) -> impl Iterator<Item = RecordIndex> {
        (held.0..self.0 .0).map(RecordIndex)
    }

    /// The levels of the tree over these records' digests: enough for a
    /// power of two of leaves no fewer than the records, at most 32 for
    /// the largest file.
    #[must_use]
    pub fn depth(self) -> usize {
        self.0 .0.next_power_of_two().trailing_zeros() as usize
    }
}

/// The records of one file as the holders of its key know them: its exact
/// size and its stored records, the data's chunks and then the padding.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Layout {
    size: FileSize,
    stored: StoredRecords,
}

impl Layout {
    #[must_use]
    pub fn new(size: FileSize) -> Self {
        Self {
            size,
            stored: StoredRecords::of(size),
        }
    }
    #[must_use]
    pub fn size(self) -> FileSize {
        self.size
    }
    /// The records every holder stores, padding included.
    #[must_use]
    pub fn stored(self) -> StoredRecords {
        self.stored
    }
    /// How many records are stored, padding included.
    #[must_use]
    pub fn records(self) -> RecordCount {
        self.stored.0
    }
    /// # Errors
    ///
    /// Returns [`RecordError::Index`] if the index is outside this layout.
    pub fn slot(self, index: RecordIndex) -> Result<Slot, RecordError> {
        Ok(Slot {
            layout: self,
            index: self.stored.index(index)?,
        })
    }
    pub fn slots(self) -> impl Iterator<Item = Slot> {
        self.slots_after(RecordCount::ZERO)
    }
    /// Every slot past the first `held` records.
    pub fn slots_after(self, held: RecordCount) -> impl Iterator<Item = Slot> {
        self.stored.after(held).map(move |index| Slot {
            layout: self,
            index,
        })
    }

    fn aad(self) -> Zeroizing<Vec<u8>> {
        vor_ids::sign::HashDomain::FileRecord.frame(&[&self.size.get().to_le_bytes()])
    }
}

fn nonce(index: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    for (slot, byte) in nonce.iter_mut().zip(index.to_le_bytes()) {
        *slot = byte;
    }
    nonce
}

/// One stored record: the output of encryption under a file key, of
/// authentication under it, or a record of exactly [`RECORD_BYTES`] that a
/// holder reading nothing, the vault's mailbox, received inside a
/// download's channel. There is no public constructor from raw bytes:
/// storage adapters accept this type, while reads return untrusted bytes
/// for authentication by the encryption layer.
///
/// ```compile_fail
/// use vor_files::record::Ciphertext;
/// let forged = Ciphertext(vec![0; 32]);
/// ```
///
/// ```compile_fail
/// use vor_files::record::{FileKey, FileSize, Layout};
/// let slot = Layout::new(FileSize::new(1).unwrap()).slots().next().unwrap();
/// let mut sealed = FileKey::from_bytes([7; 32]).seal(slot.chunk(b"x").unwrap()).unwrap();
/// sealed[0] = 0;
/// ```
#[derive(Clone, Eq, PartialEq)]
pub struct Ciphertext(Vec<u8>);

impl Ciphertext {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// A stored record a blind holder keeps as it arrived: only its length
    /// is checked, since the holder holds no key to open it. Whoever
    /// downloads it from that holder authenticates it under the file key.
    pub(crate) fn relayed(record: Vec<u8>) -> Result<Self, RecordError> {
        if record.len() != RECORD_BYTES {
            return Err(RecordError::Length);
        }
        Ok(Self(record))
    }
}

impl std::ops::Deref for Ciphertext {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl std::fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ciphertext")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// A 256-bit record key, wiped on drop. Each key encrypts exactly one file,
/// or the wrapped records of one connection.
#[derive(Clone, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
struct RecordKey([u8; 32]);

impl RecordKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(<&Key<Aes256Gcm>>::from(&self.0))
    }

    /// Encrypt the validated chunk in its slot. The record is laid out and
    /// encrypted in place in the buffer it is returned in, so the plaintext
    /// is copied once and no plaintext buffer is left behind.
    fn seal(&self, chunk: Chunk<'_>) -> Result<Ciphertext, RecordError> {
        let mut record = Zeroizing::new(Vec::with_capacity(RECORD_BYTES));
        record.extend_from_slice(chunk.data);
        record.resize(CHUNK_BYTES, 0);
        let tag = self
            .cipher()
            .encrypt_inout_detached(
                &Nonce::from(nonce(chunk.slot.index.get())),
                &chunk.slot.layout.aad(),
                record.as_mut_slice().into(),
            )
            .map_err(|_| RecordError::Authentication)?;
        record.extend_from_slice(&tag);
        Ok(Ciphertext(std::mem::take(&mut *record)))
    }
}

impl std::fmt::Debug for RecordKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecordKey([REDACTED])")
    }
}

/// A record number bounded by the largest supported file.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RecordIndex(u64);
impl RecordIndex {
    /// # Errors
    ///
    /// Returns [`RecordError::Index`] if the index reaches or exceeds the
    /// largest supported record count.
    pub fn new(index: u64) -> Result<Self, RecordError> {
        if index >= StoredRecords::largest().0 .0 {
            return Err(RecordError::Index);
        }
        Ok(Self(index))
    }
    #[must_use]
    pub fn get(self) -> u64 {
        self.0
    }
    /// The records before this one.
    #[must_use]
    pub fn before(self) -> RecordCount {
        RecordCount(self.0)
    }
    /// The records up to and including this one.
    #[must_use]
    pub fn through(self) -> RecordCount {
        RecordCount(self.0 + 1)
    }
}

/// A number of records, at most the largest supported file's.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RecordCount(u64);
impl RecordCount {
    pub const ZERO: Self = Self(0);
    #[must_use]
    pub fn get(self) -> u64 {
        self.0
    }
    /// The record that follows these.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::Index`] when this count already covers the
    /// largest supported file.
    pub fn following(self) -> Result<RecordIndex, RecordError> {
        RecordIndex::new(self.0)
    }
    /// The bytes these records take, at rest and on the wire alike.
    #[must_use]
    pub fn sealed_bytes(self) -> u64 {
        self.0 * RECORD_BYTES as u64
    }
}

/// A position in one layout and the exact data length it carries: none
/// for a padding record.
#[derive(Clone, Copy)]
pub struct Slot {
    layout: Layout,
    index: RecordIndex,
}
impl Slot {
    #[must_use]
    pub fn index(&self) -> RecordIndex {
        self.index
    }
    /// # Panics
    ///
    /// Only if the internal chunk-size bound stops fitting `usize`; the
    /// length is capped at the `usize` constant [`CHUNK_BYTES`].
    #[must_use]
    pub fn length(&self) -> usize {
        let start = self.index.get() * CHUNK_BYTES as u64;
        usize::try_from(
            self.layout
                .size
                .get()
                .saturating_sub(start)
                .min(CHUNK_BYTES as u64),
        )
        .expect("a chunk length fits usize")
    }
    /// # Errors
    ///
    /// Returns [`RecordError::ChunkShape`] unless the data length matches
    /// this slot, including zero bytes for a padding slot.
    pub fn chunk(self, data: &[u8]) -> Result<Chunk<'_>, RecordError> {
        if self.length() != data.len() {
            return Err(RecordError::ChunkShape);
        }
        Ok(Chunk { slot: self, data })
    }
}
/// Plaintext checked against its record's slot.
#[derive(Clone, Copy)]
pub struct Chunk<'a> {
    slot: Slot,
    data: &'a [u8],
}

/// The key of one file's records, wiped when dropped. It is drawn once as
/// the file is encrypted in, travels inside the sealed descriptor that
/// shares the file, so only the vault's readers hold it, and opens the
/// same records wherever they are stored.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileKey(RecordKey);

impl FileKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(RecordKey::from_bytes(bytes))
    }
    /// # Errors
    ///
    /// Returns [`RecordError::Authentication`] if record encryption fails.
    pub fn seal(&self, chunk: Chunk<'_>) -> Result<Ciphertext, RecordError> {
        self.0.seal(chunk)
    }
    /// # Errors
    ///
    /// Returns an error for a wrong record length, failed authentication,
    /// or nonzero padding after the slot's data.
    pub fn open(&self, slot: Slot, record: &[u8]) -> Result<Vec<u8>, RecordError> {
        self.0.open(slot, record)
    }

    /// Reintroduce a stored or received record through the file's key and
    /// its slot, never an unchecked byte constructor. Plaintext stays in
    /// the encryption boundary.
    pub(crate) fn authenticate(
        &self,
        slot: Slot,
        record: Vec<u8>,
    ) -> Result<(Ciphertext, Zeroizing<Vec<u8>>), RecordError> {
        let plain = Zeroizing::new(self.open(slot, &record)?);
        Ok((Ciphertext(record), plain))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

/// The fresh key of one download connection, wiped when dropped: it wraps
/// each stored record the holder sends, already encrypted under its file's
/// key, so the wire carries no stored record in the clear.
pub struct ChannelKey(RecordKey);

impl ChannelKey {
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(RecordKey::from_bytes(bytes))
    }

    /// The stored record in slot `index` of this connection with its path,
    /// wrapped as one message: the record, the path, then the tag. The
    /// holder sends its stored bytes as they are, unopened; only their
    /// length is checked here.
    ///
    /// # Errors
    ///
    /// Returns an error for a wrong record length or failed channel encryption.
    pub fn wrap(
        &self,
        index: RecordIndex,
        record: &[u8],
        path: &RecordPath,
    ) -> Result<Vec<u8>, RecordError> {
        if record.len() != RECORD_BYTES {
            return Err(RecordError::Length);
        }
        let mut wrapped = Vec::with_capacity(WIRE_RECORD_BYTES);
        wrapped.extend_from_slice(record);
        wrapped.extend_from_slice(path.as_bytes());
        let tag = self
            .0
            .cipher()
            .encrypt_inout_detached(
                &Nonce::from(nonce(index.get())),
                CHANNEL_AAD,
                wrapped.as_mut_slice().into(),
            )
            .map_err(|_| RecordError::Authentication)?;
        wrapped.extend_from_slice(&tag);
        Ok(wrapped)
    }
}

impl std::fmt::Debug for ChannelKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelKey([REDACTED])")
    }
}

/// What a channel's records are bound to besides their position: that
/// they are a download's wrapped records.
const CHANNEL_AAD: &[u8] = b"vor.files.channel.v2";
