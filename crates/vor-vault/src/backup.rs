//! Portable encrypted components, with no filesystem names or source paths.
//!
//! The adapter supplies ciphertext snapshots, stages output exclusively, and
//! publishes only after finishing. Restore verifies the entire archive before
//! exposing components and must stage all extracted files before publication.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Seek, SeekFrom, Write},
};
use vor_ids::GroupId;
use vor_keys::{
    header::{VaultHeader, VAULT_HEADER_BYTES},
    MasterKey, SealPurpose, Sealed,
};
use zeroize::Zeroizing;

// A bounded encrypted inventory, not a limit on attachment bytes.
const MAX_MANIFEST: usize = 16 * 1024 * 1024;
const MAX_PARTS: usize = 100_000;
// Recovery is a small credential checkpoint, never an unbounded payload.
const MAX_MEMBERSHIP: usize = crate::recovery::MAX_RECOVERY_BYTES;
const FORMAT: u8 = 2;

fn wire_length(length: usize) -> io::Result<u64> {
    u64::try_from(length).map_err(|_| io::Error::other("backup too large"))
}

/// Issued only by an unlocked home after checking its current password. A job
/// owns this capability until completion or cancellation; no key getter exists.
pub struct ExportPlan {
    header: VaultHeader,
    root: std::sync::Arc<MasterKey>,
    vault: GroupId,
}
impl ExportPlan {
    pub(crate) fn new(
        header: VaultHeader,
        root: std::sync::Arc<MasterKey>,
        vault: GroupId,
    ) -> Self {
        Self {
            header,
            root,
            vault,
        }
    }
    /// # Errors
    /// Propagates header serialization and output errors; rejects an unexpected
    /// serialized header length.
    pub fn begin<W: Write>(self, output: W) -> Result<Export<W>, BackupError> {
        Ok(Export {
            writer: Writer::new(output, &self.header, self.vault)?,
            root: self.root,
        })
    }
}

/// A single archive whose key and header stay paired throughout writing.
pub struct Export<W> {
    writer: Writer<W>,
    root: std::sync::Arc<MasterKey>,
}
impl<W: Write> Export<W> {
    /// # Errors
    /// Returns the validation and stream errors from [`Writer::append`]. A
    /// failure consumes this export, preventing completion of a partial archive.
    pub fn append(self, part: Part, source: &mut impl Read) -> Result<Self, BackupError> {
        Ok(Self {
            writer: self.writer.append(part, source)?,
            root: self.root,
        })
    }
    /// # Errors
    /// Returns the validation, capture, and output errors from
    /// [`Writer::append_with`], consuming this export on failure.
    pub fn append_with<E: From<BackupError>>(
        self,
        part: Part,
        capture: impl FnOnce(&mut dyn Write) -> Result<(), E>,
    ) -> Result<Self, E> {
        Ok(Self {
            writer: self.writer.append_with(part, capture)?,
            root: self.root,
        })
    }
    /// # Errors
    /// Returns the inventory validation, sealing, and output errors from
    /// [`Writer::finish`].
    pub fn finish(self, rng: &mut impl rand::TryCryptoRng) -> Result<W, BackupError> {
        self.writer.finish(&self.root, rng)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("The backup is incomplete, changed, or unsupported.")]
    Invalid,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Key(#[from] vor_keys::KeyError),
}

/// Only these components can enter a private backup: the private vault's
/// database, which holds its extensions' state, the encrypted records of its
/// stored files included, and the shared vault's sealed credentials. Shared
/// data, the local database and the home record (which wraps the shared
/// key) have no variant.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, BorshSerialize, BorshDeserialize)]
pub enum Part {
    PrivateDatabase,
    Membership,
}

#[derive(BorshSerialize, BorshDeserialize)]
struct Entry {
    part: Part,
    offset: u64,
    length: u64,
    digest: [u8; 32],
}
#[derive(BorshSerialize, BorshDeserialize)]
struct Manifest {
    format: u8,
    vault: GroupId,
    header: [u8; 32],
    entries: Vec<Entry>,
}

/// Unfinished output. Every append consumes this capability so a failed write
/// cannot be followed by a successful finish of a partial archive.
pub struct Writer<W> {
    output: W,
    manifest: Manifest,
    end: u64,
    seen: BTreeSet<Part>,
}

impl<W: Write> Writer<W> {
    /// # Errors
    /// Propagates header serialization and output errors; returns `Invalid`
    /// if the serialized header does not have the fixed header length.
    pub fn new(mut output: W, header: &VaultHeader, vault: GroupId) -> Result<Self, BackupError> {
        let bytes = borsh::to_vec(header)?;
        if bytes.len() != VAULT_HEADER_BYTES {
            return Err(BackupError::Invalid);
        }
        output.write_all(&bytes)?;
        Ok(Self {
            output,
            manifest: Manifest {
                format: FORMAT,
                vault,
                header: Sha256::digest(&bytes).into(),
                entries: Vec::new(),
            },
            end: wire_length(VAULT_HEADER_BYTES)?,
            seen: BTreeSet::new(),
        })
    }

    /// `source` must be the encrypted snapshot supplied by its storage adapter.
    ///
    /// # Errors
    /// Rejects duplicate parts, too many parts, or overflowing archive offsets.
    /// Propagates source and destination I/O errors. Failure consumes the writer.
    pub fn append(self, part: Part, source: &mut impl Read) -> Result<Self, BackupError> {
        self.append_with(part, |destination| {
            io::copy(source, destination)?;
            Ok(())
        })
    }

    /// Stream a storage adapter's authenticated ciphertext without buffering an
    /// attachment or exposing its key. An adapter error consumes the writer too.
    ///
    /// # Errors
    /// Rejects duplicate parts, too many parts, or overflowing archive offsets.
    /// Propagates capture errors, including output errors returned by the adapter.
    pub fn append_with<E: From<BackupError>>(
        mut self,
        part: Part,
        capture: impl FnOnce(&mut dyn Write) -> Result<(), E>,
    ) -> Result<Self, E> {
        if self.manifest.entries.len() >= MAX_PARTS || !self.seen.insert(part) {
            return Err(BackupError::Invalid.into());
        }
        let mut destination = DigestWriter::new(&mut self.output);
        capture(&mut destination)?;
        let (length, digest) = destination.finish();
        let offset = self.end;
        self.end = offset.checked_add(length).ok_or(BackupError::Invalid)?;
        self.manifest.entries.push(Entry {
            part,
            offset,
            length,
            digest,
        });
        Ok(self)
    }

    /// # Errors
    /// Rejects an incomplete or invalid inventory and an oversized sealed
    /// manifest. Propagates serialization, sealing, output, and flush errors.
    pub fn finish(
        mut self,
        key: &MasterKey,
        rng: &mut impl rand::TryCryptoRng,
    ) -> Result<W, BackupError> {
        validate(&self.manifest, self.manifest.vault, self.end)?;
        let bytes = Zeroizing::new(borsh::to_vec(&self.manifest)?);
        let sealed = key.seal(SealPurpose::PrivateBackup, &bytes, rng)?;
        if sealed.as_bytes().len() > MAX_MANIFEST {
            return Err(BackupError::Invalid);
        }
        self.output.write_all(sealed.as_bytes())?;
        self.output
            .write_all(&wire_length(sealed.as_bytes().len())?.to_le_bytes())?;
        self.output.flush()?;
        Ok(self.output)
    }
}

/// Read the normal password/security-key header; this alone authenticates no
/// backup contents. Call `Verified::open` with the resulting unlocked root.
///
/// # Errors
/// Propagates seek and read errors; returns `Invalid` for a malformed header.
pub fn header(source: &mut (impl Read + Seek)) -> Result<VaultHeader, BackupError> {
    source.seek(SeekFrom::Start(0))?;
    let mut bytes = vec![0; VAULT_HEADER_BYTES];
    source.read_exact(&mut bytes)?;
    borsh::from_slice(&bytes).map_err(|_| BackupError::Invalid)
}

/// Owns a fully checked inventory and its source. There is no constructor from
/// unchecked offsets and no API to extract arbitrary ranges or filesystem paths.
pub struct Verified<R> {
    source: R,
    manifest: Manifest,
    index: BTreeMap<Part, usize>,
    pub(crate) header: VaultHeader,
    extracted: BTreeSet<Part>,
}
impl<R: Read + Seek> Verified<R> {
    /// # Errors
    /// Rejects malformed, incomplete, unsupported, or changed archives and a
    /// mismatched vault. Propagates I/O and manifest authentication errors.
    pub fn open(mut source: R, key: &MasterKey, vault: GroupId) -> Result<Self, BackupError> {
        let end = source.seek(SeekFrom::End(0))?;
        let header_length = wire_length(VAULT_HEADER_BYTES)?;
        if end < header_length.checked_add(8).ok_or(BackupError::Invalid)? {
            return Err(BackupError::Invalid);
        }
        source.seek(SeekFrom::End(-8))?;
        let mut length = [0; 8];
        source.read_exact(&mut length)?;
        let length =
            usize::try_from(u64::from_le_bytes(length)).map_err(|_| BackupError::Invalid)?;
        if !(Sealed::MIN_BYTES..=MAX_MANIFEST).contains(&length) {
            return Err(BackupError::Invalid);
        }
        let trailer = wire_length(length)?
            .checked_add(8)
            .ok_or(BackupError::Invalid)?;
        let body_end = end
            .checked_sub(trailer)
            .filter(|n| *n >= header_length)
            .ok_or(BackupError::Invalid)?;
        source.seek(SeekFrom::Start(body_end))?;
        let mut bytes = vec![0; length];
        source.read_exact(&mut bytes)?;
        let plaintext = key.unseal(SealPurpose::PrivateBackup, &Sealed::new(bytes)?)?;
        let manifest: Manifest = borsh::from_slice(&plaintext).map_err(|_| BackupError::Invalid)?;
        let index = validate(&manifest, vault, body_end)?;
        source.seek(SeekFrom::Start(0))?;
        let mut bytes = vec![0; VAULT_HEADER_BYTES];
        source.read_exact(&mut bytes)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != manifest.header {
            return Err(BackupError::Invalid);
        }
        let header = borsh::from_slice(&bytes).map_err(|_| BackupError::Invalid)?;
        for entry in &manifest.entries {
            copy_entry(&mut source, entry, &mut io::sink())?;
        }
        Ok(Self {
            source,
            manifest,
            index,
            header,
            extracted: BTreeSet::new(),
        })
    }

    pub fn parts(&self) -> impl Iterator<Item = Part> + '_ {
        self.manifest.entries.iter().map(|entry| entry.part)
    }

    /// Rechecks while copying in case another process changed the source since
    /// verification. The destination is staging and must be discarded on error.
    ///
    /// # Errors
    /// Returns `Invalid` if the part is absent or its bytes no longer match the
    /// inventory. Propagates source and destination I/O errors.
    pub fn copy(&mut self, part: Part, destination: &mut impl Write) -> Result<(), BackupError> {
        let position = self.index.get(&part).ok_or(BackupError::Invalid)?;
        let entry = self
            .manifest
            .entries
            .get(*position)
            .ok_or(BackupError::Invalid)?;
        copy_entry(&mut self.source, entry, destination)?;
        self.extracted.insert(part);
        Ok(())
    }

    pub(crate) fn require_extracted(&self) -> Result<(), BackupError> {
        if self.extracted.len() == self.manifest.entries.len() {
            Ok(())
        } else {
            Err(BackupError::Invalid)
        }
    }
}

/// A fully verified archive paired with the root unlocked by the normal header
/// flow (password and any required second factor). Consumed by home installation.
pub struct Restore<R> {
    pub(crate) archive: Verified<R>,
    pub(crate) root: std::sync::Arc<MasterKey>,
    pub(crate) vault: GroupId,
}
impl<R: Read + Seek> Restore<R> {
    /// # Errors
    /// Returns the archive validation, authentication, and I/O errors from
    /// [`Verified::open`] using the unlocked root and vault identity.
    pub fn open(source: R, unlocked: vor_keys::header::Unlocked) -> Result<Self, BackupError> {
        let archive = Verified::open(source, &unlocked.master, unlocked.vault)?;
        Ok(Self {
            archive,
            root: std::sync::Arc::new(unlocked.master),
            vault: unlocked.vault,
        })
    }
}

fn validate(
    manifest: &Manifest,
    vault: GroupId,
    body_end: u64,
) -> Result<BTreeMap<Part, usize>, BackupError> {
    if manifest.format != FORMAT || manifest.vault != vault || manifest.entries.len() > MAX_PARTS {
        return Err(BackupError::Invalid);
    }
    let mut seen = BTreeMap::new();
    let mut end = wire_length(VAULT_HEADER_BYTES)?;
    for (position, entry) in manifest.entries.iter().enumerate() {
        if entry.offset != end
            || seen.insert(entry.part, position).is_some()
            || (entry.part == Part::Membership && entry.length > wire_length(MAX_MEMBERSHIP)?)
        {
            return Err(BackupError::Invalid);
        }
        end = end.checked_add(entry.length).ok_or(BackupError::Invalid)?;
    }
    if end != body_end || !seen.contains_key(&Part::PrivateDatabase) {
        return Err(BackupError::Invalid);
    }
    Ok(seen)
}

fn copy_entry(
    source: &mut (impl Read + Seek),
    entry: &Entry,
    destination: &mut impl Write,
) -> Result<(), BackupError> {
    source.seek(SeekFrom::Start(entry.offset))?;
    let (length, digest) = copy_digest(&mut source.take(entry.length), destination)?;
    if length != entry.length || digest != entry.digest {
        return Err(BackupError::Invalid);
    }
    Ok(())
}

struct DigestWriter<W> {
    output: W,
    hash: Sha256,
    length: u64,
}
impl<W> DigestWriter<W> {
    fn new(output: W) -> Self {
        Self {
            output,
            hash: Sha256::new(),
            length: 0,
        }
    }
    fn finish(self) -> (u64, [u8; 32]) {
        (self.length, self.hash.finalize().into())
    }
}
impl<W: Write> Write for DigestWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.length
            .checked_add(wire_length(bytes.len())?)
            .ok_or_else(|| io::Error::other("backup too large"))?;
        let count = self.output.write(bytes)?;
        let written = bytes
            .get(..count)
            .ok_or_else(|| io::Error::other("invalid backup write count"))?;
        let length = self
            .length
            .checked_add(wire_length(count)?)
            .ok_or_else(|| io::Error::other("backup too large"))?;
        self.hash.update(written);
        self.length = length;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}
fn copy_digest(
    source: &mut impl Read,
    destination: &mut impl Write,
) -> io::Result<(u64, [u8; 32])> {
    let mut destination = DigestWriter::new(destination);
    io::copy(source, &mut destination)?;
    Ok(destination.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::io::Cursor;

    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("interrupted snapshot"))
        }
    }
    fn fixture() -> (MasterKey, GroupId, VaultHeader, ChaCha20Rng) {
        let mut rng = ChaCha20Rng::seed_from_u64(731);
        let key = MasterKey::generate(&mut rng).unwrap();
        let vault = vor_test_fixtures::group(17);
        let password = vor_keys::Password::new("backup-test".to_owned()).unwrap();
        let header = VaultHeader::create(&password, &key, vault, &mut rng).unwrap();
        (key, vault, header, rng)
    }

    #[test]
    fn oversized_footer_lengths_are_refused_before_reading_a_manifest() {
        let (key, vault, _, _) = fixture();
        for length in [u64::MAX, wire_length(MAX_MANIFEST).unwrap() + 1] {
            let mut bytes = vec![0; VAULT_HEADER_BYTES];
            bytes.extend_from_slice(&length.to_le_bytes());
            assert!(matches!(
                Verified::open(Cursor::new(bytes), &key, vault),
                Err(BackupError::Invalid)
            ));
        }
    }

    struct Overreports;
    impl Write for Overreports {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Ok(usize::MAX)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn digest_accounting_refuses_overflow_and_invalid_write_counts() {
        let mut full = DigestWriter::new(Vec::new());
        full.length = u64::MAX;
        assert!(full.write(b"x").is_err());
        assert!(full.output.is_empty(), "overflow refused before writing");
        assert_eq!(full.length, u64::MAX);
        let mut invalid = DigestWriter::new(Overreports);
        assert!(invalid.write(b"x").is_err());
        assert_eq!(invalid.finish(), (0, Sha256::digest([]).into()));
    }

    #[test]
    fn portable_inventory_authenticates_every_byte_before_extraction() {
        let (key, vault, header, mut rng) = fixture();
        let bytes = Writer::new(Vec::new(), &header, vault)
            .unwrap()
            .append(Part::PrivateDatabase, &mut b"encrypted database".as_slice())
            .unwrap()
            .append(Part::Membership, &mut b"sealed credentials".as_slice())
            .unwrap()
            .finish(&key, &mut rng)
            .unwrap();
        let mut checked = Verified::open(Cursor::new(bytes.clone()), &key, vault).unwrap();
        assert_eq!(
            checked.parts().collect::<Vec<_>>(),
            vec![Part::PrivateDatabase, Part::Membership]
        );
        let mut extracted = Vec::new();
        checked.copy(Part::Membership, &mut extracted).unwrap();
        assert_eq!(extracted, b"sealed credentials");
        // One mutation in each region, including the ordinary unlock header.
        for offset in [
            0,
            VAULT_HEADER_BYTES,
            VAULT_HEADER_BYTES + 20,
            bytes.len() - 9,
            bytes.len() - 1,
        ] {
            let mut changed = bytes.clone();
            changed[offset] ^= 1;
            assert!(Verified::open(Cursor::new(changed), &key, vault).is_err());
        }
        for length in [0, VAULT_HEADER_BYTES, bytes.len() - 1] {
            assert!(Verified::open(Cursor::new(bytes[..length].to_vec()), &key, vault).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Verified::open(Cursor::new(trailing), &key, vault).is_err());
        let wrong_key = MasterKey::generate(&mut rng).unwrap();
        assert!(Verified::open(Cursor::new(bytes.clone()), &wrong_key, vault).is_err());
        assert!(Verified::open(Cursor::new(bytes), &key, vor_test_fixtures::group(18)).is_err());
        // A verified handle cannot silently extract bytes replaced afterwards.
        checked.source.get_mut()[VAULT_HEADER_BYTES] ^= 1;
        assert!(checked
            .copy(Part::PrivateDatabase, &mut Vec::new())
            .is_err());
    }

    #[test]
    fn malformed_inventory_and_partial_writes_cannot_finish() {
        let (key, vault, header, mut rng) = fixture();
        assert!(Writer::new(Vec::new(), &header, vault)
            .unwrap()
            .finish(&key, &mut rng)
            .is_err());
        let writer = Writer::new(Vec::new(), &header, vault)
            .unwrap()
            .append(Part::PrivateDatabase, &mut b"ciphertext".as_slice())
            .unwrap();
        assert!(writer
            .append(Part::PrivateDatabase, &mut b"duplicate".as_slice())
            .is_err());
        let mut manifest = Manifest {
            format: FORMAT,
            vault,
            header: [0; 32],
            entries: vec![Entry {
                part: Part::PrivateDatabase,
                offset: wire_length(VAULT_HEADER_BYTES).unwrap(),
                length: 1,
                digest: [0; 32],
            }],
        };
        let end = wire_length(VAULT_HEADER_BYTES).unwrap() + 1;
        assert!(validate(&manifest, vault, end).is_ok());
        manifest.entries[0].offset += 1;
        assert!(validate(&manifest, vault, end).is_err());
        manifest.entries[0].offset -= 1;
        manifest.entries[0].length = u64::MAX;
        assert!(validate(&manifest, vault, end).is_err());
        manifest.entries[0].length = 1;
        manifest.entries.push(Entry {
            part: Part::Membership,
            offset: end,
            length: wire_length(MAX_MEMBERSHIP).unwrap(),
            digest: [0; 32],
        });
        assert!(validate(&manifest, vault, end + wire_length(MAX_MEMBERSHIP).unwrap()).is_ok());
        manifest.entries[1].length += 1;
        assert!(validate(
            &manifest,
            vault,
            end + wire_length(MAX_MEMBERSHIP).unwrap() + 1
        )
        .is_err());
        assert!(Writer::new(Vec::new(), &header, vault)
            .unwrap()
            .append(
                Part::PrivateDatabase,
                &mut b"partial".as_slice().chain(Broken)
            )
            .is_err());
    }
}
