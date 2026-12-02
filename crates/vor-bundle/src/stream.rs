//! A bundle as the bytes that travel: read once, in order.
//!
//! Each attachment of a sealed bundle travels as the file layer's
//! fixed-size AES-256-GCM records ([`vor_files::record`]) under a key of
//! its own: the record index is the nonce and the file size is bound
//! beside it, so a record lost, repeated, moved or cut short does not open.
//! The sending side reads one chunk of an attachment's plaintext from its
//! source and seals it as its record is read ([`Sealed`]); the receiving
//! side opens one record at a time, hashes it and hands its plaintext on
//! ([`AttachmentStream`]), checking the attachment's digest before the
//! last of its bytes leave and, after the last record, that the bundle's
//! filler follows and then nothing. The filler is bytes the bundle's
//! agreement derives ([`Filler`]), so a courier cannot tell it from records
//! and the receiver checks every byte of it. Each side holds one record of
//! plaintext at a time, whatever the size of the file.
use crate::wire::{BundleError, BundleId};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    io::{self, Read},
    sync::{Arc, Mutex},
};
use vor_files::record::{
    Ciphertext, FileKey, Layout, RecordCount, RecordIndex, CHUNK_BYTES, RECORD_BYTES,
};
use vor_ids::sign::{DeriveDomain, HashDomain};
use zeroize::Zeroizing;

/// How many bytes of a digest of a bundle's id name its file.
const FILE_NAME_BYTES: usize = 8;
/// Whether `through` records of `layout` take in all of its file's data,
/// so its digest must match before the last of them is handed on: the
/// first record of an empty file, its padding after.
fn closes_data(layout: Layout, through: u64) -> bool {
    through == layout.size().get().div_ceil(CHUNK_BYTES as u64).max(1)
}

/// The filler bytes one derivation makes.
const FILLER_BLOCK_BYTES: usize = 4096;

/// The filler after a sealed bundle's last record, which brings the
/// bundle's whole length to its bucket: blocks derived from a key of the
/// bundle's agreement, made as they are read on the sending side and made
/// again to check on the receiving side.
pub(crate) struct Filler {
    key: Zeroizing<[u8; 32]>,
    remaining: u64,
    block: u64,
}

impl Filler {
    pub(crate) fn new(key: Zeroizing<[u8; 32]>, bytes: u64) -> Self {
        Self {
            key,
            remaining: bytes,
            block: 0,
        }
    }

    /// The next block of filler, or `None` once it is all out.
    fn next_block(&mut self) -> Option<Vec<u8>> {
        if self.remaining == 0 {
            return None;
        }
        let block = vor_keys::derive_secret::<FILLER_BLOCK_BYTES>(
            self.key.as_slice(),
            DeriveDomain::BundleFiller,
            &[self.block.to_be_bytes().as_slice()],
        );
        let take = usize::try_from(self.remaining).map_or(FILLER_BLOCK_BYTES, |remaining| {
            remaining.min(FILLER_BLOCK_BYTES)
        });
        self.remaining -= take as u64;
        self.block += 1;
        Some(block[..take].to_vec())
    }
}

/// A failed read of a bundle that `error` explains.
pub(crate) fn refused(error: BundleError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// What a failed read of a bundle's head means: a bundle cut short is
/// malformed, and one Vor could not read stays unread.
pub(crate) fn read_error(error: io::Error) -> BundleError {
    let kind = error.kind();
    match error
        .into_inner()
        .and_then(|inner| inner.downcast::<BundleError>().ok())
    {
        Some(carried) => *carried,
        None if kind == io::ErrorKind::UnexpectedEof => BundleError::Malformed,
        None => BundleError::Unreadable,
    }
}

/// A bundle's bytes as they arrive, read once, in order, by
/// [`crate::receive`].
pub struct BundleStream(Box<dyn Read + Send>);

impl BundleStream {
    #[must_use]
    pub fn new(reader: Box<dyn Read + Send>) -> Self {
        Self(reader)
    }
}

impl Read for BundleStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl std::fmt::Debug for BundleStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BundleStream")
    }
}

/// One attachment a sealed bundle sends: the key of its records, their
/// layout, the digest its document names, and where its plaintext is read.
pub(crate) struct Outbound {
    key: FileKey,
    layout: Layout,
    sha256: [u8; 32],
    source: Box<dyn Read + Send>,
    next: u64,
    hash: Sha256,
}

impl Outbound {
    pub(crate) fn new(
        key: FileKey,
        layout: Layout,
        sha256: [u8; 32],
        source: Box<dyn Read + Send>,
    ) -> Self {
        Self {
            key,
            layout,
            sha256,
            source,
            next: 0,
            hash: Sha256::new(),
        }
    }
}

/// The bytes ready to go out: the bundle's head, then one record at a time,
/// then its filler a block at a time.
enum Ready {
    Head(Vec<u8>),
    Record(Ciphertext),
    Filler(Vec<u8>),
}

impl Ready {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Head(bytes) | Self::Filler(bytes) => bytes,
            Self::Record(record) => record.as_bytes(),
        }
    }
}

/// A bundle being made, read once, in order: its head, then each
/// attachment's records, each sealed from its source as it is read, then a
/// sealed bundle's filler.
pub struct Sealed {
    id: BundleId,
    ready: Ready,
    at: usize,
    attachments: VecDeque<Outbound>,
    filler: Option<Filler>,
    /// The one chunk of plaintext being sealed, wiped on drop.
    chunk: Zeroizing<Vec<u8>>,
    broken: bool,
}

impl Sealed {
    pub(crate) fn new(
        id: BundleId,
        head: Vec<u8>,
        attachments: Vec<Outbound>,
        filler: Option<Filler>,
    ) -> Self {
        let attachments: VecDeque<Outbound> = attachments
            .into_iter()
            .filter(|attachment| attachment.layout.records() != RecordCount::ZERO)
            .collect();
        let chunk = if attachments.is_empty() {
            Vec::new()
        } else {
            vec![0; CHUNK_BYTES]
        };
        Self {
            id,
            ready: Ready::Head(head),
            at: 0,
            attachments,
            filler,
            chunk: Zeroizing::new(chunk),
            broken: false,
        }
    }

    /// The name a file of this bundle takes: the start of a digest of its
    /// id, so the name says nothing and the same bundle saved twice is one
    /// file.
    #[must_use]
    pub fn file_name(&self) -> String {
        vor_ids::hex_id::encode_bytes(
            &HashDomain::BundleFile.digest(&[self.id.as_bytes()])[..FILE_NAME_BYTES],
        )
    }

    #[must_use]
    pub fn into_stream(self) -> BundleStream {
        BundleStream::new(Box::new(self))
    }

    /// Seal the next record into `ready`, or make the next block of
    /// filler once no record is left, or say the bundle is all out.
    fn seal_next(&mut self) -> io::Result<bool> {
        let Some(attachment) = self.attachments.front_mut() else {
            let Some(block) = self.filler.as_mut().and_then(Filler::next_block) else {
                return Ok(false);
            };
            self.ready = Ready::Filler(block);
            self.at = 0;
            return Ok(true);
        };
        let slot = RecordIndex::new(attachment.next)
            .and_then(|index| attachment.layout.slot(index))
            .map_err(|_| refused(BundleError::Seal))?;
        let chunk = &mut self.chunk[..slot.length()];
        attachment.source.read_exact(chunk)?;
        attachment.hash.update(&*chunk);
        attachment.next += 1;
        let last = attachment.next == attachment.layout.records().get();
        if closes_data(attachment.layout, attachment.next) {
            let digest: [u8; 32] = std::mem::take(&mut attachment.hash).finalize().into();
            if digest != attachment.sha256 {
                return Err(refused(BundleError::Damaged));
            }
        }
        let record = slot
            .chunk(chunk)
            .and_then(|chunk| attachment.key.seal(chunk))
            .map_err(|_| refused(BundleError::Seal))?;
        if last {
            self.attachments.pop_front();
        }
        self.ready = Ready::Record(record);
        self.at = 0;
        Ok(true)
    }
}

impl Read for Sealed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.broken {
            return Err(refused(BundleError::Seal));
        }
        loop {
            let ready = self.ready.bytes();
            if self.at < ready.len() {
                let count = buf.len().min(ready.len() - self.at);
                buf[..count].copy_from_slice(&ready[self.at..self.at + count]);
                self.at += count;
                return Ok(count);
            }
            match self.seal_next() {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(error) => {
                    self.broken = true;
                    return Err(error);
                }
            }
        }
    }
}

impl std::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealed")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// One attachment a sealed bundle carries to this home: the key of its
/// records, their layout and the digest its document names.
pub(crate) struct Expected {
    key: FileKey,
    layout: Layout,
    sha256: [u8; 32],
}

impl Expected {
    pub(crate) fn new(key: FileKey, layout: Layout, sha256: [u8; 32]) -> Self {
        Self {
            key,
            layout,
            sha256,
        }
    }
}

/// The records after an opened bundle's head, shared by its attachments'
/// streams, which read them in the order the document lists them.
pub(crate) struct Records {
    input: BundleStream,
    attachments: Vec<Expected>,
    /// The filler that follows the last record.
    filler: Filler,
    /// The attachment being read.
    current: usize,
    /// The next record of it.
    next: u64,
    hash: Sha256,
    /// The one record read from the bundle, still sealed.
    sealed: Vec<u8>,
    /// Its plaintext, handed on from `at`, wiped when replaced or dropped.
    plain: Zeroizing<Vec<u8>>,
    at: usize,
    /// Whether the bundle ended where its last record does.
    ended: bool,
    broken: bool,
}

impl Records {
    /// A stream for each of `attachments`, read from the records `input`
    /// holds, then `filler`. A bundle with no records must hold only its
    /// filler.
    pub(crate) fn streams(
        input: BundleStream,
        attachments: Vec<Expected>,
        filler: Filler,
    ) -> Result<Vec<AttachmentStream>, BundleError> {
        let count = attachments.len();
        let mut records = Self {
            input,
            attachments,
            filler,
            current: 0,
            next: 0,
            hash: Sha256::new(),
            sealed: Vec::new(),
            plain: Zeroizing::new(Vec::new()),
            at: 0,
            ended: false,
            broken: false,
        };
        records.settle().map_err(read_error)?;
        let shared = Arc::new(Mutex::new(records));
        Ok((0..count)
            .map(|index| AttachmentStream {
                index,
                records: Arc::clone(&shared),
            })
            .collect())
    }

    /// Move past the attachments with no records; once none is left, the
    /// bundle must end.
    fn settle(&mut self) -> io::Result<()> {
        while self
            .attachments
            .get(self.current)
            .is_some_and(|attachment| attachment.layout.records() == RecordCount::ZERO)
        {
            self.current += 1;
        }
        if self.current == self.attachments.len() {
            self.check_end()?;
        }
        Ok(())
    }

    /// Whether any attachment after the current one has records.
    fn records_follow(&self) -> bool {
        self.attachments
            .iter()
            .skip(self.current + 1)
            .any(|attachment| attachment.layout.records() != RecordCount::ZERO)
    }

    /// After the last record: exactly the bundle's filler, then nothing.
    fn check_end(&mut self) -> io::Result<()> {
        if self.ended {
            return Ok(());
        }
        while let Some(expected) = self.filler.next_block() {
            let mut read = vec![0; expected.len()];
            self.input
                .read_exact(&mut read)
                .map_err(|error| match error.kind() {
                    io::ErrorKind::UnexpectedEof => refused(BundleError::Malformed),
                    _ => error,
                })?;
            if read != expected {
                return Err(refused(BundleError::Malformed));
            }
        }
        let mut byte = [0; 1];
        loop {
            match self.input.read(&mut byte) {
                Ok(0) => {
                    self.ended = true;
                    return Ok(());
                }
                Ok(_) => return Err(refused(BundleError::Malformed)),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }

    fn read(&mut self, index: usize, buf: &mut [u8]) -> io::Result<usize> {
        if self.broken {
            return Err(refused(BundleError::Malformed));
        }
        match index.cmp(&self.current) {
            std::cmp::Ordering::Less => return Ok(0),
            std::cmp::Ordering::Greater => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a bundle's attachments are read in order",
                ))
            }
            std::cmp::Ordering::Equal => {}
        }
        let read = self.read_current(buf);
        if read.is_err() {
            self.broken = true;
            self.plain = Zeroizing::new(Vec::new());
            self.at = 0;
        }
        read
    }

    /// The current attachment's next bytes. Its padding records open to no
    /// bytes and are read through, so the attachment ends only after its
    /// last record.
    fn read_current(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at == self.plain.len() {
            let records = self
                .attachments
                .get(self.current)
                .ok_or_else(|| refused(BundleError::Malformed))?
                .layout
                .records();
            if self.next == records.get() {
                self.current += 1;
                self.next = 0;
                self.hash = Sha256::new();
                self.plain = Zeroizing::new(Vec::new());
                self.at = 0;
                self.settle()?;
                return Ok(0);
            }
            self.open_next()?;
        }
        let count = buf.len().min(self.plain.len() - self.at);
        buf[..count].copy_from_slice(&self.plain[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }

    /// Read and open the next record of the current attachment. After its
    /// last, the attachment's digest must match, and after the bundle's
    /// last, the bundle must end.
    fn open_next(&mut self) -> io::Result<()> {
        let attachment = self
            .attachments
            .get(self.current)
            .ok_or_else(|| refused(BundleError::Malformed))?;
        let slot = RecordIndex::new(self.next)
            .and_then(|index| attachment.layout.slot(index))
            .map_err(|_| refused(BundleError::Malformed))?;
        if self.sealed.len() != RECORD_BYTES {
            self.sealed = vec![0; RECORD_BYTES];
        }
        self.input
            .read_exact(&mut self.sealed)
            .map_err(|error| match error.kind() {
                io::ErrorKind::UnexpectedEof => refused(BundleError::Malformed),
                _ => error,
            })?;
        let plain = Zeroizing::new(
            attachment
                .key
                .open(slot, &self.sealed)
                .map_err(|_| refused(BundleError::Malformed))?,
        );
        self.hash.update(plain.as_slice());
        self.next += 1;
        if closes_data(attachment.layout, self.next) {
            let digest: [u8; 32] = std::mem::take(&mut self.hash).finalize().into();
            if digest != attachment.sha256 {
                return Err(refused(BundleError::Malformed));
            }
        }
        if self.next == attachment.layout.records().get() && !self.records_follow() {
            self.check_end()?;
        }
        self.plain = plain;
        self.at = 0;
        Ok(())
    }
}

/// One attachment of an entry copy this home opened: its plaintext, read
/// from the bundle record by record as it arrives. A bundle's attachments
/// are read in the order it lists them, each to its end; once one is done,
/// it reads as ended. A changed, lost, repeated, moved or missing record, a
/// digest that does not match, or anything after the last record fails
/// the read before the last bytes of the attachment are handed on, and
/// every read of the bundle after it fails too.
pub struct AttachmentStream {
    index: usize,
    records: Arc<Mutex<Records>>,
}

impl Read for AttachmentStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.records
            .lock()
            .map_err(|_| refused(BundleError::Malformed))?
            .read(self.index, buf)
    }
}

impl std::fmt::Debug for AttachmentStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentStream")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A synthetic file of `size` bytes, each chunk filled with its own
    /// index, made as it is read; `pulled` counts what was read of it.
    struct Synthetic {
        size: u64,
        at: u64,
        pulled: Arc<AtomicU64>,
    }

    impl Read for Synthetic {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let left = self.size - self.at;
            let in_chunk = CHUNK_BYTES as u64 - self.at % CHUNK_BYTES as u64;
            let count = usize::try_from((buf.len() as u64).min(left).min(in_chunk))
                .expect("read count is bounded by the buffer length");
            buf[..count].fill((self.at / CHUNK_BYTES as u64).to_le_bytes()[0]);
            self.at += count as u64;
            self.pulled.fetch_add(count as u64, Ordering::SeqCst);
            Ok(count)
        }
    }

    /// How many bytes `reader` holds, and their digest.
    fn hashed(reader: &mut impl Read) -> io::Result<(u64, [u8; 32])> {
        let mut hash = Sha256::new();
        let mut buffer = vec![0; CHUNK_BYTES];
        let mut total = 0u64;
        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                return Ok((total, hash.finalize().into()));
            }
            hash.update(&buffer[..count]);
            total += count as u64;
        }
    }

    fn digest(size: u64) -> [u8; 32] {
        let mut file = Synthetic {
            size,
            at: 0,
            pulled: Arc::default(),
        };
        hashed(&mut file).unwrap().1
    }

    /// A sealed stream of one synthetic attachment of `size` bytes, sent
    /// with the digest `sent` and received expecting `expected`, and how
    /// much of the file the sending side read.
    fn crossing(
        size: u64,
        sent: [u8; 32],
        expected: [u8; 32],
    ) -> (Arc<AtomicU64>, AttachmentStream) {
        let layout = Layout::new(vor_files::record::FileSize::new(size).unwrap());
        let pulled = Arc::new(AtomicU64::new(0));
        let id = <BundleId as vor_ids::hex_id::HexId>::from_id_bytes([4; 32]).unwrap();
        let sealed = Sealed::new(
            id,
            Vec::new(),
            vec![Outbound::new(
                FileKey::from_bytes([9; 32]),
                layout,
                sent,
                Box::new(Synthetic {
                    size,
                    at: 0,
                    pulled: Arc::clone(&pulled),
                }),
            )],
            None,
        );
        let mut streams = Records::streams(
            sealed.into_stream(),
            vec![Expected::new(
                FileKey::from_bytes([9; 32]),
                layout,
                expected,
            )],
            Filler::new(Zeroizing::new([0; 32]), 0),
        )
        .unwrap();
        (pulled, streams.pop().unwrap())
    }

    /// However large the file, the stream between two homes holds at most
    /// one record of its plaintext on each side: what the sending side has
    /// read of the file never runs more than two chunks ahead of what the
    /// receiving side handed on, and neither side's buffers grow past one
    /// record.
    #[test]
    fn a_stream_holds_one_record_of_plaintext_on_each_side() {
        let size = 40 * CHUNK_BYTES as u64 + 5;
        let (pulled, mut stream) = crossing(size, digest(size), digest(size));
        let mut handed = 0u64;
        let mut buffer = vec![0; 4096];
        loop {
            let count = stream.read(&mut buffer).unwrap();
            if count == 0 {
                break;
            }
            handed += count as u64;
            let ahead = pulled.load(Ordering::SeqCst) - handed;
            assert!(
                ahead <= 2 * CHUNK_BYTES as u64,
                "{ahead} bytes of plaintext held"
            );
            let records = stream.records.lock().unwrap();
            assert!(records.plain.capacity() <= CHUNK_BYTES);
            assert!(records.sealed.capacity() <= RECORD_BYTES);
        }
        assert_eq!(handed, size);
    }

    /// Nothing caps a file: one past the size of the largest bundle Vor
    /// once read whole (64 MiB) streams whole and checks out.
    #[test]
    fn a_file_past_the_old_bundle_bound_streams_whole() {
        let size = 64 * 1024 * 1024 + CHUNK_BYTES as u64 + 1;
        let sha256 = digest(size);
        let (_, mut stream) = crossing(size, sha256, sha256);
        assert_eq!(hashed(&mut stream).unwrap(), (size, sha256));
    }

    /// The largest file the record layout carries streams too: its records
    /// start arriving at once, with nothing read ahead.
    #[test]
    fn the_largest_file_starts_streaming_at_once() {
        let size = vor_files::record::MAX_FILE_BYTES;
        let (pulled, mut stream) = crossing(size, [0; 32], [0; 32]);
        let mut first = vec![0; 3 * CHUNK_BYTES];
        stream.read_exact(&mut first).unwrap();
        assert!(first[..CHUNK_BYTES].iter().all(|byte| *byte == 0));
        assert!(first[2 * CHUNK_BYTES..].iter().all(|byte| *byte == 2));
        assert!(pulled.load(Ordering::SeqCst) <= 5 * CHUNK_BYTES as u64);
    }

    /// A file whose bytes do not match the digest its document names never
    /// hands on its last record, on either side: the sending side does not
    /// seal it, and the receiving side does not open it to the reader.
    #[test]
    fn a_digest_that_does_not_match_withholds_the_last_record() {
        let size = 3 * CHUNK_BYTES as u64 + 7;
        for (sent, expected) in [([1; 32], digest(size)), (digest(size), [1; 32])] {
            let (_, mut stream) = crossing(size, sent, expected);
            let mut read = Vec::new();
            assert!(stream.read_to_end(&mut read).is_err());
            assert_eq!(read.len(), 3 * CHUNK_BYTES);
            assert!(stream.read(&mut [0; 16]).is_err());
        }
    }
}
