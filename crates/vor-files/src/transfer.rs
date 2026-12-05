//! One download over one Tor stream, from one holder of the file: the
//! device that shared it, a member that helps share what it downloaded, or
//! the vault's mailbox. The recipient sends a fixed request: the file, the
//! address generation it tags in, the record it resumes at, its fresh
//! key-agreement keys (an X25519 public key and an ML-KEM-768
//! encapsulation key), and a member tag over the holder, the file and
//! those keys ([`Tagged`]). The request names no device. The holder admits
//! it (a current member's tag made for this holder, for a file a current
//! entry carries and the holder serves now) before sending anything, and
//! learns only that some current member asked. It then sends its own
//! X25519 public key, an ML-KEM encapsulation to the recipient's key, the
//! digest of every stored record, and the file's stored records from the
//! one asked for, padding included, all wrapped under the key agreed from
//! both shared secrets. The holder never opens a record: every holder
//! stores the records the sharer encrypted once under the file's key. The
//! recipient checks the digests against the commitment the sharer signed,
//! each record against its digest as it arrives, whoever sent it, and
//! then, holding the key, authenticates each under it. A current member
//! asking a holder that does not serve the file now is told so in an
//! answer as long as an admission. Any other invalid request closes the
//! stream without a response.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::{
    cancel::Cancel,
    objects::{ObjectId, ObjectLength, ObjectOffset, ObjectStore},
    payload::{
        DownloadId, FileName, FileObject, OwnDescriptor, SharedDescriptor, SharedFileId,
        SignedDescriptor, SignedObject, UnboundDescriptor,
    },
    progress::{Progress, Report},
    record::{
        ChannelKey, Ciphertext, FileSize, Layout, RecordCount, RecordIndex, RecordTree,
        RecordsRoot, StoredRecords, RECORD_BYTES, WIRE_RECORD_BYTES,
    },
    store::{CompleteCopy, CopyData, JournalNames, PartialCopy, Received, StoreError, StoreGate},
    writing::{Flushed, Writing},
    PURPOSE,
};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use vor_crypto::addresses::{GenerationId, MemberTag};
use vor_crypto::kem::{self, KemCiphertext, KemPublic, KemSecret};
use vor_ids::DeviceKey;
use vor_onion::StallRule;
use vor_vault::{
    extension::ExtensionRefusal, generation::GenerationWatch, VaultAccess, VaultError,
};
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const VERSION: u8 = 7;
pub const REQUEST_BYTES: usize = 1 + 32 + 8 + 8 + PUBLIC_BYTES + kem::ENCAPSULATION_KEY_BYTES + 32;
const PUBLIC_BYTES: usize = 32;
/// The holder's key-agreement answer: its X25519 public key and its ML-KEM
/// encapsulation to the recipient.
const SERVER_KEYS_BYTES: usize = PUBLIC_BYTES + kem::CIPHERTEXT_BYTES;
/// The holder's whole answer admitting a request: one byte, then its
/// key-agreement answer.
pub const ADMITTED_BYTES: usize = 1 + SERVER_KEYS_BYTES;

const STATEMENT: &[u8] = b"download\0";
/// Free space a download or a saved copy always leaves on its file system.
pub const RESERVED_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error("the holder is unreachable")]
    Unavailable,
    #[error("the holder does not serve this file now")]
    Absent,
    #[error("peer record failed verification")]
    PeerRecord(#[source] crate::record::RecordError),
    #[error("stored record failed verification")]
    StoredRecord(#[source] crate::record::RecordError),
    #[error("peer sent an invalid admission response")]
    Response,
    #[error("peer key agreement failed")]
    KeyAgreement,
    #[error("the downloaded file does not match what was shared")]
    Mismatch,
    #[error("the stored copy of this file is damaged; it is kept as it is")]
    CorruptCopy,
    #[error("there is not enough free disk space for this file")]
    InsufficientSpace,
    #[error("the transfer was canceled")]
    Canceled,
    #[error("local file error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Payload(#[from] crate::payload::PayloadError),
    #[error(transparent)]
    Record(#[from] crate::record::RecordError),
}

#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error("This entry is not a file")]
    NotFile,
    #[error("This file is not signed by the device it names, so it cannot be downloaded.")]
    NotSharer,
    #[error("The device that shared this file is no longer a member of this vault.")]
    SharerRemoved,
    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// The file a version shares, whichever member wrote that version. The one
/// binding of a file value to its sharer: the device the value names is a
/// current member and signed the descriptor. Anything else is refused
/// before any connection is made.
///
/// # Errors
/// Returns an error if the named sharer is no longer a member or did not
/// sign the descriptor.
pub fn shared_file(
    access: &VaultAccess<'_>,
    signed: SignedDescriptor,
) -> Result<SharedDescriptor, CredentialError> {
    match access.verify_member_extension(
        PURPOSE,
        signed.from(),
        &signed.statement(),
        &signed.signature,
    ) {
        Ok(()) => Ok(SharedDescriptor(signed.descriptor)),
        Err(ExtensionRefusal::NotMember) => Err(CredentialError::SharerRemoved),
        Err(ExtensionRefusal::BadSignature) => Err(CredentialError::NotSharer),
    }
}

/// The file a version names as `carried` beside its seal, bound to its
/// sharer: the device its facts name is a current member and signed exactly
/// these facts. The one check of the file facts a version carries, which
/// every holder makes without a data key, the mailbox included. `None` for
/// facts no current member signed.
#[must_use]
pub fn carried_file(
    access: &VaultAccess<'_>,
    carried: &vor_core::vault::ObjectRef,
) -> Option<FileObject> {
    let signed = SignedObject::of(carried).ok()?;
    access
        .verify_member_extension(
            PURPOSE,
            signed.object.from(),
            &signed.object.statement(),
            &signed.signature,
        )
        .ok()?;
    Some(signed.object)
}

/// Whether a current version carries exactly `file`, as its sharer signed
/// it: the one current-entry check every holder of a file makes before it
/// serves it and before each record, the sharer, a member that helps share
/// and the mailbox alike. Facts a writer attached that the sharer did not
/// sign carry nothing.
///
/// # Errors
/// Returns a vault error if the current object facts cannot be read.
pub fn carries_current(access: &VaultAccess<'_>, file: &FileObject) -> Result<bool, VaultError> {
    let id = *file.id().as_bytes();
    Ok(access.current_facts(&id)?.into_iter().any(|facts| {
        carried_file(access, &vor_core::vault::ObjectRef::new(id, facts)).as_ref() == Some(file)
    }))
}

/// This device's signature over the file it shares, `descriptor`, which
/// makes it a file value any member's version can carry.
pub(crate) fn sign_share(
    access: &VaultAccess<'_>,
    descriptor: &OwnDescriptor,
) -> Result<SignedDescriptor, VaultError> {
    Ok(SignedDescriptor {
        signature: access.sign_extension(PURPOSE, &descriptor.statement())?,
        descriptor: UnboundDescriptor::clone(descriptor),
    })
}

/// What a requester tags to download `file` from the holder `holder`
/// with the key-agreement keys `public` and `kem`: naming the holder, so a
/// tag made for one holder does not verify at another.
fn statement(
    holder: DeviceKey,
    file: SharedFileId,
    public: &[u8; PUBLIC_BYTES],
    kem: &KemPublic,
) -> Vec<u8> {
    let mut bytes = STATEMENT.to_vec();
    bytes.extend_from_slice(holder.as_bytes());
    bytes.extend_from_slice(file.as_bytes());
    bytes.extend_from_slice(public);
    bytes.extend_from_slice(kem.as_bytes());
    bytes
}

#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    #[error("unsupported download request version")]
    Version,
    #[error("invalid download request encoding")]
    Encoding,
    #[error(transparent)]
    Index(#[from] crate::record::RecordError),
}

/// A current member's tag for one download from one holder: the address
/// generation it was made in and the tag. It names no device: the holder
/// learns only that some member of that generation asked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tagged {
    generation: GenerationId,
    tag: MemberTag,
}

impl Tagged {
    #[must_use]
    pub fn new(generation: GenerationId, tag: MemberTag) -> Self {
        Self { generation, tag }
    }
}

/// A decoded download request. Its tag is checked only by the gatekeeper.
pub struct UnverifiedRequest {
    file: SharedFileId,
    tagged: Tagged,
    from: RecordIndex,
    public: PublicKey,
    kem: KemPublic,
}

impl UnverifiedRequest {
    fn decode(bytes: &[u8; REQUEST_BYTES]) -> Result<Self, RequestError> {
        let (version, rest) = bytes.split_first().ok_or(RequestError::Encoding)?;
        if *version != VERSION {
            return Err(RequestError::Version);
        }
        let (file, rest) = rest
            .split_first_chunk::<32>()
            .ok_or(RequestError::Encoding)?;
        let (generation, rest) = rest
            .split_first_chunk::<8>()
            .ok_or(RequestError::Encoding)?;
        let (from, rest) = rest
            .split_first_chunk::<8>()
            .ok_or(RequestError::Encoding)?;
        let from = RecordIndex::new(u64::from_le_bytes(*from))?;
        let (public, rest) = rest
            .split_first_chunk::<PUBLIC_BYTES>()
            .ok_or(RequestError::Encoding)?;
        let (kem, tag) = rest
            .split_first_chunk::<{ kem::ENCAPSULATION_KEY_BYTES }>()
            .ok_or(RequestError::Encoding)?;
        Ok(Self {
            file: SharedFileId::new(*file),
            tagged: Tagged {
                generation: GenerationId::named(vor_core::EpochId::new(u64::from_be_bytes(
                    *generation,
                ))),
                tag: MemberTag::from_bytes(tag.try_into().map_err(|_| RequestError::Encoding)?),
            },
            from,
            public: PublicKey::from(*public),
            kem: KemPublic::try_from(&kem[..]).map_err(|_| RequestError::Encoding)?,
        })
    }

    #[must_use]
    pub fn file(&self) -> SharedFileId {
        self.file
    }

    /// The record this request resumes at.
    #[must_use]
    pub fn from(&self) -> RecordIndex {
        self.from
    }

    /// The statement the requester tagged to download this file from
    /// `holder`.
    #[must_use]
    pub fn statement(&self, holder: DeviceKey) -> Vec<u8> {
        statement(holder, self.file, self.public.as_bytes(), &self.kem)
    }

    /// The address generation the requester tagged the request in.
    #[must_use]
    pub fn generation(&self) -> GenerationId {
        self.tagged.generation
    }

    #[must_use]
    pub fn tag(&self) -> &MemberTag {
        &self.tagged.tag
    }
}

/// A file a download fetches, as its fetcher knows it: the one rule for
/// what each received record must be before it is kept.
pub trait Fetched: Clone + Send + Sync {
    fn id(&self) -> SharedFileId;
    /// The device that shared it.
    fn from(&self) -> DeviceKey;
    /// The records every holder stores of it, padding included.
    fn stored(&self) -> StoredRecords;
    /// The sharer-signed commitment every received record is checked
    /// against.
    fn records(&self) -> RecordsRoot;
    fn download_id(&self) -> DownloadId {
        DownloadId::of(self.from(), self.id())
    }
}

/// A reader's file: its signed descriptor names the commitment every
/// record is checked against, the key every record authenticates under and
/// the digest the whole file must have.
impl Fetched for SharedDescriptor {
    fn id(&self) -> SharedFileId {
        UnboundDescriptor::id(self)
    }
    fn from(&self) -> DeviceKey {
        UnboundDescriptor::from(self)
    }
    fn stored(&self) -> StoredRecords {
        StoredRecords::of(self.file().size())
    }
    fn records(&self) -> RecordsRoot {
        self.file().records()
    }
}

/// A file as the vault's mailbox knows it: the facts a current version
/// carries beside its seal, as its sharer signed them ([`carried_file`]),
/// and no key. The mailbox checks each record against the signed
/// commitment, keeps it as it arrived, and serves it on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindFile(pub(crate) FileObject);

impl BlindFile {
    /// The file's facts, as its sharer signed them.
    #[must_use]
    pub fn object(&self) -> &FileObject {
        &self.0
    }
}

impl Fetched for BlindFile {
    fn id(&self) -> SharedFileId {
        self.0.id()
    }
    fn from(&self) -> DeviceKey {
        self.0.from()
    }
    fn stored(&self) -> StoredRecords {
        self.0.stored()
    }
    fn records(&self) -> RecordsRoot {
        self.0.records()
    }
}

/// A requester's fresh key-agreement keys for one file, drawn once while
/// the vault is unlocked and reused for every attempt, from every holder.
/// Each attempt's request carries the member tag this device makes for
/// that holder ([`Self::tag`]), and names no device.
pub struct Credential<F = SharedDescriptor> {
    file: F,
    secret: StaticSecret,
    kem: KemSecret,
}

impl<F: Fetched> Credential<F> {
    ///
    /// # Errors
    /// Returns a vault error if fresh key-agreement entropy is unavailable.
    pub fn draw(access: &VaultAccess<'_>, file: &F) -> Result<Self, CredentialError> {
        let mut bytes = access.random_array::<32>()?;
        let secret = StaticSecret::from(bytes);
        bytes.zeroize();
        let seed = Zeroizing::new(access.random_array::<{ kem::KEY_SEED_BYTES }>()?);
        let kem = KemSecret::from_seed(&seed);
        Ok(Self {
            file: file.clone(),
            secret,
            kem,
        })
    }

    /// The file this credential downloads.
    #[must_use]
    pub fn file(&self) -> &F {
        &self.file
    }

    /// The statement this device tags to download the file from `holder`.
    #[must_use]
    pub fn statement(&self, holder: DeviceKey) -> Vec<u8> {
        statement(
            holder,
            self.file.id(),
            PublicKey::from(&self.secret).as_bytes(),
            self.kem.public(),
        )
    }

    /// This device's member tag for downloading the file from `holder`, in
    /// its current address generation.
    ///
    /// # Errors
    /// Returns a vault error if the access grant cannot produce a current member tag.
    pub fn tag(&self, access: &VaultAccess<'_>, holder: DeviceKey) -> Result<Tagged, VaultError> {
        let (generation, tag) = access.member_tag(PURPOSE, &self.statement(holder))?;
        Ok(Tagged { generation, tag })
    }

    /// The request bytes, tagged `tagged` for one holder, that resume this
    /// download at record `from`.
    #[must_use]
    pub fn request(&self, tagged: &Tagged, from: RecordIndex) -> [u8; REQUEST_BYTES] {
        let mut bytes = [0; REQUEST_BYTES];
        let started = tagged.generation.started_at().get().to_be_bytes();
        let from = from.get().to_le_bytes();
        let public = PublicKey::from(&self.secret);
        let file = self.file.id();
        let parts: [&[u8]; 7] = [
            &[VERSION],
            file.as_bytes(),
            &started,
            &from,
            public.as_bytes(),
            self.kem.public().as_bytes(),
            tagged.tag.as_bytes(),
        ];
        for (slot, byte) in bytes.iter_mut().zip(parts.into_iter().flatten()) {
            *slot = *byte;
        }
        bytes
    }
}

impl Credential<SharedDescriptor> {
    /// The descriptor of the file this credential downloads.
    #[must_use]
    pub fn descriptor(&self) -> &UnboundDescriptor {
        &self.file
    }
}

/// The holder's fresh secrets for one stream: its X25519 key and the
/// randomness of its ML-KEM encapsulation.
pub struct ServerKeys {
    secret: StaticSecret,
    encapsulation: Zeroizing<[u8; kem::ENCAPSULATION_SEED_BYTES]>,
}

impl ServerKeys {
    #[must_use]
    pub fn new(secret: &[u8; 32], encapsulation: &[u8; kem::ENCAPSULATION_SEED_BYTES]) -> Self {
        Self {
            secret: StaticSecret::from(*secret),
            encapsulation: Zeroizing::new(*encapsulation),
        }
    }
}

/// The one key agreement of a download: X25519 between the two ephemerals
/// and ML-KEM-768 to the recipient's key, so the channel stays confidential
/// while either holds. `server` is the holder's answer: its X25519 public
/// key, then the encapsulation.
fn agree(
    shared: &SharedSecret,
    encapsulated: &kem::SharedSecret,
    request: &[u8; REQUEST_BYTES],
    server: &[u8; SERVER_KEYS_BYTES],
) -> Result<ChannelKey, TransferError> {
    if !shared.was_contributory() {
        return Err(TransferError::KeyAgreement);
    }
    let keys = file_session(shared.as_bytes(), encapsulated, request, server);
    Ok(ChannelKey::from_bytes(*keys))
}

/// Fresh channel key material bound to both sides of a transfer: the X25519
/// secret `shared` and the ML-KEM secret `encapsulated`, then the
/// transcript: the signed `request` (both of the recipient's keys and its
/// signature) and the `server`'s answer (its X25519 public key and the
/// encapsulation).
fn file_session(
    shared: &[u8; 32],
    encapsulated: &kem::SharedSecret,
    request: &[u8; REQUEST_BYTES],
    server: &[u8; SERVER_KEYS_BYTES],
) -> Zeroizing<[u8; 32]> {
    let mut material = Zeroizing::new([0; 32 + kem::SHARED_SECRET_BYTES]);
    for (slot, byte) in material
        .iter_mut()
        .zip(shared.iter().chain(encapsulated.as_slice()))
    {
        *slot = *byte;
    }
    vor_keys::derive_secret(
        material.as_slice(),
        vor_ids::sign::DeriveDomain::FileSession,
        &[request.as_slice(), server.as_slice()],
    )
}

/// The stored records a holder serves of one file. It holds no key:
/// whichever holder serves them, the sharer, a member that helps share
/// them, or the mailbox, sends them as they are stored, padding included.
/// Only the holder's store issues one.
pub struct ServedCopy {
    /// The file's facts, which a current version must carry as its sharer
    /// signed them for the copy to be served.
    pub(crate) object: FileObject,
    pub(crate) blob: ObjectId,
    pub(crate) objects: std::sync::Arc<dyn ObjectStore>,
}

impl ServedCopy {
    /// The records the copy holds, as its facts count them.
    pub(crate) fn stored(&self) -> StoredRecords {
        self.object.stored()
    }
}

/// An admitted download. Only the holder's gate creates one, so its file,
/// its stored records and the record it resumes at always belong together;
/// `membership` is the generation it was admitted at.
pub struct Authorized {
    pub(crate) copy: ServedCopy,
    pub(crate) from: RecordIndex,
    pub(crate) membership: GenerationWatch,
    /// The tree over the digest of every record of the copy, whose root is
    /// the commitment its sharer signed: each record goes out with its
    /// path.
    pub(crate) tree: RecordTree,
}

/// The holder's decisions. Implementations consult current state on every
/// call, so a removal, a file no current entry carries any more, or this
/// device no longer serving it takes effect during a transfer.
#[async_trait::async_trait]
pub trait Gatekeeper: Send + Sync {
    /// Admit only a request a current member tagged for this holder, for a
    /// file this holder serves now.
    async fn authorize(&self, request: &UnverifiedRequest) -> Admission;
    async fn still_valid(&self, authorized: &Authorized) -> bool;
}

/// The gatekeeper's answer to one request.
pub enum Admission {
    Admitted(Box<Authorized>),
    /// A current member tagged the request, at the membership generation
    /// it carries, and this holder does not serve the file now. The member
    /// is told so, and asks another holder.
    Absent(GenerationWatch),
    /// Anything else. The stream closes without a word.
    Refused,
}

/// The holder's first byte after a request it answers.
const ADMITTED: u8 = 1;
const ABSENT: u8 = 2;

/// The holder's answer that it does not serve the file now: its byte, then
/// zeros, as long as an admitting answer, so the two look alike on the
/// wire.
fn absent_answer() -> [u8; ADMITTED_BYTES] {
    let mut answer = [0; ADMITTED_BYTES];
    answer[0] = ABSENT;
    answer
}

#[derive(Debug, Eq, PartialEq)]
pub enum Served {
    /// Every record from the one asked for was sent.
    Completed,
    /// The member was told this holder does not serve the file now.
    Absent,
    Rejected,
    Revoked,
}

fn unavailable(_: std::io::Error) -> TransferError {
    TransferError::Unavailable
}

/// Write `bytes` to an admitted member, unless a membership commit took
/// effect since `membership` was taken: every byte the holder sends passes
/// this check immediately before it is written. `false` when the
/// membership changed and nothing was written.
async fn write_to_member<S: AsyncWrite + Unpin>(
    stream: &mut S,
    membership: &GenerationWatch,
    bytes: &[u8],
) -> Result<bool, TransferError> {
    if !membership.unchanged() {
        return Ok(false);
    }
    stream.write_all(bytes).await.map_err(unavailable)?;
    Ok(true)
}

/// Serve one incoming stream under the fresh key-agreement secrets `keys`.
/// The caller proves nothing until its whole request has arrived, so the
/// request must arrive within one window of `first`. The stored records are
/// read from the holder's copy as they are and wrapped under the stream's
/// channel key, never opened; authorization is rechecked before every
/// record, and the membership generation immediately before every write,
/// from the first answer byte on, so a membership change lets at most the
/// write already under way leave. The caller's stall rule ends a stream
/// that stops moving afterwards.
///
/// # Errors
/// Returns an error if the first request stalls, stream I/O fails, stored
/// records cannot be read, or their paths or channel encryption fail.
/// Refusal and revocation are returned as [`Served`] outcomes.
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    gate: &dyn Gatekeeper,
    first: StallRule,
    keys: ServerKeys,
) -> Result<Served, TransferError> {
    let public = PublicKey::from(&keys.secret);
    let mut bytes = [0; REQUEST_BYTES];
    first
        .within_one_window(stream.read_exact(&mut bytes))
        .await
        .map_err(|_| TransferError::Unavailable)?
        .map_err(unavailable)?;
    let Ok(request) = UnverifiedRequest::decode(&bytes) else {
        return Ok(Served::Rejected);
    };
    let authorized = match gate.authorize(&request).await {
        Admission::Admitted(authorized) => authorized,
        Admission::Absent(membership) => {
            if !write_to_member(stream, &membership, &absent_answer()).await? {
                return Ok(Served::Revoked);
            }
            stream.flush().await.map_err(unavailable)?;
            return Ok(Served::Absent);
        }
        Admission::Refused => return Ok(Served::Rejected),
    };
    let records = authorized.copy.stored();
    let from = authorized.from;
    let shared = keys.secret.diffie_hellman(&request.public);
    let (ciphertext, encapsulated) = kem::encapsulate(&request.kem, &keys.encapsulation);
    let mut server = [0; SERVER_KEYS_BYTES];
    server[..PUBLIC_BYTES].copy_from_slice(public.as_bytes());
    server[PUBLIC_BYTES..].copy_from_slice(ciphertext.as_bytes());
    let Ok(channel) = agree(&shared, &encapsulated, &bytes, &server) else {
        return Ok(Served::Rejected);
    };
    let objects = authorized.copy.objects.clone();
    let id = authorized.copy.blob;
    let mut blob = tokio::task::spawn_blocking(move || {
        objects.read(
            id,
            ObjectOffset::new(from.before().sealed_bytes()).map_err(std::io::Error::from)?,
        )
    })
    .await
    .map_err(std::io::Error::other)??;
    let mut answer = [ADMITTED; ADMITTED_BYTES];
    answer[1..].copy_from_slice(&server);
    if !write_to_member(stream, &authorized.membership, &answer).await? {
        return Ok(Served::Revoked);
    }
    let mut stored = vec![0u8; RECORD_BYTES];
    for index in records.after(from.before()) {
        if !gate.still_valid(&authorized).await {
            return Ok(Served::Revoked);
        }
        let (reader, bytes) = tokio::task::spawn_blocking(move || {
            std::io::Read::read_exact(&mut blob, &mut stored)?;
            Ok::<_, std::io::Error>((blob, stored))
        })
        .await
        .map_err(std::io::Error::other)??;
        blob = reader;
        stored = bytes;
        let wrapped = channel.wrap(index, &stored, &authorized.tree.path(index)?)?;
        if !write_to_member(stream, &authorized.membership, &wrapped).await? {
            return Ok(Served::Revoked);
        }
    }
    stream.flush().await.map_err(unavailable)?;
    Ok(Served::Completed)
}
/// A local file a person chose to share, open for reading, and its length.
pub struct Source {
    reader: Box<dyn std::io::Read + Send>,
    size: FileSize,
}

impl Source {
    #[must_use]
    pub fn new(reader: Box<dyn std::io::Read + Send>, size: FileSize) -> Self {
        Self { reader, size }
    }
    #[must_use]
    pub fn size(&self) -> FileSize {
        self.size
    }
    #[must_use]
    pub fn into_reader(self) -> Box<dyn std::io::Read + Send> {
        self.reader
    }
}

/// The absolute existing directory explicitly selected for a saved copy.
pub struct SaveDirectory(PathBuf);
impl SaveDirectory {
    ///
    /// # Errors
    /// Returns an error if the path cannot resolve to an existing absolute directory.
    pub fn open(path: &Path) -> Result<Self, std::io::Error> {
        let path = crate::writing::absolute_directory(path)?;
        Ok(Self(path))
    }
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// What a directory entry is, without following a link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryKind {
    Directory,
    File,
    Other,
}

/// The file system a download is stored on, a copy is saved to, and a shared
/// file is read from: free space, creating, reading, flushing, the rename
/// that places a finished file, and the listing and removal that clean up
/// after a crash. Every file operation of the file layer goes through it.
pub trait Disk: Send + Sync {
    /// Open the regular file at `path` to share it.
    ///
    /// # Errors
    /// Returns an error if the source cannot be opened, is not a regular file,
    /// or its length is unsupported.
    fn open_source(&self, path: &Path) -> std::io::Result<Source>;
    /// Free space on the file system that holds a directory.
    ///
    /// # Errors
    /// Returns an error if available filesystem capacity cannot be queried.
    fn available(&self, directory: &Path) -> std::io::Result<u64>;
    /// Create a new file at `path`, failing if anything is already there.
    ///
    /// # Errors
    /// Returns an error if the path is occupied or file creation fails.
    fn create(&self, path: &Path) -> std::io::Result<std::fs::File>;
    /// A temporary export that needs no name or cleanup permission in the
    /// destination. Disks without this facility use the journaled named file.
    ///
    /// # Errors
    /// Returns failures creating the file on a filesystem that supports it.
    #[cfg(target_os = "linux")]
    fn unnamed_export(&self, _: &Path) -> std::io::Result<Option<vor_fs::UnnamedExport>> {
        Ok(None)
    }
    /// Before the records of stored copies are read or written in the
    /// vault's database, which reaches the disk through `SQLite`: the one
    /// place that storage shows a failure of the disk under it.
    ///
    /// # Errors
    /// Returns the storage failure that must prevent this record operation.
    fn records(&self, operation: crate::objects::RecordOperation) -> std::io::Result<()>;
    /// What is at `path`, without following a link; `None` when nothing is.
    ///
    /// # Errors
    /// Returns an error if metadata cannot be read for a reason other than absence.
    fn entry(&self, path: &Path) -> std::io::Result<Option<EntryKind>>;
    /// Remove the file at `path`.
    ///
    /// # Errors
    /// Returns an error if the file cannot be removed.
    fn remove(&self, path: &Path) -> std::io::Result<()>;
    /// Flush a file's contents to stable storage.
    ///
    /// # Errors
    /// Returns an error if the file cannot be flushed to stable storage.
    fn sync_file(&self, file: &std::fs::File) -> std::io::Result<()>;
    /// Rename `file` to `destination` unless something is already there.
    ///
    /// # Errors
    /// Returns the persistence error and temporary file if the destination is
    /// occupied or publication fails.
    fn place(
        &self,
        file: tempfile::NamedTempFile,
        destination: &Path,
    ) -> Result<(), tempfile::PersistError>;
    /// Flush a directory's entries to stable storage.
    ///
    /// # Errors
    /// Returns an error if directory durability cannot be confirmed.
    fn sync_directory(&self, directory: &Path) -> std::io::Result<()>;
}

/// The local file system, as seen by an unprivileged writer.
pub struct SystemDisk;

impl Disk for SystemDisk {
    /// Regular files only. On Unix a nonblocking open keeps a FIFO from
    /// hanging the job; on Windows opening a pipe or device never waits, and
    /// the regular-file check refuses it either way.
    fn open_source(&self, path: &Path) -> std::io::Result<Source> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = options.open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Choose a regular file",
            ));
        }
        let size = FileSize::new(metadata.len())
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        Ok(Source::new(Box::new(file), size))
    }

    /// Only the person can open what Vor writes: a stored copy, or a saved
    /// copy of a file's plaintext.
    fn create(&self, path: &Path) -> std::io::Result<std::fs::File> {
        vor_fs::create_new_owner_file(path)
    }

    #[cfg(target_os = "linux")]
    fn unnamed_export(&self, directory: &Path) -> std::io::Result<Option<vor_fs::UnnamedExport>> {
        vor_fs::UnnamedExport::new_in(directory)
    }

    /// The database reports its own failures.
    fn records(&self, _: crate::objects::RecordOperation) -> std::io::Result<()> {
        Ok(())
    }

    fn entry(&self, path: &Path) -> std::io::Result<Option<EntryKind>> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => Ok(Some(EntryKind::Directory)),
            Ok(metadata) if metadata.is_file() => Ok(Some(EntryKind::File)),
            Ok(_) => Ok(Some(EntryKind::Other)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn remove(&self, path: &Path) -> std::io::Result<()> {
        std::fs::remove_file(path)
    }

    fn available(&self, directory: &Path) -> std::io::Result<u64> {
        vor_fs::available_space(directory)
    }

    fn sync_file(&self, file: &std::fs::File) -> std::io::Result<()> {
        file.sync_all()
    }

    fn place(
        &self,
        file: tempfile::NamedTempFile,
        destination: &Path,
    ) -> Result<(), tempfile::PersistError> {
        file.persist_noclobber(destination).map(drop)
    }

    fn sync_directory(&self, directory: &Path) -> std::io::Result<()> {
        vor_fs::sync_directory(directory)
    }
}

/// The one free-space rule: `remaining` more bytes fit in `directory` while
/// leaving [`RESERVED_BYTES`] free.
fn fits(disk: &dyn Disk, directory: &Path, remaining: u64) -> Result<(), TransferError> {
    if disk.available(directory)? < remaining.saturating_add(RESERVED_BYTES) {
        return Err(TransferError::InsufficientSpace);
    }
    Ok(())
}

/// Whether a finished file's directory entry is known to survive a crash.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Durability {
    Durable,
    Unconfirmed,
}

/// One stored record as a holder sent it, out of its channel and checked
/// against the commitment its sharer signed, not yet authenticated under
/// the file's key. A sink that holds the file's key opens it before
/// keeping it; the mailbox keeps it as it is. Only [`receive`] constructs
/// one.
#[derive(Clone)]
pub struct ReceivedRecord {
    index: RecordIndex,
    record: Vec<u8>,
}

impl ReceivedRecord {
    /// The record's position in its file.
    #[must_use]
    pub fn index(&self) -> RecordIndex {
        self.index
    }

    /// The record authenticated under the file's key `key` in its slot of
    /// `layout`: the stored record and its plaintext, none for a padding
    /// record, which the caller wipes. The record is the one its sharer
    /// committed to, so one that does not open means the shared records
    /// are not the file.
    pub(crate) fn authenticate(
        self,
        key: &crate::record::FileKey,
        layout: Layout,
    ) -> Result<(Ciphertext, Zeroizing<Vec<u8>>), TransferError> {
        let slot = layout
            .slot(self.index)
            .map_err(|_| TransferError::Mismatch)?;
        key.authenticate(slot, self.record)
            .map_err(|_| TransferError::Mismatch)
    }

    /// The record as a holder that reads nothing keeps it.
    pub(crate) fn relayed(self) -> Result<Ciphertext, TransferError> {
        Ciphertext::relayed(self.record).map_err(TransferError::PeerRecord)
    }
}

/// A capability for exactly one incoming copy. It cannot read a copy, list
/// storage, or select another destination. Implementations revoke writes and
/// commits when their vault's unlock lease ends.
#[async_trait::async_trait]
pub trait DownloadSink: Send {
    fn records(&self) -> RecordCount;
    fn progress(&self) -> Progress;
    /// Keep the next record, which a sink holding the file's key
    /// authenticates first.
    ///
    /// # Errors
    /// Returns an error if the sink is canceled or revoked, the record fails
    /// its sequence or authentication checks, or capacity/storage fails.
    fn append(&mut self, record: ReceivedRecord) -> Result<(), TransferError>;
    /// Commit every record kept so far, as an attempt ends, so the next one
    /// resumes after them. Storage commits records a batch at a time.
    ///
    /// # Errors
    /// Returns an error if the sink cannot commit its pending records.
    /// Cancellation may leave already committed records for cleanup.
    fn keep(&mut self) -> Result<(), TransferError>;
    /// Verify and durably commit the copy, and the private entry with it.
    ///
    /// # Errors
    /// Returns an error if canceled or revoked, verification fails, or
    /// durable storage or the associated entry commit fails.
    async fn commit(&mut self) -> Result<Durability, TransferError>;
    ///
    /// # Errors
    /// Returns an error if the sink cannot complete cancellation or cleanup.
    fn abort(&mut self) -> Result<(), TransferError>;
}

/// A download in progress, kept in its stored copy: each received record is
/// authenticated under the file's key and stored as it arrived, so no
/// plaintext reaches the disk and the copy holds the very records every
/// holder serves. It survives dropped connections and restarts; opening it
/// again resumes after the last record that still authenticates. Every
/// write first confirms the rest of the copy fits while leaving
/// [`RESERVED_BYTES`] free, and none happens once `cancel` is canceled. A
/// copy stored once its entry committed is opened only to read.
pub struct Partial {
    file: CopyState,
    copy: CopyData,
    cancel: Cancel,
    layout: Layout,
    records: RecordCount,
    hash: Sha256,
}

/// How a download's private copy is open: still filling, and writable, or
/// stored, and never written again.
enum CopyState {
    Filling(Box<dyn crate::objects::ObjectWriter>),
    Stored,
}

/// What a stored copy that does not read back whole is: damaged, and kept
/// as it is.
fn damaged(error: std::io::Error) -> TransferError {
    match error.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::UnexpectedEof => {
            TransferError::CorruptCopy
        }
        _ => TransferError::Io(error),
    }
}

impl Partial {
    /// Open the private copy a download fills, as the store holds it.
    pub(crate) fn resume(received: Received, cancel: Cancel) -> Result<Self, TransferError> {
        match received {
            Received::Filling(copy) => Self::open(copy, cancel),
            Received::Stored(copy) => Self::stored(copy, cancel),
        }
    }

    /// Open the stored copy a download is filling, keeping every record that
    /// authenticates from its start and cutting off anything after.
    pub(crate) fn open(copy: PartialCopy, cancel: Cancel) -> Result<Self, TransferError> {
        use std::io::Read;
        let PartialCopy(copy) = copy;
        let mut file = copy.objects.resume(copy.blob)?;
        let layout = Layout::new(copy.facts.size());
        let length = file.len()?;
        let mut hash = Sha256::new();
        let mut kept = RecordCount::ZERO;
        let mut record = vec![0u8; RECORD_BYTES];
        for slot in layout.slots() {
            if slot.index().through().sealed_bytes() > length.bytes() {
                break;
            }
            file.read_exact(&mut record)?;
            let Ok(plain) = copy.key.open(slot, &record) else {
                break;
            };
            hash.update(Zeroizing::new(plain).as_slice());
            kept = slot.index().through();
        }
        file.truncate(ObjectLength::new(kept.sealed_bytes()).map_err(std::io::Error::from)?)?;
        let partial = Self {
            file: CopyState::Filling(file),
            layout,
            copy,
            cancel,
            records: kept,
            hash,
        };
        partial.ensure_space()?;
        Ok(partial)
    }

    /// Read back the private copy a download stored, never writing it:
    /// every record must authenticate and the whole file match its digest.
    /// A copy that does not is damaged ([`TransferError::CorruptCopy`]) and
    /// kept exactly as it is.
    fn stored(copy: CompleteCopy, cancel: Cancel) -> Result<Self, TransferError> {
        use std::io::Read;
        let CompleteCopy(copy) = copy;
        let layout = Layout::new(copy.facts.size());
        let mut blob = copy
            .objects
            .read(copy.blob, ObjectOffset::ZERO)
            .map_err(damaged)?;
        let mut hash = Sha256::new();
        let mut record = vec![0u8; RECORD_BYTES];
        for slot in layout.slots() {
            blob.read_exact(&mut record).map_err(damaged)?;
            let plain = copy
                .key
                .open(slot, &record)
                .map_err(|_| TransferError::CorruptCopy)?;
            hash.update(Zeroizing::new(plain).as_slice());
        }
        if blob.read(&mut [0])? != 0
            || <[u8; 32]>::from(hash.clone().finalize()) != copy.facts.sha256()
        {
            return Err(TransferError::CorruptCopy);
        }
        Ok(Self {
            file: CopyState::Stored,
            layout,
            copy,
            cancel,
            records: layout.records(),
            hash,
        })
    }

    fn ensure_space(&self) -> Result<(), TransferError> {
        ensure_space(&*self.copy.objects, self.layout.stored(), self.records)
    }

    fn append_received(&mut self, record: ReceivedRecord) -> Result<(), TransferError> {
        let slot = self.layout.slot(self.records.following()?)?;
        if slot.index() != record.index() {
            return Err(TransferError::Mismatch);
        }
        let CopyState::Filling(file) = &mut self.file else {
            return Err(TransferError::Record(crate::record::RecordError::Index));
        };
        ensure_space(&*self.copy.objects, self.layout.stored(), self.records)?;
        let (sealed, plain) = record.authenticate(&self.copy.key, self.layout)?;
        file.append(&sealed)?;
        self.hash.update(plain.as_slice());
        self.records = slot.index().through();
        Ok(())
    }

    #[must_use]
    pub fn records(&self) -> RecordCount {
        self.records
    }

    /// The bytes of the file's stored records kept so far.
    #[must_use]
    pub fn progress(&self) -> Progress {
        Progress::after(self.layout.stored(), self.records)
    }

    #[must_use]
    pub(crate) fn is_complete(&self) -> bool {
        self.records == self.layout.records()
    }

    /// The one check that a download holds exactly the shared file.
    fn verified(&self) -> bool {
        self.is_complete()
            && <[u8; 32]>::from(self.hash.clone().finalize()) == self.copy.facts.sha256()
    }
}

/// The one free-space rule of a copy being filled: the records of
/// `stored`, padding included, past the `held` ones fit in `objects` while
/// leaving [`RESERVED_BYTES`] free.
pub(crate) fn ensure_space(
    objects: &dyn ObjectStore,
    stored: StoredRecords,
    held: RecordCount,
) -> Result<(), TransferError> {
    let remaining = stored
        .sealed_bytes()
        .checked_sub(held.sealed_bytes())
        .ok_or(TransferError::Mismatch)?;
    if !objects.available()?.fits(
        ObjectLength::new(remaining).map_err(std::io::Error::from)?,
        ObjectLength::new(RESERVED_BYTES).map_err(std::io::Error::from)?,
    ) {
        return Err(TransferError::InsufficientSpace);
    }
    Ok(())
}

#[async_trait::async_trait]
impl DownloadSink for Partial {
    fn records(&self) -> RecordCount {
        self.records
    }
    fn progress(&self) -> Progress {
        self.progress()
    }
    fn append(&mut self, record: ReceivedRecord) -> Result<(), TransferError> {
        self.cancel
            .clone()
            .proceed(|| self.append_received(record))
            .ok_or(TransferError::Canceled)?
    }
    /// Nothing is committed once `cancel` is canceled. The commit holds no
    /// step, so cancellation never waits on a stalled disk; it writes only
    /// encrypted records already received, which a canceled job's cleanup
    /// removes.
    fn keep(&mut self) -> Result<(), TransferError> {
        let CopyState::Filling(file) = &mut self.file else {
            return Ok(());
        };
        if !self.cancel.is_canceled() {
            file.sync()?;
        }
        Ok(())
    }
    async fn commit(&mut self) -> Result<Durability, TransferError> {
        if self.cancel.is_canceled() {
            return Err(TransferError::Canceled);
        }
        if !self.verified() {
            return Err(TransferError::Mismatch);
        }
        // Committing the last records must not make cancellation wait on a
        // stalled disk. Only the later commit is a leased step. A stored
        // copy's records were committed before its entry was.
        let durable = match &mut self.file {
            CopyState::Filling(file) => file.sync()?,
            CopyState::Stored => Durability::Durable,
        };
        self.cancel
            .proceed(|| durable)
            .ok_or(TransferError::Canceled)
    }
    fn abort(&mut self) -> Result<(), TransferError> {
        self.cancel.cancel();
        Ok(())
    }
}

/// Send the request resuming at record `from` and agree the channel's key.
async fn open_session<S: AsyncRead + AsyncWrite + Unpin, F: Fetched>(
    stream: &mut S,
    credential: &Credential<F>,
    tagged: &Tagged,
    from: RecordIndex,
) -> Result<ChannelKey, TransferError> {
    let request = credential.request(tagged, from);
    stream.write_all(&request).await.map_err(unavailable)?;
    stream.flush().await.map_err(unavailable)?;
    let mut answer = [0; ADMITTED_BYTES];
    stream.read_exact(&mut answer).await.map_err(unavailable)?;
    if answer == absent_answer() {
        return Err(TransferError::Absent);
    }
    let (&kind, keys) = answer.split_first().ok_or(TransferError::Response)?;
    if kind != ADMITTED {
        return Err(TransferError::Response);
    }
    let server: [u8; SERVER_KEYS_BYTES] = keys.try_into().map_err(|_| TransferError::Response)?;
    let (public, ciphertext) = server.split_at(PUBLIC_BYTES);
    let public: [u8; PUBLIC_BYTES] = public.try_into().map_err(|_| TransferError::Response)?;
    let ciphertext = KemCiphertext::try_from(ciphertext).map_err(|_| TransferError::Response)?;
    let shared = credential.secret.diffie_hellman(&PublicKey::from(public));
    let encapsulated = credential.kem.decapsulate(&ciphertext);
    agree(&shared, &encapsulated, &request, &server)
}

/// Receive the records `sink` still lacks over `stream`, from one holder.
/// Each record comes with its path up the tree its sharer committed to: it
/// is unwrapped from the channel and checked by that path against the
/// commitment the file's sharer signed, so a holder that sends any other
/// record is caught at that record, and handed to the sink, which keeps
/// it. The recipient holds one record and its path at a time, however many
/// records the file claims. A failure or stall keeps every record already
/// kept: as the attempt ends, every record kept is committed to storage
/// ([`DownloadSink::keep`]), and the copy itself is committed by the
/// caller once every record is in.
///
/// # Errors
/// Returns an error for a failed session, stream I/O, invalid peer records,
/// or sink writes. Pending records are kept even after a receive error;
/// a keep failure is returned when receiving itself succeeded.
pub async fn receive<S: AsyncRead + AsyncWrite + Unpin, F: Fetched>(
    stream: &mut S,
    credential: &Credential<F>,
    tagged: &Tagged,
    sink: &mut dyn DownloadSink,
    report: Report<'_>,
) -> Result<(), TransferError> {
    let stored = credential.file().stored();
    if sink.records() == stored.count() {
        return Ok(());
    }
    let received = receive_records(stream, credential, tagged, sink, report).await;
    let kept = sink.keep();
    received.and(kept)
}

/// The records of one attempt of [`receive`], each handed to `sink` as it
/// arrives.
async fn receive_records<S: AsyncRead + AsyncWrite + Unpin, F: Fetched>(
    stream: &mut S,
    credential: &Credential<F>,
    tagged: &Tagged,
    sink: &mut dyn DownloadSink,
    report: Report<'_>,
) -> Result<(), TransferError> {
    let stored = credential.file().stored();
    let channel = open_session(stream, credential, tagged, sink.records().following()?).await?;
    let records = credential.file().records();
    let mut wrapped = vec![0u8; WIRE_RECORD_BYTES];
    while sink.records() != stored.count() {
        stream.read_exact(&mut wrapped).await.map_err(unavailable)?;
        let before = sink.progress();
        let index = stored.index(sink.records().following()?)?;
        let (record, path) = channel
            .open(stored, index, &wrapped)
            .map_err(TransferError::PeerRecord)?;
        if !records.admits(stored, index, &record, &path) {
            return Err(TransferError::PeerRecord(
                crate::record::RecordError::Commitment,
            ));
        }
        sink.append(ReceivedRecord { index, record })?;
        if sink.progress() != before {
            report(sink.progress());
        }
    }
    Ok(())
}

/// Save an ordinary copy of a stored file into `directory`, decrypted and
/// verified against its recorded digest, without replacing any existing
/// file. This is the one place file plaintext is written, into a temporary
/// file under one of `names`, journaled in `gate` before its first byte. The
/// stored copy is opened first, so a copy that cannot be read writes
/// nothing. Every write is a step of `cancel` and first confirms the rest
/// fits; the flush holds no step.
pub(crate) fn save_copy(
    copy: &CompleteCopy,
    directory: &SaveDirectory,
    gate: &StoreGate,
    names: &JournalNames,
    cancel: &Cancel,
    report: Report<'_>,
) -> Result<Published, TransferError> {
    use std::io::Write;
    let disk = gate.disk().as_ref();
    let directory = directory.as_path();
    let facts = &copy.facts;
    let layout = Layout::new(facts.size());
    fits(disk, directory, facts.size().get())?;
    let mut input = StoredReader::new(copy, copy.objects.read(copy.blob, ObjectOffset::ZERO)?);
    let mut output = Writing::begin(gate, directory, names)?;
    output.mark_from_elsewhere()?;
    let mut written = 0u64;
    report(Progress::after(layout.stored(), RecordCount::ZERO));
    while let Some(slot) = input.next_record()? {
        let plain = input.record();
        cancel
            .proceed(|| -> Result<(), TransferError> {
                let rest = facts
                    .size()
                    .get()
                    .checked_sub(written)
                    .ok_or(TransferError::CorruptCopy)?;
                fits(disk, directory, rest)?;
                output.file().write_all(plain)?;
                written = u64::try_from(plain.len())
                    .ok()
                    .and_then(|len| written.checked_add(len))
                    .ok_or(TransferError::CorruptCopy)?;
                Ok(())
            })
            .ok_or(TransferError::Canceled)??;
        report(Progress::after(layout.stored(), slot.index().through()));
    }
    let flushed = output.flush()?;
    cancel
        .proceed(|| place(flushed, facts.name()))
        .ok_or(TransferError::Canceled)?
}

/// The plaintext of a stored file, opened one record at a time in memory
/// and checked against the recorded digest once every record is read, so
/// a share can encrypt it again under another vault's keys with no
/// plaintext on disk. A record that fails to open, or a digest that does
/// not match, is a read error, which stops the share before its entry.
pub(crate) fn stored_source(copy: CompleteCopy, blob: Box<dyn std::io::Read + Send>) -> Source {
    let size = copy.facts.size();
    Source::new(Box::new(StoredReader::new(copy, blob)), size)
}

/// The one decrypt-and-verify reading of a stored copy: each record opened
/// in memory in turn, and the recorded digest checked after the last.
struct StoredReader<C> {
    input: std::io::BufReader<Box<dyn std::io::Read + Send>>,
    slots: Box<dyn Iterator<Item = crate::record::Slot> + Send>,
    copy: C,
    /// The digest of what was read so far, until the end checks it.
    hash: Option<Sha256>,
    /// The open record being read out, wiped on drop.
    plain: Zeroizing<Vec<u8>>,
    at: usize,
}

impl<C: std::borrow::Borrow<CompleteCopy>> StoredReader<C> {
    fn new(copy: C, blob: Box<dyn std::io::Read + Send>) -> Self {
        Self {
            input: std::io::BufReader::new(blob),
            slots: Box::new(Layout::new(copy.borrow().facts.size()).slots()),
            copy,
            hash: Some(Sha256::new()),
            plain: Zeroizing::new(Vec::new()),
            at: 0,
        }
    }

    /// Open the next record into [`Self::record`], and name its slot; after
    /// the last, check the digest of every record read and answer `None`.
    fn next_record(&mut self) -> Result<Option<crate::record::Slot>, TransferError> {
        let Some(slot) = self.slots.next() else {
            if let Some(hash) = self.hash.take() {
                if <[u8; 32]>::from(hash.finalize()) != self.copy.borrow().facts.sha256() {
                    return Err(TransferError::Mismatch);
                }
            }
            return Ok(None);
        };
        let mut record = vec![0u8; RECORD_BYTES];
        std::io::Read::read_exact(&mut self.input, &mut record)?;
        self.plain = Zeroizing::new(
            self.copy
                .borrow()
                .key
                .open(slot, &record)
                .map_err(TransferError::StoredRecord)?,
        );
        if let Some(hash) = &mut self.hash {
            hash.update(self.plain.as_slice());
        }
        self.at = 0;
        Ok(Some(slot))
    }

    /// The plaintext of the record [`Self::next_record`] opened last.
    fn record(&self) -> &[u8] {
        &self.plain
    }
}

impl<C: std::borrow::Borrow<CompleteCopy>> std::io::Read for StoredReader<C> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.at == self.plain.len() {
            match self.next_record() {
                Ok(Some(_)) => {}
                Ok(None) => return Ok(0),
                Err(TransferError::Io(error)) => return Err(error),
                Err(error) => {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
                }
            }
        }
        let unread = || std::io::Error::other("a stored record's read position passed its end");
        let rest = self.plain.get(self.at..).ok_or_else(unread)?;
        let count = out.len().min(rest.len());
        for (slot, byte) in out.iter_mut().zip(rest) {
            *slot = *byte;
        }
        self.at = self.at.checked_add(count).ok_or_else(unread)?;
        Ok(count)
    }
}

/// A saved copy. In both cases the file is in place; the second means its
/// directory entry may not yet survive a crash.
#[derive(Debug, Eq, PartialEq)]
pub struct Published {
    path: PathBuf,
    durability: Durability,
}
impl Published {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
    #[must_use]
    pub fn durability(&self) -> Durability {
        self.durability
    }
    #[must_use]
    pub fn into_parts(self) -> (PathBuf, Durability) {
        (self.path, self.durability)
    }
}

/// Place a finished copy without replacing any existing file. The name used
/// may carry a ` (n)` suffix.
pub(crate) fn place(mut pending: Flushed<'_>, name: &FileName) -> Result<Published, TransferError> {
    for attempt in 0..1000u32 {
        match pending.place(&name.numbered(attempt)?)? {
            Ok(placed) => {
                let path = placed.path().to_owned();
                return Ok(Published {
                    path,
                    durability: placed.durability(),
                });
            }
            Err(taken) => pending = taken,
        }
    }
    Err(TransferError::Io(std::io::ErrorKind::AlreadyExists.into()))
}

#[cfg(test)]
mod session_tests {
    use super::*;

    struct Recipient {
        secret: StaticSecret,
        kem: KemSecret,
        request: [u8; REQUEST_BYTES],
    }

    /// A request carrying the recipient's two keys where the encoding puts
    /// them; the rest of its bytes only need to be the same on both sides.
    fn recipient() -> Recipient {
        let secret = StaticSecret::from([1; 32]);
        let kem = KemSecret::from_seed(&[2; kem::KEY_SEED_BYTES]);
        let mut request = [7; REQUEST_BYTES];
        let keys = 49 + PUBLIC_BYTES;
        request[49..keys].copy_from_slice(PublicKey::from(&secret).as_bytes());
        request[keys..keys + kem::ENCAPSULATION_KEY_BYTES].copy_from_slice(kem.public().as_bytes());
        Recipient {
            secret,
            kem,
            request,
        }
    }

    /// The holder's side: its answer and its channel key.
    fn serve(recipient: &Recipient, randomness: [u8; 32]) -> ([u8; SERVER_KEYS_BYTES], ChannelKey) {
        let keys = ServerKeys::new(&[3; 32], &randomness);
        let public = PublicKey::from(&keys.secret);
        let shared = keys
            .secret
            .diffie_hellman(&PublicKey::from(&recipient.secret));
        let (ciphertext, encapsulated) =
            kem::encapsulate(recipient.kem.public(), &keys.encapsulation);
        let mut server = [0; SERVER_KEYS_BYTES];
        server[..PUBLIC_BYTES].copy_from_slice(public.as_bytes());
        server[PUBLIC_BYTES..].copy_from_slice(ciphertext.as_bytes());
        let channel = agree(&shared, &encapsulated, &recipient.request, &server).unwrap();
        (server, channel)
    }

    /// The recipient's side, from the answer it read.
    fn receive(recipient: &Recipient, server: &[u8; SERVER_KEYS_BYTES]) -> ChannelKey {
        let public: [u8; PUBLIC_BYTES] = server[..PUBLIC_BYTES].try_into().unwrap();
        let ciphertext = KemCiphertext::try_from(&server[PUBLIC_BYTES..]).unwrap();
        let shared = recipient.secret.diffie_hellman(&PublicKey::from(public));
        let encapsulated = recipient.kem.decapsulate(&ciphertext);
        agree(&shared, &encapsulated, &recipient.request, server).unwrap()
    }

    fn index() -> RecordIndex {
        RecordIndex::new(0).unwrap()
    }

    fn records() -> StoredRecords {
        Layout::new(FileSize::new(5).unwrap()).stored()
    }

    /// A path for a record of [`records`].
    fn path() -> crate::record::RecordPath {
        crate::record::RecordPath::from_bytes(
            records(),
            &[7; 4 * 32]
                .into_iter()
                .chain([0; 28 * 32])
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    /// A stored record, as a holder reads it from its copy.
    fn stored() -> Vec<u8> {
        let slot = Layout::new(FileSize::new(5).unwrap())
            .slot(index())
            .unwrap();
        crate::record::FileKey::from_bytes([8; 32])
            .seal(slot.chunk(b"bytes").unwrap())
            .unwrap()
            .to_vec()
    }

    #[test]
    fn both_sides_agree_one_channel_key_that_carries_the_stored_record_as_it_is() {
        let recipient = recipient();
        let (server, holder) = serve(&recipient, [4; 32]);
        let received = receive(&recipient, &server);
        let wrapped = holder.wrap(index(), &stored(), &path()).unwrap();
        assert_eq!(wrapped.len(), WIRE_RECORD_BYTES);
        assert_ne!(&wrapped[..RECORD_BYTES], stored().as_slice());
        assert_eq!(
            received.open(records(), index(), &wrapped).unwrap(),
            (stored(), path())
        );
    }

    /// A changed encapsulation decapsulates to an unrelated secret, so the
    /// recipient's key unwraps none of the holder's records.
    #[test]
    fn a_tampered_encapsulation_fails_closed() {
        let recipient = recipient();
        let (server, holder) = serve(&recipient, [4; 32]);
        let mut tampered = server;
        tampered[PUBLIC_BYTES + 9] ^= 1;
        let received = receive(&recipient, &tampered);
        let wrapped = holder.wrap(index(), &stored(), &path()).unwrap();
        assert!(received.open(records(), index(), &wrapped).is_err());
    }

    /// With the X25519 secret, the request and the answer all the same, a
    /// different ML-KEM secret gives a different channel key: the channel
    /// depends on the KEM share as well as on X25519.
    #[test]
    fn the_kem_share_keys_the_channel() {
        let recipient = recipient();
        let (server, _) = serve(&recipient, [4; 32]);
        let shared =
            StaticSecret::from([3; 32]).diffie_hellman(&PublicKey::from(&recipient.secret));
        let keys = |encapsulated: [u8; 32]| {
            file_session(
                shared.as_bytes(),
                &Zeroizing::new(encapsulated),
                &recipient.request,
                &server,
            )
        };
        assert_ne!(*keys([5; 32]), *keys([6; 32]));
    }

    /// A wrapped record unwraps only at the position it was wrapped at.
    #[test]
    fn a_wrapped_record_moved_to_another_position_fails() {
        let recipient = recipient();
        let (server, holder) = serve(&recipient, [4; 32]);
        let received = receive(&recipient, &server);
        let wrapped = holder.wrap(index(), &stored(), &path()).unwrap();
        assert!(received
            .open(records(), RecordIndex::new(1).unwrap(), &wrapped)
            .is_err());
    }

    #[test]
    fn a_low_order_x25519_key_is_refused() {
        let recipient = recipient();
        let shared = recipient.secret.diffie_hellman(&PublicKey::from([0; 32]));
        let (_, encapsulated) = kem::encapsulate(recipient.kem.public(), &[4; 32]);
        assert!(matches!(
            agree(
                &shared,
                &encapsulated,
                &recipient.request,
                &[0; SERVER_KEYS_BYTES]
            ),
            Err(TransferError::KeyAgreement)
        ));
    }
}
