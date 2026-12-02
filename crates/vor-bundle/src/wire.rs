//! The one encoding of a bundle, and the one way to make and read one.
//!
//! Every bundle starts with `VORB`, a version byte and its form:
//!
//! - an **offer** (`1`): the offering home's signature, then its JSON
//!   document naming the bundle's id and the home's bundle key. It is the
//!   one bundle sealed to no one, since its receiver's key is what pairing
//!   is for; its signature proves the sender holds the key it offers.
//! - a **sealed** bundle (`2`): an X25519 public key, an ML-KEM-768
//!   ciphertext, the length of the envelope, then the envelope: one
//!   AES-256-GCM seal, under the key both agreements and the receiver's key
//!   id derive, of the sender's signature over the receiver's key id and
//!   the document, then the JSON document naming the bundle's id, the
//!   sender's key, the receiver's key id and the body. Each attachment's
//!   records follow, in the order the document lists them with their sizes
//!   and SHA-256 digests: the file layer's fixed-size AES-256-GCM records
//!   ([`vor_files::record`]), under a key of the attachment's own that the
//!   same agreement derives ([`crate::stream`]). An approval request or an
//!   signed plan carries its approvals, key grants, and prune records in
//!   one authenticated attachment, each with a bounded length prefix. An
//!   approval request names its signed record as hex.
//!   Filler the same agreement derives follows the last record, so the
//!   sealed bundle's whole length is its bucket
//!   (`padding::bucket(bytes, FLOOR_BUNDLE_BYTES)`) and a courier learns its
//!   size only to within an eighth, at least 8 KiB.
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
    keys::{BundleKey, BundleKeyId, HomeKeys},
    pairing::Pairings,
    stream::{
        read_error, AttachmentStream, BundleStream, Expected, Filler, Outbound, Records, Sealed,
    },
};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::io::Read;
use vor_core::vault::EntryPath;
use vor_crypto::approvals::{
    Approval, SignedApprovalRequest, MAX_APPROVAL_BYTES, MAX_APPROVAL_REQUEST_BYTES,
};
use vor_crypto::{
    approved::{ApprovedRecords, SignedApproval},
    kem, Provider,
};
use vor_files::record::{FileKey, FileSize, Layout};
use vor_ids::{
    hex_id::Hex32,
    sign::{DeriveDomain, SignDomain, Statement},
    Signature,
};
use vor_keys::padding;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// The longest JSON document one bundle carries.
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;
/// The most attachments one entry copy carries.
pub const MAX_ATTACHMENTS: usize = 16;
/// The longest attachment field or file name, in bytes.
const MAX_NAME_BYTES: usize = 255;
/// The fewest bytes a sealed bundle takes: a pairing answer, an approval
/// and a small entry copy all show this one size.
pub const FLOOR_BUNDLE_BYTES: std::num::NonZeroU64 =
    std::num::NonZeroU64::new(8192).expect("a nonzero floor");

const MAGIC: [u8; 4] = *b"VORB";
const VERSION: u8 = 7;
const HEADER_BYTES: usize = 6;
const OFFER: u8 = 1;
const SEALED: u8 = 2;
const SIGNATURE_BYTES: usize = 64;
const LENGTH_BYTES: usize = 4;
const AGREEMENT_BYTES: usize = 32;
/// The longest envelope: the signature, the longest document and the tag.
const MAX_ENVELOPE_BYTES: usize =
    SIGNATURE_BYTES + MAX_DOCUMENT_BYTES + vor_keys::MESSAGE_TAG_BYTES;

/// What each form's signature is over first, so an offer's signature never
/// reads as a sealed bundle's.
const OFFER_PART: &[u8] = b"offer";
const SEALED_PART: &[u8] = b"sealed";

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BundleError {
    #[error("This bundle is larger than Vor reads. Nothing was applied.")]
    TooLarge,
    #[error("This is not a Vor bundle, or it was cut short. Nothing was applied.")]
    Malformed,
    #[error(
        "This bundle is for another computer, or it was changed on the way. Nothing was applied."
    )]
    NotForThisHome,
    #[error("This bundle was signed for another computer and passed on. Nothing was applied.")]
    Misaddressed,
    #[error("This bundle's signature does not check out, so it was changed on the way. Nothing was applied.")]
    BadSignature,
    #[error("This bundle comes from a computer this home is not paired with. Pair the two computers first. Nothing was applied.")]
    UnknownSender,
    #[error("This bundle came from this home itself. Open it on your other computer.")]
    OwnBundle,
    #[error("This computer's key cannot receive bundles. Pair again.")]
    Key,
    #[error("This bundle is too large to show as QR codes. Save it to a drive instead.")]
    TooLargeForQr,
    #[error("These QR codes do not make one whole bundle. Show every code of one bundle and read them again.")]
    QrSequence,
    #[error("Vor could not read this bundle from where it is. Nothing was applied.")]
    Unreadable,
    #[error(
        "A file of this entry did not read back as it was stored, so the bundle was not finished."
    )]
    Damaged,
    #[error("Vor could not draw fresh randomness for this bundle.")]
    Entropy,
    #[error("Vor could not sign this bundle.")]
    Signing,
    #[error("Vor could not seal this bundle.")]
    Seal,
}

impl BundleError {
    /// The bundle error a failed read of a bundle's bytes or of one of its
    /// attachments carries, when what the bundle holds is why it failed.
    #[must_use]
    pub fn carried(error: &std::io::Error) -> Option<Self> {
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Self>())
            .copied()
    }
}

/// The id a bundle's sender chose, which its receiver applies at most once.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BundleId([u8; 32]);

impl BundleId {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl vor_ids::hex_id::HexId for BundleId {
    fn from_id_bytes(bytes: [u8; 32]) -> Option<Self> {
        Some(Self(bytes))
    }
    fn id_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for BundleId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BundleId({})", vor_ids::hex_id::encode(self))
    }
}

impl Serialize for BundleId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        vor_ids::hex_id::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for BundleId {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        vor_ids::hex_id::deserialize(decoder)
    }
}

fn empty_digest() -> [u8; 32] {
    sha2::Sha256::digest(b"").into()
}

/// One file of an entry copy: the document field it fills, its file name,
/// its size and SHA-256 digest, and its `content`: where the sending home
/// reads it from, or, in a bundle this home opened, its plaintext as it
/// arrives ([`AttachmentStream`]). Its bytes stay opaque.
pub struct Attachment<S> {
    field: Zeroizing<String>,
    name: String,
    size: FileSize,
    sha256: [u8; 32],
    content: S,
}

impl<S> Attachment<S> {
    /// # Errors
    /// Returns [`BundleError::Malformed`] for an empty or oversized field/file
    /// name, or an empty attachment with a nonempty-content digest.
    pub fn new(
        field: Zeroizing<String>,
        name: String,
        size: FileSize,
        sha256: [u8; 32],
        content: S,
    ) -> Result<Self, BundleError> {
        let named = |text: &str| !text.is_empty() && text.len() <= MAX_NAME_BYTES;
        let digest_fits = size.get() != 0 || sha256 == empty_digest();
        if !named(&field) || !named(&name) || !digest_fits {
            return Err(BundleError::Malformed);
        }
        Ok(Self {
            field,
            name,
            size,
            sha256,
            content,
        })
    }

    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn size(&self) -> FileSize {
        self.size
    }

    #[must_use]
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    #[must_use]
    pub fn into_parts(self) -> (Zeroizing<String>, String, FileSize, S) {
        (self.field, self.name, self.size, self.content)
    }

    fn with_content<T>(self, content: T) -> Attachment<T> {
        Attachment {
            field: self.field,
            name: self.name,
            size: self.size,
            sha256: self.sha256,
            content,
        }
    }
}

/// One entry version, copied: the key it had, its document's text fields
/// as the vault encodes them, and its attachments.
pub struct EntryCopy<S> {
    name: EntryPath,
    value: Zeroizing<String>,
    attachments: Vec<Attachment<S>>,
}

impl<S> EntryCopy<S> {
    /// # Errors
    /// Returns [`BundleError::TooLarge`] if the value or attachment count
    /// exceeds its supported bound.
    pub fn new(
        name: EntryPath,
        value: Zeroizing<String>,
        attachments: Vec<Attachment<S>>,
    ) -> Result<Self, BundleError> {
        if value.len() > vor_core::vault::MAX_VALUE_BYTES || attachments.len() > MAX_ATTACHMENTS {
            return Err(BundleError::TooLarge);
        }
        Ok(Self {
            name,
            value,
            attachments,
        })
    }

    #[must_use]
    pub fn name(&self) -> &EntryPath {
        &self.name
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    #[must_use]
    pub fn attachments(&self) -> &[Attachment<S>] {
        &self.attachments
    }

    #[must_use]
    pub fn into_parts(self) -> (EntryPath, Zeroizing<String>, Vec<Attachment<S>>) {
        (self.name, self.value, self.attachments)
    }
}

/// What a sealed bundle carries, each attachment with its `S`.
pub enum Body<S> {
    /// The accepting home's answer to an offer: its key is the bundle's
    /// sender.
    PairingAccept,
    /// One entry version, attachments included.
    EntryCopy(EntryCopy<S>),
    /// A committer's signed request that the vault's authority approve one
    /// admission or removal, from the computer running the vault to the one
    /// keeping its authority key.
    ApprovalRequest {
        request: Box<SignedApprovalRequest>,
        policy: Box<vor_crypto::policy_batch::PolicyBatch>,
    },
    /// Encrypted history for an offline authority to review for pruning.
    PruneRequest(Box<crate::PruneRequest>),
    /// A bounded policy prefix, acknowledged after durable verification.
    PolicyHistory(Box<vor_crypto::policy_batch::PolicyBatch>),
    /// The bound approval computer’s durably verified policy epoch.
    PolicyObserved {
        group: vor_ids::GroupId,
        observed: vor_core::EpochId,
    },
    /// The complete approved plan, including membership grants and history prunes,
    /// back to the computer running the vault.
    SignedPlan {
        records: Box<ApprovedRecords>,
        /// Last policy epoch authenticated by the offline owner. The bundle's
        /// sender signature binds this cursor to these records and recipient.
        observed: vor_core::EpochId,
    },
}

/// A pairing offer whose signature checked out under the key it offers.
#[derive(Debug)]
pub struct Offer {
    id: BundleId,
    from: BundleKey,
}

impl Offer {
    #[must_use]
    pub fn id(&self) -> BundleId {
        self.id
    }

    #[must_use]
    pub fn from(&self) -> &BundleKey {
        &self.from
    }
}

/// A sealed bundle this home opened: sealed to it, signed by its sender for
/// it, from a sender that may send it this body. Each attachment's
/// plaintext is read from the bundle as it arrives, record by record.
pub struct Opened {
    id: BundleId,
    from: BundleKey,
    body: Body<AttachmentStream>,
}

impl Opened {
    #[must_use]
    pub fn id(&self) -> BundleId {
        self.id
    }

    #[must_use]
    pub fn from(&self) -> &BundleKey {
        &self.from
    }

    #[must_use]
    pub fn body(&self) -> &Body<AttachmentStream> {
        &self.body
    }

    #[must_use]
    pub fn into_body(self) -> Body<AttachmentStream> {
        self.body
    }
}

/// A bundle [`receive`] accepted.
pub enum Received {
    Offer(Offer),
    Sealed(Opened),
}

/// A bundle signed for its receiver, made into bytes each time it is
/// carried ([`Signed::stream`]): its id and document stay, and each stream
/// is sealed under a fresh agreement, its attachments read again from
/// where `S` says.
pub struct Signed<S> {
    id: BundleId,
    form: Form<S>,
}

enum Form<S> {
    Offer {
        signature: Signature,
        document: Zeroizing<Vec<u8>>,
    },
    Sealed {
        to: BundleKey,
        signature: Signature,
        document: Zeroizing<Vec<u8>>,
        attachments: Vec<Pending<S>>,
    },
}

/// An attachment as a signed bundle keeps it: the records its size lays
/// out, the digest its document names, and where it is read from.
struct Pending<S> {
    layout: Layout,
    sha256: [u8; 32],
    content: PendingContent<S>,
}

/// Stored files are opened by the caller; encoded authority records are
/// already owned by the bundle and use the same authenticated record stream.
enum PendingContent<S> {
    File(S),
    Records(std::sync::Arc<[u8]>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OfferDocument {
    id: BundleId,
    from: BundleKey,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedDocument {
    id: BundleId,
    from: BundleKey,
    to: BundleKeyId,
    body: BodyDocument,
}

/// Requests name their signed record as hex; plans describe a bounded
/// attachment of approvals, grants, and prune records.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum BodyDocument {
    PairingAccept {},
    EntryCopy {
        name: String,
        value: Zeroizing<String>,
        attachments: Vec<AttachmentDocument>,
    },
    ApprovalRequest {
        policy: RecordDocument,
        record: String,
    },
    PruneRequest {
        records: RecordDocument,
    },
    PolicyHistory {
        policy: RecordDocument,
    },
    PolicyObserved {
        group: Hex32,
        observed: u64,
    },
    SignedPlan {
        observed: u64,
        group: Hex32,
        authority: Hex32,
        approvals: Vec<ApprovalDocument>,
        prunes: usize,
        records: RecordDocument,
    },
}

/// The number of grants following one approval in the record attachment.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalDocument {
    grants: usize,
}

/// Maximum authority-record payload retained while receiving a plan.
/// Entry files use streaming storage and do not share this in-memory bound.
pub(crate) const MAX_PLAN_BYTES: usize = 256 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordDocument {
    size: u64,
    sha256: Hex32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentDocument {
    field: Zeroizing<String>,
    name: String,
    size: u64,
    sha256: Hex32,
}

fn random<const N: usize>(provider: &Provider) -> Result<[u8; N], BundleError> {
    provider.random_array().map_err(|_| BundleError::Entropy)
}

const fn header(form: u8) -> [u8; HEADER_BYTES] {
    [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION, form]
}

/// What a sealed bundle's envelope authenticates beside it: the header and
/// the envelope's length.
fn envelope_associated(
    head: [u8; HEADER_BYTES],
    length: [u8; LENGTH_BYTES],
) -> [u8; HEADER_BYTES + LENGTH_BYTES] {
    let mut associated = [0; HEADER_BYTES + LENGTH_BYTES];
    associated[..HEADER_BYTES].copy_from_slice(&head);
    associated[HEADER_BYTES..].copy_from_slice(&length);
    associated
}

/// `value` as JSON, in a wiped buffer allocated once at its exact length.
fn exact_json(value: &impl Serialize) -> Result<Zeroizing<Vec<u8>>, BundleError> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or_else(|| std::io::Error::other("bundle too large"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).map_err(|_| BundleError::Malformed)?;
    if count.0 > MAX_DOCUMENT_BYTES {
        return Err(BundleError::TooLarge);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(count.0));
    serde_json::to_writer(&mut *out, value).map_err(|_| BundleError::Malformed)?;
    Ok(out)
}

fn wire_length(length: usize) -> Result<u64, BundleError> {
    u64::try_from(length).map_err(|_| BundleError::TooLarge)
}

// Size reporting saturates just like the sum of attachment record sizes.
// Actual buffer construction uses checked arithmetic and returns TooLarge.
fn estimated_bytes(lengths: &[usize]) -> u64 {
    lengths.iter().fold(0u64, |total, length| {
        total.saturating_add(u64::try_from(*length).unwrap_or(u64::MAX))
    })
}

/// At most `limit` bytes `input` holds, all of them.
pub(crate) fn read_bounded(input: &mut impl Read, limit: usize) -> Result<Vec<u8>, BundleError> {
    let bound = wire_length(limit)?
        .checked_add(1)
        .ok_or(BundleError::TooLarge)?;
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take(bound)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    if bytes.len() > limit {
        return Err(BundleError::TooLarge);
    }
    Ok(bytes)
}

fn read_array<const N: usize>(input: &mut impl Read) -> Result<[u8; N], BundleError> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes).map_err(read_error)?;
    Ok(bytes)
}

/// One sealed bundle's agreement: both shared secrets, bound to the
/// receiver's key id and to the ephemeral key and ciphertext that carried
/// them. Its envelope and each attachment's records have keys of their own.
struct Agreement<'a> {
    material: Zeroizing<[u8; 32 + kem::SHARED_SECRET_BYTES]>,
    to: &'a BundleKeyId,
    ephemeral: &'a [u8; AGREEMENT_BYTES],
    ciphertext: &'a kem::KemCiphertext,
}

impl<'a> Agreement<'a> {
    fn new(
        shared: &[u8; 32],
        encapsulated: &kem::SharedSecret,
        to: &'a BundleKeyId,
        ephemeral: &'a [u8; AGREEMENT_BYTES],
        ciphertext: &'a kem::KemCiphertext,
    ) -> Self {
        let mut material = Zeroizing::new([0; 32 + kem::SHARED_SECRET_BYTES]);
        for (slot, byte) in material
            .iter_mut()
            .zip(shared.iter().chain(encapsulated.iter()))
        {
            *slot = *byte;
        }
        Self {
            material,
            to,
            ephemeral,
            ciphertext,
        }
    }

    fn envelope_key(&self) -> vor_keys::MessageKey {
        vor_keys::MessageKey::new(vor_keys::derive_secret(
            self.material.as_slice(),
            DeriveDomain::BundleSeal,
            &[
                self.to.as_bytes().as_slice(),
                self.ephemeral.as_slice(),
                self.ciphertext.as_bytes().as_slice(),
            ],
        ))
    }

    /// The key of the records of the attachment at `index`, which seals
    /// that one stream of records alone.
    fn record_key(&self, index: usize) -> Result<FileKey, BundleError> {
        let index = wire_length(index)?.to_be_bytes();
        let key = vor_keys::derive_secret::<32>(
            self.material.as_slice(),
            DeriveDomain::BundleRecords,
            &[
                self.to.as_bytes().as_slice(),
                self.ephemeral.as_slice(),
                self.ciphertext.as_bytes().as_slice(),
                index.as_slice(),
            ],
        );
        Ok(FileKey::from_bytes(*key))
    }

    /// The filler that brings a sealed bundle of `unpadded` bytes to its
    /// bucket, under a key of this agreement's own.
    fn filler(&self, unpadded: u64) -> Filler {
        let key = vor_keys::derive_secret::<32>(
            self.material.as_slice(),
            DeriveDomain::BundleFiller,
            &[
                self.to.as_bytes().as_slice(),
                self.ephemeral.as_slice(),
                self.ciphertext.as_bytes().as_slice(),
            ],
        );
        Filler::new(key, padded(unpadded).saturating_sub(unpadded))
    }
}

/// The bytes a sealed bundle of `unpadded` bytes takes on the wire.
fn padded(unpadded: u64) -> u64 {
    padding::bucket(unpadded, FLOOR_BUNDLE_BYTES).get()
}

/// The bytes of a sealed bundle's head with an envelope of
/// `envelope_bytes`: everything before its first record.
fn sealed_head_bytes(envelope_bytes: usize) -> u64 {
    estimated_bytes(&[
        HEADER_BYTES,
        AGREEMENT_BYTES,
        kem::CIPHERTEXT_BYTES,
        LENGTH_BYTES,
        envelope_bytes,
    ])
}

/// A sealed bundle's bytes before its filler: its head, then the records
/// of each layout.
fn unpadded_bytes(head: u64, layouts: impl Iterator<Item = Layout>) -> u64 {
    layouts
        .map(|layout| layout.records().sealed_bytes())
        .fold(head, u64::saturating_add)
}

/// A pairing offer of this home's bundle key, signed with it.
///
/// # Errors
/// Returns an error if entropy, bounded document encoding, or signing fails.
pub fn offer<S>(keys: &HomeKeys, provider: &Provider) -> Result<Signed<S>, BundleError> {
    let id = BundleId(random(provider)?);
    let document = exact_json(&OfferDocument {
        id,
        from: keys.public().clone(),
    })?;
    let signature = keys
        .sign(&Statement::new(
            SignDomain::Bundle,
            &[OFFER_PART, document.as_slice()],
        ))
        .map_err(|_| BundleError::Signing)?;
    Ok(Signed {
        id,
        form: Form::Offer {
            signature,
            document,
        },
    })
}

/// `body`, signed by this home for the home whose key is `to`, under a
/// fresh id: the one way a bundle is made, on one computer or for another.
///
/// # Errors
/// Returns an error if entropy, bounded document encoding, or signing fails.
pub fn sign<S>(
    keys: &HomeKeys,
    to: &BundleKey,
    body: Body<S>,
    provider: &Provider,
) -> Result<Signed<S>, BundleError> {
    sign_addressed(keys, to, to.id(), body, provider)
}

/// `body` signed for the home `receiver` names, to be sealed to `to`. Only
/// [`sign`], where the two are one home, and a test of a bundle passed on
/// to another home, make one.
fn sign_addressed<S>(
    keys: &HomeKeys,
    to: &BundleKey,
    receiver: BundleKeyId,
    body: Body<S>,
    provider: &Provider,
) -> Result<Signed<S>, BundleError> {
    let id = BundleId(random(provider)?);
    let (body, attachments) = body.into_document()?;
    let document = exact_json(&SealedDocument {
        id,
        from: keys.public().clone(),
        to: receiver,
        body,
    })?;
    let signature = keys
        .sign(&Statement::new(
            SignDomain::Bundle,
            &[
                SEALED_PART,
                receiver.as_bytes().as_slice(),
                document.as_slice(),
            ],
        ))
        .map_err(|_| BundleError::Signing)?;
    Ok(Signed {
        id,
        form: Form::Sealed {
            to: to.clone(),
            signature,
            document,
            attachments,
        },
    })
}

impl<S> Signed<S> {
    #[must_use]
    pub fn id(&self) -> BundleId {
        self.id
    }

    /// How many bytes each stream of this bundle carries.
    #[must_use]
    pub fn wire_bytes(&self) -> u64 {
        match &self.form {
            Form::Offer { document, .. } => {
                estimated_bytes(&[HEADER_BYTES, SIGNATURE_BYTES, document.len()])
            }
            Form::Sealed {
                document,
                attachments,
                ..
            } => padded(unpadded_bytes(
                sealed_head_bytes(
                    document
                        .len()
                        .saturating_add(SIGNATURE_BYTES + vor_keys::MESSAGE_TAG_BYTES),
                ),
                attachments.iter().map(|pending| pending.layout),
            )),
        }
    }

    /// This bundle's bytes, sealed to its receiver under a fresh agreement,
    /// to be read once: the head at once, then each attachment's records,
    /// each sealed only as it is read from what `open` opens for it.
    ///
    /// # Errors
    /// Returns an error if entropy, key agreement, envelope sealing, or
    /// opening an attachment fails. Attachment read and digest failures
    /// surface later while the returned stream is consumed.
    pub fn stream<E: From<BundleError>>(
        &self,
        mut open: impl FnMut(&S) -> Result<Box<dyn Read + Send>, E>,
        provider: &Provider,
    ) -> Result<Sealed, E> {
        match &self.form {
            Form::Offer {
                signature,
                document,
            } => {
                let mut head = Vec::with_capacity(
                    document
                        .len()
                        .checked_add(HEADER_BYTES + SIGNATURE_BYTES)
                        .ok_or(BundleError::TooLarge)?,
                );
                head.extend_from_slice(&header(OFFER));
                head.extend_from_slice(signature.as_bytes());
                head.extend_from_slice(document);
                Ok(Sealed::new(self.id, head, Vec::new(), None))
            }
            Form::Sealed {
                to,
                signature,
                document,
                attachments,
            } => {
                let ephemeral = StaticSecret::from(random::<AGREEMENT_BYTES>(provider)?);
                let public = PublicKey::from(&ephemeral);
                let shared = ephemeral.diffie_hellman(&to.agreement());
                if !shared.was_contributory() {
                    return Err(BundleError::Key.into());
                }
                let (ciphertext, encapsulated) = kem::encapsulate(
                    to.kem(),
                    &random::<{ kem::ENCAPSULATION_SEED_BYTES }>(provider)?,
                );
                let receiver = to.id();
                let agreement = Agreement::new(
                    shared.as_bytes(),
                    &encapsulated,
                    &receiver,
                    public.as_bytes(),
                    &ciphertext,
                );
                let envelope_bytes = document
                    .len()
                    .checked_add(SIGNATURE_BYTES + vor_keys::MESSAGE_TAG_BYTES)
                    .ok_or(BundleError::TooLarge)?;
                let length = u32::try_from(envelope_bytes)
                    .map_err(|_| BundleError::TooLarge)?
                    .to_be_bytes();
                let mut plaintext = Zeroizing::new(Vec::with_capacity(
                    document
                        .len()
                        .checked_add(SIGNATURE_BYTES)
                        .ok_or(BundleError::TooLarge)?,
                ));
                plaintext.extend_from_slice(signature.as_bytes());
                plaintext.extend_from_slice(document);
                let envelope = agreement
                    .envelope_key()
                    .seal(&envelope_associated(header(SEALED), length), &plaintext)
                    .map_err(|_| BundleError::Seal)?;
                drop(plaintext);
                let mut head = Vec::with_capacity(
                    envelope
                        .len()
                        .checked_add(
                            HEADER_BYTES + AGREEMENT_BYTES + kem::CIPHERTEXT_BYTES + LENGTH_BYTES,
                        )
                        .ok_or(BundleError::TooLarge)?,
                );
                head.extend_from_slice(&header(SEALED));
                head.extend_from_slice(public.as_bytes());
                head.extend_from_slice(ciphertext.as_bytes());
                head.extend_from_slice(&length);
                head.extend_from_slice(&envelope);
                let mut outbound = Vec::with_capacity(attachments.len());
                for (index, pending) in attachments.iter().enumerate() {
                    let content = match &pending.content {
                        PendingContent::File(source) => open(source)?,
                        PendingContent::Records(bytes) => {
                            Box::new(std::io::Cursor::new(bytes.clone()))
                        }
                    };
                    outbound.push(Outbound::new(
                        agreement.record_key(index)?,
                        pending.layout,
                        pending.sha256,
                        content,
                    ));
                }
                let filler = agreement.filler(unpadded_bytes(
                    wire_length(head.len())?,
                    attachments.iter().map(|pending| pending.layout),
                ));
                Ok(Sealed::new(self.id, head, outbound, Some(filler)))
            }
        }
    }
}

/// The one way a bundle comes in. It reads the head of `bundle` once, and
/// accepts:
///
/// - an offer whose signature checks out under the key it offers, from a
///   home other than this one, with nothing after it;
/// - a sealed bundle that opens under this home's keys, whose signed
///   document names this home, whose signature checks out under its
///   sender's key, and whose sender may send it: any other home a pairing
///   answer, and only this home or a computer in `pairings` whose code the
///   person compared an entry copy.
///
/// Anything else is refused before any of it is used. An entry copy's
/// attachments are read from what follows, record by record, as each
/// [`AttachmentStream`] is read: every record opens under its own key in
/// its own place, each attachment matches its size and digest before its
/// last bytes are handed on, and after the last record exactly the
/// bundle's filler follows, then nothing.
///
/// # Errors
/// Returns an error for malformed or oversized input, stream read failure,
/// failed decryption or signature verification, a wrong recipient, or an
/// unauthorized sender. Attachment authentication and end-of-stream checks
/// continue as the returned attachment streams are read.
pub fn receive(
    keys: &HomeKeys,
    pairings: &Pairings,
    mut bundle: BundleStream,
) -> Result<Received, BundleError> {
    let head: [u8; HEADER_BYTES] = read_array(&mut bundle)?;
    match head {
        [m0, m1, m2, m3, VERSION, OFFER] if [m0, m1, m2, m3] == MAGIC => {
            receive_offer(keys, &mut bundle).map(Received::Offer)
        }
        [m0, m1, m2, m3, VERSION, SEALED] if [m0, m1, m2, m3] == MAGIC => {
            receive_sealed(keys, pairings, head, bundle).map(Received::Sealed)
        }
        _ => Err(BundleError::Malformed),
    }
}

fn receive_offer(keys: &HomeKeys, bundle: &mut BundleStream) -> Result<Offer, BundleError> {
    let rest = read_bounded(bundle, SIGNATURE_BYTES + MAX_DOCUMENT_BYTES)?;
    let (signature, document) = rest
        .split_first_chunk::<SIGNATURE_BYTES>()
        .ok_or(BundleError::Malformed)?;
    let OfferDocument { id, from } =
        serde_json::from_slice(document).map_err(|_| BundleError::Malformed)?;
    let statement = Statement::new(SignDomain::Bundle, &[OFFER_PART, document]);
    if !from.verify(&statement, &Signature::from_bytes(*signature)) {
        return Err(BundleError::BadSignature);
    }
    if from == *keys.public() {
        return Err(BundleError::OwnBundle);
    }
    Ok(Offer { id, from })
}

fn receive_sealed(
    keys: &HomeKeys,
    pairings: &Pairings,
    head: [u8; HEADER_BYTES],
    mut bundle: BundleStream,
) -> Result<Opened, BundleError> {
    let ephemeral: [u8; AGREEMENT_BYTES] = read_array(&mut bundle)?;
    let ciphertext: [u8; kem::CIPHERTEXT_BYTES] = read_array(&mut bundle)?;
    let length: [u8; LENGTH_BYTES] = read_array(&mut bundle)?;
    let envelope_bytes =
        usize::try_from(u32::from_be_bytes(length)).map_err(|_| BundleError::Malformed)?;
    if envelope_bytes > MAX_ENVELOPE_BYTES {
        return Err(BundleError::TooLarge);
    }
    let mut envelope = vec![0; envelope_bytes];
    bundle.read_exact(&mut envelope).map_err(read_error)?;
    let ciphertext =
        kem::KemCiphertext::try_from(ciphertext.as_slice()).map_err(|_| BundleError::Malformed)?;
    let shared = keys.agreement().diffie_hellman(&PublicKey::from(ephemeral));
    if !shared.was_contributory() {
        return Err(BundleError::NotForThisHome);
    }
    let encapsulated = keys.kem().decapsulate(&ciphertext);
    let own = keys.public().id();
    let agreement = Agreement::new(
        shared.as_bytes(),
        &encapsulated,
        &own,
        &ephemeral,
        &ciphertext,
    );
    let plaintext = agreement
        .envelope_key()
        .open(&envelope_associated(head, length), &envelope)
        .map_err(|_| BundleError::NotForThisHome)?;
    let (signature, document) = plaintext
        .split_first_chunk::<SIGNATURE_BYTES>()
        .ok_or(BundleError::Malformed)?;
    let SealedDocument { id, from, to, body } =
        serde_json::from_slice(document).map_err(|_| BundleError::Malformed)?;
    if to != own {
        return Err(BundleError::Misaddressed);
    }
    let statement = Statement::new(
        SignDomain::Bundle,
        &[SEALED_PART, own.as_bytes().as_slice(), document],
    );
    if !from.verify(&statement, &Signature::from_bytes(*signature)) {
        return Err(BundleError::BadSignature);
    }
    authorize(&from, &body, keys.public(), pairings)?;
    let head = sealed_head_bytes(envelope_bytes);
    let body = Body::<AttachmentStream>::from_document(body, &agreement, head, bundle)?;
    Ok(Opened { id, from, body })
}

/// The one rule of who may send what: any other home may answer a pairing
/// offer; an entry copy comes from this home itself or from a computer
/// whose pairing code the person compared; an approval request or an
/// approval comes only from such a computer, since on one computer the
/// authority approves in process and nothing crosses.
fn authorize(
    from: &BundleKey,
    body: &BodyDocument,
    own: &BundleKey,
    pairings: &Pairings,
) -> Result<(), BundleError> {
    let this_home = from == own;
    let paired = pairings.paired(&from.id()).is_some();
    match body {
        BodyDocument::PairingAccept {} if this_home => Err(BundleError::OwnBundle),
        BodyDocument::PairingAccept {} => Ok(()),
        BodyDocument::EntryCopy { .. } if this_home || paired => Ok(()),
        BodyDocument::ApprovalRequest { .. }
        | BodyDocument::SignedPlan { .. }
        | BodyDocument::PruneRequest { .. }
        | BodyDocument::PolicyHistory { .. }
        | BodyDocument::PolicyObserved { .. }
            if this_home =>
        {
            Err(BundleError::OwnBundle)
        }
        BodyDocument::ApprovalRequest { .. }
        | BodyDocument::SignedPlan { .. }
        | BodyDocument::PruneRequest { .. }
        | BodyDocument::PolicyHistory { .. }
        | BodyDocument::PolicyObserved { .. }
            if paired =>
        {
            Ok(())
        }
        BodyDocument::ApprovalRequest { .. }
        | BodyDocument::SignedPlan { .. }
        | BodyDocument::PruneRequest { .. }
        | BodyDocument::PolicyHistory { .. }
        | BodyDocument::PolicyObserved { .. }
        | BodyDocument::EntryCopy { .. } => Err(BundleError::UnknownSender),
    }
}

/// The record `text` encodes as hex, at most `max` bytes, decoded by
/// `decode`, the record's own bounded decoder.
fn record<T>(
    text: &str,
    max: usize,
    decode: impl FnOnce(&[u8]) -> Result<T, vor_crypto::CryptoError>,
) -> Result<T, BundleError> {
    let bytes = vor_ids::hex_id::decode_bounded(text, max).map_err(|_| BundleError::Malformed)?;
    decode(&bytes).map_err(|_| BundleError::Malformed)
}

/// Append one bounded authority record to the plan's attachment.
pub(crate) fn append_record(bytes: &mut Vec<u8>, encoded: &[u8]) -> Result<(), BundleError> {
    if bytes.len().saturating_add(4).saturating_add(encoded.len()) > MAX_PLAN_BYTES {
        return Err(BundleError::TooLarge);
    }
    let len = u32::try_from(encoded.len()).map_err(|_| BundleError::TooLarge)?;
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(encoded);
    Ok(())
}

fn plan_attachment<S>(
    plan: &ApprovedRecords,
) -> Result<(Vec<ApprovalDocument>, RecordDocument, Pending<S>), BundleError> {
    let mut approvals = Vec::new();
    let mut bytes = Vec::new();
    for approved in plan.approvals() {
        if approved.grants.len() > vor_crypto::MAX_MEMBERS {
            return Err(BundleError::TooLarge);
        }
        approvals.push(ApprovalDocument {
            grants: approved.grants.len(),
        });
        append_record(&mut bytes, &approved.approval.encode())?;
        for grant in &approved.grants {
            append_record(&mut bytes, &grant.encode())?;
        }
    }
    for prune in plan.prunes() {
        append_record(&mut bytes, &prune.encode())?;
    }
    let (records, pending) = record_attachment(bytes)?;
    Ok((approvals, records, pending))
}

fn record_attachment<S>(bytes: Vec<u8>) -> Result<(RecordDocument, Pending<S>), BundleError> {
    if bytes.len() > MAX_PLAN_BYTES {
        return Err(BundleError::TooLarge);
    }
    let size = FileSize::new(wire_length(bytes.len())?).map_err(|_| BundleError::TooLarge)?;
    let sha256 = sha2::Sha256::digest(&bytes).into();
    Ok((
        RecordDocument {
            size: size.get(),
            sha256: Hex32::from_bytes(sha256),
        },
        Pending {
            layout: Layout::new(size),
            sha256,
            content: PendingContent::Records(bytes.into()),
        },
    ))
}

fn record_stream(
    records: &RecordDocument,
    agreement: &Agreement<'_>,
    head: u64,
    rest: BundleStream,
    maximum: usize,
) -> Result<AttachmentStream, BundleError> {
    if records.size > wire_length(maximum)?
        || (records.size == 0 && records.sha256.to_bytes() != empty_digest())
    {
        return Err(BundleError::Malformed);
    }
    let size = FileSize::new(records.size).map_err(|_| BundleError::Malformed)?;
    let layout = Layout::new(size);
    let expected = Expected::new(agreement.record_key(0)?, layout, records.sha256.to_bytes());
    let filler = agreement.filler(unpadded_bytes(head, std::iter::once(layout)));
    Records::streams(rest, vec![expected], filler)?
        .pop()
        .ok_or(BundleError::Malformed)
}

fn read_policy(
    policy: &RecordDocument,
    agreement: &Agreement<'_>,
    head: u64,
    rest: BundleStream,
) -> Result<vor_crypto::policy_batch::PolicyBatch, BundleError> {
    let maximum = vor_crypto::policy_batch::MAX_POLICY_BATCH_BYTES;
    let mut stream = record_stream(policy, agreement, head, rest, maximum)?;
    let bytes = read_bounded(&mut stream, maximum)?;
    vor_crypto::policy_batch::PolicyBatch::decode(&bytes).map_err(|_| BundleError::Malformed)
}

pub(crate) fn read_record(stream: &mut impl Read, max: usize) -> Result<Vec<u8>, BundleError> {
    let len = usize::try_from(u32::from_be_bytes(read_array(stream)?))
        .map_err(|_| BundleError::Malformed)?;
    if len > max {
        return Err(BundleError::TooLarge);
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).map_err(read_error)?;
    Ok(bytes)
}

/// Authenticate every record and the end of the bundle before returning a plan.
fn read_plan(
    document: BodyDocument,
    agreement: &Agreement<'_>,
    head: u64,
    rest: BundleStream,
) -> Result<(ApprovedRecords, vor_core::EpochId), BundleError> {
    let BodyDocument::SignedPlan {
        observed,
        group,
        authority,
        approvals,
        prunes,
        records,
    } = document
    else {
        return Err(BundleError::Malformed);
    };
    if wire_length(prunes)? > records.size / 4 {
        return Err(BundleError::Malformed);
    }
    let authority = vor_ids::AuthorityKey::from_bytes(&authority.to_bytes())
        .map_err(|_| BundleError::Malformed)?;
    let mut stream = record_stream(&records, agreement, head, rest, MAX_PLAN_BYTES)?;
    let mut checked = Vec::new();
    for approved in approvals {
        if approved.grants > vor_crypto::MAX_MEMBERS {
            return Err(BundleError::TooLarge);
        }
        let approval = Approval::decode(&read_record(&mut stream, MAX_APPROVAL_BYTES)?)
            .map_err(|_| BundleError::Malformed)?;
        let mut grants = Vec::new();
        for _ in 0..approved.grants {
            grants.push(
                vor_crypto::keys::KeyGrant::decode(&read_record(
                    &mut stream,
                    vor_crypto::keys::MAX_KEY_GRANT_BYTES,
                )?)
                .map_err(|_| BundleError::Malformed)?,
            );
        }
        checked.push(SignedApproval { approval, grants });
    }
    let mut checked_prunes = Vec::new();
    for _ in 0..prunes {
        checked_prunes.push(
            vor_core::prune::PruneRecord::decode(&read_record(
                &mut stream,
                vor_core::prune::MAX_PRUNE_BYTES,
            )?)
            .map_err(|_| BundleError::Malformed)?,
        );
    }
    if stream.read(&mut [0]).map_err(read_error)? != 0 {
        return Err(BundleError::Malformed);
    }
    ApprovedRecords::new(
        vor_ids::GroupId::from_bytes(group.to_bytes()),
        authority,
        checked,
        checked_prunes,
    )
    .map(|records| (records, vor_core::EpochId::new(observed)))
    .map_err(|_| BundleError::Malformed)
}

impl<S> Body<S> {
    /// The body's document, and each attachment as the signed bundle keeps
    /// it.
    fn into_document(self) -> Result<(BodyDocument, Vec<Pending<S>>), BundleError> {
        Ok(match self {
            Self::PairingAccept => (BodyDocument::PairingAccept {}, Vec::new()),
            Self::PruneRequest(request) => {
                let (records, pending) = record_attachment(request.encode()?)?;
                (BodyDocument::PruneRequest { records }, vec![pending])
            }
            Self::PolicyHistory(policy) => {
                let (policy, pending) = record_attachment(policy.encode())?;
                (BodyDocument::PolicyHistory { policy }, vec![pending])
            }
            Self::PolicyObserved { group, observed } => (
                BodyDocument::PolicyObserved {
                    group: Hex32::from_bytes(*group.as_bytes()),
                    observed: observed.get(),
                },
                Vec::new(),
            ),
            Self::ApprovalRequest { request, policy } => {
                if request.request().group() != policy.group() {
                    return Err(BundleError::Malformed);
                }
                let (policy, pending) = record_attachment(policy.encode())?;
                (
                    BodyDocument::ApprovalRequest {
                        record: vor_ids::hex_id::encode_bytes(request.encode()),
                        policy,
                    },
                    vec![pending],
                )
            }
            Self::SignedPlan {
                records: plan,
                observed,
            } => {
                let (approvals, records, pending) = plan_attachment(&plan)?;
                (
                    BodyDocument::SignedPlan {
                        observed: observed.get(),
                        group: Hex32::from_bytes(*plan.group().as_bytes()),
                        authority: Hex32::from_bytes(plan.authority().to_bytes()),
                        approvals,
                        prunes: plan.prunes().len(),
                        records,
                    },
                    vec![pending],
                )
            }
            Self::EntryCopy(EntryCopy {
                name,
                value,
                attachments,
            }) => {
                let (documents, pending) = attachments
                    .into_iter()
                    .map(|attachment| {
                        (
                            AttachmentDocument {
                                field: attachment.field,
                                name: attachment.name,
                                size: attachment.size.get(),
                                sha256: Hex32::from_bytes(attachment.sha256),
                            },
                            Pending {
                                layout: Layout::new(attachment.size),
                                sha256: attachment.sha256,
                                content: PendingContent::File(attachment.content),
                            },
                        )
                    })
                    .unzip();
                (
                    BodyDocument::EntryCopy {
                        name: name.as_str().to_owned(),
                        value,
                        attachments: documents,
                    },
                    pending,
                )
            }
        })
    }
}

impl Body<AttachmentStream> {
    /// The body `document` names, each attachment checked against the
    /// bounds and read from the records `rest` holds under the keys
    /// `agreement` derives, then the filler that brings the bundle from its
    /// `head` bytes and records to its bucket.
    fn from_document(
        document: BodyDocument,
        agreement: &Agreement<'_>,
        head: u64,
        rest: BundleStream,
    ) -> Result<Self, BundleError> {
        let alone = || agreement.filler(head);
        match document {
            BodyDocument::PairingAccept {} => {
                Records::streams(rest, Vec::new(), alone())?;
                Ok(Self::PairingAccept)
            }
            BodyDocument::ApprovalRequest {
                record: text,
                policy,
            } => {
                let request = record(
                    &text,
                    MAX_APPROVAL_REQUEST_BYTES,
                    SignedApprovalRequest::decode,
                )?;
                let policy = read_policy(&policy, agreement, head, rest)?;
                if request.request().group() != policy.group() {
                    return Err(BundleError::Malformed);
                }
                Ok(Self::ApprovalRequest {
                    request: Box::new(request),
                    policy: Box::new(policy),
                })
            }
            BodyDocument::PruneRequest { records } => {
                let maximum = crate::PruneRequest::MAX_BYTES;
                let mut stream = record_stream(&records, agreement, head, rest, maximum)?;
                let bytes = read_bounded(&mut stream, maximum)?;
                crate::PruneRequest::decode(&bytes)
                    .map(|request| Self::PruneRequest(Box::new(request)))
            }
            BodyDocument::PolicyHistory { policy } => read_policy(&policy, agreement, head, rest)
                .map(|policy| Self::PolicyHistory(Box::new(policy))),
            BodyDocument::PolicyObserved { group, observed } => {
                Records::streams(rest, Vec::new(), alone())?;
                Ok(Self::PolicyObserved {
                    group: vor_ids::GroupId::from_bytes(group.to_bytes()),
                    observed: vor_core::EpochId::new(observed),
                })
            }
            plan @ BodyDocument::SignedPlan { .. } => {
                read_plan(plan, agreement, head, rest).map(|(records, observed)| Self::SignedPlan {
                    records: Box::new(records),
                    observed,
                })
            }

            BodyDocument::EntryCopy {
                name,
                value,
                attachments,
            } => {
                if attachments.len() > MAX_ATTACHMENTS {
                    return Err(BundleError::Malformed);
                }
                let name = EntryPath::canonical(name).map_err(|_| BundleError::Malformed)?;
                let checked = attachments
                    .into_iter()
                    .map(
                        |AttachmentDocument {
                             field,
                             name,
                             size,
                             sha256,
                         }| {
                            let size = FileSize::new(size).map_err(|_| BundleError::Malformed)?;
                            Attachment::new(field, name, size, sha256.to_bytes(), ())
                        },
                    )
                    .collect::<Result<Vec<_>, BundleError>>()?;
                let expected = checked
                    .iter()
                    .enumerate()
                    .map(|(index, attachment)| {
                        Ok(Expected::new(
                            agreement.record_key(index)?,
                            Layout::new(attachment.size),
                            attachment.sha256,
                        ))
                    })
                    .collect::<Result<Vec<_>, BundleError>>()?;
                let filler = agreement.filler(unpadded_bytes(
                    head,
                    checked
                        .iter()
                        .map(|attachment| Layout::new(attachment.size)),
                ));
                let streams = Records::streams(rest, expected, filler)?;
                let attachments = checked
                    .into_iter()
                    .zip(streams)
                    .map(|(attachment, stream)| attachment.with_content(stream))
                    .collect();
                EntryCopy::new(name, value, attachments).map(Self::EntryCopy)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_reads_refuse_unrepresentable_limits_and_excess_bytes() {
        assert_eq!(read_bounded(&mut b"abc".as_slice(), 3).unwrap(), b"abc");
        assert_eq!(
            read_bounded(&mut b"abcd".as_slice(), 3),
            Err(BundleError::TooLarge)
        );
        if usize::BITS >= u64::BITS {
            assert_eq!(
                read_bounded(&mut b"".as_slice(), usize::MAX),
                Err(BundleError::TooLarge)
            );
        }
        assert_eq!(
            read_bounded(&mut b"x".as_slice(), 0),
            Err(BundleError::TooLarge)
        );
    }

    fn home(label: u8) -> HomeKeys {
        HomeKeys::from_seeds(&vor_keys::BundleSeeds {
            signing: Zeroizing::new([label; 32]),
            agreement: Zeroizing::new([label ^ 0x77; 32]),
            kem: Zeroizing::new([label ^ 0x33; 64]),
        })
    }

    /// A home that signed a bundle for one home and sealed it to another
    /// passes on nothing: the receiver refuses what was signed for someone
    /// else.
    #[test]
    fn a_bundle_signed_for_another_home_is_refused() {
        let (a, b, c) = (home(1), home(2), home(3));
        let provider = vor_test_fixtures::provider(77, "passed on", &vor_test_fixtures::clock());
        let signed = sign_addressed(
            &a,
            b.public(),
            c.public().id(),
            Body::<()>::PairingAccept,
            &provider,
        )
        .unwrap();
        let nothing =
            |&(): &()| -> Result<Box<dyn Read + Send>, BundleError> { Err(BundleError::Malformed) };
        let sealed = signed.stream(nothing, &provider).unwrap();
        assert!(matches!(
            receive(&b, &Pairings::default(), sealed.into_stream()),
            Err(BundleError::Misaddressed)
        ));
    }
}
