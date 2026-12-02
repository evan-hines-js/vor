//! The files an entry holds, as the file layer reads them from its value.
//!
//! An entry at an ordinary key is a document: its fields and its files,
//! each in display order,
//! `{"fields":[{"name":…,"kind":"plain"|"secret"|"totp"|"json","value":…}],"files":[{"name":…,"file":…}]}`,
//! a `json` field's text a JSON value ([`is_json_text`]),
//! each file the descriptor of one file,
//! `{"type":"vor","from":…,"id":…,"name":…,"size":…,"sha256":…,"records":…,"key":…,"sig":…}`.
//! Attachments are freely shared with current members. `from` identifies the
//! sharing device, and `id` its random [`SharedFileId`] for this copy.
//! `name`, `size` and `sha256` are the facts verified after download,
//! `records` the commitment each stored record is checked against as it
//! arrives, and `key` the file's own [`FileKey`], which every version
//! carrying the descriptor keeps sealed under the vault's data key, so only
//! readers hold it. `sig` authenticates [`FileObject::statement`]: the
//! sharer, the id, the padded count of stored records and the records'
//! commitment, with the key, name, exact size and digest through one
//! commitment, so the same signature travels beside the version's seal
//! ([`SignedObject`]) and every holder, the mailbox included, checks it
//! without the data key and learns neither the exact size nor the digest
//! of the file it holds. Every
//! holder of the file serves the same records encrypted under that key, and
//! each recipient proves only that it is a current member when it
//! downloads ([`crate::transfer::Tagged`]).
//! [`Held::of`] decodes an entry's value strictly into validated types, and
//! [`crate::transfer::shared_file`] checks each signature.
//!
//! An entry at a holdings key ([`holdings_path`]) is one member's holdings:
//! `{"type":"vor-holdings","device":…,"files":[…],"sig":…}`, the files that
//! member serves besides those it shared, signed by it like a descriptor.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::record::{FileKey, FileSize, RecordsRoot, StoredRecords};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use vor_core::vault::{ObjectFacts, ObjectRef, OBJECT_FACTS_BYTES};
use vor_ids::{DeviceKey, Signature};
use zeroize::Zeroize;

/// What begins the statement a sharing device signs for its file.
const SHARE_STATEMENT: &[u8] = b"share\0";
/// What begins the statement a member signs for the files it holds.
const HOLDINGS_STATEMENT: &[u8] = b"holdings\0";
/// The most files one holdings entry names, so its value stays within one
/// vault value.
pub const MAX_HOLDINGS: usize = 512;
/// The folder every holdings entry sits in, one entry per serving member.
pub const HOLDINGS_FOLDER: &str = "Helping share";

#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
pub enum PayloadError {
    #[error("descriptor belongs to another sharer")]
    Sharer,
    #[error("invalid file name")]
    FileName,
    #[error("invalid hexadecimal identifier or digest")]
    Hex,
    #[error("a signature is 128 lowercase hexadecimal digits")]
    Signature,
    #[error("not a device key")]
    Device,
    #[error("file size is outside the supported range")]
    Size,
    #[error("a file's stored record count is not a padded bucket")]
    Records,
    #[error("invalid file payload encoding")]
    Encoding,
    #[error("a holdings entry names its files once each, in order, and at most 512")]
    Holdings,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileDigest([u8; 32]);
impl FileDigest {
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The sharing peer's random identity for one shared copy, so equal files in
/// different vaults or shares are unlinkable. The vault's signed metadata
/// names each file a version carries by it, so every holder, the mailbox
/// included, serves a file by this id.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SharedFileId([u8; 32]);

impl SharedFileId {
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// What a recipient remembers about a download: one shared copy from one
/// sharing device, stable across address changes and whichever holder
/// serves it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DownloadId(pub(crate) [u8; 32]);

impl DownloadId {
    /// The download of the file `id` that `from` shared.
    #[must_use]
    pub fn of(from: DeviceKey, id: SharedFileId) -> Self {
        Self(vor_ids::sign::HashDomain::FileDownload.digest(&[from.as_bytes(), id.as_bytes()]))
    }
    /// The download a caller names by these bytes, as [`Self::as_bytes`]
    /// gave them.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
/// A single path component of visible text, the rule vault keys follow
/// (`vor_core::text::VisibleText`), so a name cannot display unlike the
/// file it names (`invoice\u{202E}txt.exe`), and always a name every
/// member's system can save ([`vor_fs::FileName`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileName(String);

impl FileName {
    ///
    /// # Errors
    /// Returns [`PayloadError::FileName`] unless the name is a portable
    /// single path component containing only permitted visible text.
    pub fn new(name: String) -> Result<Self, PayloadError> {
        if vor_fs::FileName::new(&name).is_err()
            || vor_core::text::VisibleText::new(name.clone()).is_err()
        {
            return Err(PayloadError::FileName);
        }
        Ok(Self(name))
    }
    ///
    /// # Errors
    /// Returns [`PayloadError::FileName`] if adding the numeric suffix makes
    /// the resulting name invalid, including exceeding its length bound.
    pub fn numbered(&self, attempt: u32) -> Result<Self, PayloadError> {
        if attempt == 0 {
            return Ok(self.clone());
        }
        let name = match self.0.rsplit_once('.') {
            Some((stem, extension)) if !stem.is_empty() => {
                format!("{stem} ({attempt}).{extension}")
            }
            _ => format!("{} ({attempt})", self.0),
        };
        Self::new(name)
    }
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What the recipient verifies as it downloads: each stored record against
/// the commitment `records`, and the whole file against its name, size and
/// digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileFacts {
    name: FileName,
    size: FileSize,
    sha256: FileDigest,
    records: RecordsRoot,
}

impl FileFacts {
    #[must_use]
    pub fn new(name: FileName, size: FileSize, sha256: FileDigest, records: RecordsRoot) -> Self {
        Self {
            name,
            size,
            sha256,
            records,
        }
    }
    /// The commitment to the file's stored records.
    #[must_use]
    pub fn records(&self) -> RecordsRoot {
        self.records
    }
    #[must_use]
    pub fn name(&self) -> &FileName {
        &self.name
    }
    #[must_use]
    pub fn size(&self) -> FileSize {
        self.size
    }
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256.0
    }
}

/// A file value: one shared copy, encrypted once under its own key, which
/// every holder serves to every other current member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnboundDescriptor {
    from: DeviceKey,
    id: SharedFileId,
    key: FileKey,
    file: FileFacts,
}

impl UnboundDescriptor {
    pub(crate) fn new(from: DeviceKey, id: SharedFileId, key: FileKey, file: FileFacts) -> Self {
        Self {
            from,
            id,
            key,
            file,
        }
    }
    #[must_use]
    pub fn file(&self) -> &FileFacts {
        &self.file
    }
    #[must_use]
    pub fn id(&self) -> SharedFileId {
        self.id
    }
    /// The sharing device, which serves the copy.
    #[must_use]
    pub fn from(&self) -> DeviceKey {
        self.from
    }
    /// The key every holder's records of this file are encrypted under.
    #[must_use]
    pub fn key(&self) -> &FileKey {
        &self.key
    }
    #[must_use]
    pub fn download_id(&self) -> DownloadId {
        DownloadId::of(self.from, self.id)
    }

    /// The file as every holder knows it, the mailbox included: its padded
    /// count of stored records and their commitment, with its key, name,
    /// exact size and digest in the one commitment only readers can open.
    #[must_use]
    pub fn object(&self) -> FileObject {
        FileObject {
            id: self.id,
            from: self.from,
            stored: StoredRecords::of(self.file.size),
            records: self.file.records,
            sealed: SealedFacts::of(&self.key, &self.file),
        }
    }

    /// What the sharing device signs: every fact of this descriptor, its
    /// key and name through their commitment ([`FileObject::statement`]).
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        self.object().statement()
    }

    fn decode(wire: &Wire) -> Result<Self, PayloadError> {
        let file = FileFacts {
            name: FileName::new(wire.name.clone())?,
            size: FileSize::new(wire.size).map_err(|_| PayloadError::Size)?,
            sha256: FileDigest::new(hex32(&wire.sha256)?),
            records: RecordsRoot::from_bytes(hex32(&wire.records)?),
        };
        let mut key = hex32(&wire.key)?;
        let decoded = Self::new(
            device_key(&wire.from)?,
            SharedFileId::new(hex32(&wire.id)?),
            FileKey::from_bytes(key),
            file,
        );
        key.zeroize();
        Ok(decoded)
    }

    fn wire(&self, signature: &Signature) -> Wire {
        Wire {
            kind: Tag::Attachment,
            from: vor_ids::hex_id::encode_bytes(self.from.as_bytes()),
            id: vor_ids::hex_id::encode_bytes(self.id.0),
            name: self.file.name.0.clone(),
            size: self.file.size.get(),
            sha256: vor_ids::hex_id::encode_bytes(self.file.sha256.0),
            records: vor_ids::hex_id::encode_bytes(self.file.records.as_bytes()),
            key: vor_ids::hex_id::encode_bytes(self.key.as_bytes()),
            sig: vor_ids::hex_id::encode_bytes(signature.as_bytes()),
        }
    }
}

/// A file value as a vault version carries it: the descriptor and the
/// signature its named sharing device made over it, not yet checked. Only
/// [`crate::transfer::shared_file`] turns one into a descriptor to trust.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedDescriptor {
    pub(crate) descriptor: UnboundDescriptor,
    pub(crate) signature: Signature,
}

impl SignedDescriptor {
    /// The descriptor carried by an attachment field in a document.
    ///
    /// # Errors
    /// Returns [`PayloadError::Encoding`] if JSON serialization fails.
    pub fn encode(&self) -> Result<Vec<u8>, PayloadError> {
        serde_json::to_vec(&self.descriptor.wire(&self.signature))
            .map_err(|_| PayloadError::Encoding)
    }

    /// One descriptor as [`Self::encode`] writes it, an attachment.
    ///
    /// # Errors
    /// Returns an error for malformed JSON, invalid descriptor fields, or
    /// a malformed signature encoding. This does not verify the signature.
    pub fn parse(bytes: &[u8]) -> Result<Self, PayloadError> {
        serde_json::from_slice::<Wire>(bytes)
            .map_err(|_| PayloadError::Encoding)
            .and_then(|wire| Self::decode(&wire))
    }

    fn decode(wire: &Wire) -> Result<Self, PayloadError> {
        let signature =
            vor_ids::hex_id::decode_array(&wire.sig).map_err(|_| PayloadError::Signature)?;
        Ok(Self {
            descriptor: UnboundDescriptor::decode(wire)?,
            signature: Signature::from_bytes(signature),
        })
    }

    /// The file as a version holding this descriptor signs it beside its
    /// seal: its facts and this same signature, which every holder checks
    /// without a data key.
    #[must_use]
    pub fn carried(&self) -> ObjectRef {
        SignedObject {
            object: self.descriptor.object(),
            signature: self.signature,
        }
        .carried()
    }
}

impl std::ops::Deref for SignedDescriptor {
    type Target = UnboundDescriptor;
    fn deref(&self) -> &Self::Target {
        &self.descriptor
    }
}

/// The commitment, among the facts every holder reads, to what only the
/// vault's readers hold of a file: its key, its name, its exact size and
/// its digest. The key is a fresh 256-bit secret, so the commitment tells
/// nothing of the others: a holder without the key cannot test whether
/// the file is one it knows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealedFacts([u8; 32]);

impl SealedFacts {
    fn of(key: &FileKey, file: &FileFacts) -> Self {
        Self(vor_ids::sign::HashDomain::FileSealed.digest(&[
            key.as_bytes(),
            &file.size.get().to_le_bytes(),
            &file.sha256.0,
            file.name.0.as_bytes(),
        ]))
    }
}

/// A file's facts as a holder keeps them: the sharer, the padded count of
/// stored records, the records' commitment and the sealed commitment.
pub(crate) type ObjectColumns = ([u8; 32], u64, [u8; 32], [u8; 32]);

/// One shared file as every holder knows it without opening a version, the
/// mailbox included: its id and sharer, the padded count of its stored
/// records and their commitment, and the commitment to its key, name,
/// exact size and digest. Its sharer signs exactly these facts
/// ([`Self::statement`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileObject {
    id: SharedFileId,
    from: DeviceKey,
    stored: StoredRecords,
    records: RecordsRoot,
    sealed: SealedFacts,
}

impl FileObject {
    #[must_use]
    pub fn id(&self) -> SharedFileId {
        self.id
    }
    /// The device that shared it.
    #[must_use]
    pub fn from(&self) -> DeviceKey {
        self.from
    }
    /// The records every holder stores of it, padding included: all its
    /// facts say of its size.
    #[must_use]
    pub fn stored(&self) -> StoredRecords {
        self.stored
    }
    /// The commitment to its stored records.
    #[must_use]
    pub fn records(&self) -> RecordsRoot {
        self.records
    }

    /// What the sharing device signs: each fact at a fixed width.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        let mut bytes = SHARE_STATEMENT.to_vec();
        bytes.extend_from_slice(self.from.as_bytes());
        bytes.extend_from_slice(self.id.as_bytes());
        bytes.extend_from_slice(&self.stored.count().get().to_le_bytes());
        bytes.extend_from_slice(self.records.as_bytes());
        bytes.extend_from_slice(&self.sealed.0);
        bytes
    }

    /// These facts as a holder keeps them.
    pub(crate) fn columns(&self) -> ObjectColumns {
        (
            *self.from.as_bytes(),
            self.stored.count().get(),
            *self.records.as_bytes(),
            self.sealed.0,
        )
    }

    /// The facts of file `id` a holder kept as [`Self::columns`] gave them.
    pub(crate) fn from_columns(
        id: SharedFileId,
        (from, stored, records, sealed): ObjectColumns,
    ) -> Result<Self, PayloadError> {
        Ok(Self {
            id,
            from: DeviceKey::from_bytes(&from).map_err(|_| PayloadError::Device)?,
            stored: StoredRecords::new(stored).map_err(|_| PayloadError::Records)?,
            records: RecordsRoot::from_bytes(records),
            sealed: SealedFacts(sealed),
        })
    }
}

/// A file as a version carries it beside its seal: its facts and the
/// signature its named sharer made over them, not yet checked. Only
/// [`crate::transfer::carried_file`] trusts one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedObject {
    pub(crate) object: FileObject,
    pub(crate) signature: Signature,
}

/// Where each fact sits in the facts a version carries: the sharer, the
/// padded count of stored records, the records' commitment, the sealed
/// commitment, then the signature.
pub(crate) const FACTS_STORED: usize = 32;
pub(crate) const FACTS_RECORDS: usize = FACTS_STORED + 8;
const FACTS_SEALED: usize = FACTS_RECORDS + 32;
const FACTS_SIGNATURE: usize = FACTS_SEALED + 32;
const _: () = assert!(FACTS_SIGNATURE + 64 == OBJECT_FACTS_BYTES);

impl SignedObject {
    #[must_use]
    pub fn object(&self) -> &FileObject {
        &self.object
    }

    /// The file a version names as `carried`, decoded and not yet checked.
    ///
    /// # Errors
    /// Returns an error for malformed facts, an invalid device key, or an
    /// unsupported padded record count. This does not verify the signature.
    pub fn of(carried: &ObjectRef) -> Result<Self, PayloadError> {
        fn take<const N: usize>(facts: &mut &[u8]) -> Result<[u8; N], PayloadError> {
            let (head, rest) = facts
                .split_first_chunk::<N>()
                .ok_or(PayloadError::Encoding)?;
            *facts = rest;
            Ok(*head)
        }
        let mut facts: &[u8] = carried.facts().as_bytes();
        let from = take::<FACTS_STORED>(&mut facts)?;
        let stored = u64::from_le_bytes(take(&mut facts)?);
        let records = take(&mut facts)?;
        let sealed = take(&mut facts)?;
        let signature = Signature::from_bytes(take(&mut facts)?);
        Ok(Self {
            object: FileObject::from_columns(
                SharedFileId::new(*carried.id()),
                (from, stored, records, sealed),
            )?,
            signature,
        })
    }

    /// The file as a version carries it.
    #[must_use]
    pub fn carried(&self) -> ObjectRef {
        let (from, stored, records, sealed) = self.object.columns();
        let mut facts = [0; OBJECT_FACTS_BYTES];
        facts[..FACTS_STORED].copy_from_slice(&from);
        facts[FACTS_STORED..FACTS_RECORDS].copy_from_slice(&stored.to_le_bytes());
        facts[FACTS_RECORDS..FACTS_SEALED].copy_from_slice(&records);
        facts[FACTS_SEALED..FACTS_SIGNATURE].copy_from_slice(&sealed);
        facts[FACTS_SIGNATURE..].copy_from_slice(self.signature.as_bytes());
        ObjectRef::new(*self.object.id.as_bytes(), ObjectFacts::new(facts))
    }
}

fn device_key(text: &str) -> Result<DeviceKey, PayloadError> {
    DeviceKey::from_bytes(&hex32(text)?).map_err(|_| PayloadError::Device)
}

fn hex32(text: &str) -> Result<[u8; 32], PayloadError> {
    vor_ids::hex_id::decode_array(text).map_err(|_| PayloadError::Hex)
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
enum Tag {
    #[serde(rename = "vor")]
    Attachment,
}

/// The strict attachment descriptor wire format. Its file key's text is
/// wiped when it drops.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    #[serde(rename = "type")]
    kind: Tag,
    from: String,
    id: String,
    name: String,
    size: u64,
    sha256: String,
    records: String,
    key: String,
    sig: String,
}

impl Drop for Wire {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Whether `text` is one JSON value, as a `json` field holds: the one rule
/// for such a field, which every document of the vault meets. The value is
/// only checked, never kept.
#[must_use]
pub fn is_json_text(text: &str) -> bool {
    serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
}

/// A field's value: text, looked over without being copied out, and
/// whether it is one JSON value.
struct LookedOver {
    json: bool,
}

impl<'de> Deserialize<'de> for LookedOver {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Probe;
        impl serde::de::Visitor<'_> for Probe {
            type Value = LookedOver;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("text")
            }
            fn visit_str<E>(self, text: &str) -> Result<LookedOver, E> {
                Ok(LookedOver {
                    json: is_json_text(text),
                })
            }
        }
        decoder.deserialize_str(Probe)
    }
}

/// An attachment: exactly one file's signed descriptor.
struct Attachment(Box<SignedDescriptor>);

impl<'de> Deserialize<'de> for Attachment {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let wire = Wire::deserialize(decoder)?;
        SignedDescriptor::decode(&wire)
            .map(|signed| Self(Box::new(signed)))
            .map_err(|_| serde::de::Error::custom("not an attachment"))
    }
}

/// How a field shows: plain text, a secret, a one-time code's secret, or a
/// secret JSON value, such as a script's settings.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum FieldKind {
    Plain,
    Secret,
    Totp,
    Json,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldShape {
    name: String,
    kind: FieldKind,
    /// Checked to be text, and JSON for a `json` field; never kept.
    value: LookedOver,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileShape {
    name: String,
    file: Attachment,
}

/// A document: its fields and its files, each list in display order.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentShape {
    fields: Vec<FieldShape>,
    files: Vec<FileShape>,
}

/// A document's attachments, in its files' order, once its whole shape
/// checks: every name non-empty visible text, unique across fields and
/// files, at most one one-time code, and every `json` field's text JSON.
struct Attachments(Vec<SignedDescriptor>);

impl<'de> Deserialize<'de> for Attachments {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let document = DocumentShape::deserialize(decoder)?;
        let names = document
            .fields
            .iter()
            .map(|field| &field.name)
            .chain(document.files.iter().map(|file| &file.name));
        let mut seen = BTreeSet::new();
        for name in names {
            let visible =
                !name.is_empty() && vor_core::text::VisibleText::new(name.clone()).is_ok();
            if !visible || !seen.insert(name) {
                return Err(D::Error::custom(
                    "field names are visible text, each used once",
                ));
            }
        }
        let codes = document
            .fields
            .iter()
            .filter(|field| field.kind == FieldKind::Totp)
            .count();
        if codes > 1 {
            return Err(D::Error::custom("at most one one-time code"));
        }
        if document
            .fields
            .iter()
            .any(|field| field.kind == FieldKind::Json && !field.value.json)
        {
            return Err(D::Error::custom("a json field holds JSON"));
        }
        Ok(Self(
            document
                .files
                .into_iter()
                .map(|file| *file.file.0)
                .collect(),
        ))
    }
}

/// The text of `device`'s holdings key.
fn holdings_text(device: DeviceKey) -> String {
    format!(
        "{HOLDINGS_FOLDER}/{}",
        vor_ids::hex_id::encode_bytes(device.as_bytes())
    )
}

/// The key of `device`'s holdings entry, the one entry it says what it
/// serves in.
///
/// # Errors
/// Returns [`PayloadError::Holdings`] if the generated holdings name does
/// not meet the vault entry-path rules.
pub fn holdings_path(device: DeviceKey) -> Result<vor_core::vault::EntryPath, PayloadError> {
    vor_core::vault::EntryPath::new(holdings_text(device)).map_err(|_| PayloadError::Holdings)
}

/// The device whose holdings entry `name` is, when `name` is exactly a
/// device's holdings key: the one way a listing tells a holdings entry from
/// a person's, from its name alone.
#[must_use]
pub fn holdings_device(name: &vor_core::vault::EntryPath) -> Option<DeviceKey> {
    let hex = name
        .as_str()
        .strip_prefix(HOLDINGS_FOLDER)?
        .strip_prefix('/')?;
    let bytes: [u8; 32] = vor_ids::hex_id::decode_array(hex).ok()?;
    let device = DeviceKey::from_bytes(&bytes).ok()?;
    (holdings_text(device) == name.as_str()).then_some(device)
}

/// The files one member serves besides those it shared, at most
/// [`MAX_HOLDINGS`], by their [`SharedFileId`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Holdings {
    device: DeviceKey,
    files: BTreeSet<SharedFileId>,
    /// How many files `files` holds, as the statement names it.
    count: u16,
}

impl Holdings {
    pub(crate) fn new(
        device: DeviceKey,
        files: BTreeSet<SharedFileId>,
    ) -> Result<Self, PayloadError> {
        if files.len() > MAX_HOLDINGS {
            return Err(PayloadError::Holdings);
        }
        let count = u16::try_from(files.len()).map_err(|_| PayloadError::Holdings)?;
        Ok(Self {
            device,
            files,
            count,
        })
    }
    /// The member that serves these files.
    #[must_use]
    pub fn device(&self) -> DeviceKey {
        self.device
    }
    #[must_use]
    pub fn files(&self) -> &BTreeSet<SharedFileId> {
        &self.files
    }

    /// What the member signs: its device, then each file in order.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        let mut bytes = HOLDINGS_STATEMENT.to_vec();
        bytes.extend_from_slice(self.device.as_bytes());
        bytes.extend_from_slice(&self.count.to_le_bytes());
        for file in &self.files {
            bytes.extend_from_slice(file.as_bytes());
        }
        bytes
    }
}

/// A holdings value as a vault version carries it, its signature not yet
/// checked. Only [`crate::agent::FileAgent`]'s holder listing trusts one,
/// once its device signed it and wrote it at its own holdings key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedHoldings {
    pub(crate) holdings: Holdings,
    pub(crate) signature: Signature,
}

impl SignedHoldings {
    /// The holdings value, as its entry carries it.
    ///
    /// # Errors
    /// Returns [`PayloadError::Encoding`] if JSON serialization fails.
    pub fn encode(&self) -> Result<Vec<u8>, PayloadError> {
        serde_json::to_vec(&HoldingsWire {
            kind: HoldingsTag::Holdings,
            device: vor_ids::hex_id::encode_bytes(self.holdings.device.as_bytes()),
            files: self
                .holdings
                .files
                .iter()
                .map(|file| vor_ids::hex_id::encode_bytes(file.as_bytes()))
                .collect(),
            sig: vor_ids::hex_id::encode_bytes(self.signature.as_bytes()),
        })
        .map_err(|_| PayloadError::Encoding)
    }

    /// One holdings value as [`Self::encode`] writes it: its files named
    /// once each, in ascending order.
    ///
    /// # Errors
    /// Returns an error for malformed encoding, invalid device or signature
    /// fields, or too many, repeated, or unordered file identities.
    /// This does not verify the signature.
    pub fn parse(bytes: &[u8]) -> Result<Self, PayloadError> {
        let wire =
            serde_json::from_slice::<HoldingsWire>(bytes).map_err(|_| PayloadError::Encoding)?;
        if wire.files.len() > MAX_HOLDINGS {
            return Err(PayloadError::Holdings);
        }
        let mut files = BTreeSet::new();
        let mut last = None;
        for text in &wire.files {
            let file = SharedFileId::new(hex32(text)?);
            if last.is_some_and(|last| last >= file) {
                return Err(PayloadError::Holdings);
            }
            last = Some(file);
            files.insert(file);
        }
        let signature =
            vor_ids::hex_id::decode_array(&wire.sig).map_err(|_| PayloadError::Signature)?;
        Ok(Self {
            holdings: Holdings::new(device_key(&wire.device)?, files)?,
            signature: Signature::from_bytes(signature),
        })
    }
}

impl std::ops::Deref for SignedHoldings {
    type Target = Holdings;
    fn deref(&self) -> &Self::Target {
        &self.holdings
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
enum HoldingsTag {
    #[serde(rename = "vor-holdings")]
    Holdings,
}

/// The strict holdings wire format.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HoldingsWire {
    #[serde(rename = "type")]
    kind: HoldingsTag,
    device: String,
    files: Vec<String>,
    sig: String,
}

/// What an entry's value holds for the file layer, decided by the entry's
/// key and value alone, so it is the same on every device.
#[derive(Debug)]
pub enum Held {
    /// A document, with the attachments among its fields.
    Fields(Vec<SignedDescriptor>),
    /// A member's holdings, at its own holdings key.
    Holdings(Box<SignedHoldings>),
    /// A value in neither form, or holdings at another key.
    Damaged,
}

impl Held {
    /// What the value of the entry at `name` holds. Only an attachment is
    /// decoded whole from a document; its text fields, a member's secrets,
    /// are only looked over. Holdings count only at the holdings key of
    /// the device they name.
    #[must_use]
    pub fn of(name: &vor_core::vault::EntryPath, value: &[u8]) -> Self {
        if let Ok(holdings) = SignedHoldings::parse(value) {
            return if holdings_text(holdings.device()) == name.as_str() {
                Self::Holdings(Box::new(holdings))
            } else {
                Self::Damaged
            };
        }
        serde_json::from_slice::<Attachments>(value)
            .map_or(Self::Damaged, |Attachments(found)| Self::Fields(found))
    }

    /// The one way to find an entry's files: every descriptor it holds.
    #[must_use]
    pub fn descriptors(&self) -> &[SignedDescriptor] {
        match self {
            Self::Fields(attachments) => attachments,
            Self::Holdings(_) | Self::Damaged => &[],
        }
    }
}

/// The files `content`, the content of the entry `name`, carries, as a
/// version holding it signs them beside its seal: each attachment's facts
/// and its sharer's signature over them ([`SignedDescriptor::carried`]).
/// Every holder, the mailbox included, reads these without opening the
/// version, and every reader that opens it checks they are exactly these.
/// A holdings entry carries none: it names files, and keeps none current.
///
/// # Errors
/// Returns an error if the attachments cannot form a valid vault object
/// collection: conflicting facts for one identity or too many objects.
pub fn objects(
    name: &vor_core::vault::EntryPath,
    content: &vor_core::vault::EntryContent,
) -> Result<vor_core::vault::Objects, vor_core::vault::VaultError> {
    let Some(value) = content.value() else {
        return Ok(vor_core::vault::Objects::none());
    };
    vor_core::vault::Objects::new(
        Held::of(name, value.as_bytes())
            .descriptors()
            .iter()
            .map(SignedDescriptor::carried),
    )
}

/// What one vault version holds, decided by its own content alone, so it is
/// the same on every device that holds the version.
#[derive(Debug)]
pub enum VersionContent {
    Deleted,
    Held(Held),
}

impl VersionContent {
    #[must_use]
    pub fn of(entry: &vor_core::vault::EntryVersion) -> Self {
        match entry.content().value() {
            None => Self::Deleted,
            Some(value) => Self::Held(Held::of(entry.name(), value.as_bytes())),
        }
    }

    /// Every descriptor the version holds.
    #[must_use]
    pub fn descriptors(&self) -> &[SignedDescriptor] {
        match self {
            Self::Deleted => &[],
            Self::Held(held) => held.descriptors(),
        }
    }
}

/// A descriptor its named sharing device signed, that device a current
/// member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedDescriptor(pub(crate) UnboundDescriptor);
impl std::ops::Deref for SharedDescriptor {
    type Target = UnboundDescriptor;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
/// A descriptor bound to the local serving device.
pub struct OwnDescriptor(UnboundDescriptor);
impl OwnDescriptor {
    pub(crate) fn bind(
        descriptor: UnboundDescriptor,
        device: DeviceKey,
    ) -> Result<Self, PayloadError> {
        if descriptor.from() != device {
            return Err(PayloadError::Sharer);
        }
        Ok(Self(descriptor))
    }
}
impl std::ops::Deref for OwnDescriptor {
    type Target = UnboundDescriptor;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
