//! How a `KeePass` database becomes vault entries and files.
//!
//! - **Keys.** An entry's key is its group path and title, `Work/Email/Gmail`;
//!   the root group's own name is dropped, and an empty title is `Untitled`.
//!   Each name becomes one key segment the same way: it is put in NFC; a `/`,
//!   and every character a key cannot hold (controls, invisible and
//!   reordering characters), becomes `-`, except whitespace controls such as
//!   a tab or a line break, which become a space; spaces at either end are
//!   dropped; it is cut to [`SEGMENT_BYTES`]; and a name left empty, `.` or
//!   `..` is `Untitled`. A key longer than [`PATH_BYTES`] drops its outermost
//!   folders until it fits.
//! - **Taken keys.** A key the vault already holds, or one an earlier entry
//!   of the same import took, is never written over: the entry is saved at
//!   that key with ` (from KeePass)` after it, then ` (from KeePass 2)`, and
//!   so on.
//! - **Fields.** `UserName` and `URL` become the plain fields `Username` and
//!   `Website`, `Password` and `Notes` the secret fields `Password` and
//!   `Notes`, and `KeePassXC`'s `otp` becomes the one-time code field `2FA`;
//!   empty ones are left out. Without an `otp` field, `KeePass` 2's own
//!   `TimeOtp-*` fields become that code field as one `otpauth://` link
//!   (`time_otp`). Every other field keeps its name and text, as a secret
//!   field, after the standard ones in name order: many people keep secrets
//!   in fields `KeePass` does not protect, so none is shown before the
//!   person chooses to. A custom field whose name another field took
//!   gets ` (KeePass)` after its name, then ` (KeePass 2)`, and so on.
//! - **Skipped.** The recycle bin and everything in it, counted. An entry
//!   whose document is larger than one vault value, listed by key, never
//!   cut short, and its attachments with it, counted. Earlier versions in an
//!   entry's history, counted by entry: the current version is imported.
//! - **Attachments.** Each becomes a file of its entry, named `File`, then
//!   `File 2`, and so on past the names its fields took, its
//!   file name made safe for every system the way a key segment is, with
//!   `\ < > : " | ? *` also becoming `-`, or `attachment` when nothing safe
//!   is left. The entry is written once its files are encrypted.
use super::KeepassError;
use crate::refusal::Refusal;
use crate::values::Kind;
use keepass::db::{EntryId, GroupId, Value};
use secrecy::ExposeSecretMut;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use unicode_normalization::UnicodeNormalization;
use vor_core::vault::{EntryPath, EntryValue, MAX_SECRET_NAME_BYTES};
use vor_files::payload::FileName;
use zeroize::Zeroizing;

/// The name of an entry's first file; the next is `File 2`.
const FILE_FIELD: &str = "File";
/// The stand-in for a name with nothing usable in it.
pub(super) const UNTITLED: &str = "Untitled";
/// The longest key segment an import makes, in bytes.
pub(super) const SEGMENT_BYTES: usize = 96;
/// The longest key an import makes before a ` (from KeePass N)` suffix,
/// which always fits in the rest of a key's 256 bytes.
pub(super) const PATH_BYTES: usize = MAX_SECRET_NAME_BYTES - 32;
/// An attachment's file name when nothing safe is left of its own.
const ATTACHMENT: &str = "attachment";
/// `KeePass`'s standard fields with their Vor names and kinds, in the order
/// a document lists them.
const STANDARD: [(&str, &str, Kind); 5] = [
    ("UserName", "Username", Kind::Plain),
    ("Password", "Password", Kind::Secret),
    ("URL", "Website", Kind::Plain),
    ("Notes", "Notes", Kind::Secret),
    ("otp", "2FA", Kind::Totp),
];
const TITLE: &str = "Title";

/// What an import saves and what it skipped. It names keys, which the
/// directory shows anyway, and counts; never a field's text.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    entries: usize,
    folders: usize,
    attachments: usize,
    renamed: Vec<Renamed>,
    recycle_bin: usize,
    too_large: Vec<String>,
    too_large_attachments: usize,
    with_history: usize,
}

/// An entry or attachment saved at another key, because its own was taken.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Renamed {
    from: String,
    to: String,
}

/// An opened database's entries and files, ready to save.
pub struct Plan {
    pub(crate) entries: Vec<Planned>,
    pub(crate) summary: Summary,
}

impl Plan {
    #[must_use]
    pub fn summary(&self) -> &Summary {
        &self.summary
    }
}

pub(crate) struct Planned {
    pub(crate) key: EntryPath,
    /// The entry's fields, and the value they encode to, which fits one
    /// vault value.
    pub(crate) document: crate::values::Document,
    pub(crate) value: EntryValue,
    /// Its attachments, each with the field it is saved as.
    pub(crate) files: Vec<PlannedFile>,
}

pub(crate) struct PlannedFile {
    pub(crate) field: crate::values::Text,
    pub(crate) name: FileName,
    pub(crate) bytes: AttachmentBytes,
}

/// A KDBX binary may be referenced by several entries. Each reader has
/// its own cursor over the same allocation, wiped when the last one drops.
#[derive(Clone)]
pub struct AttachmentBytes(Arc<Zeroizing<Vec<u8>>>);

impl AsRef<[u8]> for AttachmentBytes {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// The keys an import may use.
struct Keys {
    taken: BTreeSet<String>,
    renamed: Vec<Renamed>,
}

impl Keys {
    /// `wanted`, or the first ` (from KeePass N)` form of it nothing holds.
    fn claim(&mut self, wanted: String) -> Result<EntryPath, KeepassError> {
        let mut key = wanted.clone();
        let mut attempt = 1;
        while self.taken.contains(&key) {
            key = numbered(&wanted, "from KeePass", attempt);
            attempt += 1;
        }
        self.taken.insert(key.clone());
        if key != wanted {
            self.renamed.push(Renamed {
                from: wanted,
                to: key.clone(),
            });
        }
        EntryPath::new(key).map_err(|_| KeepassError::Unnamable)
    }
}

/// `base (label)`, then `base (label 2)`, `base (label 3)`, …
fn numbered(base: &str, label: &str, attempt: usize) -> String {
    if attempt == 1 {
        format!("{base} ({label})")
    } else {
        format!("{base} ({label} {attempt})")
    }
}

/// One group or title as a key segment.
pub(super) fn segment(name: &str) -> String {
    let cleaned: String = name
        .nfc()
        .map(|character| {
            if character != '/' && visible(character) {
                character
            } else if character.is_whitespace() {
                ' '
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    let mut end = trimmed.len().min(SEGMENT_BYTES);
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let cut = trimmed.get(..end).unwrap_or_default().trim_end();
    if EntryPath::canonical(cut.to_owned()).is_ok() {
        cut.to_owned()
    } else {
        UNTITLED.to_owned()
    }
}

/// Whether a key may hold `character` (`vor_core::text`).
fn visible(character: char) -> bool {
    vor_core::text::VisibleText::new(character.to_string()).is_ok()
}

/// `folders` and `leaf` joined into a key of at most [`PATH_BYTES`],
/// dropping outer folders until it fits.
pub(super) fn path(folders: &[String], leaf: &str) -> String {
    let mut start = 0;
    loop {
        let kept = folders.get(start..).unwrap_or_default();
        let joined = kept
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(leaf))
            .collect::<Vec<_>>()
            .join("/");
        if joined.len() <= PATH_BYTES || kept.is_empty() {
            return joined;
        }
        start += 1;
    }
}

/// An attachment's file name, safe to save on every system.
pub(super) fn file_name(name: &str) -> Result<FileName, KeepassError> {
    let cleaned: String = segment(name)
        .chars()
        .map(|character| {
            if "\\<>:\"|?*".contains(character) {
                '-'
            } else {
                character
            }
        })
        .collect();
    FileName::new(cleaned.trim_end_matches(['.', ' ']).to_owned())
        .or_else(|_| FileName::new(ATTACHMENT.to_owned()))
        .map_err(|_| KeepassError::Unnamable)
}

/// A field's text, owned and wiped when dropped. A protected value moves
/// out of its secret box without a copy.
fn text(value: Value<String>) -> Zeroizing<String> {
    match value {
        Value::Unprotected(text) => Zeroizing::new(text),
        Value::Protected(mut secret) => Zeroizing::new(std::mem::take(secret.expose_secret_mut())),
    }
}

/// A document being built, whose names and text are wiped when dropped.
#[derive(Default)]
struct Document(Vec<(crate::values::Text, Kind, crate::values::Text)>);

impl Document {
    fn insert(&mut self, name: String, kind: Kind, text: Zeroizing<String>) {
        self.0
            .push((Zeroizing::new(name).into(), kind, text.into()));
    }

    fn holds(&self, name: &str) -> bool {
        self.0.iter().any(|(held, _, _)| held.as_str() == name)
    }

    /// `name`, or its first ` (KeePass N)` form no field holds.
    fn free_name(&self, name: &str) -> String {
        let mut attempt = 1;
        let mut free = name.to_owned();
        while self.holds(&free) {
            free = numbered(name, "KeePass", attempt);
            attempt += 1;
        }
        free
    }

    /// The name of this document's next file: `File`, `File 2`, and so on,
    /// past every name a field took.
    fn file_field(&self, taken: &mut BTreeSet<String>) -> crate::values::Text {
        let mut attempt = 1;
        loop {
            let name = if attempt == 1 {
                FILE_FIELD.to_owned()
            } else {
                format!("{FILE_FIELD} {attempt}")
            };
            attempt += 1;
            if !self.holds(&name) && taken.insert(name.clone()) {
                return crate::values::Text::from(name.as_str());
            }
        }
    }

    fn into_document(self) -> crate::values::Document {
        crate::values::Document::of_fields(self.0)
    }

    #[cfg(test)]
    fn into_json(self) -> serde_json::Value {
        serde_json::from_slice(self.into_document().encode().unwrap().as_bytes()).unwrap()
    }
}

/// `KeePass` 2's own 2FA fields: the secret, in one of four encodings, and
/// how codes are made from it.
const TIME_OTP_SECRETS: [&str; 4] = [
    "TimeOtp-Secret-Base32",
    "TimeOtp-Secret-Hex",
    "TimeOtp-Secret-Base64",
    "TimeOtp-Secret",
];
const TIME_OTP_ALGORITHM: &str = "TimeOtp-Algorithm";
const TIME_OTP_LENGTH: &str = "TimeOtp-Length";
const TIME_OTP_PERIOD: &str = "TimeOtp-Period";

/// RFC 4648 base32 without padding, the encoding an `otpauth://` secret uses.
fn base32(bytes: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut text = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(5) * 8));
    let (mut buffer, mut bits) = (0u16, 0u32);
    for byte in bytes {
        buffer = (buffer << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(ALPHABET[usize::from((buffer >> bits) & 31)]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        text.push(char::from(
            ALPHABET[usize::from((buffer << (5 - bits)) & 31)],
        ));
    }
    text
}

/// The secret bytes one `TimeOtp-Secret*` field holds, if it reads as its
/// encoding says.
fn time_otp_secret(name: &str, text: &str) -> Option<Zeroizing<Vec<u8>>> {
    use base64::Engine as _;
    let secret = match name {
        "TimeOtp-Secret-Base32" => crate::totp::Totp::parse(text).ok()?.into_secret(),
        "TimeOtp-Secret-Hex" => Zeroizing::new(hex::decode(text.trim()).ok()?),
        "TimeOtp-Secret-Base64" => Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(text.trim())
                .ok()?,
        ),
        _ => Zeroizing::new(text.as_bytes().to_vec()),
    };
    (!secret.is_empty()).then_some(secret)
}

/// `KeePass` 2's `TimeOtp-*` fields as one `otpauth://` link, the way
/// [`crate::totp`] reads it, taken out of `fields`; or `fields` as they were,
/// when they hold no secret or settings Vor cannot read.
fn time_otp(
    fields: &mut std::collections::HashMap<String, Value<String>>,
) -> Option<Zeroizing<String>> {
    let (name, value) = TIME_OTP_SECRETS
        .iter()
        .find_map(|name| fields.get(*name).map(|value| (*name, value)))?;
    let secret = time_otp_secret(name, value.get())?;
    let setting = |name: &str| fields.get(name).map(|value| value.get().trim());
    let algorithm = match setting(TIME_OTP_ALGORITHM) {
        None | Some("HMAC-SHA-1") => "SHA1",
        Some("HMAC-SHA-256") => "SHA256",
        Some("HMAC-SHA-512") => "SHA512",
        Some(_) => return None,
    };
    let digits: u32 = setting(TIME_OTP_LENGTH).map_or(Some(6), |text| text.parse().ok())?;
    let period: u64 = setting(TIME_OTP_PERIOD).map_or(Some(30), |text| text.parse().ok())?;
    let secret = base32(&secret);
    let mut uri = Zeroizing::new(String::with_capacity(secret.len() + 96));
    uri.push_str("otpauth://totp/KeePass?secret=");
    uri.push_str(&secret);
    for (name, value) in [
        ("&algorithm=", algorithm.to_owned()),
        ("&digits=", digits.to_string()),
        ("&period=", period.to_string()),
    ] {
        uri.push_str(name);
        uri.push_str(&value);
    }
    for name in
        TIME_OTP_SECRETS
            .iter()
            .chain(&[TIME_OTP_ALGORITHM, TIME_OTP_LENGTH, TIME_OTP_PERIOD])
    {
        if let Some((name, value)) = fields.remove_entry(*name) {
            drop((Zeroizing::new(name), text(value)));
        }
    }
    Some(uri)
}

/// One entry's document and title, built from its fields.
fn document_of(
    mut fields: std::collections::HashMap<String, Value<String>>,
) -> (Document, Option<Zeroizing<String>>) {
    let time_otp_link = if fields.contains_key("otp") {
        None
    } else {
        time_otp(&mut fields)
    };
    let mut title = None;
    let mut standard = Vec::new();
    let mut custom = Vec::new();
    for (name, value) in fields {
        let name = Zeroizing::new(name);
        let value = text(value);
        if name.as_str() == TITLE {
            title = Some(value);
        } else if let Some(order) = STANDARD
            .iter()
            .position(|(keepass, _, _)| *keepass == name.as_str())
        {
            if !value.is_empty() {
                standard.push((order, value));
            }
        } else {
            custom.push((name, Kind::Secret, value));
        }
    }
    if let (Some(uri), Some(order)) = (
        time_otp_link,
        STANDARD.iter().position(|(_, _, kind)| *kind == Kind::Totp),
    ) {
        standard.push((order, uri));
    }
    standard.sort_by_key(|(order, _)| *order);
    custom.sort_by(|(a, _, _), (b, _, _)| a.as_str().cmp(b.as_str()));
    let mut document = Document::default();
    for (order, value) in standard {
        if let Some((_, name, kind)) = STANDARD.get(order) {
            document.insert((*name).to_owned(), *kind, value);
        }
    }
    for (name, kind, value) in custom {
        let free = document.free_name(&name);
        document.insert(free, kind, value);
    }
    (document, title)
}

/// Every entry outside the recycle bin with the folder segments above it,
/// in the file's order, and how many entries the recycle bin holds.
fn entries(database: &keepass::Database) -> (Vec<(EntryId, Vec<String>)>, usize) {
    let recycle_bin = database.recycle_bin().map(|group| group.id());
    let mut found = Vec::new();
    let mut recycled = 0;
    let mut pending: Vec<(GroupId, Vec<String>, bool)> =
        vec![(database.root().id(), Vec::new(), false)];
    while let Some((id, folders, in_bin)) = pending.pop() {
        let Some(group) = database.group(id) else {
            continue;
        };
        let in_bin = in_bin || recycle_bin == Some(id);
        for entry in group.entry_ids() {
            if in_bin {
                recycled += 1;
            } else {
                found.push((entry, folders.clone()));
            }
        }
        let children: Vec<GroupId> = group.group_ids().collect();
        for child in children.into_iter().rev() {
            let mut inner = folders.clone();
            if let Some(name) = database.group(child).map(|child| segment(&child.name)) {
                inner.push(name);
            }
            pending.push((child, inner, in_bin));
        }
    }
    (found, recycled)
}

/// What `database` saves beside the keys already `taken`. Each entry's
/// fields move out of the database as they are read.
pub(super) fn plan(
    database: &mut keepass::Database,
    taken: BTreeSet<String>,
) -> Result<Plan, KeepassError> {
    let (found, recycle_bin) = entries(database);
    let mut keys = Keys {
        taken,
        renamed: Vec::new(),
    };
    let mut summary = Summary {
        recycle_bin,
        ..Summary::default()
    };
    let mut planned = Vec::new();
    let mut attachments = HashMap::new();
    for (id, folders) in found {
        let Some(mut entry) = database.entry_mut(id) else {
            continue;
        };
        let fields = std::mem::take(&mut entry.fields);
        if entry
            .history
            .as_ref()
            .is_some_and(|history| !history.get_entries().is_empty())
        {
            summary.with_history += 1;
        }
        let mut files: Vec<_> = entry
            .as_ref()
            .attachments_named()
            .map(|(name, attachment)| {
                (
                    name.to_owned(),
                    attachments
                        .entry(attachment.id())
                        .or_insert_with(|| {
                            AttachmentBytes(Arc::new(Zeroizing::new(attachment.data.get().clone())))
                        })
                        .clone(),
                )
            })
            .collect();
        files.sort_by(|(a, _), (b, _)| a.cmp(b));
        let (document, title) = document_of(fields);
        let title = title
            .as_deref()
            .map_or_else(|| UNTITLED.to_owned(), |title| segment(title.as_str()));
        let wanted = path(&folders, &title);
        let mut taken = BTreeSet::new();
        let mut attached = Vec::with_capacity(files.len());
        for (name, bytes) in files {
            attached.push(PlannedFile {
                field: document.file_field(&mut taken),
                name: file_name(&name)?,
                bytes,
            });
        }
        let document = document.into_document();
        match document.encode() {
            Ok(value) => planned.push(Planned {
                key: keys.claim(wanted)?,
                document,
                value,
                files: attached,
            }),
            Err(Refusal::ValueTooLarge) => {
                // Its files go with it.
                summary.too_large.push(wanted);
                summary.too_large_attachments += attached.len();
            }
            Err(refusal) => return Err(KeepassError::Document(refusal)),
        }
    }
    let saved = planned.iter().map(|entry| &entry.key);
    summary.folders = saved
        .flat_map(|key| {
            let key = key.as_str();
            key.match_indices('/')
                .map(move |(at, _)| key.get(..at).unwrap_or_default().to_owned())
        })
        .collect::<BTreeSet<_>>()
        .len();
    summary.entries = planned.len();
    summary.attachments = planned.iter().map(|entry| entry.files.len()).sum();
    summary.renamed = keys.renamed;
    Ok(Plan {
        entries: planned,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_binary_references_share_one_wiped_buffer() {
        let credentials = super::super::Credentials::Password(super::super::KeepassPassword(
            Zeroizing::new("a friendly KeePass password".to_owned()),
        ));
        let plan = super::super::open(
            include_bytes!("../../tests/fixtures/keepass/attachments.kdbx"),
            &credentials,
            BTreeSet::new(),
        )
        .unwrap();
        let copies: Vec<_> = plan
            .entries
            .iter()
            .flat_map(|entry| &entry.files)
            .filter(|file| !file.bytes.as_ref().is_empty())
            .map(|file| &file.bytes.0)
            .collect();
        assert_eq!(copies.len(), 3);
        assert!(copies.iter().all(|bytes| Arc::ptr_eq(copies[0], bytes)));
    }

    #[test]
    fn a_name_becomes_one_visible_segment() {
        assert_eq!(segment("Gmail"), "Gmail");
        assert_eq!(segment("VPN/Office"), "VPN-Office");
        assert_eq!(segment("Wi\u{200b}Fi"), "Wi-Fi");
        assert_eq!(segment("Old\tStuff\n"), "Old Stuff");
        assert_eq!(segment("  spaced  "), "spaced");
        assert_eq!(segment("bell\u{7}"), "bell-");
        for empty in ["", "   ", ".", "..", "\t"] {
            assert_eq!(segment(empty), UNTITLED, "{empty:?}");
        }
        // Decomposed text, as macOS names often are, is composed.
        assert_eq!(segment("Cafe\u{301}"), "Caf\u{e9}");
        let long = "é".repeat(SEGMENT_BYTES);
        let cut = segment(&long);
        assert!(cut.len() <= SEGMENT_BYTES);
        assert!(cut.chars().all(|character| character == 'é'));
        for name in [
            "VPN/Office",
            "Wi\u{200b}Fi",
            "\u{202e}evil",
            "a\u{0}b",
            "Cafe\u{301}",
        ] {
            assert!(EntryPath::canonical(segment(name)).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn a_long_key_drops_its_outer_folders() {
        assert_eq!(path(&[], "Bank"), "Bank");
        assert_eq!(
            path(&["Work".into(), "Email".into()], "Gmail"),
            "Work/Email/Gmail"
        );
        let folder = "f".repeat(SEGMENT_BYTES);
        let folders = vec![folder.clone(), folder.clone(), folder.clone()];
        let joined = path(&folders, "leaf");
        assert!(joined.len() <= PATH_BYTES, "{}", joined.len());
        assert_eq!(joined, format!("{folder}/{folder}/leaf"));
    }

    #[test]
    fn a_taken_key_gets_the_next_from_keepass_name() {
        let mut keys = Keys {
            taken: ["Bank".to_owned(), "Bank (from KeePass)".to_owned()].into(),
            renamed: Vec::new(),
        };
        assert_eq!(keys.claim("Bank".into()).unwrap(), "Bank (from KeePass 2)");
        assert_eq!(keys.claim("Bank".into()).unwrap(), "Bank (from KeePass 3)");
        assert_eq!(keys.claim("Mail".into()).unwrap(), "Mail");
        assert_eq!(keys.claim("Mail".into()).unwrap(), "Mail (from KeePass)");
        let longest = "k".repeat(PATH_BYTES);
        for _ in 0..12 {
            keys.claim(longest.clone()).unwrap();
        }
        assert_eq!(
            keys.renamed
                .iter()
                .take(3)
                .map(|renamed| (renamed.from.as_str(), renamed.to.as_str()))
                .collect::<Vec<_>>(),
            [
                ("Bank", "Bank (from KeePass 2)"),
                ("Bank", "Bank (from KeePass 3)"),
                ("Mail", "Mail (from KeePass)"),
            ]
        );
    }

    #[test]
    fn standard_fields_take_vor_names_and_kinds_and_custom_ones_keep_theirs() {
        let field = |text: &str| Value::Unprotected(text.to_owned());
        let fields = [
            ("Title", field("Gmail")),
            ("UserName", field("ada")),
            ("Password", Value::protected("hunter2".to_owned())),
            ("URL", field("")),
            ("Notes", field("")),
            ("otp", Value::protected("JBSWY3DPEHPK3PXP".to_owned())),
            ("PIN", field("1234")),
            ("Recovery", Value::protected("r1".to_owned())),
            ("Username", field("custom")),
            ("type", field("note")),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect();
        let (document, title) = document_of(fields);
        assert_eq!(title.as_deref().map(String::as_str), Some("Gmail"));
        assert_eq!(
            document.into_json(),
            serde_json::json!({"fields": [
                {"name": "Username", "kind": "plain", "value": "ada"},
                {"name": "Password", "kind": "secret", "value": "hunter2"},
                {"name": "2FA", "kind": "totp", "value": "JBSWY3DPEHPK3PXP"},
                {"name": "PIN", "kind": "secret", "value": "1234"},
                {"name": "Recovery", "kind": "secret", "value": "r1"},
                {"name": "Username (KeePass)", "kind": "secret", "value": "custom"},
                {"name": "type", "kind": "secret", "value": "note"},
            ], "files": []})
        );
    }

    #[test]
    fn keepass_2_time_otp_fields_become_one_otpauth_link() {
        let fields = |pairs: &[(&str, &str)]| -> std::collections::HashMap<String, Value<String>> {
            pairs
                .iter()
                .map(|(name, text)| ((*name).to_owned(), Value::Unprotected((*text).to_owned())))
                .collect()
        };
        let totp = |pairs: &[(&str, &str)]| {
            let (document, _) = document_of(fields(pairs));
            document.into_json()
        };
        let code = |link: String| serde_json::json!({"fields": [{"name": "2FA", "kind": "totp", "value": link}], "files": []});
        // RFC 6238's seed, "12345678901234567890", in each encoding.
        let link = "otpauth://totp/KeePass?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        for secret in [
            (
                "TimeOtp-Secret-Base32",
                "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ",
            ),
            (
                "TimeOtp-Secret-Hex",
                "3132333435363738393031323334353637383930",
            ),
            ("TimeOtp-Secret-Base64", "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA="),
            ("TimeOtp-Secret", "12345678901234567890"),
        ] {
            assert_eq!(
                totp(&[secret]),
                code(format!("{link}&algorithm=SHA1&digits=6&period=30")),
                "{secret:?}"
            );
        }
        assert_eq!(
            totp(&[
                ("TimeOtp-Secret-Base32", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
                ("TimeOtp-Algorithm", "HMAC-SHA-256"),
                ("TimeOtp-Length", "8"),
                ("TimeOtp-Period", "60"),
            ]),
            code(format!("{link}&algorithm=SHA256&digits=8&period=60"))
        );
        // KeePassXC's field wins, and settings Vor cannot read stay as they are.
        assert_eq!(
            totp(&[("otp", "JBSWY3DPEHPK3PXP"), ("TimeOtp-Secret", "x")]),
            serde_json::json!({"fields": [
                {"name": "2FA", "kind": "totp", "value": "JBSWY3DPEHPK3PXP"},
                {"name": "TimeOtp-Secret", "kind": "secret", "value": "x"},
            ], "files": []})
        );
        assert_eq!(
            totp(&[("TimeOtp-Secret", "x"), ("TimeOtp-Algorithm", "MD5")]),
            serde_json::json!({"fields": [
                {"name": "TimeOtp-Algorithm", "kind": "secret", "value": "MD5"},
                {"name": "TimeOtp-Secret", "kind": "secret", "value": "x"},
            ], "files": []})
        );
        // Each 5-byte group is eight characters, and a partial one is unpadded.
        assert_eq!(base32(b"f").as_str(), "MY");
        assert_eq!(base32(b"foobar").as_str(), "MZXW6YTBOI");
    }

    #[test]
    fn an_attachment_name_is_safe_on_every_system() {
        let name = |text: &str| file_name(text).unwrap().as_str().to_owned();
        assert_eq!(name("office.ovpn"), "office.ovpn");
        assert_eq!(name("a/b\\c:d?.txt"), "a-b-c-d-.txt");
        assert_eq!(name("trailing. "), "trailing");
        assert_eq!(name("CON.txt"), ATTACHMENT);
        assert_eq!(name(""), UNTITLED);
    }
}
