//! XML (de)serialization for KeePass databases.
//!
//! This module provides types that mirror the ones in `crate::db`, but are tailored to closely fit
//! the XML structure of KeePass databases for easy `#[derive(Serialize, Deserialize)]`.
//!
//! See <https://keepass.info/help/download/KDBX_XML.xsd> for an XML schema.

pub mod custom_serde;
pub mod entry;
pub mod group;
pub mod meta;
mod protected;
pub mod tags;
pub mod times;
pub mod timestamp;

use serde::{Deserialize, Serialize, Serializer};

use base64::{engine::general_purpose as base64_engine, Engine as _};
use std::collections::{HashMap, HashSet};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    crypt::ciphers::Cipher,
    db::{DatabaseOpenError, GroupId, LimitExceeded, OpenLimits, Value},
    format::xml_db::{
        custom_serde::cs_opt_string, entry::UnprotectError, group::Group, meta::Meta,
        timestamp::Timestamp,
    },
};
#[cfg(feature = "save_kdbx4")]
use crate::{crypt::CryptographyError, db::DatabaseSaveError};

pub fn parse_xml(
    data: &[u8],
    header_attachments: Vec<Value<Vec<u8>>>,
    inner_decryptor: &mut dyn Cipher,
    limits: &OpenLimits,
) -> Result<crate::db::Database, ParseXmlError> {
    check_depth(data, limits.max_xml_depth())?;
    let data = protected::unprotect_xml(data, inner_decryptor)?;
    // Deserializing from the slice borrows the document's text; a reader would copy it through a
    // buffer of its own. KeePass writes the document in UTF-8.
    let kdbx: KeePassFile = quick_xml::de::from_str(std::str::from_utf8(&data)?)?;
    kdbx.xml_to_db(header_attachments, limits)
}

/// Refuse a document that nests deeper than `limit` elements.
///
/// Deserializing groups and their conversion to the database both recurse once per nesting
/// level, so without a bound a deeply nested document overflows the stack, which aborts the
/// process. This pass counts depth with a flat loop before either runs.
fn check_depth(data: &[u8], limit: usize) -> Result<(), ParseXmlError> {
    let too_deep = || ParseXmlError::Limit(LimitExceeded::XmlDepth { limit });
    let mut reader = quick_xml::Reader::from_reader(data);
    let mut depth: usize = 0;
    loop {
        match reader.read_event()? {
            quick_xml::events::Event::Start(_) => {
                depth += 1;
                if depth > limit {
                    return Err(too_deep());
                }
            }
            quick_xml::events::Event::Empty(_) if depth >= limit => return Err(too_deep()),
            quick_xml::events::Event::End(_) => depth = depth.saturating_sub(1),
            quick_xml::events::Event::Eof => return Ok(()),
            _ => {}
        }
    }
}

/// Errors that can occur during parsing of the inner XML database of a KDBX file
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ParseXmlError {
    /// Errors related to XML deserialization or serialization.
    #[error("Error parsing XML inside KDBX: {0}")]
    Xml(#[from] quick_xml::DeError),

    /// The document is not UTF-8
    #[error("XML inside KDBX is not UTF-8: {0}")]
    Encoding(#[from] std::str::Utf8Error),

    /// Errors in the XML syntax, found while checking how deeply the document nests
    #[error("Error reading XML inside KDBX: {0}")]
    Syntax(#[from] quick_xml::Error),

    /// The document goes past a bound in [OpenLimits][crate::db::OpenLimits]
    #[error(transparent)]
    Limit(LimitExceeded),

    /// Errors related to unprotecting entries, such as decryption failures or unsupported
    /// encryption methods.
    #[error("Error unprotecting entry: {0}")]
    Unprotect(#[from] UnprotectError),

    /// Two attachments have the same ID, in the inner header and `Meta/Binaries` or twice in
    /// `Meta/Binaries`.
    #[error("Attachment ID {0} is used more than once")]
    DuplicateAttachmentId(usize),
}

impl ParseXmlError {
    /// This error as a [DatabaseOpenError]: a limit stays a limit, whatever the format, and every
    /// other error is wrapped by `format`.
    pub(crate) fn into_open_error(
        self,
        format: impl FnOnce(ParseXmlError) -> DatabaseOpenError,
    ) -> DatabaseOpenError {
        match self {
            ParseXmlError::Limit(limit)
            | ParseXmlError::Unprotect(UnprotectError::Limit(limit)) => {
                DatabaseOpenError::Limit(limit)
            }
            error => format(error),
        }
    }
}

#[cfg(feature = "save_kdbx4")]
#[allow(clippy::type_complexity)]
pub fn to_xml(
    db: &crate::db::Database,
    inner_encryptor: &mut dyn Cipher,
) -> Result<(Vec<u8>, Vec<crate::db::Value<Vec<u8>>>), DatabaseSaveError> {
    // The file refers to attachments by their position in the inner header,
    // so the IDs must run 0..n; removing an attachment leaves a gap.
    let renumbered;
    let db = if db.has_dense_attachment_ids() {
        db
    } else {
        renumbered = db.with_dense_attachment_ids();
        &renumbered
    };
    let kdbx = KeePassFile::db_to_xml(db, inner_encryptor)?;
    let xml = quick_xml::se::to_string_with_root("KeePassFile", &kdbx)?
        .as_bytes()
        .to_vec();

    let mut attachments: Vec<(usize, Value<Vec<u8>>)> = db
        .attachments
        .iter()
        .map(|(id, attachment)| (id.id(), attachment.data.clone()))
        .collect();

    attachments.sort_by_key(|(id, _)| *id);

    let attachments = attachments.into_iter().map(|(_, data)| data).collect();

    Ok((xml, attachments))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct KeePassFile {
    meta: Meta,
    root: Root,
}

impl KeePassFile {
    /// Convert from XML representation, with its protected values already decrypted, to database
    /// representation.
    fn xml_to_db(
        mut self,
        header_attachments: Vec<Value<Vec<u8>>>,
        limits: &OpenLimits,
    ) -> Result<crate::db::Database, ParseXmlError> {
        let mut db = crate::db::Database::new_with_root_id(GroupId::from_uuid(self.root.group.uuid.0));

        let mut attachments = HashMap::new();

        // convert header attachments (KDBX4-style) to database attachments
        // moved rather than cloned, so no copy of an attachment outlives the database
        for (i, header_attachment) in header_attachments.into_iter().enumerate() {
            let attachment = crate::db::Attachment {
                id: crate::db::AttachmentId::new(i),
                entries: HashSet::new(),
                data: header_attachment,
            };
            attachments.insert(attachment.id, attachment);
        }

        // convert XML attachments (KDBX3-style) to database attachments
        if let Some(binaries) = self.meta.binaries.take() {
            for binary in binaries.binaries {
                // Entries point at the pool by the ID attribute (`<Value Ref="N"/>`),
                // so the attachment has to keep that ID.
                let id = crate::db::AttachmentId::new(binary.id);
                if attachments.contains_key(&id) {
                    return Err(ParseXmlError::DuplicateAttachmentId(binary.id));
                }
                let data = binary.xml_to_db(limits)?;

                attachments.insert(
                    id,
                    crate::db::Attachment {
                        id,
                        entries: HashSet::new(),
                        data,
                    },
                );
            }
        }

        let custom_icons = self
            .meta
            .custom_icons
            .take()
            .map(|ci| {
                ci.icons
                    .into_iter()
                    .map(|icon| {
                        let ci: crate::db::CustomIcon = icon.into();
                        (ci.id, ci)
                    })
                    .collect()
            })
            .unwrap_or_default();

        db.meta = self.meta.into();

        db.deleted_objects = self
            .root
            .deleted_objects
            .map(|del_objs| {
                del_objs
                    .objects
                    .into_iter()
                    .map(|obj| (obj.uuid.0, obj.deletion_time.map(|ts| ts.time)))
                    .collect()
            })
            .unwrap_or_default();

        self.root
            .group
            .xml_to_db_handle(db.root_mut(), &attachments, &custom_icons)?;

        db.attachments = attachments;
        db.custom_icons = custom_icons;

        // Populate Attachment back-reference sets from the entries that refer to them, current
        // versions and history alike. Without them, removing an attachment from one version
        // would drop the data every other version and entry still uses.
        let entry_ids: Vec<crate::db::EntryId> = db.entries.keys().copied().collect();
        for entry_id in entry_ids {
            let attachment_ids = db.entry_attachment_ids(entry_id);
            db.sync_attachment_refs(entry_id, attachment_ids);
        }

        // Re-populate CustomIcon back-reference sets.
        //
        // The XML parser creates CustomIcon values with empty `entries` and `groups` sets
        // because icon data and entry/group data live in separate parts of the XML file.
        // We perform a single pass here to reconstruct all back-references from the icon
        // fields that were already set on each entry and group during xml_to_db_handle.
        let entry_ids: Vec<crate::db::EntryId> = db.entries.keys().copied().collect();
        for entry_id in entry_ids {
            // current version
            if let Some(crate::db::Icon::Custom(icon_id)) =
                db.entries.get(&entry_id).and_then(|e| e.icon.as_ref())
            {
                if let Some(icon) = db.custom_icons.get_mut(icon_id) {
                    icon.entries.insert((entry_id, None));
                }
            }

            // historical versions
            if let Some(entry) = db.entries.get(&entry_id) {
                let history_len = entry.history.as_ref().map_or(0, |h| h.entries.len());

                for i in 0..history_len {
                    #[allow(clippy::indexing_slicing)]
                    // We just checked that the index is in bounds
                    if let Some(crate::db::Icon::Custom(icon_id)) = entry
                        .history
                        .as_ref()
                        .and_then(|h| h.entries[i].icon.as_ref())
                    {
                        if let Some(icon) = db.custom_icons.get_mut(icon_id) {
                            icon.entries.insert((entry_id, Some(i)));
                        }
                    }
                }
            }
        }

        let group_ids: Vec<crate::db::GroupId> = db.groups.keys().copied().collect();
        for group_id in group_ids {
            if let Some(crate::db::Icon::Custom(icon_id)) =
                db.groups.get(&group_id).and_then(|g| g.icon.as_ref())
            {
                if let Some(icon) = db.custom_icons.get_mut(icon_id) {
                    icon.groups.insert(group_id);
                }
            }
        }

        Ok(db)
    }

    /// Convert from database representation to XML representation.
    #[cfg(feature = "save_kdbx4")]
    fn db_to_xml(
        db: &crate::db::Database,
        inner_cipher: &mut dyn Cipher,
    ) -> Result<Self, CryptographyError> {
        use crate::format::xml_db::meta::Icon;

        let group = Group::db_to_xml(db.root(), inner_cipher)?;

        let mut meta: Meta = db.meta.clone().into();
        meta.custom_icons.get_or_insert_default().icons =
            db.custom_icons.values().cloned().map(Icon::from).collect();

        let deleted_objects = if db.deleted_objects.is_empty() {
            None
        } else {
            Some(DeletedObjects {
                objects: db
                    .deleted_objects
                    .iter()
                    .map(|(uuid, deletion_time)| DeletedObject {
                        uuid: UUID(*uuid),
                        deletion_time: deletion_time.map(Timestamp::from),
                    })
                    .collect(),
            })
        };

        Ok(KeePassFile {
            meta,
            root: Root {
                group,
                deleted_objects,
            },
        })
    }
}

/// A UUID deserialized from a Base64 string.
#[allow(clippy::upper_case_acronyms)] // Keep the name consistent with KeePass XML schema
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct UUID(Uuid);

impl<'de> Deserialize<'de> for UUID {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let input = String::deserialize(deserializer)?;

        let v = base64_engine::STANDARD
            .decode(input)
            .map_err(serde::de::Error::custom)?;

        let uuid = Uuid::from_slice(&v).map_err(serde::de::Error::custom)?;
        Ok(UUID(uuid))
    }
}

impl Serialize for UUID {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let b64 = base64_engine::STANDARD.encode(self.0.as_bytes());
        serializer.serialize_str(&b64)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Root {
    #[serde(rename = "Group")]
    pub group: Group,

    #[serde(default, rename = "DeletedObjects")]
    pub deleted_objects: Option<DeletedObjects>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeletedObjects {
    #[serde(default, rename = "DeletedObject")]
    pub objects: Vec<DeletedObject>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeletedObject {
    #[serde(rename = "UUID")]
    uuid: UUID,

    #[serde(
        default,
        rename = "DeletionTime",
        alias = "deletion_time",
        with = "cs_opt_string"
    )]
    deletion_time: Option<Timestamp>,
}

#[allow(clippy::unwrap_used)]
#[cfg(test)]
mod tests {

    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Test<T>(T);

    /// A database whose only entry carries `history`, parsed with a plain inner stream.
    fn with_history(history: &str) -> Result<crate::db::Database, ParseXmlError> {
        let xml = format!(
            "<KeePassFile><Meta></Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name>\
             <Entry><UUID>AQEBAQEBAQEBAQEBAQEBAQ==</UUID>\
             <String><Key>Title</Key><Value>current</Value></String>{}</Entry>\
             </Group></Root></KeePassFile>",
            history
        );
        parse_xml(
            xml.as_bytes(),
            Vec::new(),
            &mut crate::crypt::ciphers::PlainCipher,
            &OpenLimits::default(),
        )
    }

    #[test]
    fn a_history_version_is_kept_under_its_entry_whatever_its_uuid() {
        let db = with_history(
            "<History><Entry><UUID>AgICAgICAgICAgICAgICAg==</UUID>\
             <String><Key>Title</Key><Value>older</Value></String>\
             <History><Entry><UUID>AwMDAwMDAwMDAwMDAwMDAw==</UUID>\
             <String><Key>Title</Key><Value>nested</Value></String></Entry></History>\
             </Entry></History>",
        )
        .unwrap();
        let entry = db.iter_all_entries().next().unwrap();
        assert_eq!(entry.get_title(), Some("current"));
        let history = entry.history.as_ref().unwrap().get_entries();
        assert_eq!(history.len(), 1);
        let older = history.first().unwrap();
        assert_eq!(older.get_title(), Some("older"));
        assert!(older.history.is_none());
    }

    /// A database whose root group holds `depth` nested groups.
    fn nested(depth: usize) -> String {
        let group = "<Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>g</Name>";
        format!(
            "<KeePassFile><Meta></Meta><Root>{}{}</Root></KeePassFile>",
            group.replace("AAAAAAAAAAAAAAAAAAAAAA==", "AQEBAQEBAQEBAQEBAQEBAQ=="),
            (0..depth)
                .map(|level| group.replace(
                    "AAAAAAAAAAAAAAAAAAAAAA==",
                    &base64_engine::STANDARD.encode(((level + 2) as u128).to_le_bytes())
                ))
                .collect::<String>()
                + &"</Group>".repeat(depth + 1)
        )
    }

    #[test]
    fn nesting_up_to_the_default_limit_parses_on_a_small_stack() {
        // Root, KeePassFile and the root group take three levels; each group and its name a
        // fourth at the innermost.
        let xml = nested(OpenLimits::DEFAULT_MAX_XML_DEPTH - 4);
        let parsed = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || {
                parse_xml(
                    xml.as_bytes(),
                    Vec::new(),
                    &mut crate::crypt::ciphers::PlainCipher,
                    &OpenLimits::default(),
                )
                .map(|db| db.num_groups())
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(parsed.unwrap(), OpenLimits::DEFAULT_MAX_XML_DEPTH - 3);
    }

    #[test]
    fn nesting_past_the_limit_is_refused_before_it_recurses() {
        for (depth, limit) in [(100_000, OpenLimits::DEFAULT_MAX_XML_DEPTH), (10, 8)] {
            let res = parse_xml(
                nested(depth).as_bytes(),
                Vec::new(),
                &mut crate::crypt::ciphers::PlainCipher,
                &OpenLimits::default().with_max_xml_depth(limit),
            );
            assert!(matches!(
                res,
                Err(ParseXmlError::Limit(LimitExceeded::XmlDepth { limit: l })) if l == limit
            ));
        }
    }

    #[test]
    fn a_compressed_attachment_past_the_limit_is_refused() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&[0; 4096]).unwrap();
        let data = base64_engine::STANDARD.encode(gz.finish().unwrap());
        let xml = format!(
            "<KeePassFile><Meta><Binaries><Binary ID=\"0\" Compressed=\"True\">{}</Binary></Binaries></Meta>\
             <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name></Group></Root></KeePassFile>",
            data
        );
        let parse = |limit| {
            parse_xml(
                xml.as_bytes(),
                Vec::new(),
                &mut crate::crypt::ciphers::PlainCipher,
                &OpenLimits::default().with_max_payload_size(limit),
            )
        };
        assert!(parse(4096).is_ok());
        let error = parse(4095).unwrap_err();
        assert!(matches!(
            error.into_open_error(|_| DatabaseOpenError::UnsupportedVersion),
            DatabaseOpenError::Limit(LimitExceeded::PayloadSize { limit: 4095 })
        ));
    }

    #[test]
    fn test_deserialize_uuid() {
        let uuid_str = "AAECAwQFBgcICQoLDA0ODw==";
        let uuid: UUID = quick_xml::de::from_str(uuid_str).unwrap();
        assert_eq!(
            uuid.0.as_bytes(),
            &[
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f
            ]
        );
    }

    #[test]
    fn test_serialize_uuid() {
        let uuid = UUID(Uuid::from_bytes([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ]));
        let serialized = quick_xml::se::to_string(&Test(uuid)).unwrap();
        assert_eq!(serialized, "<Test>AAECAwQFBgcICQoLDA0ODw==</Test>");
    }

    #[test]
    fn test_serialize_deleted_object_deletion_time() {
        let deleted_object = DeletedObject {
            uuid: UUID(Uuid::nil()),
            deletion_time: Some(Timestamp::new_iso8601(
                jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", "2026-08-15T12:34:56")
                    .unwrap(),
            )),
        };

        let serialized =
            quick_xml::se::to_string_with_root("DeletedObject", &deleted_object).unwrap();

        assert!(serialized.contains("<DeletionTime>"));
        assert!(!serialized.contains("<deletion_time>"));
    }

    fn parse_binaries(
        binaries: &str,
        header_attachments: Vec<Value<Vec<u8>>>,
    ) -> Result<crate::db::Database, ParseXmlError> {
        let xml = format!(
            "<KeePassFile><Meta><Binaries>{binaries}</Binaries></Meta><Root><Group>\
             <UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID><Name></Name></Group></Root></KeePassFile>"
        );
        let mut cipher = crate::config::InnerCipherConfig::Plain.get_cipher(&[]).unwrap();
        parse_xml(xml.as_bytes(), header_attachments, &mut *cipher, &OpenLimits::default())
    }

    #[test]
    fn attachment_ids_are_unique() {
        let header = vec![Value::unprotected(b"header".to_vec())];

        // "eG1s" is "xml"
        let res = parse_binaries(r#"<Binary ID="0">eG1s</Binary>"#, header.clone());
        assert!(matches!(res, Err(ParseXmlError::DuplicateAttachmentId(0))));

        let res = parse_binaries(r#"<Binary ID="1">eG1s</Binary><Binary ID="1">eG1s</Binary>"#, Vec::new());
        assert!(matches!(res, Err(ParseXmlError::DuplicateAttachmentId(1))));

        let db = parse_binaries(r#"<Binary ID="1">eG1s</Binary>"#, header).unwrap();
        let data = |id| {
            db.attachments
                .get(&crate::db::AttachmentId::new(id))
                .map(|a| a.data.get().clone())
        };
        assert_eq!(data(0), Some(b"header".to_vec()));
        assert_eq!(data(1), Some(b"xml".to_vec()));
    }

    /// The protected values of a file are encrypted with one key stream, in the order they have in
    /// the document. pykeepass adds new fields to the end of `<Entry>`, after `<History>`.
    #[test]
    fn protected_values_are_decrypted_in_document_order() {
        let cipher = || {
            crate::config::InnerCipherConfig::ChaCha20
                .get_cipher(b"key")
                .unwrap()
        };

        let mut encryptor = cipher();
        // decrypting and encrypting are the same for a stream cipher
        let mut protect =
            |value: &str| base64_engine::STANDARD.encode(encryptor.decrypt(value.as_bytes()).unwrap());

        let xml = format!(
            r#"<KeePassFile><Meta></Meta><Root><Group>
                <UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID><Name></Name>
                <Entry>
                    <UUID>AAECAwQFBgcICQoLDA0ODw==</UUID>
                    <String><Key>PIN</Key><Value Protected="True">{}</Value></String>
                    <History><Entry>
                        <UUID>AAECAwQFBgcICQoLDA0ODw==</UUID>
                        <String><Key>Password</Key><Value Protected="True">{}</Value></String>
                    </Entry></History>
                    <String><Key>Empty</Key><Value Protected="True"/></String>
                    <Unknown Protected="True">{}</Unknown>
                    <String><Key>Password</Key><Value Protected="True">{}</Value></String>
                </Entry>
            </Group></Root></KeePassFile>"#,
            protect("1234"),
            protect("old password"),
            protect("not read"),
            protect("new password"),
        );

        // with and without a byte order mark
        for xml in [xml.clone(), format!("\u{feff}{xml}")] {
            let db = parse_xml(xml.as_bytes(), Vec::new(), &mut *cipher(), &OpenLimits::default()).unwrap();
            let entry = db.entries.values().next().unwrap();

            assert_eq!(entry.get("PIN"), Some("1234"));
            assert_eq!(entry.get("Empty"), Some(""));
            assert_eq!(entry.get("Password"), Some("new password"));
            assert!(entry.fields.get("Password").unwrap().is_protected());

            let old = &entry.history.as_ref().unwrap().entries[0];
            assert_eq!(old.get("Password"), Some("old password"));
        }
    }

    #[test]
    fn test_deserialize_legacy_deleted_object_deletion_time() {
        let deleted_object: DeletedObject = quick_xml::de::from_str(
            "<DeletedObject><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><deletion_time>2026-08-15T12:34:56Z</deletion_time></DeletedObject>",
        )
        .unwrap();

        assert!(deleted_object.deletion_time.is_some());
    }

    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn test_serialize_deletion_time_mode() {
        let xml = r#"<KeePassFile>
            <Meta></Meta>
            <Root>
               <Group><UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID><Name></Name></Group>
               <DeletedObjects>
                   <DeletedObject>
                       <UUID>30lsaI9KSYefuJb0PHSRiw==</UUID>
                       <DeletionTime>io8Y4g4AAAA=</DeletionTime>
                   </DeletedObject>
               </DeletedObjects>
            </Root>
        </KeePassFile>"#;
        let mut cipher = crate::config::InnerCipherConfig::Plain
            .get_cipher(&[])
            .unwrap();
        let db = parse_xml(
            xml.as_bytes(),
            Vec::new(),
            &mut *cipher,
            &OpenLimits::default(),
        )
        .unwrap();
        let kdbx = KeePassFile::db_to_xml(&db, &mut *cipher).unwrap();
        let xml = quick_xml::se::to_string_with_root("DeletedObjects", &kdbx.root.deleted_objects)
            .unwrap();
        assert!(xml.contains("<DeletionTime>io8Y4g4AAAA=</DeletionTime>"));
    }
}
