//! The one classification of vault values. An entry at an ordinary key is
//! a document: its fields, each plain, secret or a one-time code, and its
//! files, each a file the file layer describes, both in display order. An entry at a member's
//! holdings key lists the files that member helps share, which only the
//! file layer writes (`vor_files::payload::Held`). Every reader and writer
//! in the app goes through here.
//!
//! A document is held only as a [`Document`], whose every string is wiped
//! when it is dropped, and encoded into a buffer of exactly its
//! size, so neither a decoded document nor its encoding leaves a copy behind.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::refusal::Refusal;
use serde::{de, ser::SerializeMap, ser::SerializeSeq, Deserialize, Serialize};
use vor_core::vault::{EntryPath, EntryValue};
use vor_files::payload::{Held, SignedDescriptor};
use zeroize::Zeroizing;

pub enum Value {
    Document(Document),
    /// A member's holdings: the files it helps share.
    Holdings,
    /// Not a supported document.
    Damaged,
}

/// What the entry at `name` holds in `value`.
#[must_use]
pub fn classify(name: &EntryPath, value: &EntryValue) -> Value {
    match Held::of(name, value.as_bytes()) {
        Held::Damaged => Value::Damaged,
        Held::Holdings(_) => Value::Holdings,
        Held::Fields(_) => {
            Document::decode(value.as_bytes()).map_or(Value::Damaged, Value::Document)
        }
    }
}

/// `document` encoded as the entry `name` keeps it, once it reads back as a
/// document: the file layer's decoder ([`classify`]) is the one place the
/// shape's rules live, so a draft that breaks one (a name used twice, two
/// one-time codes) is refused before anything is written.
///
/// # Errors
/// Returns an error if encoding fails, the value is too large, or the
/// document violates the file layer’s field and document rules.
pub fn checked(name: &EntryPath, document: &Document) -> Result<EntryValue, Refusal> {
    let encoded = document.encode()?;
    match classify(name, &encoded) {
        Value::Document(_) => Ok(encoded),
        // The refusal names the rule the draft broke, by the decoder's own
        // test of a `json` field's text.
        Value::Holdings | Value::Damaged
            if document.fields.iter().any(|field| {
                field.kind == Kind::Json && !vor_files::payload::is_json_text(field.value())
            }) =>
        {
            Err(Refusal::JsonField)
        }
        Value::Holdings | Value::Damaged => Err(Refusal::FieldNames),
    }
}

/// The JSON value `text` laid out for reading: one member or item a line,
/// two spaces a level, every string exactly as written. Text that is not
/// one JSON value is given back as it is.
#[must_use]
pub fn pretty_json(text: &str) -> Zeroizing<String> {
    fn line(out: &mut String, depth: usize) {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    }
    if !vor_files::payload::is_json_text(text) {
        return Zeroizing::new(text.to_owned());
    }
    let Some(capacity) = text
        .len()
        .checked_mul(4)
        .and_then(|size| size.checked_add(64))
    else {
        return Zeroizing::new(text.to_owned());
    };
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    let mut chars = text.trim().chars().peekable();
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '{' | '[' => {
                while chars.peek().is_some_and(|next| next.is_whitespace()) {
                    chars.next();
                }
                let close = if c == '{' { '}' } else { ']' };
                out.push(c);
                if chars.peek() == Some(&close) {
                    chars.next();
                    out.push(close);
                } else {
                    let Some(next_depth) = depth.checked_add(1) else {
                        return Zeroizing::new(text.to_owned());
                    };
                    depth = next_depth;
                    line(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                line(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(c);
                line(&mut out, depth);
            }
            ':' => out.push_str(": "),
            c if c.is_whitespace() => {}
            c => out.push(c),
        }
    }
    out
}

/// Text in a document, wiped when dropped. It cannot be implicitly serialized.
/// ```compile_fail
/// let secret = vor_app::values::Text::from("secret");
/// let _ = serde_json::to_string(&secret);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Text(Zeroizing<String>);

impl Ord for Text {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for Text {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Text {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The text, to hand on as it is.
    #[must_use]
    pub fn into_inner(self) -> Zeroizing<String> {
        self.0
    }
}

impl From<Zeroizing<String>> for Text {
    fn from(text: Zeroizing<String>) -> Self {
        Self(text)
    }
}

impl From<&str> for Text {
    fn from(text: &str) -> Self {
        Self(Zeroizing::new(text.to_owned()))
    }
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl de::Visitor<'_> for Visitor {
            type Value = Text;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("text")
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Text, E> {
                Ok(Text::from(text))
            }
            fn visit_string<E: de::Error>(self, text: String) -> Result<Text, E> {
                Ok(Text(Zeroizing::new(text)))
            }
        }
        decoder.deserialize_str(Visitor)
    }
}

/// How a field shows: plain text anyone with the vault open can see and
/// search, a secret that stays out of the page until it is revealed, a
/// one-time code's secret, shown as its current code, or a secret JSON
/// value, such as a script's settings, laid out for reading when revealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Plain,
    Secret,
    Totp,
    Json,
}

impl Kind {
    /// Whether a field of this kind stays out of the page until revealed:
    /// every kind but plain.
    #[must_use]
    pub const fn hidden(self) -> bool {
        !matches!(self, Self::Plain)
    }
}

/// One field of an entry: its name, its kind and its text.
#[derive(Clone, PartialEq)]
pub struct Field {
    name: Text,
    kind: Kind,
    value: Text,
}

impl Field {
    #[must_use]
    pub fn name(&self) -> &Text {
        &self.name
    }

    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    #[must_use]
    pub fn value(&self) -> &str {
        self.value.as_str()
    }
}

/// One file of an entry: its name, and its descriptor as the entry keeps
/// it, wiped when dropped.
#[derive(Clone, PartialEq)]
struct FileItem {
    name: Text,
    descriptor: Json,
}

/// An entry's document: its fields and its files, each in display order.
/// Every string of it is wiped when it is dropped, and it reaches storage
/// only through [`Document::encode`].
/// ```compile_fail
/// let document = vor_app::values::Document::default();
/// let _ = serde_json::to_string(&document);
/// ```
#[derive(Clone, Default, PartialEq)]
pub struct Document {
    fields: Vec<Field>,
    files: Vec<FileItem>,
}

impl Document {
    /// The document `bytes` encode, once the file layer accepted its shape
    /// ([`classify`] checks that first).
    fn decode(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice::<StoredShape>(bytes)
            .ok()
            .map(StoredShape::into_document)
    }

    /// Encode the document as the vault keeps it.
    ///
    /// # Errors
    /// Returns an error if JSON encoding fails or exceeds the entry value limit.
    pub fn encode(&self) -> Result<EntryValue, Refusal> {
        let mut bytes = exact_json(&Stored(self), 0).map_err(|_| Refusal::Json)?;
        EntryValue::new(std::mem::take(&mut *bytes)).map_err(|_| Refusal::ValueTooLarge)
    }

    /// The entry's fields, in order.
    #[must_use]
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    /// The field `name`.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|field| field.name.as_str() == name)
    }

    /// The entry's one-time code field, when it has one.
    #[must_use]
    pub fn totp(&self) -> Option<&Field> {
        self.fields.iter().find(|field| field.kind == Kind::Totp)
    }

    /// Whether `name` already names a field or a file of the entry.
    #[must_use]
    pub fn names(&self, name: &str) -> bool {
        self.field(name).is_some() || self.files.iter().any(|file| file.name.as_str() == name)
    }

    /// Every attachment, by its name, in order.
    #[must_use]
    pub fn attachments(&self) -> Vec<(&Text, SignedDescriptor)> {
        self.files
            .iter()
            .filter_map(|file| {
                let bytes = exact_json(&StoredJson(&file.descriptor), 0).ok()?;
                SignedDescriptor::parse(&bytes)
                    .ok()
                    .map(|signed| (&file.name, signed))
            })
            .collect()
    }

    /// This document with its file `name` left out.
    #[must_use]
    pub fn without(mut self, name: &str) -> Self {
        self.files.retain(|file| file.name.as_str() != name);
        self
    }

    /// This document with `signed` attached as the file `name`, after its
    /// other files.
    ///
    /// # Errors
    /// Returns an error if the name is already used or the signed descriptor
    /// cannot be encoded and decoded as JSON.
    pub fn attach(mut self, name: Text, signed: &SignedDescriptor) -> Result<Self, Refusal> {
        if self.names(name.as_str()) {
            return Err(Refusal::KeptField);
        }
        let descriptor = signed
            .encode()
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or(Refusal::Json)?;
        self.files.push(FileItem { name, descriptor });
        Ok(self)
    }

    /// A document of `fields`, for a caller that built them.
    #[must_use]
    pub fn of_fields(fields: impl IntoIterator<Item = (Text, Kind, Text)>) -> Self {
        Self {
            fields: fields
                .into_iter()
                .map(|(name, kind, value)| Field { name, kind, value })
                .collect(),
            files: Vec::new(),
        }
    }
}

// The storage codec's private shapes: the document itself cannot be passed
// to generic serializers or replies.
struct Stored<'a>(&'a Document);

impl Serialize for Stored<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct Fields<'a>(&'a [Field]);
        impl Serialize for Fields<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut list = serializer.serialize_seq(Some(self.0.len()))?;
                for field in self.0 {
                    list.serialize_element(&StoredField(field))?;
                }
                list.end()
            }
        }
        struct StoredField<'a>(&'a Field);
        impl Serialize for StoredField<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut item = serializer.serialize_map(Some(3))?;
                item.serialize_entry("name", self.0.name.as_str())?;
                item.serialize_entry("kind", &self.0.kind)?;
                item.serialize_entry("value", self.0.value.as_str())?;
                item.end()
            }
        }
        struct Files<'a>(&'a [FileItem]);
        impl Serialize for Files<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut list = serializer.serialize_seq(Some(self.0.len()))?;
                for file in self.0 {
                    list.serialize_element(&StoredFile(file))?;
                }
                list.end()
            }
        }
        struct StoredFile<'a>(&'a FileItem);
        impl Serialize for StoredFile<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut item = serializer.serialize_map(Some(2))?;
                item.serialize_entry("name", self.0.name.as_str())?;
                item.serialize_entry("file", &StoredJson(&self.0.descriptor))?;
                item.end()
            }
        }
        let mut document = serializer.serialize_map(Some(2))?;
        document.serialize_entry("fields", &Fields(&self.0.fields))?;
        document.serialize_entry("files", &Files(&self.0.files))?;
        document.end()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredShape {
    fields: Vec<StoredFieldShape>,
    files: Vec<StoredFileShape>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredFieldShape {
    name: Text,
    kind: Kind,
    value: Text,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredFileShape {
    name: Text,
    file: Json,
}

impl StoredShape {
    fn into_document(self) -> Document {
        Document {
            fields: self
                .fields
                .into_iter()
                .map(|field| Field {
                    name: field.name,
                    kind: field.kind,
                    value: field.value,
                })
                .collect(),
            files: self
                .files
                .into_iter()
                .map(|file| FileItem {
                    name: file.name,
                    descriptor: file.file,
                })
                .collect(),
        }
    }
}

/// A JSON value, every string and object key of it wiped when dropped: how
/// a file's descriptor is held between the store and the file layer.
#[derive(Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    Text(Text),
    List(Vec<Json>),
    Object(std::collections::BTreeMap<Text, Json>),
}

// This private adapter is reachable only at the storage codec boundary. The
// domain document itself cannot be passed to generic serializers or replies.
struct StoredJson<'a>(&'a Json);

impl Serialize for StoredJson<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Json::Null => serializer.serialize_unit(),
            Json::Bool(value) => serializer.serialize_bool(*value),
            Json::Number(number) => number.serialize(serializer),
            Json::Text(text) => serializer.serialize_str(text.as_str()),
            Json::List(items) => {
                let mut list = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    list.serialize_element(&StoredJson(item))?;
                }
                list.end()
            }
            Json::Object(fields) => {
                let mut object = serializer.serialize_map(Some(fields.len()))?;
                for (name, value) in fields {
                    object.serialize_entry(name.as_str(), &StoredJson(value))?;
                }
                object.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Json;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a JSON value")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Json, E> {
                Ok(Json::Null)
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Json, E> {
                Ok(Json::Bool(value))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Json, E> {
                Ok(Json::Number(value.into()))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Json, E> {
                Ok(Json::Number(value.into()))
            }
            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Json, E> {
                serde_json::Number::from_f64(value)
                    .map(Json::Number)
                    .ok_or_else(|| E::custom("a finite number"))
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Json, E> {
                Ok(Json::Text(Text::from(text)))
            }
            fn visit_string<E: de::Error>(self, text: String) -> Result<Json, E> {
                Ok(Json::Text(Text(Zeroizing::new(text))))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut items: A) -> Result<Json, A::Error> {
                let mut list = Vec::with_capacity(items.size_hint().unwrap_or(0).min(64));
                while let Some(item) = items.next_element()? {
                    list.push(item);
                }
                Ok(Json::List(list))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
                let mut fields = std::collections::BTreeMap::new();
                while let Some((name, value)) = map.next_entry::<Text, Json>()? {
                    // As JSON readers do, a repeated name keeps its last value.
                    fields.insert(name, value);
                }
                Ok(Json::Object(fields))
            }
        }
        decoder.deserialize_any(Visitor)
    }
}

/// The version a save keeps fields and files from.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keep {
    #[serde(deserialize_with = "crate::decode_revision")]
    pub from: vor_core::vault::RevisionId,
}

/// One field of a draft: typed text, or a field kept from the saved
/// version under this name and kind.
struct DraftField {
    name: Text,
    kind: Kind,
    source: DraftSource,
}

/// A decoded field always has exactly one source.
enum DraftSource {
    Typed(Text),
    Kept(Text),
}

impl<'de> Deserialize<'de> for DraftField {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Shape {
            name: Text,
            kind: Kind,
            #[serde(default)]
            value: Option<Text>,
            #[serde(default)]
            kept: Option<Text>,
        }
        let shape = Shape::deserialize(decoder)?;
        let source = match (shape.value, shape.kept) {
            (Some(value), None) => DraftSource::Typed(value),
            (None, Some(kept)) => DraftSource::Kept(kept),
            _ => return Err(crate::refusal::refuse(Refusal::DraftFields)),
        };
        Ok(Self {
            name: shape.name,
            kind: shape.kind,
            source,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftFile {
    kept: Text,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftShape {
    fields: Vec<DraftField>,
    files: Vec<DraftFile>,
}

/// What a person typed into an entry's form, in order: each field typed or
/// kept from a saved version ([`Keep`]), and the saved files it keeps.
/// Attachments come only from the file layer.
#[derive(Default)]
pub struct Draft(DraftShape);

impl<'de> Deserialize<'de> for Draft {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let shape = DraftShape::deserialize(decoder)
            .map_err(|_| crate::refusal::refuse(Refusal::DraftFields))?;
        // Its text alone already outgrows one vault value.
        let bytes = shape.fields.iter().try_fold(0usize, |total, field| {
            let value = match &field.source {
                DraftSource::Typed(text) => text.as_str().len(),
                DraftSource::Kept(_) => 0,
            };
            total
                .checked_add(field.name.as_str().len())?
                .checked_add(value)
        });
        if bytes.is_none_or(|bytes| bytes > vor_core::vault::MAX_VALUE_BYTES) {
            return Err(crate::refusal::refuse(Refusal::ValueTooLarge));
        }
        Ok(Self(shape))
    }
}

impl Draft {
    /// The draft `json` spells, for a caller that built it as JSON.
    ///
    /// # Errors
    /// Returns an error if JSON is not a valid draft within the value limit.
    pub fn from_json(json: &serde_json::Value) -> Result<Self, serde_json::Error> {
        Self::deserialize(json)
    }

    /// The draft as a document: typed fields as typed (an empty one left
    /// out), kept fields and files carried from `saved`, which must hold
    /// each one.
    ///
    /// # Errors
    /// Returns an error if a kept field or attachment is absent from `saved`,
    /// including when no saved document was supplied.
    pub fn into_document(self, saved: Option<&Document>) -> Result<Document, Refusal> {
        let Self(shape) = self;
        let mut fields = Vec::with_capacity(shape.fields.len());
        for field in shape.fields {
            let value = match field.source {
                DraftSource::Typed(typed) if typed.as_str().is_empty() => continue,
                DraftSource::Typed(typed) => typed,
                DraftSource::Kept(kept) => saved
                    .and_then(|saved| saved.field(kept.as_str()))
                    .map(|found| found.value.clone())
                    .ok_or(Refusal::KeptField)?,
            };
            fields.push(Field {
                name: field.name,
                kind: field.kind,
                value,
            });
        }
        let mut files = Vec::with_capacity(shape.files.len());
        for file in shape.files {
            let found = saved
                .and_then(|saved| {
                    saved
                        .files
                        .iter()
                        .find(|item| item.name.as_str() == file.kept.as_str())
                })
                .ok_or(Refusal::KeptField)?;
            files.push(found.clone());
        }
        Ok(Document { fields, files })
    }
}

/// `value` as JSON in a buffer of exactly its size, with room for `spare`
/// more bytes, wiped when dropped: the encoding is measured first, so the
/// buffer never grows and leaves no earlier copy behind.
///
/// # Errors
/// Returns an error if either serialization pass fails, the measured size
/// plus spare capacity overflows, or the output buffer cannot be allocated.
pub fn exact_json(
    value: &impl Serialize,
    spare: usize,
) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
    exact(|writer| serde_json::to_writer(writer, value), spare)
}

/// What `encode` writes, in a buffer of exactly that size with room for
/// `spare` more bytes: `encode` runs once to count and once to write.
fn exact(
    encode: impl Fn(&mut dyn std::io::Write) -> Result<(), serde_json::Error>,
    spare: usize,
) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or_else(|| std::io::Error::other("encoded JSON is too large"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    encode(&mut count)?;
    let capacity = count
        .0
        .checked_add(spare)
        .ok_or_else(|| serde_json::Error::io(std::io::Error::other("encoded JSON is too large")))?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(capacity).map_err(|_| {
        serde_json::Error::io(std::io::Error::other("encoded JSON cannot be allocated"))
    })?;
    encode(&mut *bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn draft_from_json_refuses_invalid_shape_and_oversized_text() {
        assert!(
            super::Draft::from_json(&serde_json::json!({"fields": false, "files": []})).is_err()
        );
        let too_large = "x".repeat(vor_core::vault::MAX_VALUE_BYTES);
        assert!(super::Draft::from_json(&serde_json::json!({
            "fields": [{"name": "password", "kind": "secret", "value": too_large}],
            "files": []
        }))
        .is_err());
        assert!(super::Draft::from_json(&serde_json::json!({"fields": [], "files": []})).is_ok());
    }

    use super::*;

    #[test]
    fn draft_field_decoding_requires_exactly_one_source() {
        for source in [
            serde_json::json!({}),
            serde_json::json!({"value": "typed", "kept": "saved"}),
            serde_json::json!({"value": null, "kept": null}),
        ] {
            let mut field = serde_json::json!({"name": "Password", "kind": "secret"});
            field
                .as_object_mut()
                .unwrap()
                .extend(source.as_object().unwrap().clone());
            assert!(serde_json::from_value::<DraftField>(field).is_err());
        }
        for source in [
            serde_json::json!({"value": "typed"}),
            serde_json::json!({"kept": "saved"}),
        ] {
            let mut field = serde_json::json!({"name": "Password", "kind": "secret"});
            field
                .as_object_mut()
                .unwrap()
                .extend(source.as_object().unwrap().clone());
            assert!(serde_json::from_value::<DraftField>(field).is_ok());
        }
    }

    #[test]
    fn exact_json_refuses_capacity_overflow() {
        assert!(exact_json(&"secret", usize::MAX).is_err());
        assert!(exact_json(&"secret", usize::try_from(isize::MAX).unwrap()).is_err());
    }

    #[test]
    fn a_document_is_encoded_once_at_its_exact_size_up_to_the_value_bound() {
        let bound = vor_core::vault::MAX_VALUE_BYTES;
        let with = |text: String| {
            Document::of_fields([(Text::from("N"), Kind::Secret, Text::from(text.as_str()))])
        };
        let overhead = with(String::new()).encode().unwrap().as_bytes().len();
        let fits = with("a".repeat(bound - overhead));
        let encoded = fits.encode().unwrap();
        assert_eq!(encoded.as_bytes().len(), bound);
        assert_eq!(
            with("a".repeat(bound - overhead + 1)).encode().unwrap_err(),
            Refusal::ValueTooLarge
        );
    }

    fn key() -> EntryPath {
        EntryPath::new("Work/Mail".into()).unwrap()
    }

    fn stored(json: &serde_json::Value) -> EntryValue {
        EntryValue::new(json.to_string().into_bytes()).unwrap()
    }

    fn document(json: &serde_json::Value) -> Document {
        match classify(&key(), &stored(json)) {
            Value::Document(document) => document,
            _ => panic!("not a document: {json}"),
        }
    }

    fn names(document: &Document) -> Vec<(&str, Kind, &str)> {
        document
            .fields()
            .iter()
            .map(|field| (field.name().as_str(), field.kind(), field.value()))
            .collect()
    }

    /// A `json` field, for a script's settings, is saved only when its text is
    /// one JSON value; the file layer's decoder holds the rule, and the
    /// refusal says plainly which field is not JSON.
    #[test]
    fn a_json_field_is_saved_only_when_its_text_is_json() {
        let with = |text: &str| {
            Document::of_fields([
                (
                    Text::from("Notes"),
                    Kind::Secret,
                    Text::from("{ not json, and fine"),
                ),
                (Text::from("Settings"), Kind::Json, Text::from(text)),
            ])
        };
        let saved = checked(&key(), &with(r#"{"hosts":["a","b"],"retries":3}"#)).unwrap();
        let Value::Document(decoded) = classify(&key(), &saved) else {
            panic!("not a document");
        };
        assert_eq!(decoded.fields()[1].kind(), Kind::Json);
        for refused in ["", "{", "{\"hosts\":}", "hunter2"] {
            assert_eq!(
                checked(&key(), &with(refused)).unwrap_err(),
                Refusal::JsonField,
                "{refused:?}"
            );
        }
        assert_eq!(serde_json::to_value(Kind::Json).unwrap(), "json");
    }

    /// The secure window shows a `json` field's text laid out on lines,
    /// two spaces a level, with every string kept exactly as it was.
    #[test]
    fn a_json_value_is_laid_out_for_reading() {
        assert_eq!(
            pretty_json(r#" {"a":[1, 2],"b":{},"c":"x, {y}: \"z\"","d":[] } "#).as_str(),
            "{\n  \"a\": [\n    1,\n    2\n  ],\n  \"b\": {},\n  \"c\": \"x, {y}: \\\"z\\\"\",\n  \"d\": []\n}"
        );
        assert_eq!(pretty_json("42").as_str(), "42");
    }

    /// A document keeps its fields in their saved order, each with its kind,
    /// and encodes into a buffer of exactly its size that reads back the same.
    #[test]
    fn a_document_keeps_its_fields_in_order_with_their_kinds() {
        let json = serde_json::json!({"fields": [
            {"name": "Username", "kind": "plain", "value": "ada"},
            {"name": "Password", "kind": "secret", "value": "q\"uote é"},
            {"name": "2FA", "kind": "totp", "value": "JBSWY3DPEHPK3PXP"},
        ], "files": []});
        let decoded = document(&json);
        assert_eq!(
            names(&decoded),
            [
                ("Username", Kind::Plain, "ada"),
                ("Password", Kind::Secret, "q\"uote é"),
                ("2FA", Kind::Totp, "JBSWY3DPEHPK3PXP"),
            ]
        );
        assert_eq!(decoded.totp().map(Field::value), Some("JBSWY3DPEHPK3PXP"));
        let encoded = decoded.encode().unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(encoded.as_bytes()).unwrap(),
            json
        );
        assert!(document(&json) == decoded);
    }

    /// Only the shape the file layer accepts is a document; any other JSON
    /// is no entry at all, so none is ever shown as JSON.
    #[test]
    fn only_a_list_of_fields_and_files_is_a_document() {
        for other in [
            serde_json::json!("a secret"),
            serde_json::json!({"username": "ada", "password": "x"}),
            serde_json::json!({"fields": [{"name": "PIN", "kind": "secret", "value": 1234}], "files": []}),
            serde_json::json!({"fields": [], "files": [], "more": 1}),
        ] {
            assert!(
                matches!(classify(&key(), &stored(&other)), Value::Damaged),
                "{other}"
            );
        }
    }

    /// A draft types fields, carries others from the saved version (taking
    /// the draft's name and kind, so a field changes kind without retyping)
    /// and keeps saved files; an empty typed field is not saved.
    #[test]
    fn a_draft_types_fields_keeps_saved_ones_and_drops_the_empty() {
        let saved = document(&serde_json::json!({"fields": [
            {"name": "Username", "kind": "plain", "value": "ada"},
            {"name": "Notes", "kind": "secret", "value": "the note"},
        ], "files": []}));
        let draft: Draft = serde_json::from_value(serde_json::json!({"fields": [
            {"name": "Notes", "kind": "plain", "kept": "Notes"},
            {"name": "Login", "kind": "plain", "kept": "Username"},
            {"name": "Password", "kind": "secret", "value": "hunter2"},
            {"name": "Empty", "kind": "secret", "value": ""},
        ], "files": []}))
        .unwrap();
        let made = draft.into_document(Some(&saved)).unwrap();
        assert_eq!(
            names(&made),
            [
                ("Notes", Kind::Plain, "the note"),
                ("Login", Kind::Plain, "ada"),
                ("Password", Kind::Secret, "hunter2"),
            ]
        );
    }

    /// A kept field or file names one the saved version has; a draft never
    /// carries an attachment or a value other than text.
    #[test]
    fn a_draft_keeps_only_what_the_saved_version_has_and_types_only_text() {
        let saved = document(&serde_json::json!({"fields": [
            {"name": "Notes", "kind": "secret", "value": "the note"},
        ], "files": []}));
        for missing in [
            serde_json::json!({"fields": [{"name": "A", "kind": "plain", "kept": "Gone"}], "files": []}),
            serde_json::json!({"fields": [], "files": [{"kept": "Gone"}]}),
        ] {
            let draft: Draft = serde_json::from_value(missing.clone()).unwrap();
            assert_eq!(
                draft.into_document(Some(&saved)).err(),
                Some(Refusal::KeptField),
                "{missing}"
            );
        }
        let unsaved: Draft = serde_json::from_value(serde_json::json!({"fields": [
            {"name": "Notes", "kind": "secret", "kept": "Notes"},
        ], "files": []}))
        .unwrap();
        assert_eq!(unsaved.into_document(None).err(), Some(Refusal::KeptField));
        for refused in [
            serde_json::json!({"fields": [{"name": "F", "kind": "plain", "value": {"type": "vor"}}], "files": []}),
            serde_json::json!({"fields": [{"name": "F", "kind": "plain", "value": 1}], "files": []}),
            serde_json::json!({"fields": [{"name": "F", "kind": "hidden", "value": "x"}], "files": []}),
            serde_json::json!({"username": "ada"}),
            serde_json::json!("text"),
        ] {
            assert!(
                serde_json::from_value::<Draft>(refused.clone()).is_err(),
                "{refused}"
            );
        }
    }
}
