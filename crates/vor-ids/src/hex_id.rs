//! The one text encoding of bytes: two lowercase hex digits each. Typed
//! 32-byte identifiers use it as `#[serde(with = "vor_ids::hex_id")]` on
//! any [`HexId`] field; other 32-byte values are [`Hex32`].

/// A value identified by exactly 32 bytes.
pub trait HexId: Sized {
    /// `None` when the bytes do not name a valid value of this type.
    fn from_id_bytes(bytes: [u8; 32]) -> Option<Self>;
    fn id_bytes(&self) -> &[u8; 32];
}

/// Text that is not lowercase hex of the expected length naming a valid
/// value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("expected lowercase hex digits of the expected length")]
pub struct InvalidHexId;

fn is_lowercase_hex(text: &str) -> bool {
    text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The one decoder: exactly `2 * N` lowercase hex digits into `out`, which
/// is left unchanged on failure, so a secret lands straight in its wiped
/// home.
///
/// # Errors
/// Returns [`InvalidHexId`] for an incorrect length or any character
/// outside `0`–`9` and `a`–`f`.
pub fn decode_into<const N: usize>(text: &str, out: &mut [u8; N]) -> Result<(), InvalidHexId> {
    if text.len() != 2 * N || !is_lowercase_hex(text) {
        return Err(InvalidHexId);
    }
    hex::decode_to_slice(text, out).map_err(|_| InvalidHexId)
}

/// The `N` bytes `text` spells as exactly `2 * N` lowercase hex digits.
///
/// # Errors
/// Returns [`InvalidHexId`] unless the text has the required length and
/// consists entirely of lowercase hexadecimal digits.
pub fn decode_array<const N: usize>(text: &str) -> Result<[u8; N], InvalidHexId> {
    let mut bytes = [0; N];
    decode_into(text, &mut bytes)?;
    Ok(bytes)
}

/// The bytes `text` spells in lowercase hex, at most `max` of them; longer
/// text is refused before anything is decoded.
///
/// # Errors
/// Returns [`InvalidHexId`] for an odd length, non-lowercase-hex text,
/// or more than `max` decoded bytes.
pub fn decode_bounded(text: &str, max: usize) -> Result<Vec<u8>, InvalidHexId> {
    if text.len() > 2 * max || !is_lowercase_hex(text) {
        return Err(InvalidHexId);
    }
    hex::decode(text).map_err(|_| InvalidHexId)
}

/// The one encoder: `bytes` as two lowercase hex digits each.
#[must_use]
pub fn encode_bytes(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(bytes)
}

#[must_use]
pub fn encode<T: HexId>(id: &T) -> String {
    encode_bytes(id.id_bytes())
}

/// # Errors
/// Returns [`InvalidHexId`] unless `text` is 64 lowercase hexadecimal
/// digits whose decoded bytes satisfy `T`'s validation.
pub fn decode<T: HexId>(text: &str) -> Result<T, InvalidHexId> {
    T::from_id_bytes(decode_array(text)?).ok_or(InvalidHexId)
}

/// # Errors
/// Returns the serializer's error if it cannot write the identifier's text.
pub fn serialize<T: HexId, S: serde::Serializer>(id: &T, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&encode(id))
}

/// # Errors
/// Returns the deserializer's error for a non-string value or an identifier
/// rejected by [`decode`].
pub fn deserialize<'de, T: HexId, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    let text = <std::borrow::Cow<'de, str> as serde::Deserialize>::deserialize(deserializer)?;
    decode(&text).map_err(serde::de::Error::custom)
}

/// 32 bytes in their one text form, for values that are not typed
/// identifiers, such as hashes a node reports.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hex32([u8; 32]);

impl Hex32 {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl HexId for Hex32 {
    fn from_id_bytes(bytes: [u8; 32]) -> Option<Self> {
        Some(Self(bytes))
    }
    fn id_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::str::FromStr for Hex32 {
    type Err = InvalidHexId;
    fn from_str(text: &str) -> Result<Self, InvalidHexId> {
        decode(text)
    }
}

impl std::fmt::Display for Hex32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&encode(self))
    }
}

impl std::fmt::Debug for Hex32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hex32({self})")
    }
}

impl serde::Serialize for Hex32 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize(self, serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Hex32 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize(deserializer)
    }
}
