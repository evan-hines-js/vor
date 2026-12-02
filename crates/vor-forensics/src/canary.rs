//! A canary is a secret the world planted or learned, and the byte forms it
//! may take in memory: as it is, and in every text encoding a program might
//! hold it in.
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD, BASE64_NOPAD, HEXLOWER, HEXUPPER};

/// The fewest bytes a canary holds, so a match by chance is negligible.
pub const MIN_CANARY_BYTES: usize = 24;

/// A canary shorter than [`MIN_CANARY_BYTES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a canary needs at least {MIN_CANARY_BYTES} bytes, not {0}")]
pub struct ShortCanary(pub usize);

/// The bytes of one secret, at least [`MIN_CANARY_BYTES`] long.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Vec<u8>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}

/// One way a program may hold a secret's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Encoding {
    Raw,
    Utf16Le,
    HexLower,
    HexUpper,
    /// Standard base64 of the bytes from `shift` on, so a secret found at
    /// any position inside a longer encoded text matches one of the shifts.
    Base64 {
        shift: u8,
    },
    Base64Url {
        shift: u8,
    },
    /// RFC 4648 base32, upper case, as 2FA setup keys are written.
    Base32 {
        shift: u8,
    },
    /// Inside a JSON string, with JSON's escapes.
    JsonString,
    /// A JSON array of byte values, as serde writes byte arrays, without the
    /// brackets.
    JsonBytes,
}

impl Secret {
    /// Validate a canary before deriving its searchable encodings.
    ///
    /// # Errors
    /// Returns `ShortCanary` when fewer than `MIN_CANARY_BYTES` are supplied.
    pub fn new(bytes: Vec<u8>) -> Result<Self, ShortCanary> {
        if bytes.len() < MIN_CANARY_BYTES {
            return Err(ShortCanary(bytes.len()));
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Every distinct form of the secret, each with the first encoding that
    /// gives it.
    #[must_use]
    pub fn forms(&self) -> Vec<(Encoding, Vec<u8>)> {
        let bytes = self.0.as_slice();
        let mut forms = vec![
            (Encoding::Raw, bytes.to_vec()),
            (
                Encoding::Utf16Le,
                bytes.iter().flat_map(|byte| [*byte, 0]).collect(),
            ),
            (Encoding::HexLower, HEXLOWER.encode(bytes).into_bytes()),
            (Encoding::HexUpper, HEXUPPER.encode(bytes).into_bytes()),
        ];
        for shift in 0..3u8 {
            let tail = whole_groups(&bytes[usize::from(shift)..], 3);
            forms.push((
                Encoding::Base64 { shift },
                BASE64_NOPAD.encode(tail).into_bytes(),
            ));
            forms.push((
                Encoding::Base64Url { shift },
                BASE64URL_NOPAD.encode(tail).into_bytes(),
            ));
        }
        for shift in 0..5u8 {
            let tail = whole_groups(&bytes[usize::from(shift)..], 5);
            forms.push((
                Encoding::Base32 { shift },
                BASE32_NOPAD.encode(tail).into_bytes(),
            ));
        }
        if let Ok(text) = std::str::from_utf8(bytes) {
            let quoted = serde_json::Value::String(text.to_owned()).to_string();
            forms.push((
                Encoding::JsonString,
                quoted.as_bytes()[1..quoted.len() - 1].to_vec(),
            ));
        }
        let decimal: Vec<String> = bytes.iter().map(u8::to_string).collect();
        forms.push((Encoding::JsonBytes, decimal.join(",").into_bytes()));
        let mut distinct: Vec<(Encoding, Vec<u8>)> = Vec::with_capacity(forms.len());
        for (encoding, form) in forms {
            if distinct.iter().all(|(_, kept)| *kept != form) {
                distinct.push((encoding, form));
            }
        }
        distinct
    }
}

/// The longest prefix of `bytes` made of whole `group`-byte groups.
fn whole_groups(bytes: &[u8], group: usize) -> &[u8] {
    &bytes[..bytes.len() / group * group]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(text: &str) -> Secret {
        Secret::new(text.as_bytes().to_vec()).unwrap()
    }

    fn form(secret: &Secret, encoding: Encoding) -> Vec<u8> {
        secret
            .forms()
            .into_iter()
            .find(|(found, _)| *found == encoding)
            .map_or_else(|| panic!("no {encoding:?} form"), |(_, bytes)| bytes)
    }

    #[test]
    fn a_short_canary_is_refused() {
        assert_eq!(
            Secret::new(vec![7; MIN_CANARY_BYTES - 1]),
            Err(ShortCanary(MIN_CANARY_BYTES - 1))
        );
    }

    #[test]
    fn each_shift_of_base64_is_inside_the_encoding_of_any_text_holding_the_secret() {
        let secret = secret("Qm7#tR2\"vX9pLw4sKd8zYc3nHf6j");
        for prefix in 0..6 {
            let mut text = vec![b'.'; prefix];
            text.extend_from_slice(secret.as_bytes());
            text.extend_from_slice(b"..");
            let standard = BASE64_NOPAD.encode(&text);
            let url = BASE64URL_NOPAD.encode(&text);
            let base32 = BASE32_NOPAD.encode(&text);
            let forms = secret.forms();
            let found = |encoded: &str, kind: fn(u8) -> Encoding, shifts: u8| {
                (0..shifts).any(|shift| {
                    forms
                        .iter()
                        .filter(|(encoding, _)| *encoding == kind(shift))
                        .any(|(_, form)| encoded.as_bytes().windows(form.len()).any(|w| w == form))
                })
            };
            assert!(
                found(&standard, |shift| Encoding::Base64 { shift }, 3),
                "{prefix}"
            );
            assert!(
                found(&url, |shift| Encoding::Base64Url { shift }, 3)
                    || found(&url, |shift| Encoding::Base64 { shift }, 3),
                "{prefix}"
            );
            assert!(
                found(&base32, |shift| Encoding::Base32 { shift }, 5),
                "{prefix}"
            );
        }
    }

    #[test]
    fn text_forms_are_the_encodings_of_its_bytes() {
        let secret = secret("ab\"cdefghijklmnopqrstuvwx");
        assert_eq!(form(&secret, Encoding::Raw), secret.as_bytes());
        assert_eq!(
            form(&secret, Encoding::Utf16Le)[..6],
            [b'a', 0, b'b', 0, b'"', 0]
        );
        assert_eq!(form(&secret, Encoding::HexLower)[..6], *b"616222");
        assert_eq!(form(&secret, Encoding::HexUpper)[..6], *b"616222");
        assert_eq!(
            form(&secret, Encoding::JsonString),
            b"ab\\\"cdefghijklmnopqrstuvwx"
        );
        assert_eq!(form(&secret, Encoding::JsonBytes)[..10], *b"97,98,34,9");
    }

    #[test]
    fn forms_that_coincide_are_kept_once() {
        let secret = secret("abcdefghipqrstuvwxy0123456789");
        let forms = secret.forms();
        assert!(forms
            .iter()
            .all(|(encoding, _)| *encoding != Encoding::JsonString));
        assert!(forms
            .iter()
            .all(|(encoding, _)| *encoding != Encoding::HexUpper));
        let mut bytes: Vec<_> = forms.iter().map(|(_, form)| form.clone()).collect();
        bytes.sort();
        bytes.dedup();
        assert_eq!(bytes.len(), forms.len());
    }

    #[test]
    fn binary_secrets_have_no_json_string_form() {
        let secret = Secret::new(vec![0xff; 32]).unwrap();
        assert!(secret
            .forms()
            .iter()
            .all(|(encoding, _)| *encoding != Encoding::JsonString));
        assert_eq!(form(&secret, Encoding::JsonBytes)[..8], *b"255,255,");
    }
}
