//! Time-based 2FA codes (RFC 6238), the one place Vor computes them. A
//! secret is an `otpauth://totp/` URI, whose `algorithm`, `digits` and
//! `period` it honours, or a bare base32 secret: SHA-1, 6 digits, 30 s.
use hmac::{Hmac, KeyInit, Mac};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TotpError {
    #[error("The 2FA secret in this entry isn’t one Vor can read. Paste the otpauth:// link or the setup key the site showed.")]
    Secret,
    #[error("This 2FA link is for counter-based codes. Vor shows time-based codes only.")]
    CounterBased,
    #[error(
        "This 2FA link asks for an algorithm Vor doesn’t know. Vor knows SHA1, SHA256 and SHA512."
    )]
    Algorithm,
    #[error("This 2FA link asks for codes of {DIGITS_SHORTEST} to {DIGITS_LONGEST} digits only.")]
    Digits,
    #[error("This 2FA link asks for a code period of 1 to {PERIOD_LONGEST} seconds only.")]
    Period,
}

const DIGITS_SHORTEST: u32 = 6;
const DIGITS_LONGEST: u32 = 8;
const PERIOD_LONGEST: u64 = 3600;
const SCHEME: &str = "otpauth://";

/// A decoded 2FA secret and how its codes are made.
pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
}

/// The code for one moment, and how long it stays current.
pub struct Code {
    pub code: Zeroizing<String>,
    /// Seconds until the next code, 1 to `period`.
    pub remaining: u64,
    pub period: u64,
}

/// RFC 4648 base32, read leniently as people paste it: either case, with
/// spaces, hyphens and trailing `=` padding ignored.
fn base32(text: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    // Five bits a character: room for every byte, so the key never grows
    // into a new block.
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() * 5 / 8 + 1));
    let (mut buffer, mut bits) = (0u32, 0u32);
    for character in text.trim_end_matches(['=', ' ']).chars() {
        let value = match character.to_ascii_uppercase() {
            ' ' | '-' => continue,
            upper @ 'A'..='Z' => u32::from(upper) - u32::from('A'),
            digit @ '2'..='7' => u32::from(digit) - u32::from('2') + 26,
            _ => return Err(TotpError::Secret),
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((buffer >> bits) & 0xff).map_err(|_| TotpError::Secret)?);
        }
        buffer &= (1 << bits) - 1;
    }
    if bytes.is_empty() {
        return Err(TotpError::Secret);
    }
    Ok(bytes)
}

impl Totp {
    /// Read the secret an entry holds.
    ///
    /// # Errors
    /// Returns an error for an unreadable secret, counter-based URI, or
    /// unsupported algorithm, digit count, or period.
    pub fn parse(text: &str) -> Result<Self, TotpError> {
        let text = text.trim();
        match text.get(..SCHEME.len()) {
            Some(scheme) if scheme.eq_ignore_ascii_case(SCHEME) => Self::uri(&text[SCHEME.len()..]),
            _ => Ok(Self {
                secret: base32(text)?,
                algorithm: Algorithm::Sha1,
                digits: DIGITS_SHORTEST,
                period: 30,
            }),
        }
    }

    /// The decoded secret, for a caller that writes it out again.
    pub(crate) fn into_secret(self) -> Zeroizing<Vec<u8>> {
        self.secret
    }

    fn uri(rest: &str) -> Result<Self, TotpError> {
        let (kind, after) = rest.split_once('/').ok_or(TotpError::Secret)?;
        if kind.eq_ignore_ascii_case("hotp") {
            return Err(TotpError::CounterBased);
        }
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(TotpError::Secret);
        }
        let query = after
            .split_once('?')
            .map_or("", |(_, query)| query)
            .split('#')
            .next()
            .unwrap_or_default();
        let mut secret = None;
        let mut totp = Self {
            secret: Zeroizing::new(Vec::new()),
            algorithm: Algorithm::Sha1,
            digits: DIGITS_SHORTEST,
            period: 30,
        };
        for (name, value) in form_urlencoded::parse(query.as_bytes()) {
            let value = Zeroizing::new(value.into_owned());
            match name.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(base32(&value)?),
                "algorithm" => {
                    totp.algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err(TotpError::Algorithm),
                    }
                }
                "digits" => {
                    totp.digits = value
                        .parse()
                        .ok()
                        .filter(|digits| (DIGITS_SHORTEST..=DIGITS_LONGEST).contains(digits))
                        .ok_or(TotpError::Digits)?;
                }
                "period" => {
                    totp.period = value
                        .parse()
                        .ok()
                        .filter(|period| (1..=PERIOD_LONGEST).contains(period))
                        .ok_or(TotpError::Period)?;
                }
                _ => {}
            }
        }
        totp.secret = secret.ok_or(TotpError::Secret)?;
        Ok(totp)
    }

    fn mac(&self, counter: u64) -> Zeroizing<Vec<u8>> {
        fn sign<M: Mac + KeyInit>(key: &[u8], counter: u64) -> Zeroizing<Vec<u8>> {
            // HMAC takes a key of any length.
            let mut mac =
                <M as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of every length");
            mac.update(&counter.to_be_bytes());
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
        match self.algorithm {
            Algorithm::Sha1 => sign::<Hmac<sha1::Sha1>>(&self.secret, counter),
            Algorithm::Sha256 => sign::<Hmac<sha2::Sha256>>(&self.secret, counter),
            Algorithm::Sha512 => sign::<Hmac<sha2::Sha512>>(&self.secret, counter),
        }
    }

    /// The code at `unix_seconds`.
    #[must_use]
    pub fn code(&self, unix_seconds: u64) -> Code {
        let mac = self.mac(unix_seconds / self.period);
        // RFC 4226 dynamic truncation: the low nibble of the last byte picks
        // four bytes, read without their top bit.
        let offset = usize::from(mac[mac.len() - 1] & 0x0f);
        let word = u32::from_be_bytes([
            mac[offset] & 0x7f,
            mac[offset + 1],
            mac[offset + 2],
            mac[offset + 3],
        ]);
        let value = word % 10u32.pow(self.digits);
        Code {
            code: Zeroizing::new(format!("{value:0width$}", width = self.digits as usize)),
            remaining: self.period - unix_seconds % self.period,
            period: self.period,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B: its seeds, as base32, for each algorithm.
    fn rfc_secret(algorithm: &str) -> String {
        let seed: &[u8] = match algorithm {
            "SHA1" => b"12345678901234567890",
            "SHA256" => b"12345678901234567890123456789012",
            _ => b"1234567890123456789012345678901234567890123456789012345678901234",
        };
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut text = String::new();
        let (mut buffer, mut bits) = (0u64, 0);
        for &byte in seed {
            buffer = (buffer << 8) | u64::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                text.push(alphabet[((buffer >> bits) & 31) as usize] as char);
            }
        }
        if bits > 0 {
            text.push(alphabet[((buffer << (5 - bits)) & 31) as usize] as char);
        }
        text
    }

    #[test]
    fn the_rfc_6238_test_vectors() {
        let vectors: [(u64, [&str; 3]); 6] = [
            (59, ["94287082", "46119246", "90693936"]),
            (1_111_111_109, ["07081804", "68084774", "25091201"]),
            (1_111_111_111, ["14050471", "67062674", "99943326"]),
            (1_234_567_890, ["89005924", "91819424", "93441116"]),
            (2_000_000_000, ["69279037", "90698825", "38618901"]),
            (20_000_000_000, ["65353130", "77737706", "47863826"]),
        ];
        for (time, codes) in vectors {
            for (algorithm, expected) in ["SHA1", "SHA256", "SHA512"].into_iter().zip(codes) {
                let uri = format!(
                    "otpauth://totp/RFC:6238?secret={}&algorithm={algorithm}&digits=8&period=30",
                    rfc_secret(algorithm)
                );
                let code = Totp::parse(&uri).unwrap().code(time);
                assert_eq!(*code.code, expected, "{algorithm} at {time}");
            }
        }
    }

    #[test]
    fn a_bare_secret_gives_six_digits_every_thirty_seconds_with_sha1() {
        let bare = Totp::parse(&rfc_secret("SHA1").to_lowercase()).unwrap();
        let code = bare.code(59);
        assert_eq!(*code.code, "287082");
        assert_eq!((code.remaining, code.period), (1, 30));
        assert_eq!(bare.code(60).remaining, 30);
        let spaced = Totp::parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq ==").unwrap();
        assert_eq!(*spaced.code(59).code, "287082");
    }

    #[test]
    fn a_uri_period_changes_when_codes_turn_over() {
        let uri = format!(
            "OTPAUTH://TOTP/Example:ada%40example.org?issuer=Example&secret={}&period=60#ignored",
            rfc_secret("SHA1")
        );
        let totp = Totp::parse(&uri).unwrap();
        assert_eq!(totp.code(59).remaining, 1);
        assert_eq!(totp.code(59).period, 60);
        assert_eq!(*totp.code(59).code, *totp.code(0).code);
    }

    #[test]
    fn secrets_vor_cannot_use_are_refused_plainly() {
        let secret = rfc_secret("SHA1");
        for (text, error) in [
            ("", TotpError::Secret),
            ("not base32!", TotpError::Secret),
            ("otpauth://totp/Example?issuer=Example", TotpError::Secret),
            (
                &*format!("otpauth://hotp/Example?secret={secret}&counter=1"),
                TotpError::CounterBased,
            ),
            (
                &*format!("otpauth://totp/Example?secret={secret}&algorithm=MD5"),
                TotpError::Algorithm,
            ),
            (
                &*format!("otpauth://totp/Example?secret={secret}&digits=5"),
                TotpError::Digits,
            ),
            (
                &*format!("otpauth://totp/Example?secret={secret}&digits=9"),
                TotpError::Digits,
            ),
            (
                &*format!("otpauth://totp/Example?secret={secret}&period=0"),
                TotpError::Period,
            ),
        ] {
            assert_eq!(Totp::parse(text).err(), Some(error), "{text}");
        }
    }
}
