//! A device's address in one vault: a Tor v3 onion service identity. An
//! address is a routing destination, never a device identity or an
//! authorization decision; each connection still proves its MLS device.
use borsh::{BorshDeserialize, BorshSerialize};

const VERSION: u8 = 3;
const SUFFIX: &str = ".onion";
const LABEL_CHARS: usize = 56;

/// The Ed25519 identity key of an onion service, validated as a curve point.
/// Private bytes prevent bypassing that validation through construction or decode.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, BorshSerialize)]
pub struct OnionAddress([u8; 32]);

#[derive(Debug, thiserror::Error)]
#[error("invalid onion address")]
pub struct InvalidOnionAddress;

impl TryFrom<[u8; 32]> for OnionAddress {
    type Error = InvalidOnionAddress;

    /// A canonical encoding of a point in the prime-order subgroup: no
    /// small-order component, so no two keys share a service.
    fn try_from(key: [u8; 32]) -> Result<Self, Self::Error> {
        crate::point::prime_order(&key).map_err(|_| InvalidOnionAddress)?;
        Ok(Self(key))
    }
}

impl OnionAddress {
    /// The service's Ed25519 identity key.
    #[must_use]
    pub fn key(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The two checksum bytes that rend-spec-v3 appends to the key.
fn checksum(key: &[u8; 32]) -> [u8; 2] {
    use sha3::Digest;
    let mut hash = sha3::Sha3_256::new();
    hash.update(b".onion checksum");
    hash.update(key);
    hash.update([VERSION]);
    let digest = hash.finalize();
    [digest[0], digest[1]]
}

fn label(key: &[u8; 32]) -> String {
    let mut bytes = [0; 35];
    bytes[..32].copy_from_slice(key);
    bytes[32..34].copy_from_slice(&checksum(key));
    bytes[34] = VERSION;
    data_encoding::BASE32_NOPAD
        .encode(&bytes)
        .to_ascii_lowercase()
}

impl std::fmt::Display for OnionAddress {
    /// The canonical `<56 base32 characters>.onion` form.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{SUFFIX}", label(&self.0))
    }
}

impl std::str::FromStr for OnionAddress {
    type Err = InvalidOnionAddress;

    /// Accepts exactly the canonical lowercase form `Display` writes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let encoded = text.strip_suffix(SUFFIX).ok_or(InvalidOnionAddress)?;
        if encoded.len() != LABEL_CHARS
            || !encoded
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        {
            return Err(InvalidOnionAddress);
        }
        let bytes = data_encoding::BASE32_NOPAD
            .decode(encoded.to_ascii_uppercase().as_bytes())
            .map_err(|_| InvalidOnionAddress)?;
        let mut key = [0; 32];
        key.copy_from_slice(bytes.get(..32).ok_or(InvalidOnionAddress)?);
        if bytes[32..] != [checksum(&key)[0], checksum(&key)[1], VERSION] {
            return Err(InvalidOnionAddress);
        }
        Self::try_from(key)
    }
}

impl std::fmt::Debug for OnionAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnionAddress([REDACTED])")
    }
}

impl BorshDeserialize for OnionAddress {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let key = <[u8; 32]>::deserialize_reader(reader)?;
        Self::try_from(key)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    }
}
