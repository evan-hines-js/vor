//! A home's bundle keys: an Ed25519 key it signs bundles with, and the
//! X25519 and ML-KEM-768 keys bundles are sealed to. All three derive from
//! the home's private root ([`vor_keys::MasterKey::bundle_seeds`]), so a
//! home has the same keys each time it opens and two homes never share one.
use serde::{Deserialize, Serialize};
use vor_crypto::kem::{KemPublic, KemSecret, ENCAPSULATION_KEY_BYTES};
use vor_ids::{sign::HashDomain, sign::Statement, DeviceKey, Signature};
use x25519_dalek::{PublicKey, StaticSecret};

/// The bytes of a [`BundleKey`]'s one binary encoding: the signing key,
/// the agreement key, then the ML-KEM encapsulation key.
pub const BUNDLE_KEY_BYTES: usize = 32 + 32 + ENCAPSULATION_KEY_BYTES;

/// Bytes that are not a home's bundle key.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("not a home's bundle key")]
pub struct InvalidBundleKey;

/// A home's public bundle key, checked once where it is decoded.
#[derive(Clone, Eq, PartialEq)]
pub struct BundleKey {
    signing: DeviceKey,
    agreement: [u8; 32],
    kem: KemPublic,
}

impl BundleKey {
    /// # Errors
    /// Returns [`InvalidBundleKey`] for a wrong encoded length, invalid
    /// signing key, or invalid ML-KEM public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidBundleKey> {
        if bytes.len() != BUNDLE_KEY_BYTES {
            return Err(InvalidBundleKey);
        }
        let (signing, rest) = bytes.split_at(32);
        let (agreement, kem) = rest.split_at(32);
        Ok(Self {
            signing: DeviceKey::try_from(signing).map_err(|_| InvalidBundleKey)?,
            agreement: agreement.try_into().map_err(|_| InvalidBundleKey)?,
            kem: KemPublic::try_from(kem).map_err(|_| InvalidBundleKey)?,
        })
    }

    /// The key's one binary encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(BUNDLE_KEY_BYTES);
        bytes.extend_from_slice(self.signing.as_bytes());
        bytes.extend_from_slice(&self.agreement);
        bytes.extend_from_slice(self.kem.as_bytes());
        bytes
    }

    /// The digest that names this key.
    #[must_use]
    pub fn id(&self) -> BundleKeyId {
        BundleKeyId(HashDomain::BundleKeyId.digest(&[&self.encode()]))
    }

    pub(crate) fn verify(&self, statement: &Statement, signature: &Signature) -> bool {
        self.signing.verify(statement, signature).is_ok()
    }

    pub(crate) fn agreement(&self) -> PublicKey {
        PublicKey::from(self.agreement)
    }

    pub(crate) fn kem(&self) -> &KemPublic {
        &self.kem
    }
}

impl std::fmt::Debug for BundleKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BundleKey({:?})", self.id())
    }
}

impl Serialize for BundleKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&vor_ids::hex_id::encode_bytes(self.encode()))
    }
}

impl<'de> Deserialize<'de> for BundleKey {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(decoder)?;
        let bytes = vor_ids::hex_id::decode_bounded(&text, BUNDLE_KEY_BYTES)
            .map_err(serde::de::Error::custom)?;
        Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

/// The digest naming one home's bundle key.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BundleKeyId([u8; 32]);

impl BundleKeyId {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl vor_ids::hex_id::HexId for BundleKeyId {
    fn from_id_bytes(bytes: [u8; 32]) -> Option<Self> {
        Some(Self(bytes))
    }
    fn id_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for BundleKeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BundleKeyId({})", vor_ids::hex_id::encode(self))
    }
}

impl Serialize for BundleKeyId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        vor_ids::hex_id::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for BundleKeyId {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        vor_ids::hex_id::deserialize(decoder)
    }
}

/// A home's own bundle keys, secrets included. Each secret is wiped when
/// the keys drop.
pub struct HomeKeys {
    signing: ed25519_dalek::SigningKey,
    agreement: StaticSecret,
    kem: KemSecret,
    public: BundleKey,
}

impl std::fmt::Debug for HomeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HomeKeys")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl HomeKeys {
    /// The keys `seeds` make: the one way a home gets its bundle keys.
    ///
    /// # Panics
    /// Only if a signing key derived from a secret scalar violates the
    /// public-key validator's prime-order subgroup invariant.
    #[must_use]
    pub fn from_seeds(seeds: &vor_keys::BundleSeeds) -> Self {
        let signing = ed25519_dalek::SigningKey::from_bytes(&seeds.signing);
        let agreement = StaticSecret::from(*seeds.agreement);
        let kem = KemSecret::from_seed(&seeds.kem);
        let public = BundleKey {
            signing: DeviceKey::try_from(signing.verifying_key())
                .expect("a key derived from a secret scalar lies in the prime-order subgroup"),
            agreement: PublicKey::from(&agreement).to_bytes(),
            kem: kem.public().clone(),
        };
        Self {
            signing,
            agreement,
            kem,
            public,
        }
    }

    #[must_use]
    pub fn public(&self) -> &BundleKey {
        &self.public
    }

    pub(crate) fn sign(
        &self,
        statement: &Statement,
    ) -> Result<Signature, vor_ids::sign::SigningError> {
        vor_ids::sign::sign(&self.signing, statement)
    }

    pub(crate) fn agreement(&self) -> &StaticSecret {
        &self.agreement
    }

    pub(crate) fn kem(&self) -> &KemSecret {
        &self.kem
    }
}
