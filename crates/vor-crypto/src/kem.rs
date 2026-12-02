//! ML-KEM-768 (FIPS 203), the one post-quantum key encapsulation every
//! hybrid key agreement uses: the Noise handshake's static and ephemeral
//! KEM steps and each download's stream key. Randomness always comes from
//! the caller, so seeded runs replay exactly. Secrets are wiped on drop.
use ml_kem::{
    array::Array,
    kem::{Decapsulate, KeyExport},
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
};
use zeroize::{Zeroize, Zeroizing};

/// An encoded encapsulation (public) key.
pub const ENCAPSULATION_KEY_BYTES: usize = 1184;
/// An encoded ciphertext.
pub const CIPHERTEXT_BYTES: usize = 1088;
/// The shared secret either side derives.
pub const SHARED_SECRET_BYTES: usize = 32;
/// The seed a key pair is generated from: FIPS 203's `d ‖ z`.
pub const KEY_SEED_BYTES: usize = 64;
/// The randomness one encapsulation consumes: FIPS 203's `m`.
pub const ENCAPSULATION_SEED_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KemError {
    #[error("invalid ML-KEM encapsulation key")]
    PublicKey,
    #[error("invalid ML-KEM ciphertext")]
    Ciphertext,
}

/// A shared secret, wiped on drop.
pub type SharedSecret = Zeroizing<[u8; SHARED_SECRET_BYTES]>;

/// An encapsulation key that passed FIPS 203's encapsulation-key check.
#[derive(Clone, Eq, PartialEq)]
pub struct KemPublic {
    bytes: Box<[u8; ENCAPSULATION_KEY_BYTES]>,
    key: Box<EncapsulationKey>,
}

impl KemPublic {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ENCAPSULATION_KEY_BYTES] {
        &self.bytes
    }
}

impl TryFrom<&[u8]> for KemPublic {
    type Error = KemError;
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let encoded: [u8; ENCAPSULATION_KEY_BYTES] =
            bytes.try_into().map_err(|_| KemError::PublicKey)?;
        let key = EncapsulationKey::new(&Array::from(encoded)).map_err(|_| KemError::PublicKey)?;
        Ok(Self {
            bytes: Box::new(encoded),
            key: Box::new(key),
        })
    }
}

impl std::fmt::Debug for KemPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "KemPublic({})",
            vor_ids::hex_id::encode_bytes(&self.bytes[..8])
        )
    }
}

/// An encoded ciphertext of the right length. Any such ciphertext
/// decapsulates: one not made for the key yields an unrelated secret.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KemCiphertext(Box<[u8; CIPHERTEXT_BYTES]>);

impl KemCiphertext {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; CIPHERTEXT_BYTES] {
        &self.0
    }
}

impl TryFrom<&[u8]> for KemCiphertext {
    type Error = KemError;
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let encoded: [u8; CIPHERTEXT_BYTES] = bytes.try_into().map_err(|_| KemError::Ciphertext)?;
        Ok(Self(Box::new(encoded)))
    }
}

/// A decapsulation key and its public half. The key lives on the heap and
/// wipes itself on drop.
pub struct KemSecret {
    key: Box<DecapsulationKey>,
    public: KemPublic,
}

impl KemSecret {
    /// The key pair FIPS 203 generates from `seed` (`d ‖ z`).
    #[must_use]
    pub fn from_seed(seed: &[u8; KEY_SEED_BYTES]) -> Self {
        let mut array = Array::from(*seed);
        let key = Box::new(DecapsulationKey::from_seed(array));
        array.zeroize();
        let encoded: [u8; ENCAPSULATION_KEY_BYTES] = key.encapsulation_key().to_bytes().into();
        let public = KemPublic {
            bytes: Box::new(encoded),
            key: Box::new(key.encapsulation_key().clone()),
        };
        Self { key, public }
    }

    #[must_use]
    pub fn public(&self) -> &KemPublic {
        &self.public
    }

    /// The shared secret `ciphertext` carries for this key.
    #[must_use]
    pub fn decapsulate(&self, ciphertext: &KemCiphertext) -> SharedSecret {
        let mut shared = self.key.decapsulate(&Array::from(*ciphertext.0));
        let out = Zeroizing::new(shared.into());
        shared.zeroize();
        out
    }
}

impl std::fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemSecret")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// Encapsulate a fresh secret to `public` with FIPS 203's `m` = `randomness`.
#[must_use]
pub fn encapsulate(
    public: &KemPublic,
    randomness: &[u8; ENCAPSULATION_SEED_BYTES],
) -> (KemCiphertext, SharedSecret) {
    let mut m = Array::from(*randomness);
    let (ciphertext, mut shared): (Ciphertext, _) = public.key.encapsulate_deterministic(&m);
    m.zeroize();
    let out = Zeroizing::new(shared.into());
    shared.zeroize();
    (KemCiphertext(Box::new(ciphertext.into())), out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}

    #[test]
    fn the_decapsulation_key_is_wiped_on_drop() {
        let secret = KemSecret::from_seed(&[1; KEY_SEED_BYTES]);
        wiped_on_drop(&*secret.key);
    }
}
