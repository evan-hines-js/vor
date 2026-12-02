//! The vault's data keys, wrapped by its authority to each reader. A key
//! grant carries every generation from the first up to one generation,
//! sealed to one reader with a fresh hybrid agreement: X25519 with the
//! reader's Noise static key and ML-KEM-768 with its static KEM key, both
//! read from the reader's MLS credential. The authority's signature binds
//! the vault, the reader, the generation and the chain of the keys it
//! carries, so every device, the mailbox included, stores and relays
//! grants it cannot open, keeps only those whose chain the vault's
//! governance can name, and a reader opens only its own. The authority
//! issues grants only as it approves a change of who reads, so no grant
//! waits for its device to see a commit. Grants sync like the authority's
//! prune records.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::approvals::AuthoritySigner;
use crate::device::{DeviceSecrets, TransportKeys};
use crate::kem::{self, KemCiphertext, CIPHERTEXT_BYTES};
use crate::noise::NoisePublic;
use crate::CryptoError;
use vor_core::keys::{Generation, GrantId, KeyChain, Keyring};
use vor_ids::sign::{DeriveDomain, HashDomain, SignDomain, Statement};
use vor_ids::{AuthorityKey, DeviceKey, GroupId, Signature};
use vor_keys::{DataKey, MessageKey, DATA_KEY_BYTES, MESSAGE_TAG_BYTES};
use zeroize::Zeroizing;

const FORMAT: u8 = 2;
/// The most generations one grant carries: a removal of a reader starts
/// one, and a vault holds `MAX_MEMBERS` devices at a time, so this bounds
/// how many readers a vault removes over its life.
pub const MAX_GENERATIONS: u32 = 4096;
/// [`MAX_GENERATIONS`] as a count of keys.
const MAX_GENERATION_KEYS: usize = 4096;
/// Format, vault, authority, reader, latest generation, the chain of its
/// keys, ephemeral X25519 key, ML-KEM ciphertext, and the sealed keys'
/// length.
const HEADER_BYTES: usize = 1 + 32 + 32 + 32 + 4 + 32 + 32 + CIPHERTEXT_BYTES + 4;
/// The largest encoded grant.
pub const MAX_KEY_GRANT_BYTES: usize =
    HEADER_BYTES + MAX_GENERATION_KEYS * DATA_KEY_BYTES + MESSAGE_TAG_BYTES + 64;

/// The bytes of every key a grant carrying generations up to `latest`
/// holds, or `None` past [`MAX_GENERATIONS`].
fn key_bytes(latest: Generation) -> Option<usize> {
    if latest.get() >= MAX_GENERATIONS {
        return None;
    }
    usize::try_from(latest.get())
        .ok()?
        .checked_add(1)?
        .checked_mul(DATA_KEY_BYTES)
}

/// A grant's sealed keys, with the length its encoding names.
#[derive(Clone, Debug, Eq, PartialEq)]
struct SealedKeys {
    len: u32,
    bytes: Vec<u8>,
}

impl SealedKeys {
    const NONE: Self = Self {
        len: 0,
        bytes: Vec::new(),
    };

    fn new(bytes: Vec<u8>) -> Option<Self> {
        Some(Self {
            len: u32::try_from(bytes.len()).ok()?,
            bytes,
        })
    }
}

/// The authority's grant of every data-key generation up to `latest` to
/// `reader`. Constructed only by [`KeyGrant::issue`] and
/// [`KeyGrant::decode`], both of which verify the authority's signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyGrant {
    group: GroupId,
    authority: AuthorityKey,
    reader: DeviceKey,
    latest: Generation,
    chain: KeyChain,
    ephemeral: NoisePublic,
    encapsulation: KemCiphertext,
    sealed: SealedKeys,
    signature: Signature,
}

/// The randomness one grant consumes: its ephemeral X25519 secret and its
/// ML-KEM encapsulation.
pub struct GrantEntropy {
    pub ephemeral: Zeroizing<[u8; 32]>,
    pub encapsulation: Zeroizing<[u8; kem::ENCAPSULATION_SEED_BYTES]>,
}

impl KeyGrant {
    /// The grant of every generation `keys` holds to `reader`, whose
    /// credential carries `transport`, signed by `authority`.
    ///
    /// # Errors
    /// Returns `InvalidPermissions` if the keyring exceeds the grant's
    /// generation bound, belongs to another vault, or sealing or signing fails.
    pub fn issue(
        authority: &AuthoritySigner,
        keys: &Keyring,
        (reader, transport): (DeviceKey, &TransportKeys),
        entropy: &GrantEntropy,
    ) -> Result<Self, CryptoError> {
        let latest = keys.latest();
        let key_bytes = key_bytes(latest).ok_or(CryptoError::InvalidPermissions)?;
        if keys.group() != authority.group() {
            return Err(CryptoError::InvalidPermissions);
        }
        let ephemeral_secret = crate::noise::NoiseKey::from_secret(&entropy.ephemeral);
        let ephemeral = ephemeral_secret.public();
        let classical = ephemeral_secret.agree(&transport.noise());
        let (encapsulation, quantum) = kem::encapsulate(transport.kem(), &entropy.encapsulation);
        let mut plaintext = Zeroizing::new(Vec::with_capacity(key_bytes));
        for key in keys.keys() {
            plaintext.extend_from_slice(key.as_bytes());
        }
        let mut grant = Self {
            group: authority.group(),
            authority: authority.public(),
            reader,
            latest,
            chain: keys.chain(),
            ephemeral,
            encapsulation,
            sealed: SealedKeys::NONE,
            signature: Signature::from_bytes([0; 64]),
        };
        grant.sealed = grant
            .wrap_key(&classical, &quantum)
            .seal(&grant.header(), &plaintext)
            .ok()
            .and_then(SealedKeys::new)
            .ok_or(CryptoError::InvalidPermissions)?;
        grant.signature = authority.sign_statement(&grant.statement())?;
        Ok(grant)
    }

    /// The key that seals this grant's keys: HKDF of both agreed secrets,
    /// bound to everything the grant names.
    fn wrap_key(&self, classical: &[u8; 32], quantum: &[u8; 32]) -> MessageKey {
        let mut material = Zeroizing::new([0; 64]);
        for (slot, byte) in material.iter_mut().zip(classical.iter().chain(quantum)) {
            *slot = *byte;
        }
        MessageKey::new(vor_keys::derive_secret::<32>(
            material.as_slice(),
            DeriveDomain::KeyWrap,
            &[&self.header()],
        ))
    }

    /// Everything the grant names before its sealed keys.
    fn header(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_BYTES);
        bytes.push(FORMAT);
        bytes.extend_from_slice(self.group.as_bytes());
        bytes.extend_from_slice(self.authority.as_bytes());
        bytes.extend_from_slice(self.reader.as_bytes());
        bytes.extend_from_slice(&self.latest.get().to_le_bytes());
        bytes.extend_from_slice(self.chain.as_bytes());
        bytes.extend_from_slice(self.ephemeral.as_bytes());
        bytes.extend_from_slice(self.encapsulation.as_bytes());
        bytes
    }

    fn unsigned(&self) -> Vec<u8> {
        let mut bytes = self.header();
        bytes.extend_from_slice(&self.sealed.len.to_le_bytes());
        bytes.extend_from_slice(&self.sealed.bytes);
        bytes
    }

    fn statement(&self) -> Statement {
        Statement::new(SignDomain::KeyGrant, &[&self.unsigned()])
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.unsigned();
        bytes.extend_from_slice(self.signature.as_bytes());
        bytes
    }

    #[must_use]
    pub fn id(&self) -> GrantId {
        GrantId::from_bytes(HashDomain::KeyGrantId.digest(&[&self.encode()]))
    }

    /// The device this grant is wrapped to.
    #[must_use]
    pub fn reader(&self) -> DeviceKey {
        self.reader
    }

    /// The latest generation this grant carries.
    #[must_use]
    pub fn latest(&self) -> Generation {
        self.latest
    }

    /// The chain of the keys this grant carries.
    #[must_use]
    pub fn chain(&self) -> KeyChain {
        self.chain
    }

    /// The vault this grant belongs to.
    #[must_use]
    pub fn group(&self) -> GroupId {
        self.group
    }

    /// The authority key that signed this grant; a store keeps it only
    /// when that is its vault's (`EntryStore::apply_grant`).
    #[must_use]
    pub fn authority(&self) -> AuthorityKey {
        self.authority
    }

    /// Decode a grant from any source, verifying the signature of the
    /// authority key it names.
    ///
    /// # Errors
    /// Returns `InvalidPermissions` for malformed or oversized framing, an
    /// unsupported format, invalid keys, an out-of-range generation, a sealed
    /// length mismatch, trailing bytes, or an invalid authority signature.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let invalid = || CryptoError::InvalidPermissions;
        if bytes.len() > MAX_KEY_GRANT_BYTES {
            return Err(invalid());
        }
        let (unsigned, signature) = bytes.split_last_chunk::<64>().ok_or_else(invalid)?;
        let mut rest = unsigned;
        let mut take = |len: usize| -> Result<&[u8], CryptoError> {
            let (head, tail) = rest.split_at_checked(len).ok_or_else(invalid)?;
            rest = tail;
            Ok(head)
        };
        if take(1)? != [FORMAT] {
            return Err(invalid());
        }
        let group = GroupId::try_from(take(32)?).map_err(|_| invalid())?;
        let authority = AuthorityKey::from_bytes(take(32)?.try_into().map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        let reader = DeviceKey::from_bytes(take(32)?.try_into().map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        let latest = Generation::new(u32::from_le_bytes(
            take(4)?.try_into().map_err(|_| invalid())?,
        ));
        let chain = KeyChain::from_bytes(take(32)?.try_into().map_err(|_| invalid())?);
        let ephemeral =
            NoisePublic::try_from(<[u8; 32]>::try_from(take(32)?).map_err(|_| invalid())?)
                .map_err(|_| invalid())?;
        let encapsulation =
            KemCiphertext::try_from(take(CIPHERTEXT_BYTES)?).map_err(|_| invalid())?;
        let len = usize::try_from(u32::from_le_bytes(
            take(4)?.try_into().map_err(|_| invalid())?,
        ))
        .map_err(|_| invalid())?;
        let expected = key_bytes(latest)
            .and_then(|keys| keys.checked_add(MESSAGE_TAG_BYTES))
            .ok_or_else(invalid)?;
        if len != expected {
            return Err(invalid());
        }
        let sealed = SealedKeys::new(take(len)?.to_vec()).ok_or_else(invalid)?;
        if !rest.is_empty() {
            return Err(invalid());
        }
        let grant = Self {
            group,
            authority,
            reader,
            latest,
            chain,
            ephemeral,
            encapsulation,
            sealed,
            signature: Signature::from_bytes(*signature),
        };
        authority
            .verify(&grant.statement(), &grant.signature)
            .map_err(|_| invalid())?;
        Ok(grant)
    }

    /// The keyring this grant carries, opened with the transport secrets of
    /// `device`, the reader it is wrapped to.
    ///
    /// # Errors
    /// Returns `InvalidPermissions` for the wrong reader or secrets, failed
    /// authentication, malformed key material, or a key-chain mismatch.
    pub fn open(&self, device: DeviceKey, secrets: &DeviceSecrets) -> Result<Keyring, CryptoError> {
        if device != self.reader {
            return Err(CryptoError::InvalidPermissions);
        }
        let classical = secrets.noise().agree(&self.ephemeral);
        let quantum = secrets.kem().decapsulate(&self.encapsulation);
        let plaintext = self
            .wrap_key(&classical, &quantum)
            .open(&self.header(), &self.sealed.bytes)
            .map_err(|_| CryptoError::InvalidPermissions)?;
        let (chunks, rest) = plaintext.as_chunks::<DATA_KEY_BYTES>();
        if !rest.is_empty() {
            return Err(CryptoError::InvalidPermissions);
        }
        let keys = chunks.iter().map(DataKey::from_bytes).collect();
        let keyring =
            Keyring::new(self.group, keys).map_err(|_| CryptoError::InvalidPermissions)?;
        if keyring.chain() != self.chain {
            return Err(CryptoError::InvalidPermissions);
        }
        Ok(keyring)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_generation_bound_is_one_count_of_keys() {
        assert_eq!(
            usize::try_from(super::MAX_GENERATIONS),
            Ok(super::MAX_GENERATION_KEYS)
        );
    }
}
