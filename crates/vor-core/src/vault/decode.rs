//! Decoding an entry version from any member's or the mailbox's bytes:
//! its framing, its clock, the files it names and, once a reader opens
//! its seal, its body.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use super::{
    body_bucket, EntryBody, EntryContent, EntryPath, EntryValue, ObjectFacts, Objects, Opened,
    SealedVersion, VaultError, ENTRY_FORMAT, MAX_BODY_BYTES, MAX_ENTRY_BYTES, MAX_OBJECTS,
    MAX_PADDED_BODY_BYTES,
};
use crate::codec::take;
use crate::keys::Generation;
use crate::seal::SealProof;
use crate::time::UnixSeconds;
use crate::version::{DecodedClock, VersionClock, VersionDigest};
use crate::EpochId;
use std::collections::BTreeMap;

impl EntryPath {
    pub(crate) fn decode(bytes: &mut &[u8]) -> Result<Self, VaultError> {
        let len = usize::from(u16::from_le_bytes(take(bytes)?));
        let (name, rest) = bytes
            .split_at_checked(len)
            .ok_or(VaultError::InvalidEncoding)?;
        let name = std::str::from_utf8(name)
            .map_err(|_| VaultError::InvalidEncoding)?
            .to_owned();
        *bytes = rest;
        Self::canonical(name)
    }
}

impl Objects {
    /// The files as [`Self::encode`] writes them: identifiers strictly
    /// ascending, so no identifier is named twice.
    pub(super) fn decode(bytes: &mut &[u8]) -> Result<Self, VaultError> {
        let count = usize::from(u16::from_le_bytes(take(bytes)?));
        if count > MAX_OBJECTS {
            return Err(VaultError::InvalidEncoding);
        }
        let mut objects = BTreeMap::new();
        let mut last = None;
        for _ in 0..count {
            let id: [u8; 32] = take(bytes)?;
            let facts = ObjectFacts(take(bytes)?);
            if last.is_some_and(|last| last >= id) {
                return Err(VaultError::InvalidEncoding);
            }
            last = Some(id);
            objects.insert(id, facts);
        }
        Ok(Self(objects))
    }
}

impl SealedVersion {
    /// Decode and fully verify a version from any untrusted source.
    ///
    /// # Errors
    /// Rejects malformed or oversized framing, invalid clock structure, and
    /// invalid authority or author signatures.
    pub fn decode(bytes: &[u8]) -> Result<Self, VaultError> {
        Self::decode_checked(bytes, None)
    }

    /// Re-read a version this device verified at ingest, opened from its
    /// store's seal. Structure is rechecked; signatures are not, because
    /// opening the seal proves this exact encoding passed `decode`.
    ///
    /// # Errors
    /// Rejects malformed or oversized framing and invalid clock structure.
    /// The supplied seal proof replaces signature verification only.
    pub fn reload(opened: &Opened) -> Result<Self, VaultError> {
        let (encoded, proof) = opened.parts();
        Self::decode_checked(encoded, Some(proof))
    }

    fn decode_checked(bytes: &[u8], proof: Option<&SealProof>) -> Result<Self, VaultError> {
        if bytes.len() > MAX_ENTRY_BYTES {
            return Err(VaultError::InvalidEncoding);
        }
        let (unsigned, signature) = bytes
            .split_last_chunk::<64>()
            .ok_or(VaultError::InvalidEncoding)?;
        let signature = vor_ids::Signature::from_bytes(*signature);
        let (&ENTRY_FORMAT, rest) = unsigned.split_first().ok_or(VaultError::InvalidEncoding)?
        else {
            return Err(VaultError::InvalidEncoding);
        };
        let (clock, mut rest): (DecodedClock, _) = VersionClock::decode_prefix(rest, proof)?;
        let generation = Generation::new(u32::from_le_bytes(take(&mut rest)?));
        let epoch = EpochId::new(u64::from_le_bytes(take(&mut rest)?));
        let objects = Objects::decode(&mut rest)?;
        let seed: [u8; 32] = take(&mut rest)?;
        let len = usize::try_from(u32::from_le_bytes(take(&mut rest)?))
            .map_err(|_| VaultError::InvalidEncoding)?;
        if len != rest.len() || !(vor_keys::CONTENT_TAG_BYTES..=MAX_BODY_BYTES).contains(&len) {
            return Err(VaultError::InvalidEncoding);
        }
        let body_len = len
            .checked_sub(vor_keys::CONTENT_TAG_BYTES)
            .ok_or(VaultError::InvalidEncoding)?;
        if body_bucket(body_len) != Some(body_len) {
            return Err(VaultError::InvalidEncoding);
        }
        let sealed = rest.to_vec();
        let clock = clock.attach(VersionDigest::of(unsigned), signature, proof)?;
        Ok(Self::assembled(
            clock, generation, epoch, objects, seed, sealed,
        ))
    }
}

impl EntryBody {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() > MAX_PADDED_BODY_BYTES {
            return Err(VaultError::InvalidEncoding);
        }
        let mut rest = bytes;
        let name = EntryPath::decode(&mut rest)?;
        let saved = UnixSeconds::new(u64::from_le_bytes(take(&mut rest)?))
            .ok_or(VaultError::InvalidEncoding)?;
        let (content, padding) = match rest {
            [0, padding @ ..] => (EntryContent::Tombstone, padding),
            [1, a, b, c, d, value @ ..] => {
                let len = usize::try_from(u32::from_le_bytes([*a, *b, *c, *d]))
                    .map_err(|_| VaultError::InvalidEncoding)?;
                let (value, padding) = value
                    .split_at_checked(len)
                    .ok_or(VaultError::InvalidEncoding)?;
                (
                    EntryContent::Value(EntryValue::new(value.to_vec())?),
                    padding,
                )
            }
            _ => return Err(VaultError::InvalidEncoding),
        };
        let length = bytes
            .len()
            .checked_sub(padding.len())
            .ok_or(VaultError::InvalidEncoding)?;
        if body_bucket(length) != Some(bytes.len()) || padding.iter().any(|byte| *byte != 0) {
            return Err(VaultError::InvalidEncoding);
        }
        Ok(Self {
            name,
            saved,
            content,
        })
    }
}
