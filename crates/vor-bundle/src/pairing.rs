//! Pairing: two homes exchange their bundle keys once, each person
//! compares the pairing code both screens show, and each home keeps the
//! other's key. Only a home this one is paired with may send it entries.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::keys::{BundleKey, BundleKeyId};
use borsh::{BorshDeserialize, BorshSerialize};
use std::collections::BTreeMap;
use vor_ids::sign::HashDomain;

/// The most computers one home is paired with.
pub const MAX_PAIRINGS: usize = 4;

/// The longest name a person gives a paired computer, in bytes.
const MAX_NAME_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PairingError {
    #[error("This pairing offer came from this home. Open it on your other computer.")]
    OwnKey,
    #[error("This home is already paired with that computer.")]
    AlreadyPaired,
    #[error("This home is already paired with 4 computers, the most it keeps. Unpair one first.")]
    Full,
    #[error("This home is not pairing with that computer.")]
    Unknown,
    #[error("Name the other computer in 1 to 32 bytes of plain text.")]
    Name,
    #[error("This home's paired computers cannot be read.")]
    Stored,
}

/// The code both screens of a pairing show: a digest of the offering
/// home's key and the accepting home's key, read as a join code is
/// (`vor_crypto::pairing::write_spoken`). A home in the middle holds its
/// own key on each leg, so the two real screens then show different codes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PairingCode([u8; 32]);

impl PairingCode {
    /// The one derivation, from the key that offered and the key that
    /// accepted, in that order.
    #[must_use]
    pub fn derive(offerer: &BundleKey, accepter: &BundleKey) -> Self {
        Self(HashDomain::PairingCode.digest(&[&offerer.encode(), &accepter.encode()]))
    }
}

impl std::fmt::Display for PairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        vor_crypto::pairing::write_spoken(&self.0, f)
    }
}

impl std::fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PairingCode({self})")
    }
}

/// What a person calls a paired computer: 1 to 32 bytes of text with no
/// control characters, kept on this home alone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComputerName(String);

impl ComputerName {
    ///
    /// # Errors
    /// Returns [`PairingError::Name`] for blank text, control characters, or
    /// a name exceeding 32 UTF-8 bytes.
    pub fn new(name: String) -> Result<Self, PairingError> {
        let blank = name.trim().is_empty();
        if blank || name.len() > MAX_NAME_BYTES || name.chars().any(char::is_control) {
            return Err(PairingError::Name);
        }
        Ok(Self(name))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One computer this home exchanged keys with.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Pairing {
    /// The keys are exchanged; the person has not yet said the codes on
    /// both screens match. Bundles other than pairings are refused.
    Comparing { key: BundleKey, code: PairingCode },
    /// The person compared the codes and named the computer.
    Paired {
        key: BundleKey,
        code: PairingCode,
        name: ComputerName,
    },
}

impl Pairing {
    #[must_use]
    pub fn key(&self) -> &BundleKey {
        match self {
            Self::Comparing { key, .. } | Self::Paired { key, .. } => key,
        }
    }

    #[must_use]
    pub fn code(&self) -> PairingCode {
        match self {
            Self::Comparing { code, .. } | Self::Paired { code, .. } => *code,
        }
    }

    #[must_use]
    pub fn name(&self) -> Option<&ComputerName> {
        match self {
            Self::Comparing { .. } => None,
            Self::Paired { name, .. } => Some(name),
        }
    }
}

/// Every computer one home exchanged keys with, at most [`MAX_PAIRINGS`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Pairings(BTreeMap<BundleKeyId, Pairing>);

#[derive(BorshSerialize, BorshDeserialize)]
struct StoredPairing {
    key: Vec<u8>,
    code: [u8; 32],
    name: Option<String>,
}

impl Pairings {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&BundleKeyId, &Pairing)> {
        self.0.iter()
    }

    #[must_use]
    pub fn get(&self, id: &BundleKeyId) -> Option<&Pairing> {
        self.0.get(id)
    }

    /// The key of the computer `id` names, once the person compared its
    /// code: the one check that a home may send this one entries.
    #[must_use]
    pub fn paired(&self, id: &BundleKeyId) -> Option<&BundleKey> {
        match self.0.get(id)? {
            Pairing::Paired { key, .. } => Some(key),
            Pairing::Comparing { .. } => None,
        }
    }

    /// Keep `key`, exchanged in a pairing whose code is `code`, for the
    /// person to compare. An exchange with a computer still being compared
    /// replaces the earlier one.
    ///
    /// # Errors
    /// Returns an error for this home's own key, an already confirmed pairing,
    /// or a new pairing beyond [`MAX_PAIRINGS`]. Existing state is preserved.
    pub fn compare(
        &mut self,
        own: &BundleKey,
        key: BundleKey,
        code: PairingCode,
    ) -> Result<(), PairingError> {
        if key == *own {
            return Err(PairingError::OwnKey);
        }
        let id = key.id();
        match self.0.get(&id) {
            Some(Pairing::Paired { .. }) => return Err(PairingError::AlreadyPaired),
            None if self.0.len() >= MAX_PAIRINGS => return Err(PairingError::Full),
            Some(Pairing::Comparing { .. }) | None => {}
        }
        self.0.insert(id, Pairing::Comparing { key, code });
        Ok(())
    }

    /// The person found the codes on both screens the same and named the
    /// computer `id`.
    ///
    /// # Errors
    /// Returns [`PairingError::Unknown`] if the home has no pairing with this key.
    pub fn confirm(&mut self, id: &BundleKeyId, name: ComputerName) -> Result<(), PairingError> {
        let Some(pairing) = self.0.get_mut(id) else {
            return Err(PairingError::Unknown);
        };
        *pairing = Pairing::Paired {
            key: pairing.key().clone(),
            code: pairing.code(),
            name,
        };
        Ok(())
    }

    /// Forget the computer `id`: bundles from it are refused from now on.
    ///
    /// # Errors
    /// Returns [`PairingError::Unknown`] if the home has no pairing with this key.
    pub fn remove(&mut self, id: &BundleKeyId) -> Result<Pairing, PairingError> {
        self.0.remove(id).ok_or(PairingError::Unknown)
    }

    /// The pairings as the home's record keeps them.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let stored: Vec<StoredPairing> = self
            .0
            .values()
            .map(|pairing| StoredPairing {
                key: pairing.key().encode(),
                code: pairing.code().0,
                name: pairing.name().map(|name| name.as_str().to_owned()),
            })
            .collect();
        vor_ids::encoding::borsh(&stored)
    }

    /// The pairings `bytes` keep, each checked as it was when kept.
    ///
    /// # Errors
    /// Returns [`PairingError::Stored`] for malformed encoding, too many
    /// pairings, invalid keys or names, or duplicate keys.
    pub fn decode(bytes: &[u8]) -> Result<Self, PairingError> {
        let stored: Vec<StoredPairing> =
            borsh::from_slice(bytes).map_err(|_| PairingError::Stored)?;
        if stored.len() > MAX_PAIRINGS {
            return Err(PairingError::Stored);
        }
        let mut pairings = BTreeMap::new();
        for StoredPairing { key, code, name } in stored {
            let key = BundleKey::from_bytes(&key).map_err(|_| PairingError::Stored)?;
            let code = PairingCode(code);
            let pairing = match name {
                None => Pairing::Comparing { key, code },
                Some(name) => Pairing::Paired {
                    key,
                    code,
                    name: ComputerName::new(name).map_err(|_| PairingError::Stored)?,
                },
            };
            if pairings.insert(pairing.key().id(), pairing).is_some() {
                return Err(PairingError::Stored);
            }
        }
        Ok(Self(pairings))
    }
}
