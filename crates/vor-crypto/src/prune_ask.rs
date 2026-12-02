//! The committer's ask that the vault's authority prune what the vault's
//! history rules call due in one entry: its version limit and retention
//! period. Every device erases what is due from itself alone on schedule;
//! only the authority's prune records remove it from every device, and the
//! authority signs those only as its person approves. The committer, which
//! sees every version arrive, asks for them; the ask travels to the
//! authority's device as every authority record does and is checked there
//! in one function ([`SignedPruneAsk::verify`]), including on an offline
//! home that keeps the committer binding after leaving the group.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::CryptoError;
use borsh::{BorshDeserialize, BorshSerialize};
use vor_core::vault::{Ending, EntryId, RevisionId};
use vor_ids::sign::{self, SignDomain, Statement};
use vor_ids::{DeviceKey, GroupId, Signature};

/// The most versions one ask names: past it, the next ask names the rest
/// once these leave.
pub const MAX_PRUNE_ASK_VERSIONS: usize = 256;

/// The largest encoded signed prune ask.
pub const MAX_PRUNE_ASK_BYTES: usize = 32 + 32 + 32 + 4 + MAX_PRUNE_ASK_VERSIONS * 33 + 64;

/// What the committer `committer` of vault `group` asks the authority to
/// prune in entry `entry`: each version in `due`, ending as it says.
#[derive(Clone, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct PruneAsk {
    group: GroupId,
    committer: DeviceKey,
    entry: EntryId,
    due: Vec<(RevisionId, u8)>,
}

impl PruneAsk {
    #[must_use]
    pub fn group(&self) -> GroupId {
        self.group
    }

    #[must_use]
    pub fn entry(&self) -> EntryId {
        self.entry
    }

    /// Each version it asks to prune, with how it leaves.
    pub fn due(&self) -> impl Iterator<Item = (RevisionId, Ending)> + '_ {
        self.due.iter().filter_map(|(revision, ending)| {
            Ending::from_byte(*ending).map(|ending| (*revision, ending))
        })
    }

    fn validate(&self) -> Result<(), CryptoError> {
        if self.due.is_empty()
            || self.due.len() > MAX_PRUNE_ASK_VERSIONS
            || self.due().count() != self.due.len()
            || self
                .due
                .iter()
                .zip(self.due.iter().skip(1))
                .any(|(first, second)| first.0 >= second.0)
        {
            return Err(CryptoError::InvalidApproval);
        }
        Ok(())
    }

    fn statement(&self) -> Statement {
        Statement::new(SignDomain::PruneAsk, &[&vor_ids::encoding::borsh(self)])
    }
}

/// A prune ask with its committer's signature.
#[derive(Clone, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct SignedPruneAsk {
    ask: PruneAsk,
    signature: Signature,
}

impl sign::Message for SignedPruneAsk {
    fn statement(&self) -> Statement {
        self.ask.statement()
    }
    fn signature(&self) -> &Signature {
        &self.signature
    }
}

impl SignedPruneAsk {
    /// Authenticate this request against the vault and its designated committer.
    /// Online sessions and offline approval holders use this same check.
    ///
    /// # Errors
    /// Returns `InvalidApproval` for another vault or committer, or an invalid
    /// signature. Whether the requested versions are due is checked separately
    /// against authenticated history and the vault's history rules.
    pub fn verify(&self, group: GroupId, committer: DeviceKey) -> Result<PruneAsk, CryptoError> {
        self.ask.validate()?;
        if self.ask.group != group || self.ask.committer != committer {
            return Err(CryptoError::InvalidApproval);
        }
        sign::Verified::try_from((self, &committer)).map_err(|_| CryptoError::InvalidApproval)?;
        Ok(self.ask.clone())
    }

    /// The ask, before it is checked.
    #[must_use]
    pub fn unchecked(&self) -> &PruneAsk {
        &self.ask
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(self)
    }

    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidApproval`] for malformed or oversized
    /// bytes, an empty or oversized revision list, or an unknown ending.
    /// The committer signature is checked by [`crate::GroupSession::verify_prune_ask`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_PRUNE_ASK_BYTES {
            return Err(CryptoError::InvalidApproval);
        }
        let signed: Self = borsh::from_slice(bytes).map_err(|_| CryptoError::InvalidApproval)?;
        signed.ask.validate()?;
        Ok(signed)
    }
}

impl<S: std::borrow::Borrow<crate::GroupSession>> crate::Committer<S> {
    /// The committer's ask that the authority prune `due` in `entry`, at
    /// most [`MAX_PRUNE_ASK_VERSIONS`] of them, in revision order.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidApproval`] for no due revisions or a
    /// signing failure, and propagates failure to identify this device.
    pub fn ask_prunes(
        &self,
        entry: EntryId,
        due: impl IntoIterator<Item = (RevisionId, Ending)>,
    ) -> Result<SignedPruneAsk, CryptoError> {
        let session = self.session();
        let due: std::collections::BTreeMap<_, _> = due.into_iter().collect();
        if due.is_empty() {
            return Err(CryptoError::InvalidApproval);
        }
        let ask = PruneAsk {
            group: session.group_id(),
            committer: session.device_id()?,
            entry,
            due: due
                .into_iter()
                .take(MAX_PRUNE_ASK_VERSIONS)
                .map(|(revision, ending)| (revision, ending.to_byte()))
                .collect(),
        };
        let signature = sign::sign(&session.identity, &ask.statement())
            .map_err(|_| CryptoError::InvalidApproval)?;
        Ok(SignedPruneAsk { ask, signature })
    }
}

impl crate::GroupSession {
    /// The one check of a prune ask: this vault's current committer signed
    /// it for this vault.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidApproval`] for another vault, a different
    /// committer, or an invalid committer signature.
    pub fn verify_prune_ask(&self, signed: &SignedPruneAsk) -> Result<PruneAsk, CryptoError> {
        signed.verify(self.group_id(), self.committer())
    }
}
