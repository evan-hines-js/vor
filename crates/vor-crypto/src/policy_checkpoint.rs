//! Authority-side policy state without MLS or private transport keys.
//! A checkpoint starts from a locally authenticated session and advances only
//! through attested, authority-approved membership transitions.
use crate::{
    roster::PastMembership, AuthorRefusal, CryptoError, GroupSession, MembershipCommit, Roster,
};
use std::borrow::Borrow;
use vor_core::vault::{Arrival, SealedVersion};
use vor_ids::{DeviceKey, GroupId};

/// Trusted policy history retained by an authority after leaving the group.
/// Public keys and membership metadata are privacy-sensitive even though this
/// value contains no private keys. Keep it in the home's encrypted storage.
#[derive(Clone)]
pub struct PolicyCheckpoint {
    roster: Roster,
    past: PastMembership,
}

impl GroupSession {
    /// Capture the policy already authenticated by this session, without
    /// retaining its identity secrets or MLS state.
    #[must_use]
    pub fn policy_checkpoint(&self) -> PolicyCheckpoint {
        PolicyCheckpoint {
            roster: self.roster.clone(),
            past: self.past.clone(),
        }
    }
}

impl PolicyCheckpoint {
    /// Encode for authenticated local storage. This contains private membership
    /// metadata and must not be used as a network policy proof.
    #[must_use]
    pub fn encode_stored(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(&(self.roster.encode_policy(), &self.past))
    }

    /// Restore a checkpoint from authenticated local storage, never from a peer.
    /// Peer-supplied history enters only through [`Self::advance`].
    ///
    /// # Errors
    /// Rejects malformed records, another vault, invalid roster grants or
    /// inconsistent past-membership epochs.
    pub fn restore_stored(bytes: &[u8], group: GroupId) -> Result<Self, CryptoError> {
        let (roster, past): (Vec<u8>, PastMembership) =
            borsh::from_slice(bytes).map_err(|_| CryptoError::InvalidPermissions)?;
        let roster = Roster::decode_policy(&roster, group)?;
        let past = past.checked(&roster)?;
        Ok(Self { roster, past })
    }

    #[must_use]
    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    #[must_use]
    pub fn group(&self) -> GroupId {
        self.roster.group()
    }

    /// The data-key chain authenticated by this checkpoint's transitions.
    #[must_use]
    pub fn data_chain(&self) -> vor_core::keys::KeyChain {
        self.roster.governance().data.chain
    }

    /// The history rules authenticated by this checkpoint's transitions.
    #[must_use]
    pub fn history_rules(&self) -> (crate::VersionLimit, crate::Retention) {
        let settings = self.roster.governance().settings;
        (settings.versions, settings.retention)
    }

    /// Apply a complete, fallible stream or leave the checkpoint unchanged.
    /// Each transition uses the same approval policy as an online MLS member.
    /// Owned records can be decoded one at a time, without collecting the
    /// entire history. The producer must report truncation and authentication
    /// failures as errors, including failures at the end of its stream.
    ///
    /// # Errors
    /// Rejects invalid signatures, vaults, epoch gaps, replayed transitions
    /// and changes without the authority's exact approval. Input errors also
    /// discard every staged change, including past-membership updates.
    pub fn advance<C: Borrow<MembershipCommit>>(
        &mut self,
        commits: impl IntoIterator<Item = Result<C, CryptoError>>,
    ) -> Result<(), CryptoError> {
        let mut staged = self.clone();
        for commit in commits {
            let commit = commit?;
            let after = commit.borrow().advance_roster(&staged.roster)?;
            staged.past.record(&staged.roster, &after);
            staged.roster = after;
        }
        *self = staged;
        Ok(())
    }

    /// Apply the online member's author, generation and capability rules to
    /// carried history. A writer signature alone does not grant permission.
    ///
    /// # Errors
    /// Returns the same author refusal as the equivalent online policy state.
    pub fn authorize_author(
        &self,
        version: &SealedVersion,
        relay: DeviceKey,
    ) -> Result<Arrival, AuthorRefusal> {
        self.roster.authorize_author(&self.past, version, relay)
    }
}
