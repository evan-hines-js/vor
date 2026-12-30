//! Periodic MLS key refresh. A member proposes an update of its own leaf; the
//! committer commits every acceptable proposal of its current epoch together
//! with a fresh path of its own. The commit carries the proposals it
//! references, so every member stores them before applying it. A refresh
//! changes no membership, so it carries no approval.
use crate::{
    catch_openmls_panic, decode_credential, join_config,
    membership::{KeyRefresh, RefreshRefusal},
    CryptoError, GroupSession,
};
use openmls::prelude::*;
use tls_codec::Serialize;
use vor_ids::DeviceKey;

/// The committer's refresh commit and its decision on each refresh, in the
/// order they were offered.
pub struct RefreshBatch {
    commit: Vec<u8>,
    decisions: Vec<Result<(), RefreshRefusal>>,
}

impl RefreshBatch {
    /// The encoded membership commit, with the proposals it references.
    #[must_use]
    pub fn commit(&self) -> &[u8] {
        &self.commit
    }

    #[must_use]
    pub fn decisions(&self) -> &[Result<(), RefreshRefusal>] {
        &self.decisions
    }
}

impl GroupSession {
    /// Propose a fresh key for this member's own leaf at the current epoch.
    /// The committer refreshes its leaf in its own commits instead, and a
    /// member holds at most one refresh at a time.
    ///
    /// # Errors
    /// Returns `NotCommitter` if this device is the committer, or
    /// `InvalidRefresh` if a proposal is already pending. Propagates session
    /// transaction, MLS proposal, serialization, and refresh decoding errors.
    pub fn propose_refresh(&mut self) -> Result<KeyRefresh, CryptoError> {
        self.transaction(move |staged| {
            if staged.is_committer() {
                return Err(CryptoError::NotCommitter);
            }
            if staged.group.pending_proposals().next().is_some() {
                return Err(CryptoError::InvalidRefresh);
            }
            // A leaf update carries no secret: it goes out as a signed
            // PublicMessage, whose sender the owner reads without decrypting.
            let storage = staged.identity.provider.storage();
            staged
                .group
                .set_configuration(storage, &join_config(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY))
                .map_err(|e| CryptoError::OpenMls(format!("refresh framing: {e:?}")))?;
            let proposed = staged.group.propose_self_update(
                &staged.identity.provider,
                &staged.identity.signature_keys,
                LeafNodeParameters::default(),
            );
            staged
                .group
                .set_configuration(storage, &join_config(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY))
                .map_err(|e| CryptoError::OpenMls(format!("refresh framing: {e:?}")))?;
            let (message, _) =
                proposed.map_err(|e| CryptoError::OpenMls(format!("propose refresh: {e:?}")))?;
            let encoded = message
                .tls_serialize_detached()
                .map_err(|e| CryptoError::TlsCodec(format!("serialize refresh: {e:?}")))?;
            KeyRefresh::decode(encoded)
        })
    }

    /// Whether `device`'s refresh can still apply here: its requester is a
    /// current member and it was framed at this epoch.
    ///
    /// # Errors
    /// Returns `RequesterNotMember` if the device is absent, or `Stale` if the
    /// refresh names another epoch.
    pub fn refresh_standing(
        &self,
        device: DeviceKey,
        refresh: &KeyRefresh,
    ) -> Result<(), RefreshRefusal> {
        if !self.contains_device(device) {
            Err(RefreshRefusal::RequesterNotMember)
        } else if refresh.epoch() != self.epoch() {
            Err(RefreshRefusal::Stale)
        } else {
            Ok(())
        }
    }

    /// The one check of a refresh proposal, on the committer and on every
    /// member applying the commit that references it: an update of
    /// `device`'s own leaf at this epoch, keeping its signing key and
    /// credential, and the only one for that leaf. An accepted proposal is
    /// stored for the commit.
    pub(crate) fn store_refresh(
        &mut self,
        device: DeviceKey,
        refresh: &KeyRefresh,
    ) -> Result<Result<(), RefreshRefusal>, CryptoError> {
        if let Err(refusal) = self.refresh_standing(device, refresh) {
            return Ok(Err(refusal));
        }
        let Some(leaf) = self
            .roster()
            .leaf(device)
            .map(|leaf| LeafNodeIndex::new(leaf.get()))
        else {
            return Ok(Err(RefreshRefusal::RequesterNotMember));
        };
        // Refused before anything is processed: a proposal relayed from
        // another leaf, the committer's leaf, or a second one for a leaf.
        let sender = Sender::Member(leaf);
        if refresh.leaf().get() != leaf.u32()
            || device == self.roster().committer()
            || self
                .group
                .pending_proposals()
                .any(|pending| pending.sender() == &sender)
        {
            return Ok(Err(RefreshRefusal::Invalid));
        }
        let Ok(protocol) = refresh.protocol() else {
            return Ok(Err(RefreshRefusal::Invalid));
        };
        let provider = &self.identity.provider;
        let lifetimes = provider.lifetimes()?;
        let group = &mut self.group;
        let Ok(processed) = catch_openmls_panic("process refresh", || {
            group
                .process_message_with_lifetime_policy(provider, protocol, lifetimes)
                .map_err(|e| CryptoError::OpenMls(format!("process refresh: {e:?}")))
        }) else {
            return Ok(Err(RefreshRefusal::Invalid));
        };
        let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
            return Ok(Err(RefreshRefusal::Invalid));
        };
        let Proposal::Update(update) = queued.proposal() else {
            return Ok(Err(RefreshRefusal::Invalid));
        };
        let leaf_node = update.leaf_node();
        let same_identity = leaf_node.signature_key().as_slice() == device.as_bytes().as_slice()
            && matches!(
                (decode_credential(leaf_node.credential()), self.transport_keys(device)),
                (Ok(proposed), Some(current)) if proposed == *current
            );
        if !same_identity {
            return Ok(Err(RefreshRefusal::Invalid));
        }
        self.group
            .store_pending_proposal(self.identity.provider.storage(), *queued)
            .map_err(|e| CryptoError::OpenMls(format!("store refresh: {e:?}")))?;
        Ok(Ok(()))
    }
}

impl crate::Committer<&mut GroupSession> {
    /// Commit every acceptable refresh with a fresh path for the committer's
    /// own leaf; with none, the commit refreshes the committer alone. A
    /// failure leaves the previous session and its proposals intact.
    ///
    /// # Errors
    /// Propagates session transaction, proposal storage, MLS commit, encoding,
    /// and commit validation errors. Individual refused refreshes appear in
    /// the returned batch's decisions rather than failing the whole batch.
    pub fn commit_refreshes(
        &mut self,
        refreshes: &[(DeviceKey, KeyRefresh)],
    ) -> Result<RefreshBatch, CryptoError> {
        self.session.transaction(move |staged| {
            let before = staged.roster().clone();
            let mut decisions = Vec::with_capacity(refreshes.len());
            let mut committed = Vec::new();
            for (device, refresh) in refreshes {
                let decision = staged.store_refresh(*device, refresh)?;
                if decision.is_ok() {
                    committed.push((*device, refresh.clone()));
                }
                decisions.push(decision);
            }
            let bundle = staged
                .group
                .commit_builder()
                .leaf_node_lifetime_policy(staged.identity.provider.lifetimes()?)
                .force_self_update(true)
                .load_psks(staged.identity.provider.storage())
                .map_err(|e| CryptoError::OpenMls(format!("load commit PSKs: {e:?}")))?
                .build(
                    staged.identity.provider.rand(),
                    staged.identity.provider.crypto(),
                    &staged.identity.signature_keys,
                    |_| true,
                )
                .map_err(|e| CryptoError::OpenMls(format!("build refresh: {e:?}")))?
                .stage_commit(&staged.identity.provider)
                .map_err(|e| CryptoError::OpenMls(format!("stage refresh: {e:?}")))?;
            let (commit, _, _) = bundle.into_contents();
            Ok(RefreshBatch {
                commit: staged.finish_commit(&before, &commit, committed, &[])?,
                decisions,
            })
        })
    }
}
