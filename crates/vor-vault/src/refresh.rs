//! Periodic MLS key refresh. Each member's device queues an update of its
//! own leaf about once a day; the request travels to the owner like any
//! membership request, and the owner commits every queued refresh in one
//! batch, at most about once a day, refreshing its own leaf in the same
//! commit. Nothing runs on a timer: a member evaluates its refresh as an
//! exchange with the owner starts, and the owner as any exchange finishes,
//! on the provider's clock.
use crate::authority::{AuthorityInput, AuthorityOutput, Role};
use crate::store::vault::LastRefresh;
use crate::{Vault, VaultError};
use vor_crypto::membership::{
    MembershipAction, MembershipReceipt, MembershipRequest, MembershipRequestId,
};
use vor_ids::DeviceKey;

/// How long a device keeps its leaf key before it refreshes it again, and
/// how long the owner waits between refresh commits. Each commit is one more
/// for every lagging member to catch up on, so refreshes are batched and at
/// most about daily; they move no address.
pub const KEY_REFRESH_INTERVAL_SECONDS: u64 = 24 * 60 * 60;

/// What one evaluation of this device's key refresh did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refreshed {
    /// Nothing was due.
    NotDue,
    /// This member queued refresh `request` for the owner.
    Queued { request: MembershipRequestId },
    /// The owner committed into `epoch`, applying `applied`.
    Committed {
        epoch: vor_core::EpochId,
        applied: Vec<MembershipRequestId>,
    },
    /// Membership froze (`frozen`): no key refreshes again.
    Frozen,
}

impl Vault {
    /// Evaluate this device's key refresh now. A member whose last refresh
    /// was applied an interval ago, or was declined, queues a new one. The
    /// owner declines every queued refresh that can no longer apply and, an
    /// interval after its last refresh commit, commits the rest together
    /// with its own in the same transaction.
    ///
    /// # Errors
    /// Propagates access, clock, storage, staged MLS refresh, and sealing errors.
    /// Returns `Invalid` if the committed epoch has no successor. Frozen
    /// membership is represented by `Refreshed::Frozen`.
    pub fn refresh_keys(&mut self) -> Result<Refreshed, VaultError> {
        let access = self.access_mut()?;
        if access.vault.frozen()?.is_some() {
            return Ok(Refreshed::Frozen);
        }
        let now = access.vault.session.provider().unix_seconds()?;
        let mut committer = match access.role() {
            Role::Member(member) => return member.vault.queue_refresh(member.device, now),
            Role::Committer(committer) => committer,
        };
        let output = committer.submit(&AuthorityInput::Refresh { now })?;
        Ok(match output {
            AuthorityOutput::Committed { commit, receipts } => Refreshed::Committed {
                epoch: commit.epoch().next().ok_or(VaultError::Invalid)?,
                applied: receipts
                    .iter()
                    .filter(|receipt| receipt.transition().is_some())
                    .map(MembershipReceipt::request_id)
                    .collect(),
            },
            AuthorityOutput::Answered | AuthorityOutput::Declined | AuthorityOutput::Unchanged => {
                Refreshed::NotDue
            }
        })
    }

    /// Whether this device's leaf keys are due a refresh at `now`.
    pub(crate) fn refresh_due(&self, now: vor_core::UnixSeconds) -> Result<bool, VaultError> {
        // A clock behind the last refresh cannot date it; refresh again.
        let elapsed = |at: vor_core::UnixSeconds| {
            at.duration_until(now).is_none_or(|since| {
                since >= std::time::Duration::from_secs(KEY_REFRESH_INTERVAL_SECONDS)
            })
        };
        Ok(match self.store.last_refresh()? {
            LastRefresh::Fresh { at } => elapsed(at),
            LastRefresh::Queued { at, request } => {
                match self.store.membership_request(&request)?.1 {
                    None => false,
                    Some(receipt) => match receipt.outcome() {
                        vor_crypto::membership::MembershipOutcome::Rejected(_) => true,
                        vor_crypto::membership::MembershipOutcome::Applied(_) => elapsed(at),
                    },
                }
            }
        })
    }

    fn queue_refresh(
        &mut self,
        device: DeviceKey,
        now: vor_core::UnixSeconds,
    ) -> Result<Refreshed, VaultError> {
        if !self.refresh_due(now)? {
            return Ok(Refreshed::NotDue);
        }
        let mut staged = self.stage_session()?;
        let refresh = staged.propose_refresh()?;
        let request = MembershipRequest::new(device, MembershipAction::Refresh(refresh));
        let id = request.id();
        let sealed = crate::seal_member(
            &staged,
            &self.secrets,
            &self.store.current_generation()?,
            &self.master_key,
        )?;
        self.store.queue_refresh(
            self.epoch(),
            &sealed,
            &request,
            self.session.committer(),
            now,
        )?;
        self.session = staged;
        Ok(Refreshed::Queued { request: id })
    }
}
