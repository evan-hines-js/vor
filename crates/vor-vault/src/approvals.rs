//! The one path between the vault's authority and its committer: the vault
//! itself. The committer asks for each admission and removal it holds with
//! a signed approval request; the device holding the authority key approves
//! with a signed approval. Both are authority records: each device checks
//! a record as it arrives (`Vault::keep_record`), keeps it, and relays it to
//! every member it syncs with, with pulled sync and its pacing as they are,
//! so a record reaches its device over any number of hops. On a device
//! holding both roles the same records pass in process.
//!
//! After every finished exchange and every approval it makes, a device acts
//! on what it carries in one place (`Vault::act_on_approvals`): it lets go
//! of what the vault's state settles, the committer asks for what it holds,
//! and the committer, or the member an approval names committer, applies
//! each approval through the committer's port. Each action applies at most
//! once: the state an applied approval leaves settles it on every device,
//! and the state machine refuses a repeat.
use crate::authority::{holds_role, Role};
use crate::store::vault::{AuthorityRecord, RecordKey};
use crate::{Vault, VaultError};
use std::collections::BTreeSet;
use vor_crypto::approvals::{Action, Asked, SignedApprovalRequest};
use vor_crypto::GroupSession;
use vor_ids::DeviceKey;

/// Whether the vault's state settles `record`: its action, or for a lag
/// notice another epoch than this device's.
fn record_settles(session: &GroupSession, record: &AuthorityRecord) -> bool {
    match (record, record.action()) {
        (AuthorityRecord::Lag(signed), _) => signed.unchecked().epoch() != session.epoch(),
        // What a prune ask names settles with the store (`settled_prune_asks`).
        (AuthorityRecord::PruneAsk(_), _) => false,
        (_, Some(action)) => settles(session, action),
        (_, None) => true,
    }
}

/// A current device that has not seen a removal, as this device shows it
/// (`Vault::revocation_lag`): until it does, the removed device can still
/// reach it. `stranded` when it is behind the epoch the current committer
/// took the role at, which that committer cannot bring it across.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevocationLag {
    pub device: DeviceKey,
    pub unseen: vor_crypto::lag::Unseen,
    pub stranded: bool,
}

/// Whether the vault's state, as `session` holds it, settles `action`: the
/// one rule by which every device lets an authority record go. An admitted
/// device is in the roster, or a later removal left its admission stale; a
/// removed stay is no longer the device's current one; and a settings or
/// committer change replaces state an earlier epoch set.
fn settles(session: &GroupSession, action: Action) -> bool {
    let roster = session.roster();
    match action {
        Action::Admit(admission) => {
            session.contains_device(admission.device) || admission.replaces < roster.removed_since()
        }
        Action::Remove { device, admitted } => roster.admitted(device) != Some(admitted),
        Action::Settings { replaces, .. } => replaces < roster.settings_since(),
        Action::Committer { replaces, .. } => replaces < roster.committer_since(),
    }
}

/// Whose approval a caller of [`Vault::act_on_approvals`] acts for: a
/// joiner's poll answers with the failure of its own admission; every other
/// caller acts in the background, and an approval that cannot apply yet
/// waits for the next act.
#[derive(Clone, Copy)]
pub(crate) enum Focus {
    Background,
    Admission(vor_crypto::pairing::AccessRequestId),
}

impl Focus {
    fn is(self, action: Action) -> bool {
        match (self, action) {
            (Self::Admission(id), Action::Admit(admission)) => admission.request == id,
            _ => false,
        }
    }
}

impl Vault {
    /// Keep authority `record` from a peer when it checks: an approval under
    /// the vault's authority key, an approval request under its current
    /// committer's signature. A record that does not check, that the vault's
    /// state already settles, or a request reaching the committer, which
    /// makes its own, is not kept and changes nothing.
    pub(crate) fn keep_record(&mut self, record: &AuthorityRecord) -> Result<(), VaultError> {
        let checks = match record {
            AuthorityRecord::Approval(approval) => approval
                .verify(self.session.group_id(), self.session.authority())
                .is_ok(),
            AuthorityRecord::Request(signed) => {
                !holds_role(&self.session) && self.session.verify_approval_request(signed).is_ok()
            }
            AuthorityRecord::Lag(signed) => return self.keep_lag(signed),
            AuthorityRecord::PruneAsk(signed) => return self.keep_prune_ask(signed),
        };
        if !checks || record_settles(&self.session, record) {
            return Ok(());
        }
        let now = self.session.provider().unix_seconds()?;
        self.store.keep_record(record, now)?;
        Ok(())
    }

    /// Keep prune ask `signed` when the current committer signed it for this
    /// vault, in place of the one this device carries for its entry: the
    /// committer's latest ask names every version due there. A committer
    /// makes its own.
    fn keep_prune_ask(
        &mut self,
        signed: &vor_crypto::prune_ask::SignedPruneAsk,
    ) -> Result<(), VaultError> {
        if holds_role(&self.session) || self.session.verify_prune_ask(signed).is_err() {
            return Ok(());
        }
        let ask = signed.unchecked();
        let carried = self
            .store
            .prune_asks()?
            .into_iter()
            .find(|(_, kept)| kept.unchecked().entry() == ask.entry());
        let newer = carried.is_none_or(|(_, kept)| {
            let kept: BTreeSet<_> = kept.unchecked().due().collect();
            ask.due().any(|due| !kept.contains(&due))
        });
        if newer {
            let now = self.session.provider().unix_seconds()?;
            self.store
                .replace_record(&AuthorityRecord::PruneAsk(signed.clone()), now)?;
        }
        Ok(())
    }

    /// Every prune ask this device carries that no longer names a version
    /// it keeps, or that is no longer the current committer's.
    fn settled_prune_asks(&self) -> Result<Vec<RecordKey>, VaultError> {
        let mut settled = Vec::new();
        for (key, signed) in self.store.prune_asks()? {
            let Ok(ask) = self.session.verify_prune_ask(&signed) else {
                settled.push(key);
                continue;
            };
            let mut open: BTreeSet<_> = self
                .store
                .rows_of(ask.entry())?
                .into_iter()
                .map(|row| row.revision)
                .collect();
            open.extend(self.store.erased_only(ask.entry())?);
            if ask.due().all(|(revision, _)| !open.contains(&revision)) {
                settled.push(key);
            }
        }
        Ok(settled)
    }

    /// Keep lag notice `signed` when it checks against this device's roster
    /// (`GroupSession::verify_lag_notice`) and is newer than the one it
    /// carries: one notice per device, the committer's latest at this
    /// device's epoch.
    fn keep_lag(&mut self, signed: &vor_crypto::lag::SignedLagNotice) -> Result<(), VaultError> {
        let Ok(notice) = self.session.verify_lag_notice(signed) else {
            return Ok(());
        };
        let newer = match self.store.lag_notice()? {
            Some(kept) => notice.supersedes(kept.unchecked()),
            None => true,
        };
        if newer {
            let now = self.session.provider().unix_seconds()?;
            self.store
                .replace_record(&AuthorityRecord::Lag(signed.clone()), now)?;
        }
        Ok(())
    }

    /// As the committer, sign a new lag notice whenever the devices that
    /// have not seen the vault's latest removal differ from the ones its
    /// notice names, and keep it to travel as every record does: the one
    /// producer of lag notices. Lag from key refreshes alone never shows.
    fn issue_lag_notice(&mut self) -> Result<(), VaultError> {
        let removed_since = self.session.roster().removed_since();
        let behind: Vec<(DeviceKey, vor_core::EpochId)> = self
            .store
            .lagging_members()?
            .into_iter()
            .map(|member| (member.device(), member.floor()))
            .filter(|(device, floor)| {
                *floor < removed_since && self.session.contains_device(*device)
            })
            .collect::<std::collections::BTreeMap<_, _>>()
            .into_iter()
            .collect();
        let kept = self
            .store
            .lag_notice()?
            .map(|signed| signed.unchecked().clone())
            .filter(|kept| kept.epoch() == self.session.epoch());
        let sequence = match &kept {
            Some(kept) if kept.behind() == behind.as_slice() => return Ok(()),
            Some(kept) => kept.sequence().saturating_add(1),
            None if behind.is_empty() => return Ok(()),
            None => 0,
        };
        let signed = self.session.as_committer()?.lag_notice(sequence, behind)?;
        self.keep_lag(&signed)
    }

    /// Every current device that has not seen a removal this device knows
    /// of, as the committer's lag notice names it, with what it has not
    /// seen. A device this device met at an address generation the latest
    /// removal started, or a later one, has seen it, whatever an older
    /// notice says. Neither this device nor the committer is listed.
    ///
    /// # Errors
    /// Propagates local identity and stored lag-notice or generation decoding
    /// errors. An absent or unverifiable notice produces an empty list.
    pub fn revocation_lag(&self) -> Result<Vec<RevocationLag>, VaultError> {
        let local = self.device_id()?;
        let Some(signed) = self.store.lag_notice()? else {
            return Ok(Vec::new());
        };
        let Ok(notice) = self.session.verify_lag_notice(&signed) else {
            return Ok(Vec::new());
        };
        let removed_since = self.session.roster().removed_since();
        let met: std::collections::BTreeMap<DeviceKey, vor_core::EpochId> =
            self.store.met_generations()?.into_iter().collect();
        let committer_since = self.session.roster().committer_since();
        Ok(notice
            .behind()
            .iter()
            .filter(|(device, _)| *device != local)
            .filter(|(device, _)| met.get(device).is_none_or(|at| *at < removed_since))
            .filter_map(|(device, floor)| {
                Some(RevocationLag {
                    device: *device,
                    unseen: self.session.unseen_removals(*floor)?,
                    stranded: *floor < committer_since,
                })
            })
            .collect())
    }

    /// Every data-key generation this device's authority started, for the
    /// home that keeps the vault's approvals once this device leaves.
    ///
    /// # Errors
    /// Propagates storage and recorded generation decoding errors.
    pub fn custody(&self) -> Result<crate::custody::Custody, VaultError> {
        Ok(self.store.starts()?)
    }

    /// The authenticated policy this authority can retain when leaving MLS.
    #[must_use]
    pub fn policy_checkpoint(&self) -> vor_crypto::policy_checkpoint::PolicyCheckpoint {
        self.session.policy_checkpoint()
    }

    /// Read one retained transition leaving `after` for an offline authority's
    /// policy courier. This reads the same log as MLS catch-up, one record at a
    /// time; it does not authorize sending it to a peer. The courier must bind
    /// its recipient to the paired approval computer, and the recipient must
    /// verify the transition against its locally retained policy checkpoint.
    ///
    /// # Errors
    /// Rejects an epoch at or beyond the current state, a transition this device
    /// does not retain, and storage or commit decoding failures. Missing history
    /// is never interpreted as a complete policy chain.
    pub fn policy_transition(
        &self,
        after: vor_core::EpochId,
    ) -> Result<vor_crypto::MembershipCommit, VaultError> {
        if after >= self.epoch() {
            return Err(VaultError::Invalid);
        }
        let next = after.next().ok_or(VaultError::Invalid)?;
        self.store
            .membership_commit(next)?
            .ok_or(VaultError::Invalid)
    }

    /// A bounded prefix of retained history after the approval computer's
    /// acknowledged epoch. Continue from `through` after it acknowledges this
    /// batch. Pairing authorization belongs to the courier, not this log reader.
    ///
    /// # Errors
    /// Rejects a future cursor, missing history, invalid transitions or storage
    /// failures. Missing history is never returned as a successful partial batch.
    pub fn policy_batch(
        &self,
        after: vor_core::EpochId,
    ) -> Result<vor_crypto::policy_batch::PolicyBatch, VaultError> {
        if after > self.epoch() {
            return Err(VaultError::Invalid);
        }
        let mut batch = vor_crypto::policy_batch::PolicyBatch::new(self.group_id(), after);
        while batch.through() < self.epoch() {
            let commit = self.policy_transition(batch.through())?;
            if !batch.push(&commit)? {
                break;
            }
        }
        Ok(batch)
    }

    /// The vault this is.
    #[must_use]
    pub fn group_id(&self) -> vor_ids::GroupId {
        self.session.group_id()
    }

    /// The vault's authority key, fixed when it started.
    #[must_use]
    pub fn authority(&self) -> vor_ids::AuthorityKey {
        self.session.authority()
    }

    /// The member the roster names committer.
    #[must_use]
    pub fn committer(&self) -> DeviceKey {
        self.session.committer()
    }

    /// Act on what this device carries now, as it does after every
    /// exchange: what a person asked to approve that the vault's state
    /// already settles, such as the removal of a device no longer a member,
    /// is declined or let go here, and needs no approval.
    ///
    /// # Errors
    /// Propagates storage, clock, access, and authority-request preparation errors.
    /// Approvals that cannot yet apply remain queued for a later attempt.
    pub fn act_now(&mut self) -> Result<(), VaultError> {
        self.act_on_approvals(Focus::Background)
    }

    /// Act on the authority records this device carries: let go of those
    /// the vault's state settles and those past their lifetime; as the
    /// committer, ask for the approval of every request it holds and decline
    /// the removals that can never apply; and apply each approval this
    /// device can, as the committer, or as the member an approval names
    /// committer. A committer holding the approval of its successor applies
    /// nothing more: the successor makes the next commit. A frozen vault
    /// acts on nothing.
    pub(crate) fn act_on_approvals(&mut self, focus: Focus) -> Result<(), VaultError> {
        if self.frozen()?.is_some() {
            return Ok(());
        }
        let now = self.session.provider().unix_seconds()?;
        let mut settled: Vec<RecordKey> = self
            .store
            .authority_records()?
            .into_iter()
            .filter(|(_, record)| record_settles(&self.session, record))
            .map(|(key, _)| key)
            .collect();
        settled.extend(self.settled_prune_asks()?);
        self.store.forget_records(&settled, now)?;
        if let Role::Committer(mut committer) = self.access_mut()?.role() {
            committer.ask_for_approvals(now)?;
        }
        if holds_role(&self.session) {
            self.issue_lag_notice()?;
            self.ask_due_prunes()?;
        }
        let local = self.device_id()?;
        let succeeded = self.handing_over()?;
        // A committer change goes first, so the approvals it carries over
        // apply under the committer it names.
        let mut approvals = self.approvals()?;
        approvals.sort_by_key(|approval| !matches!(approval.action(), Action::Committer { .. }));
        for approval in &approvals {
            let (named, naming) = match approval.action() {
                Action::Committer { device, .. } => (device == local, true),
                Action::Admit(_) | Action::Remove { .. } | Action::Settings { .. } => {
                    (false, false)
                }
            };
            // Only the device a committer approval names makes its commit.
            if (!named && (naming || succeeded)) || settles(&self.session, approval.action()) {
                continue;
            }
            let access = self.access_mut()?;
            let role = if named {
                access.named_by(approval)
            } else {
                access.role()
            };
            if let Role::Committer(mut committer) = role {
                // An approval that cannot apply yet stays, for the next act;
                // only the one the caller acts for answers with its failure.
                if let Err(error) = committer.apply_approval(approval, &[]) {
                    if focus.is(approval.action()) {
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }

    /// Every approval this device carries.
    fn approvals(&self) -> Result<Vec<vor_crypto::approvals::Approval>, VaultError> {
        Ok(self
            .store
            .authority_records()?
            .into_iter()
            .filter_map(|(_, record)| match record {
                AuthorityRecord::Approval(approval) => Some(approval),
                AuthorityRecord::Request(_)
                | AuthorityRecord::Lag(_)
                | AuthorityRecord::PruneAsk(_) => None,
            })
            .collect())
    }

    /// Whether this device carries the approval naming another member in
    /// place of the current committer: the committer then commits nothing
    /// more, key refreshes included, and its successor makes the next
    /// commit.
    pub(crate) fn handing_over(&self) -> Result<bool, VaultError> {
        let local = self.device_id()?;
        let since = self.session.roster().committer_since();
        Ok(self.approvals()?.iter().any(|approval| {
            matches!(approval.action(), Action::Committer { device, replaces }
                if device != local && replaces == since)
        }))
    }

    /// Current committer requests that still name locally held or erased history.
    ///
    /// # Errors
    /// Propagates stored request and history decoding failures.
    pub fn unapproved_prune_requests(
        &self,
    ) -> Result<Vec<vor_crypto::prune_ask::SignedPruneAsk>, VaultError> {
        let settled: BTreeSet<_> = self.settled_prune_asks()?.into_iter().collect();
        Ok(self
            .store
            .prune_asks()?
            .into_iter()
            .filter_map(|(key, request)| (!settled.contains(&key)).then_some(request))
            .collect())
    }

    /// Bind this member's identity to exactly the encrypted history it exports.
    /// The receiver independently enforces author and relay permissions.
    ///
    /// # Errors
    /// Rejects lost access, an invalid ask, or failure to sign the export.
    pub fn attest_prune_history(
        &self,
        request: &vor_crypto::prune_ask::SignedPruneAsk,
        versions: &[vor_core::vault::SealedVersion],
        prunes: &[vor_core::prune::PruneRecord],
    ) -> Result<vor_crypto::prune_relay::PruneRelay, VaultError> {
        self.access()?;
        Ok(self
            .session
            .attest_prune_history(request, versions, prunes)?)
    }

    /// Export the encrypted history named by a current committer's prune ask.
    /// No data key is used, so a mailbox can carry the same evidence as a reader.
    /// The receiver must authenticate it against its own retained policy before
    /// considering an approval. The byte budget covers all encoded records;
    /// exceeding it fails rather than returning an incomplete history.
    ///
    /// # Errors
    /// Rejects an invalid or stale ask, a history exceeding `maximum_bytes`, or
    /// a storage or record decoding failure.
    pub fn prune_history(
        &self,
        request: &vor_crypto::prune_ask::SignedPruneAsk,
        maximum_bytes: usize,
    ) -> Result<
        (
            Vec<vor_core::vault::SealedVersion>,
            Vec<vor_core::prune::PruneRecord>,
        ),
        VaultError,
    > {
        let ask = self.session.verify_prune_ask(request)?;
        let mut remaining = maximum_bytes;
        let mut versions = Vec::new();
        let mut after = None;
        while let Some(version) = self.store.next_entry_of(ask.entry(), after)? {
            remaining = remaining
                .checked_sub(version.encode().len())
                .ok_or(VaultError::Invalid)?;
            after = Some(version.revision());
            versions.push(version);
        }
        let mut prunes = Vec::new();
        let mut after = None;
        while let Some(record) = self.store.next_prune(after)? {
            after = Some(record.id());
            if record.entry() == ask.entry() {
                remaining = remaining
                    .checked_sub(record.encode().len())
                    .ok_or(VaultError::Invalid)?;
                prunes.push(record);
            }
        }
        Ok((versions, prunes))
    }

    /// Every approval request this device carries from the current
    /// committer that no approval it carries answers and the vault's state
    /// does not settle, each with what it asks: what waits for the
    /// authority, wherever its key is kept.
    ///
    /// # Errors
    /// Propagates authority-record storage and decoding errors. Unverifiable or
    /// settled requests are omitted.
    pub fn unapproved_requests(&self) -> Result<Vec<(SignedApprovalRequest, Asked)>, VaultError> {
        let records = self.store.authority_records()?;
        let approved: std::collections::BTreeSet<Vec<u8>> = records
            .iter()
            .filter_map(|(_, record)| match record {
                AuthorityRecord::Approval(approval) => Some(approval.request().encode()),
                AuthorityRecord::Request(_)
                | AuthorityRecord::Lag(_)
                | AuthorityRecord::PruneAsk(_) => None,
            })
            .collect();
        Ok(records
            .iter()
            .filter_map(|(_, record)| match record {
                AuthorityRecord::Request(signed)
                    if !approved.contains(&signed.request().encode()) =>
                {
                    let asked = self.session.verify_approval_request(signed).ok()?;
                    Some((signed.clone(), asked))
                }
                AuthorityRecord::Request(_)
                | AuthorityRecord::Approval(_)
                | AuthorityRecord::Lag(_)
                | AuthorityRecord::PruneAsk(_) => None,
            })
            .filter(|(_, asked)| !settles(&self.session, asked.action()))
            .collect())
    }
}
