//! Approvals that cross between two paired computers of one person: the
//! computer that keeps a vault's authority key and runs no member of it,
//! and the computer that runs the vault.
//!
//! Approval requests and approvals travel through the vault itself
//! (`vor_vault::approvals`); between the two computers they travel as
//! bundles, one record each, and on the computer running the vault an
//! approval enters the vault exactly as one a member relays does. The home
//! keeping the authority key advances its locally held policy with authenticated
//! transitions, checks each request against that policy’s committer, derives the join code from the
//! request itself, and approves with the key its root derives. It opens no
//! shared vault for this, so a private-only build keeps approvals too.
//!
//! On one computer nothing crosses: the authority approves in process.
#[cfg(feature = "networked")]
use crate::error::CommandPhase;
use crate::{bundles, AppError, Application, Reply};
use vor_bundle::{BundleId, BundleKeyId};
use vor_crypto::approvals::{Asked, SignedApprovalRequest};
use vor_ids::GroupId;
use vor_vault::home::SharedId;

/// Whether `asked` lets a returning device back into vault `group`: a join
/// of a device whose removal this home's authority approved, the one
/// source of the returning-device warning wherever a join waits for it.
pub(crate) fn returning(
    removals: &bundles::ApprovedRemovals,
    group: GroupId,
    asked: &Asked,
) -> bool {
    match asked {
        Asked::Join { admission, .. } => removals.returning(group, admission.device),
        Asked::Removal { .. } => false,
    }
}

/// Stage carried policy from the computer bound when this home split. Neither
/// requests nor continuation batches can replace the trusted local checkpoint.
fn advance_kept(
    home: &vor_vault::home::Home,
    from: BundleKeyId,
    policy: &vor_crypto::policy_batch::PolicyBatch,
) -> Result<(bundles::KeptApprovals, bundles::Kept), AppError> {
    let saved = bundles::kept_approvals(home)?;
    let mut kept = saved
        .get(policy.group())
        .filter(|kept| kept.computer == from)
        .ok_or(AppError::NotKeepingApprovals)?;
    home.shared_id(policy.group())
        .ok_or(AppError::NotKeepingApprovals)?;
    policy.apply(&mut kept.policy)?;
    Ok((saved, kept))
}

impl Application {
    pub(crate) fn prune_request_waiting(
        &mut self,
        from: BundleKeyId,
        request: vor_bundle::PruneRequest,
    ) -> Result<bundles::Incoming, AppError> {
        let home = &mut self.local.home_mut()?.home;
        let group = request.policy().group();
        let (mut saved, kept) = advance_kept(home, from, request.policy())?;
        let shared_id = home.shared_id(group).ok_or(AppError::NotKeepingApprovals)?;
        let evidence = request.verify(&kept.policy)?;
        let observed = home.observe_prunes(evidence, &self.provider)?;
        saved.keep(group, kept);
        bundles::save_kept(home, &saved, &self.provider)?;
        Ok(bundles::Incoming::PruneRequest {
            from,
            group,
            shared_id,
            observed: std::sync::Arc::new(observed),
        })
    }

    pub(crate) fn review_prune_request(
        &mut self,
        id: BundleId,
        from: BundleKeyId,
        group: GroupId,
        shared_id: SharedId,
        observed: std::sync::Arc<vor_vault::approve::ObservedPrunes>,
    ) -> Result<Reply, AppError> {
        let home = &self.local.home()?.home;
        if home.shared_group(shared_id) != Some(group)
            || bundles::kept_approvals(home)?
                .get(group)
                .is_none_or(|kept| kept.computer != from)
        {
            return Err(AppError::NotKeepingApprovals);
        }
        let custody = bundles::authority_custody(home)?.of(group);
        self.show_prune_review(id, from, shared_id, observed, custody)
    }

    /// The approval request `request` from the paired computer `from`, as
    /// it waits in the inbox: for a vault this home keeps approvals for,
    /// from the computer that runs it, signed by the committer established by
    /// authenticated policy transitions from this home’s saved checkpoint. What it asks, the join code
    /// included, is derived here from the request itself.
    pub(crate) fn approval_request_waiting(
        &mut self,
        from: BundleKeyId,
        request: &SignedApprovalRequest,
        policy: &vor_crypto::policy_batch::PolicyBatch,
    ) -> Result<bundles::Incoming, AppError> {
        let home = &mut self.local.home_mut()?.home;
        let group = request.request().group();
        if policy.group() != group {
            return Err(vor_crypto::CryptoError::InvalidPermissions.into());
        }
        let (mut saved, kept) = advance_kept(home, from, policy)?;
        let shared_id = home.shared_id(group).ok_or(AppError::NotKeepingApprovals)?;
        let asked = request.verify(group, kept.policy.roster().committer(), &self.provider)?;
        let owed = request.owed(&self.provider)?;
        let returning = returning(&bundles::approved_removals(home)?, group, &asked);
        saved.keep(group, kept);
        bundles::save_kept(home, &saved, &self.provider)?;
        Ok(bundles::Incoming::ApprovalRequest {
            from,
            group,
            shared_id,
            asked: Box::new(asked),
            owed,
            returning,
        })
    }

    /// Persist verified history before acknowledging it. Re-importing a batch
    /// regenerates a lost receipt, without rolling policy backward.
    pub(crate) fn receive_policy_history(
        &mut self,
        from: BundleKeyId,
        policy: &vor_crypto::policy_batch::PolicyBatch,
    ) -> Result<Reply, AppError> {
        let open = self.local.home_mut()?;
        let to = bundles::pairings(&open.home)?
            .paired(&from)
            .cloned()
            .ok_or(vor_bundle::PairingError::Unknown)?;
        let (mut saved, kept) = advance_kept(&open.home, from, policy)?;
        let observed = kept.policy.roster().epoch();
        let group = policy.group();
        saved.keep(group, kept);
        bundles::save_kept(&mut open.home, &saved, &self.provider)?;
        let mut record = b"vor-policy-observed-v1".to_vec();
        record.extend_from_slice(&observed.get().to_be_bytes());
        if !open.bundles.carries(group, &record) {
            let bundle = vor_bundle::sign(
                &bundles::keys(&open.home),
                &to,
                vor_bundle::Body::PolicyObserved { group, observed },
                &self.provider,
            )?;
            open.bundles.send_record(
                group,
                from,
                record,
                "Vault history received; return this receipt to continue".into(),
                bundle,
            );
        }
        self.inbox_and_outbox()
    }

    /// Show the approval of what the request `id` from `from` asks of
    /// vault `group`, kept at `shared_id`, with the key grants it owes `owed`:
    /// applying a request is approving it, in Vor's secure window, for a
    /// join once the person compared its code. Once approved, the approval
    /// goes to the outbox for `from` (`Self::approved_request`).
    pub(crate) fn approve_request(
        &mut self,
        id: BundleId,
        from: BundleKeyId,
        (group, shared_id): (GroupId, SharedId),
        (asked, owed): (Asked, Option<vor_crypto::approvals::Owed>),
    ) -> Result<Reply, AppError> {
        let home = &self.local.home()?.home;
        if home.shared_group(shared_id) != Some(group) {
            return Err(AppError::NotKeepingApprovals);
        }
        let policy_epoch = bundles::kept_approvals(home)?
            .get(group)
            .filter(|kept| kept.computer == from)
            .ok_or(AppError::NotKeepingApprovals)?
            .policy
            .roster()
            .epoch();
        let authority = home.governed(group).ok_or(AppError::NotKeepingApprovals)?;
        let custody = bundles::authority_custody(home)?.of(group);
        let plan = vor_vault::approve::ApprovalPlan::asked(group, authority, asked, owed, custody);
        #[cfg(feature = "networked")]
        let vault = crate::VaultName::Shared(self.shared_of(group)?);
        #[cfg(not(feature = "networked"))]
        let vault = crate::VaultName::Private;
        self.show(
            Some(plan),
            vault,
            crate::approve::After::Request {
                id,
                from,
                shared_id,
                policy_epoch,
            },
        )?
        .ok_or(AppError::PlanChanged)
    }

    /// Put the approval `signed` of request `id` from `from`, for the vault
    /// kept at `shared_id`, in the outbox for `from`, keeping the generations it
    /// started in this home's record.
    pub(crate) fn approved_request(
        &mut self,
        id: BundleId,
        from: BundleKeyId,
        shared_id: SharedId,
        signed: &vor_vault::approve::SignedPlan,
    ) -> Result<Reply, AppError> {
        let provider = self.provider.fresh_storage();
        let open = self.local.home_mut()?;
        let to = bundles::pairings(&open.home)?
            .paired(&from)
            .cloned()
            .ok_or(vor_bundle::PairingError::Unknown)?;
        let mut custody = bundles::authority_custody(&open.home)?;
        custody.keep(signed.vault(), signed.custody().clone());
        open.home.save_setting(&custody, &provider)?;
        let records = signed.records();
        let observed = bundles::kept_approvals(&open.home)?
            .get(signed.vault())
            .filter(|kept| kept.computer == from)
            .ok_or(AppError::NotKeepingApprovals)?
            .policy
            .roster()
            .epoch();
        let record = bundles::plan_record(records, observed);
        if !open.bundles.carries(signed.vault(), &record) {
            let bundle = vor_bundle::sign(
                &bundles::keys(&open.home),
                &to,
                vor_bundle::Body::SignedPlan {
                    records: Box::new(records.clone()),
                    observed,
                },
                &self.provider,
            )?;
            open.bundles.send_record(
                signed.vault(),
                from,
                record,
                bundles::plan_meaning(records, shared_id),
                bundle,
            );
        }
        open.home.retire_prune_observations(signed, &provider)?;
        bundles::record_applied(&open.private.vault(), id)?;
        self.inbox_and_outbox()
    }
}

#[cfg(feature = "networked")]
impl Application {
    /// The shared vault of this home that is vault `group`.
    fn shared_of(&self, group: GroupId) -> Result<crate::SharedRef, AppError> {
        self.local
            .home()?
            .home
            .shared_id(group)
            .map(crate::SharedRef::from)
            .ok_or(AppError::NoSharedVault)
    }

    /// A received plan cannot redirect subsequent requests to another paired
    /// computer. Check again at application time because inbox rows can outlive
    /// the first accepted approval that establishes this binding.
    fn require_approval_computer(
        &self,
        shared: crate::SharedRef,
        from: BundleKeyId,
        observed: vor_core::EpochId,
    ) -> Result<bundles::ApprovalsOn, AppError> {
        let local = self.local(shared)?;
        let previous = local.device_setting::<bundles::ApprovalsOn>()?;
        if previous.is_some_and(|computer| computer.computer != from) {
            return Err(AppError::UnexpectedApprovalComputer);
        }
        if observed > local.view().member_for_command()?.epoch() {
            return Err(AppError::ApprovalPolicyAhead);
        }
        Ok(bundles::ApprovalsOn {
            computer: from,
            observed: previous.map_or(observed, |computer| computer.observed.max(observed)),
        })
    }

    /// Whether this home keeps the approvals of the shared vault `shared`
    /// after its member device left it: the vault runs on another computer
    /// then, and this one never takes it online again.
    pub(crate) fn moved_away(&self, shared: crate::SharedRef) -> Result<bool, AppError> {
        let group = self.local(shared)?.group_id();
        Ok(bundles::kept_approvals(&self.local.home()?.home)?
            .get(group)
            .is_some())
    }

    /// The one refusal of the network for a shared vault this home left to
    /// keep its approvals here.
    pub(crate) fn require_here(&self, shared: crate::SharedRef) -> Result<(), AppError> {
        if self.moved_away(shared)? {
            return Err(AppError::VaultMovedAway);
        }
        Ok(())
    }

    /// The approval `approval` from the paired computer `from`, as it waits
    /// in the inbox: for a shared vault of this home that does not hold its
    /// authority key. Applying it checks it under that key.
    pub(crate) fn approval_waiting(
        &self,
        from: BundleKeyId,
        approval: vor_crypto::approved::ApprovedRecords,
        observed: vor_core::EpochId,
    ) -> Result<bundles::Incoming, AppError> {
        let shared = self.shared_of(approval.group())?;
        self.require_approval_computer(shared, from, observed)?;
        if self.governs(self.local(shared)?.view().member_for_command()?)? {
            return Err(AppError::ApprovalsHere);
        }
        Ok(bundles::Incoming::Approval {
            from,
            shared,
            approval: Box::new(approval),
            observed,
        })
    }

    /// Take the approval `id` from `from` into the shared vault `shared`
    /// as every authority record enters it, and act on it: the committer
    /// applies it at once, any other member relays it as it syncs. An
    /// approval that checks out under the vault's authority key also names
    /// `from` as the computer that keeps that key, where this home carries
    /// the vault's approval requests from then on.
    pub(crate) fn take_signed_plan(
        &mut self,
        id: BundleId,
        from: BundleKeyId,
        shared: crate::SharedRef,
        approval: &vor_crypto::approved::ApprovedRecords,
        observed: vor_core::EpochId,
    ) -> Result<Reply, AppError> {
        let computer = self.require_approval_computer(shared, from, observed)?;
        {
            let mut local = self.local(shared)?;
            local
                .state()
                .member_for_command()?
                .take_signed_plan(approval)
                .map_err(AppError::from)?;
            local.save_device_setting(&computer)?;
            bundles::record_applied(&local, id)?;
        }
        self.inbox_and_outbox()
    }

    /// Keep the approvals of the shared vault `shared` on this computer, and
    /// let the vault run on the paired computer `computer`, whose device
    /// the authority named committer: this home approves the removal of its
    /// own member device, in Vor's secure window. Once approved
    /// (`Self::kept_approvals`), the approval waits in the outbox for
    /// `computer`, and the vault goes offline here for good.
    pub(crate) fn keep_approvals(
        &mut self,
        shared: crate::SharedRef,
        computer: BundleKeyId,
    ) -> Result<Reply, AppError> {
        bundles::pairings(&self.local.home()?.home)?
            .paired(&computer)
            .ok_or(vor_bundle::PairingError::Unknown)?;
        let plan = {
            let local = self.local(shared)?;
            let view = local.view();
            let vault = view.member_for_command()?;
            self.require_governed(vault)?;
            vault
                .plan(&[vor_vault::approve::Ask::OwnRemoval])
                .map_err(AppError::from)?
        };
        self.show(
            plan,
            crate::VaultName::Shared(shared),
            crate::approve::After::KeepApprovals { shared, computer },
        )?
        .ok_or(AppError::PlanChanged)
    }

    /// Finish keeping the approvals of `shared` here once its own removal
    /// is approved as `signed`: the vault takes the approval in, it waits
    /// in the outbox for `computer`, and the vault goes offline for good.
    /// This device keeps its copy of what the vault held until now.
    pub(crate) fn kept_approvals(
        &mut self,
        shared: crate::SharedRef,
        computer: BundleKeyId,
        signed: &vor_vault::approve::SignedPlan,
    ) -> Result<Reply, AppError> {
        let to = bundles::pairings(&self.local.home()?.home)?
            .paired(&computer)
            .cloned()
            .ok_or(vor_bundle::PairingError::Unknown)?;
        let (group, policy, custody) = {
            let mut local = self.local(shared)?;
            let group = local.group_id();
            let mut vault = local.state().member_for_command()?;
            vault.publish(signed).map_err(AppError::from)?;
            (
                group,
                vault.policy_checkpoint(),
                vault.custody().map_err(AppError::from)?,
            )
        };
        let observed = policy.roster().epoch();
        let (bundle, meaning, mut kept) = {
            let home = &self.local.home()?.home;
            let shared_id = home.shared_id(group).ok_or(AppError::NoSharedVault)?;
            let bundle = vor_bundle::sign(
                &bundles::keys(home),
                &to,
                vor_bundle::Body::SignedPlan {
                    records: Box::new(signed.records().clone()),
                    observed,
                },
                &self.provider,
            )?;
            let meaning = format!(
                "Your approval to remove this computer's own device from {}",
                bundles::vault_words(shared_id)
            );
            (bundle, meaning, bundles::kept_approvals(home)?)
        };
        self.go_offline(shared)?;
        kept.keep(group, bundles::Kept { computer, policy });
        let provider = self.provider.fresh_storage();
        let open = self.local.home_mut()?;
        let mut authority = bundles::authority_custody(&open.home)?;
        authority.keep(group, custody);
        open.home.save_setting(&authority, &provider)?;
        // The one durable step, last: until it is kept, the person can try
        // again from the start.
        bundles::save_kept(&mut open.home, &kept, &provider)?;
        open.bundles.send_record(
            group,
            computer,
            bundles::plan_record(signed.records(), observed),
            meaning,
            bundle,
        );
        self.inbox_and_outbox()
    }

    /// Only the already-bound approval computer can advance the export cursor.
    /// Persist first, then prepare the next batch or the waiting requests.
    pub(crate) fn receive_policy_observed(
        &mut self,
        from: BundleKeyId,
        group: GroupId,
        observed: vor_core::EpochId,
    ) -> Result<Reply, AppError> {
        let shared = self.shared_of(group)?;
        self.local(shared)?
            .device_setting::<bundles::ApprovalsOn>()?
            .ok_or(AppError::NoApprovalComputer)?;
        let computer = self.require_approval_computer(shared, from, observed)?;
        self.local(shared)?.save_device_setting(&computer)?;
        self.send_approval_requests(shared)
    }

    /// Put each approval request the shared vault `shared` holds, for its
    /// authority on the computer that keeps it, in the outbox for that
    /// computer, once each.
    pub(crate) fn send_approval_requests(
        &mut self,
        shared: crate::SharedRef,
    ) -> Result<Reply, AppError> {
        let (group, computer, requests, policy, complete) = {
            let local = self.local(shared)?;
            let computer = local
                .device_setting::<bundles::ApprovalsOn>()?
                .ok_or(AppError::NoApprovalComputer)?;
            let vault = local.view().member_for_command()?;
            if self.governs(vault)? {
                return Err(AppError::ApprovalsHere);
            }
            let policy = vault.policy_batch(computer.observed)?;
            let complete = policy.through() == vault.epoch();
            (
                local.group_id(),
                computer.computer,
                vault.unapproved_requests().map_err(AppError::from)?,
                policy,
                complete,
            )
        };
        let open = self.local.home_mut()?;
        let to = bundles::pairings(&open.home)?
            .paired(&computer)
            .cloned()
            .ok_or(vor_bundle::PairingError::Unknown)?;
        let keys = bundles::keys(&open.home);
        if !complete {
            let mut record = b"vor-policy-history-v1".to_vec();
            record.extend_from_slice(&policy.after().get().to_be_bytes());
            record.extend_from_slice(&policy.through().get().to_be_bytes());
            if !open.bundles.carries(group, &record) {
                let bundle = vor_bundle::sign(
                    &keys,
                    &to,
                    vor_bundle::Body::PolicyHistory(Box::new(policy)),
                    &self.provider,
                )?;
                open.bundles.send_record(
                    group,
                    computer,
                    record,
                    "Vault history for your approval computer; return its receipt to continue"
                        .into(),
                    bundle,
                );
            }
            return self.inbox_and_outbox();
        }
        for (request, asked) in requests {
            let record = request.encode();
            if open.bundles.carries(group, &record) {
                continue;
            }
            let bundle = vor_bundle::sign(
                &keys,
                &to,
                vor_bundle::Body::ApprovalRequest {
                    request: Box::new(request),
                    policy: Box::new(policy.clone()),
                },
                &self.provider,
            )?;
            open.bundles.send_record(
                group,
                computer,
                record,
                format!(
                    "{}, waiting for your approval",
                    bundles::asked_meaning(&asked, shared.0)
                ),
                bundle,
            );
        }
        self.send_prune_requests(shared, computer, &policy)?;
        self.inbox_and_outbox()
    }

    fn send_prune_requests(
        &mut self,
        shared: crate::SharedRef,
        computer: BundleKeyId,
        policy: &vor_crypto::policy_batch::PolicyBatch,
    ) -> Result<(), AppError> {
        use sha2::Digest;
        let requests = self
            .local(shared)?
            .view()
            .member_for_command()?
            .unapproved_prune_requests()
            .map_err(AppError::from)?;
        for request in requests {
            let (versions, prunes) = self
                .local(shared)?
                .view()
                .member_for_command()?
                .prune_history(&request, vor_bundle::PruneRequest::MAX_BYTES)
                .map_err(AppError::from)?;
            let relay = self
                .local(shared)?
                .view()
                .member_for_command()?
                .attest_prune_history(&request, &versions, &prunes)
                .map_err(AppError::from)?;
            let payload =
                vor_bundle::PruneRequest::new(policy.clone(), request, relay, versions, prunes)?;
            let mut hash = sha2::Sha256::new();
            hash.update(b"vor-prune-request-v1");
            hash.update(payload.encode()?);
            let record = hash.finalize().to_vec();
            let open = self.local.home_mut()?;
            if open.bundles.carries(policy.group(), &record) {
                continue;
            }
            let to = bundles::pairings(&open.home)?
                .paired(&computer)
                .cloned()
                .ok_or(vor_bundle::PairingError::Unknown)?;
            let bundle = vor_bundle::sign(
                &bundles::keys(&open.home),
                &to,
                vor_bundle::Body::PruneRequest(Box::new(payload)),
                &self.provider,
            )?;
            open.bundles.send_record(
                policy.group(),
                computer,
                record,
                format!(
                    "Encrypted history for pruning in {}, waiting for your review",
                    bundles::vault_words(shared.0)
                ),
                bundle,
            );
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "networked"))]
mod tests {
    use super::*;
    use vor_ids::hex_id::HexId;
    use vor_vault::approve::{Ask, Presence, SignedPlan};

    fn settings_plan(app: &Application, limit: u16) -> SignedPlan {
        let plan = app
            .local(crate::SharedRef::FIRST)
            .unwrap()
            .view()
            .member_for_command()
            .unwrap()
            .plan(&[Ask::Settings(
                vor_crypto::approvals::SettingsChange::VersionLimit(
                    vor_crypto::VersionLimit::AtMost(limit.try_into().unwrap()),
                ),
            )])
            .unwrap()
            .unwrap();
        let home = &app.local.home().unwrap().home;
        let proof = home
            .confirm(&Presence::Password(
                vor_keys::Password::new("pw".into()).unwrap(),
            ))
            .unwrap();
        home.approve(proof, &plan, &app.provider).unwrap()
    }

    #[test]
    fn applying_a_valid_plan_cannot_replace_the_bound_approval_computer() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = vor_test_fixtures::command_runtime();
        let mut app = Application::new(
            directory.path().join("home"),
            vor_test_fixtures::provider(9421, "approval sender", &vor_test_fixtures::clock()),
            runtime.handle().clone(),
        );
        for command in [
            serde_json::json!({"kind": "create", "password": "pw"}),
            serde_json::json!({"kind": "create_shared"}),
        ] {
            app.run(crate::refusal::decode_value(&command).unwrap())
                .unwrap();
        }
        let shared = crate::SharedRef::FIRST;
        let owner = BundleKeyId::from_id_bytes([61; 32]).unwrap();
        let other = BundleKeyId::from_id_bytes([62; 32]).unwrap();
        let first = settings_plan(&app, 1);
        let first_id = BundleId::from_id_bytes([63; 32]).unwrap();
        app.take_signed_plan(
            first_id,
            owner,
            shared,
            first.records(),
            vor_core::EpochId::FIRST,
        )
        .unwrap();
        let next = settings_plan(&app, 2);
        let next_id = BundleId::from_id_bytes([64; 32]).unwrap();
        let before = app
            .local(shared)
            .unwrap()
            .view()
            .member_for_command()
            .unwrap()
            .epoch();
        assert!(matches!(
            app.take_signed_plan(next_id, other, shared, next.records(), before),
            Err(AppError::UnexpectedApprovalComputer)
        ));
        assert!(matches!(
            app.take_signed_plan(
                next_id,
                owner,
                shared,
                next.records(),
                before.next().unwrap()
            ),
            Err(AppError::ApprovalPolicyAhead)
        ));
        {
            let local = app.local(shared).unwrap();
            assert_eq!(local.view().member_for_command().unwrap().epoch(), before);
            assert_eq!(
                local.device_setting::<bundles::ApprovalsOn>().unwrap(),
                Some(bundles::ApprovalsOn {
                    computer: owner,
                    observed: vor_core::EpochId::FIRST
                })
            );
            assert_eq!(bundles::applied_ids(&local).unwrap(), vec![first_id]);
        }
        // The exact same valid records still apply from the bound computer.
        app.take_signed_plan(next_id, owner, shared, next.records(), before)
            .unwrap();
        assert_eq!(
            app.require_approval_computer(shared, owner, vor_core::EpochId::FIRST)
                .unwrap()
                .observed,
            before,
            "a delayed bundle cannot lower the saved policy cursor"
        );
        assert!(
            app.local(shared)
                .unwrap()
                .view()
                .member_for_command()
                .unwrap()
                .epoch()
                > before
        );
    }
    #[test]
    fn policy_receipts_cannot_create_or_redirect_the_approval_binding() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = vor_test_fixtures::command_runtime();
        let mut app = Application::new(
            directory.path().join("home"),
            vor_test_fixtures::provider(9422, "policy receipts", &vor_test_fixtures::clock()),
            runtime.handle().clone(),
        );
        for command in [
            serde_json::json!({"kind": "create", "password": "pw"}),
            serde_json::json!({"kind": "create_shared"}),
        ] {
            app.run(crate::refusal::decode_value(&command).unwrap())
                .unwrap();
        }
        let shared = crate::SharedRef::FIRST;
        let group = app.local(shared).unwrap().group_id();
        let owner = BundleKeyId::from_id_bytes([71; 32]).unwrap();
        let other = BundleKeyId::from_id_bytes([72; 32]).unwrap();
        assert!(matches!(
            app.receive_policy_observed(owner, group, vor_core::EpochId::FIRST),
            Err(AppError::NoApprovalComputer)
        ));
        assert!(app
            .local(shared)
            .unwrap()
            .device_setting::<bundles::ApprovalsOn>()
            .unwrap()
            .is_none());
        let plan = settings_plan(&app, 1);
        app.take_signed_plan(
            BundleId::from_id_bytes([73; 32]).unwrap(),
            owner,
            shared,
            plan.records(),
            vor_core::EpochId::FIRST,
        )
        .unwrap();
        let before = app
            .local(shared)
            .unwrap()
            .device_setting::<bundles::ApprovalsOn>()
            .unwrap();
        let current = app
            .local(shared)
            .unwrap()
            .view()
            .member_for_command()
            .unwrap()
            .epoch();
        assert!(matches!(
            app.receive_policy_observed(other, group, current),
            Err(AppError::UnexpectedApprovalComputer)
        ));
        assert!(matches!(
            app.receive_policy_observed(owner, group, current.next().unwrap()),
            Err(AppError::ApprovalPolicyAhead)
        ));
        assert_eq!(
            app.local(shared)
                .unwrap()
                .device_setting::<bundles::ApprovalsOn>()
                .unwrap(),
            before
        );
    }
}
