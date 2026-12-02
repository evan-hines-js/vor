//! Approvals the person makes here, each after a fresh proof. A command
//! that needs the vault's authority answers with the plan to approve
//! ([`Reply::Approval`]) and changes nothing: the plan is shown in Vor's
//! own secure window, worded here from its typed items, and kept as the one
//! shown plan of the open home. Only an `approve` naming that plan's digest,
//! with the home's password (and a security key or the recovery code once
//! the home has them), signs it (`vor_vault::home::Home::approve`); then
//! what the plan is for happens: the vault takes it in, or it travels to
//! the paired computer that runs the vault.
use crate::{AppError, Application, Reply, VaultName};
use serde::Serialize;
use vor_core::vault::{AccessLevel, MemberAccess};
use vor_crypto::approvals::SettingsChange;
use vor_ids::DeviceKey;
use vor_vault::approve::{ApprovalPlan, Item, PlanDigest, Presence, PruneReason, SignedPlan};

/// What happens once a shown plan is signed.
#[derive(Clone, Copy)]
pub(crate) enum After {
    /// The vault takes it in (`Vault::publish`).
    Publish(VaultName),
    /// This home keeps the approvals of shared vault `shared`, whose own
    /// removal the plan approves, and the vault runs on `computer`.
    #[cfg(feature = "networked")]
    KeepApprovals {
        shared: crate::SharedRef,
        computer: vor_bundle::BundleKeyId,
    },
    /// The approval of request bundle `id` from `from`, for vault `shared_id`,
    /// goes to the outbox for `from`.
    Request {
        id: vor_bundle::BundleId,
        from: vor_bundle::BundleKeyId,
        shared_id: vor_vault::home::SharedId,
        policy_epoch: vor_core::EpochId,
    },
}

/// The one plan the open home shows, waiting for its person's proof.
pub(crate) struct ShownPlan {
    action: ShownAction,
    after: After,
    reply: PlanReply,
}

impl ShownPlan {
    /// Whether this review depends on the pairing with `computer`.
    pub(crate) fn for_computer(&self, computer: vor_bundle::BundleKeyId) -> bool {
        match self.after {
            After::Request { from, .. } => from == computer,
            #[cfg(feature = "networked")]
            After::KeepApprovals { computer: to, .. } => to == computer,
            After::Publish(_) => false,
        }
    }
}

enum ShownAction {
    Plan(ApprovalPlan),
    Prepared(vor_vault::approve::PreparedApproval),
    OpenPrunes {
        digest: PlanDigest,
        observed: std::sync::Arc<vor_vault::approve::ObservedPrunes>,
        custody: vor_vault::custody::Custody,
        vault: VaultName,
    },
}

impl ShownAction {
    fn digest(&self) -> PlanDigest {
        match self {
            Self::Plan(plan) => plan.digest(),
            Self::Prepared(prepared) => prepared.plan().digest(),
            Self::OpenPrunes { digest, .. } => *digest,
        }
    }
}

/// A plan as the secure window shows it: its heading and one line per
/// thing it approves, worded here, the digest an approval names, and what
/// proof it takes.
#[derive(Clone, Serialize)]
pub struct PlanReply {
    pub plan: String,
    pub heading: String,
    pub lines: Vec<String>,
    #[serde(flatten)]
    pub requirement: Requirement,
}

/// The next native action, derived from the backend's retained review state.
#[derive(Clone, Copy, Serialize)]
#[serde(tag = "requirement", rename_all = "snake_case")]
pub enum Requirement {
    Authenticate { factor: Factor },
    Confirm,
}

/// What an approval asks for besides the password.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Factor {
    /// The home's password alone.
    Password,
    /// The password and one of the home's security keys, or its recovery
    /// code.
    SecurityKey,
}

/// How the secure window names vault `vault`.
fn vault_words(vault: VaultName) -> String {
    match vault {
        VaultName::Private => "your private vault".to_owned(),
        #[cfg(feature = "networked")]
        VaultName::Shared(shared) => crate::bundles::vault_words(shared.0),
    }
}

/// A device as the secure window names it: the start of its key.
fn device_words(device: DeviceKey) -> String {
    let hex = vor_ids::hex_id::encode_bytes(device.as_bytes());
    format!("device {}", &hex[..8])
}

/// The line approving `item` says, and for a join the code to compare.
fn item_lines(item: &Item, returning: &dyn Fn(DeviceKey) -> bool) -> Vec<String> {
    match item {
        Item::Join {
            admission, code, ..
        } => {
            let first = if AccessLevel::Member(admission.access).reads() {
                format!(
                    "Let a new device join, able to {}. It will read everything in this vault, past and future, until it is removed.",
                    crate::bundles::access_words(admission.access)
                )
            } else {
                debug_assert_eq!(admission.access, MemberAccess::Mailbox);
                "Let a new device join as the vault's mailbox. It keeps a sealed copy of everything and reads none of it.".to_owned()
            };
            let mut lines = vec![
                first,
                format!("Join code: {code}"),
                "Approve only if this matches the code the joining person reads to you.".to_owned(),
            ];
            if returning(admission.device) {
                lines.push(crate::bundles::RETURNING.to_owned());
            }
            lines
        }
        Item::Removal {
            own: true, ..
        } => vec![
            "Hand this vault to your other computer. This computer stops syncing it and keeps only the approvals.".to_owned(),
        ],
        Item::Removal { device, .. } => vec![format!(
            "Remove {}. It keeps what it already saw and reads nothing written from now on.",
            device_words(*device)
        )],
        Item::Committer { device, .. } => vec![format!(
            "Let {} order this vault's changes. It sees every join and removal request, join codes included.",
            device_words(*device)
        )],
        Item::Settings { change, .. } => vec![match *change {
            SettingsChange::VersionLimit(vor_crypto::VersionLimit::AtMost(most)) => format!(
                "Keep at most {most} versions of each entry. Past versions beyond that are deleted from every device. This cannot be undone."
            ),
            SettingsChange::VersionLimit(vor_crypto::VersionLimit::Unlimited) => {
                "Keep every version of each entry.".to_owned()
            }
            SettingsChange::OnionRetention(vor_crypto::OnionRetention::Days(days)) => {
                format!("Keep hosting old addresses for {days} days after members move on.")
            }
            SettingsChange::OnionRetention(vor_crypto::OnionRetention::Indefinite) => {
                "Keep hosting old addresses until every member has moved on.".to_owned()
            }
            SettingsChange::Retention(vor_crypto::Retention::Days(days)) => format!(
                "Keep earlier versions and deleted entries for {} days. Older ones are deleted from every device. This cannot be undone.",
                days.get()
            ),
            SettingsChange::Retention(vor_crypto::Retention::Forever) => {
                "Keep earlier versions and deleted entries for good.".to_owned()
            }
        }],
        Item::Prune {
            name,
            versions,
            reason: PruneReason::Chosen,
            ..
        } => vec![format!(
            "Delete {} past versions of “{}” from every device in the vault. This cannot be undone.",
            versions.len(),
            name.as_str()
        )],
        Item::Prune {
            name,
            versions,
            reason: PruneReason::Rules,
            ..
        } => vec![format!(
            "“{}” holds versions the vault no longer keeps by its history rules. Delete {} of them from every device. This cannot be undone.",
            name.as_str(),
            versions.len()
        )],
    }
}

/// `plan` as the secure window shows it, for the vault `vault` names.
pub(crate) fn shown(
    plan: &ApprovalPlan,
    vault: &str,
    factor: Factor,
    returning: &dyn Fn(DeviceKey) -> bool,
) -> PlanReply {
    let due: usize = plan
        .items()
        .iter()
        .map(|item| match item {
            Item::Prune {
                versions,
                reason: PruneReason::Rules,
                ..
            } => versions.len(),
            _ => 0,
        })
        .sum();
    let heading = if due > 0 && plan.items().len() > 1 {
        format!("{due} old versions are due to leave “{vault}”")
    } else {
        match plan.items().len() {
            1 => format!("Approve for “{vault}”"),
            n => format!("Approve {n} changes for “{vault}”"),
        }
    };
    PlanReply {
        plan: vor_ids::hex_id::encode_bytes(plan.digest().as_bytes()),
        heading,
        lines: plan
            .items()
            .iter()
            .flat_map(|item| item_lines(item, returning))
            .collect(),
        requirement: Requirement::Authenticate { factor },
    }
}

/// How the person proves they are here for one approval, as a request
/// carries it from the secure window.
pub(crate) enum Proof {
    Password(vor_keys::Password),
    RecoveryCode(vor_keys::Password, vor_keys::header::RecoveryCode),
}

impl Application {
    /// What the open home's approvals take besides its password.
    pub(crate) fn factor(&self) -> Result<Factor, AppError> {
        Ok(if self.local.home()?.protection.needs_factor() {
            Factor::SecurityKey
        } else {
            Factor::Password
        })
    }

    /// Show `plan`, for `vault`, as the open home's one shown plan, to be
    /// approved and then `after`. Nothing to approve changes nothing and
    /// answers with nothing.
    pub(crate) fn show(
        &mut self,
        plan: Option<ApprovalPlan>,
        vault: VaultName,
        after: After,
    ) -> Result<Option<Reply>, AppError> {
        let Some(plan) = plan else {
            return Ok(None);
        };
        let factor = self.factor()?;
        let removals = crate::bundles::approved_removals(&self.local.home()?.home)?;
        let group = plan.vault();
        let reply = shown(&plan, &vault_words(vault), factor, &|device| {
            removals.returning(group, device)
        });
        self.local.home_mut()?.shown = Some(ShownPlan {
            action: ShownAction::Plan(plan),
            after,
            reply: reply.clone(),
        });
        Ok(Some(Reply::Approval { approval: reply }))
    }

    pub(crate) fn show_prune_review(
        &mut self,
        id: vor_bundle::BundleId,
        from: vor_bundle::BundleKeyId,
        shared_id: vor_vault::home::SharedId,
        observed: std::sync::Arc<vor_vault::approve::ObservedPrunes>,
        custody: vor_vault::custody::Custody,
    ) -> Result<Reply, AppError> {
        use sha2::Digest;
        let mut hash = sha2::Sha256::new();
        hash.update(b"vor-open-prune-review-v1");
        hash.update(id.as_bytes());
        let digest = PlanDigest::from_bytes(hash.finalize().into());
        let reply = PlanReply {
            plan: vor_ids::hex_id::encode_bytes(digest.as_bytes()),
            heading: format!("Open history for review in {}", crate::bundles::vault_words(shared_id)),
            lines: vec!["Authenticate to open the encrypted history on this computer. You will review the exact proposed deletions next. Nothing is deleted by this step.".into()],
            requirement: Requirement::Authenticate { factor: self.factor()? },
        };
        #[cfg(feature = "networked")]
        let vault = VaultName::Shared(crate::SharedRef::from(shared_id));
        #[cfg(not(feature = "networked"))]
        let vault = VaultName::Private;
        let policy_epoch = observed.policy().roster().epoch();
        self.local.home_mut()?.shown = Some(ShownPlan {
            action: ShownAction::OpenPrunes {
                digest,
                observed,
                custody,
                vault,
            },
            after: After::Request {
                id,
                from,
                shared_id,
                policy_epoch,
            },
            reply: reply.clone(),
        });
        Ok(Reply::Approval { approval: reply })
    }

    /// The shown plan whose digest is `digest`, as the secure window shows
    /// it. Any other is [`AppError::PlanChanged`].
    pub(crate) fn shown_plan(&self, digest: PlanDigest) -> Result<Reply, AppError> {
        let shown = self.shown_with(digest)?;
        Ok(Reply::Approval {
            approval: shown.reply.clone(),
        })
    }

    fn shown_with(&self, digest: PlanDigest) -> Result<&ShownPlan, AppError> {
        self.local
            .home()?
            .shown
            .as_ref()
            .filter(|shown| shown.action.digest() == digest)
            .ok_or(AppError::PlanChanged)
    }

    /// Approve the shown plan `digest` names with `proof`: the home signs
    /// it, and what it is for happens. A wrong proof approves nothing and
    /// keeps the plan shown; another digest is [`AppError::PlanChanged`].
    pub(crate) fn approve(
        &mut self,
        digest: PlanDigest,
        proof: Proof,
    ) -> Result<Option<Reply>, AppError> {
        let presence = match proof {
            Proof::Password(password) => Presence::Password(password),
            Proof::RecoveryCode(password, code) => Presence::RecoveryCode { password, code },
        };
        self.approve_with(digest, &presence)
    }

    /// Approve the shown plan `digest` names with `presence`.
    pub(crate) fn approve_with(
        &mut self,
        digest: PlanDigest,
        presence: &Presence,
    ) -> Result<Option<Reply>, AppError> {
        let after = self.shown_with(digest)?.after;
        self.require_review_current(after)?;
        let provider = self.provider.fresh_storage();
        let open = self.local.home_mut()?;
        let shown = open.shown.as_ref().ok_or(AppError::PlanChanged)?;
        if let ShownAction::OpenPrunes {
            observed,
            custody,
            vault,
            ..
        } = &shown.action
        {
            let confirmed = open.home.confirm(presence)?;
            let prepared = open
                .home
                .prepare_prunes(confirmed, observed, custody, &provider)?
                .ok_or(AppError::PlanChanged)?;
            let vault = *vault;
            let after = shown.after;
            let mut reply = crate::approve::shown(
                prepared.plan(),
                &vault_words(vault),
                Factor::Password,
                &|_| false,
            );
            reply.requirement = Requirement::Confirm;
            open.shown = Some(ShownPlan {
                action: ShownAction::Prepared(prepared),
                after,
                reply: reply.clone(),
            });
            return Ok(Some(Reply::Approval { approval: reply }));
        }
        let ShownAction::Plan(plan) = &shown.action else {
            return Err(AppError::PlanChanged);
        };
        let group = plan.vault();
        let removed: Vec<DeviceKey> = plan
            .items()
            .iter()
            .filter_map(|item| match item {
                Item::Removal { device, .. } => Some(*device),
                Item::Join { .. }
                | Item::Committer { .. }
                | Item::Settings { .. }
                | Item::Prune { .. } => None,
            })
            .collect();
        let confirmed = open.home.confirm(presence)?;
        // A removal is recorded before anything approving it is signed.
        for device in removed {
            crate::bundles::approving(&mut open.home, group, device, &provider)?;
        }
        let Some(ShownPlan {
            action: ShownAction::Plan(plan),
            after,
            ..
        }) = open.shown.take()
        else {
            return Err(AppError::PlanChanged);
        };
        let signed = open.home.approve(confirmed, &plan, &provider)?;
        self.after(after, &signed)
    }

    pub(crate) fn cancel_approval(
        &mut self,
        digest: PlanDigest,
    ) -> Result<Option<Reply>, AppError> {
        let open = self.local.home_mut()?;
        if open
            .shown
            .as_ref()
            .is_some_and(|shown| shown.action.digest() == digest)
        {
            open.shown = None;
        }
        Ok(None)
    }

    pub(crate) fn confirm_approval(
        &mut self,
        digest: PlanDigest,
    ) -> Result<Option<Reply>, AppError> {
        if !matches!(self.shown_with(digest)?.action, ShownAction::Prepared(_)) {
            return Err(AppError::PlanChanged);
        }
        let Some(ShownPlan {
            action: ShownAction::Prepared(prepared),
            after,
            ..
        }) = self.local.home_mut()?.shown.take()
        else {
            return Err(AppError::PlanChanged);
        };
        // Consume even a stale review: a later retry must authenticate anew.
        self.require_review_current(after)?;
        let signed = self
            .local
            .home()?
            .home
            .approve_prepared(prepared, &self.provider.fresh_storage())?;
        self.after(after, &signed)
    }

    fn require_review_current(&self, after: After) -> Result<(), AppError> {
        if let After::Request {
            from,
            shared_id,
            policy_epoch,
            ..
        } = after
        {
            let home = &self.local.home()?.home;
            let group = home.shared_group(shared_id).ok_or(AppError::PlanChanged)?;
            let kept = crate::bundles::kept_approvals(home)?
                .get(group)
                .ok_or(AppError::PlanChanged)?;
            if kept.computer != from
                || kept.policy.roster().epoch() != policy_epoch
                || crate::bundles::pairings(home)?.paired(&from).is_none()
            {
                return Err(AppError::PlanChanged);
            }
        }
        Ok(())
    }

    fn after(&mut self, after: After, signed: &SignedPlan) -> Result<Option<Reply>, AppError> {
        match after {
            After::Publish(vault) => {
                self.change_history(vault, |engine| engine.publish(signed))?;
                Ok(None)
            }
            #[cfg(feature = "networked")]
            After::KeepApprovals { shared, computer } => {
                self.kept_approvals(shared, computer, signed).map(Some)
            }
            After::Request {
                id,
                from,
                shared_id,
                ..
            } => self.approved_request(id, from, shared_id, signed).map(Some),
        }
    }
}

#[cfg(all(test, feature = "networked"))]
mod tests {
    use super::*;
    use crate::bundles;
    use crate::error::CommandPhase;
    use vor_ids::hex_id::HexId;

    #[test]
    fn carried_review_requires_current_policy_and_a_still_paired_computer() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = vor_test_fixtures::command_runtime();
        let mut app = Application::new(
            directory.path().join("home"),
            vor_test_fixtures::provider(9423, "review binding", &vor_test_fixtures::clock()),
            runtime.handle().clone(),
        );
        for command in [
            serde_json::json!({"kind": "create", "password": "pw"}),
            serde_json::json!({"kind": "create_shared"}),
        ] {
            app.run(crate::refusal::decode_value(&command).unwrap())
                .unwrap();
        }
        let provider = app.provider.fresh_storage();
        let peer = vor_keys::MasterKey::for_test(b"review binding", b"peer").unwrap();
        let peer = vor_bundle::HomeKeys::from_seeds(
            &peer.bundle_seeds(vor_ids::GroupId::from_bytes([82; 32])),
        );
        let computer = peer.public().id();
        let policy = app
            .local(crate::SharedRef::FIRST)
            .unwrap()
            .view()
            .member_for_command()
            .unwrap()
            .policy_checkpoint();
        let group = policy.group();
        let epoch = policy.roster().epoch();
        let home = &mut app.local.home_mut().unwrap().home;
        let shared_id = home.shared_id(group).unwrap();
        let own = bundles::keys(home);
        let mut pairings = vor_bundle::Pairings::default();
        pairings
            .compare(
                own.public(),
                peer.public().clone(),
                vor_bundle::PairingCode::derive(own.public(), peer.public()),
            )
            .unwrap();
        let mut kept = bundles::KeptApprovals::default();
        kept.keep(group, bundles::Kept { computer, policy });
        bundles::save_kept(home, &kept, &provider).unwrap();
        bundles::save(home, pairings.clone(), &provider).unwrap();
        let review = |from, policy_epoch| After::Request {
            id: vor_bundle::BundleId::from_id_bytes([81; 32]).unwrap(),
            from,
            shared_id,
            policy_epoch,
        };
        // Exchanged keys without a verified pairing do not authorize signing.
        assert!(matches!(
            app.require_review_current(review(computer, epoch)),
            Err(AppError::PlanChanged)
        ));
        pairings
            .confirm(
                &computer,
                vor_bundle::ComputerName::new("peer".into()).unwrap(),
            )
            .unwrap();
        bundles::save(&mut app.local.home_mut().unwrap().home, pairings, &provider).unwrap();
        app.require_review_current(review(computer, epoch)).unwrap();
        assert!(matches!(
            app.require_review_current(review(computer, epoch.next().unwrap())),
            Err(AppError::PlanChanged)
        ));
        assert!(matches!(
            app.require_review_current(review(own.public().id(), epoch)),
            Err(AppError::PlanChanged)
        ));
        stale_prepared_review(&mut app, computer);
        app.unpair(computer).unwrap();
        assert!(matches!(
            app.require_review_current(review(computer, epoch)),
            Err(AppError::PlanChanged)
        ));
    }

    fn command(app: &mut Application, value: &serde_json::Value) -> Reply {
        app.run(crate::refusal::decode_value(value).unwrap())
            .unwrap()
    }

    fn change_limit(app: &mut Application, limit: u32) {
        let Reply::Approval { approval } = command(
            app,
            &serde_json::json!({"kind": "set_version_limit", "vault": {"shared": 0}, "limit": limit}),
        ) else {
            panic!("a policy change needs approval")
        };
        command(
            app,
            &serde_json::json!({"kind": "approve", "plan": approval.plan, "password": "pw"}),
        );
    }

    /// A policy update between proof and confirmation consumes the stale proof.
    fn stale_prepared_review(app: &mut Application, computer: vor_bundle::BundleKeyId) {
        change_limit(app, 1);
        let mut expected = serde_json::json!([]);
        for value in ["earlier", "current"] {
            command(
                app,
                &serde_json::json!({
                    "kind": "set_value", "vault": {"shared": 0}, "key": "Bank",
                    "value": vor_test_fixtures::entry::secret_text(&[("notes", value)]),
                    "expected": expected,
                }),
            );
            let listed =
                serde_json::to_value(command(app, &serde_json::json!({"kind": "list"}))).unwrap();
            expected =
                serde_json::json!([listed["shared"][0]["entries"][0]["versions"][0]["revision"]]);
        }
        app.settle_histories();
        let (policy, evidence, custody) = {
            let local = app.local(crate::SharedRef::FIRST).unwrap();
            let view = local.view();
            let vault = view.member_for_command().unwrap();
            let policy = vault.policy_checkpoint();
            let request = vault
                .unapproved_prune_requests()
                .unwrap()
                .pop()
                .expect("a due prune");
            let (versions, prunes) = vault
                .prune_history(&request, vor_bundle::PruneRequest::MAX_BYTES)
                .unwrap();
            let evidence = vault
                .attest_prune_history(&request, &versions, &prunes)
                .unwrap()
                .verify(&policy, request, versions, prunes)
                .unwrap();
            (policy, evidence, vault.custody().unwrap())
        };
        let provider = app.provider.fresh_storage();
        let group = policy.group();
        let home = &mut app.local.home_mut().unwrap().home;
        let shared_id = home.shared_id(group).unwrap();
        let mut kept = bundles::kept_approvals(home).unwrap();
        kept.keep(group, bundles::Kept { computer, policy });
        bundles::save_kept(home, &kept, &provider).unwrap();
        let observed = home.observe_prunes(evidence, &provider).unwrap();
        let reply = app
            .show_prune_review(
                vor_bundle::BundleId::from_id_bytes([83; 32]).unwrap(),
                computer,
                shared_id,
                std::sync::Arc::new(observed),
                custody,
            )
            .unwrap();
        let Reply::Approval { approval } = reply else {
            panic!("opening review")
        };
        let prepared = command(
            app,
            &serde_json::json!({"kind": "approve", "plan": approval.plan, "password": "pw"}),
        );
        let Reply::Approval { approval } = prepared else {
            panic!("prepared review")
        };
        assert!(matches!(approval.requirement, Requirement::Confirm));
        let digest = PlanDigest::from_bytes(vor_ids::hex_id::decode_array(&approval.plan).unwrap());
        // Keep this pending review while another valid policy is committed.
        // Delivering that checkpoint must invalidate the original decision.
        let pending = app.local.home_mut().unwrap().shown.take().unwrap();
        change_limit(app, 2);
        let policy = app
            .local(crate::SharedRef::FIRST)
            .unwrap()
            .view()
            .member_for_command()
            .unwrap()
            .policy_checkpoint();
        kept.keep(group, bundles::Kept { computer, policy });
        bundles::save_kept(&mut app.local.home_mut().unwrap().home, &kept, &provider).unwrap();
        app.local.home_mut().unwrap().shown = Some(pending);
        let before = serde_json::to_value(app.inbox_and_outbox().unwrap()).unwrap();
        assert!(matches!(
            app.confirm_approval(digest),
            Err(AppError::PlanChanged)
        ));
        assert!(
            app.local.home().unwrap().shown.is_none(),
            "stale proof must be consumed"
        );
        assert_eq!(
            serde_json::to_value(app.inbox_and_outbox().unwrap()).unwrap(),
            before
        );
        assert!(matches!(
            app.confirm_approval(digest),
            Err(AppError::PlanChanged)
        ));
    }
}
