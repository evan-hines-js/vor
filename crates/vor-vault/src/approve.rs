//! The one way the vault's authority approves anything: a plan, a fresh
//! proof, and its signatures.
//!
//! ```text
//! Vault::plan ─► ApprovalPlan ─(shown, a fresh proof)─► Home::approve ─► SignedPlan ─► Vault::publish
//! ```
//!
//! [`Vault::plan`] reads what the vault holds now into an [`ApprovalPlan`]:
//! pure data, each item carrying everything its signature needs, so the
//! signing reads no store. The plan's [`PlanDigest`] names exactly what it
//! approves; a person is shown the plan and approves that digest. Only
//! Home derives the authority key only for a scoped operation. After a fresh
//! password or security-key proof, `Home::approve` signs the plan with
//! [`ApprovalPlan::sign`] and drops the key. [`Vault::publish`] checks every
//! record the [`SignedPlan`] holds as a received one is checked and acts on
//! it. Carried history first uses `Home::prepare_prunes` under fresh presence;
//! its returned review retains only the exact plan and one-use proof, not the
//! authority key or decrypted values. No vault holds the authority key while open.
use crate::custody::Custody;
use crate::store::vault::AuthorityRecord;
use crate::{Vault, VaultError};
use std::collections::BTreeSet;
use vor_crypto::approved::{ApprovedRecords, SignedApproval};

use vor_core::prune::PruneRecord;
use vor_core::vault::{
    Ending, EntryId, EntryPath, EntryVersion, PrunedVersion, RevisionId, VaultView,
};
use vor_crypto::approvals::{
    Action, Admission, ApprovalRequest, Asked, AuthoritySigner, Owed, SettingsChange,
};
use vor_crypto::membership::{MembershipRequestId, RemovalId};
use vor_crypto::pairing::JoinCode;
use vor_ids::{AuthorityKey, DeviceKey, GroupId};

#[cfg(test)]
mod tests;

mod carried;
pub use carried::ObservedPrunes;

/// The fresh proof an approval takes that the person is here now, given in
/// Vor's own secure window: the home's password, and once the home has
/// security keys, one of them or its recovery code too.
pub enum Presence {
    Password(vor_keys::Password),
    Key {
        password: vor_keys::Password,
        credential: vor_keys::header::CredentialId,
        secret: vor_keys::header::KeySecret,
    },
    RecoveryCode {
        password: vor_keys::Password,
        code: vor_keys::header::RecoveryCode,
    },
}

impl Presence {
    /// The password every proof holds.
    #[must_use]
    pub fn password(&self) -> &vor_keys::Password {
        match self {
            Self::Password(password)
            | Self::Key { password, .. }
            | Self::RecoveryCode { password, .. } => password,
        }
    }
}

/// What each of `versions` leaves behind once pruned, ending as it says.
fn left_behind<'a>(
    versions: impl Iterator<Item = (&'a EntryVersion, Ending)>,
) -> Vec<(RevisionId, PrunedVersion)> {
    versions
        .map(|(version, ending)| {
            (
                version.revision(),
                PrunedVersion::of(version.sealed(), ending),
            )
        })
        .collect()
}

/// A fresh proof, checked: what one plan's signing takes. Only
/// `Home::confirm` makes one, and each signs one plan. The weak identity binds
/// it to this opening of the home without keeping the secret root alive.
pub struct Confirmed(std::sync::Weak<vor_keys::MasterKey>);

impl Confirmed {
    pub(crate) fn new(root: &std::sync::Arc<vor_keys::MasterKey>) -> Self {
        Self(std::sync::Arc::downgrade(root))
    }

    pub(crate) fn belongs_to(&self, root: &std::sync::Arc<vor_keys::MasterKey>) -> bool {
        self.0.ptr_eq(&std::sync::Arc::downgrade(root))
    }
}

/// A carried-history review bound to the proof that opened it. It retains no
/// authority key or decrypted values, and can authorize only this exact plan.
pub struct PreparedApproval {
    confirmed: Confirmed,
    plan: ApprovalPlan,
}

impl PreparedApproval {
    pub(crate) fn new(confirmed: Confirmed, plan: ApprovalPlan) -> Self {
        Self { confirmed, plan }
    }

    #[must_use]
    pub fn plan(&self) -> &ApprovalPlan {
        &self.plan
    }

    pub(crate) fn into_parts(self) -> (Confirmed, ApprovalPlan) {
        (self.confirmed, self.plan)
    }
}

/// What a person asks the vault's authority to approve.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Ask {
    /// The waiting join of `device`, whose code this person compared.
    Join(DeviceKey),
    /// Queued removal `id`.
    Removal(RemovalId),
    /// This device's own removal, once another member is the committer.
    OwnRemoval,
    /// Name current member `device` the committer.
    Committer(DeviceKey),
    Settings(SettingsChange),
    /// Delete `revisions`, past versions of `name`, from every device.
    Prune {
        name: EntryPath,
        revisions: BTreeSet<RevisionId>,
    },
    /// Delete from every device what the committer asked to prune as the
    /// vault's history rules, its version limit and retention period, call
    /// it due: every version both its asks and this device's own reading
    /// of the rules name.
    DuePrunes,
}

/// One thing a plan approves, with everything its signature needs.
#[derive(Clone)]
pub enum Item {
    /// Let a device in, with the join code the person compared and the key
    /// grant it is owed.
    Join {
        admission: Admission,
        code: JoinCode,
        owed: Option<Owed>,
    },
    /// Remove `device`'s stay from `admitted`, with the key grants of the
    /// generation it starts when it read. `own` when it is this device's.
    Removal {
        device: DeviceKey,
        admitted: vor_core::EpochId,
        owed: Option<Owed>,
        own: bool,
    },
    Committer {
        device: DeviceKey,
        replaces: vor_core::EpochId,
    },
    Settings {
        change: SettingsChange,
        replaces: vor_core::EpochId,
    },
    /// Delete `versions` of `name`, the entry `entry`, from every device,
    /// each revision with what it leaves behind: as the person chose them,
    /// or as the vault's history rules call them due.
    Prune {
        name: EntryPath,
        entry: EntryId,
        versions: Vec<(RevisionId, PrunedVersion)>,
        reason: PruneReason,
    },
}

impl Item {
    /// The approval this item signs, when it is one.
    fn action(&self) -> Option<Action> {
        Some(match *self {
            Self::Join { admission, .. } => Action::Admit(admission),
            Self::Removal {
                device, admitted, ..
            } => Action::Remove { device, admitted },
            Self::Committer { device, replaces } => Action::Committer { device, replaces },
            Self::Settings { change, replaces } => Action::Settings { change, replaces },
            Self::Prune { .. } => return None,
        })
    }

    /// What this item commits the plan's digest to: its action, the keys it
    /// owes and to whom, or the versions it deletes.
    fn digest_parts(&self) -> Vec<u8> {
        let owed = |owed: &Option<Owed>| -> Vec<u8> {
            owed.as_ref().map_or_else(Vec::new, |owed| {
                let readers = owed
                    .readers
                    .iter()
                    .map(|(device, keys)| (*device, keys))
                    .collect();
                let mut bytes = owed.chain.as_bytes().to_vec();
                bytes.extend(
                    borsh::to_vec(&vor_crypto::approvals::ReaderSet::of(readers))
                        .expect("fixed reader set encoding"),
                );
                bytes
            })
        };
        let action =
            |action: Option<Action>| borsh::to_vec(&action).expect("fixed action encoding");
        match self {
            Self::Join { owed: o, code, .. } => {
                [action(self.action()), code.as_bytes().to_vec(), owed(o)].concat()
            }
            Self::Removal { owed: o, own, .. } => {
                [action(self.action()), vec![u8::from(*own)], owed(o)].concat()
            }
            Self::Committer { .. } | Self::Settings { .. } => action(self.action()),
            Self::Prune {
                name,
                entry,
                versions,
                reason,
            } => {
                let reason: u8 = match reason {
                    PruneReason::Chosen => 0,
                    PruneReason::Rules => 1,
                };
                let records: Vec<_> = versions
                    .iter()
                    .map(|(revision, pruned)| {
                        (
                            revision,
                            pruned.writer(),
                            pruned.parents().collect::<Vec<_>>(),
                            pruned.ending().to_byte(),
                        )
                    })
                    .collect();
                // None distinguishes pruning from every membership action.
                // Length framing binds both the displayed name and all of
                // the history metadata that the authority will sign.
                borsh::to_vec(&(None::<Action>, name.as_str(), entry, reason, records))
                    .expect("bounded prune plan encoding")
            }
        }
    }
}

/// Why a plan deletes versions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PruneReason {
    /// The person chose them.
    Chosen,
    /// The vault's history rules call them due.
    Rules,
}

/// What one plan approves: exactly the digest a person approves.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PlanDigest([u8; 32]);

impl PlanDigest {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Everything one approval session signs in one vault, read from what the
/// vault, or the home keeping its approvals, holds now. Only
/// [`Vault::plan`] and [`ApprovalPlan::asked`] make one.
#[derive(Clone)]
pub struct ApprovalPlan {
    vault: GroupId,
    authority: AuthorityKey,
    items: Vec<Item>,
    custody: Custody,
}

impl ApprovalPlan {
    /// The plan of what a committer's verified request `asked` asks of
    /// vault `vault`, whose authority key is `authority`, with the keys it
    /// owes `owed` and the generations this authority started `custody`:
    /// how a home keeping a vault's approvals approves a request carried to
    /// it.
    #[must_use]
    pub fn asked(
        vault: GroupId,
        authority: AuthorityKey,
        asked: Asked,
        owed: Option<Owed>,
        custody: Custody,
    ) -> Self {
        let item = match asked {
            Asked::Join { admission, code } => Item::Join {
                admission,
                code,
                owed,
            },
            Asked::Removal {
                device, admitted, ..
            } => Item::Removal {
                device,
                admitted,
                owed,
                own: false,
            },
        };
        Self {
            vault,
            authority,
            items: vec![item],
            custody,
        }
    }

    /// The vault this plan approves for.
    #[must_use]
    pub fn vault(&self) -> GroupId {
        self.vault
    }

    /// What this plan approves, in order.
    #[must_use]
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// The digest of exactly what this plan approves.
    ///
    /// # Panics
    /// Panics if the custody, reader-set, action, or prune encoding cannot be serialized
    /// into memory, including a collection exceeding Borsh's length bound.
    #[must_use]
    pub fn digest(&self) -> PlanDigest {
        let custody = borsh::to_vec(&self.custody.starts().collect::<Vec<_>>())
            .expect("fixed custody encoding");
        let items: Vec<Vec<u8>> = self.items.iter().map(Item::digest_parts).collect();
        let mut parts: Vec<&[u8]> =
            vec![self.vault.as_bytes(), self.authority.as_bytes(), &custody];
        parts.extend(items.iter().map(Vec::as_slice));
        PlanDigest(vor_ids::sign::HashDomain::ApprovalPlan.digest(&parts))
    }

    /// Every record this plan approves, signed with `signer`: the one
    /// signing of approvals, the key grants they owe and prune records. A
    /// key of another vault, or not this vault's authority key, signs
    /// nothing.
    ///
    /// # Errors
    /// Rejects a signer for another vault or authority. Propagates key-custody,
    /// grant generation, entropy, and approval or prune signing errors.
    pub fn sign(
        &self,
        signer: &AuthoritySigner,
        provider: &vor_crypto::Provider,
    ) -> Result<SignedPlan, VaultError> {
        if signer.group() != self.vault || signer.public() != self.authority {
            return Err(VaultError::OwnerOnly(crate::OwnerAction::Membership));
        }
        let mut custody = self.custody.clone();
        let mut approvals = Vec::new();
        let mut prunes = Vec::new();
        let mut codes = Vec::new();
        for item in &self.items {
            let owed = match item {
                Item::Join { owed, .. } | Item::Removal { owed, .. } => owed.clone(),
                Item::Committer { .. } | Item::Settings { .. } => None,
                Item::Prune {
                    entry, versions, ..
                } => {
                    prunes.extend(crate::authority::sign_prune(
                        signer,
                        *entry,
                        versions.clone(),
                    )?);
                    continue;
                }
            };
            let Some(action) = item.action() else {
                continue;
            };
            if let Item::Join {
                admission, code, ..
            } = item
            {
                codes.push((admission.device, *code));
            }
            let request = ApprovalRequest::new(self.vault, action);
            approvals.push(custody.sign(signer, &request, owed, provider)?);
        }
        Ok(SignedPlan {
            records: ApprovedRecords::new(self.vault, self.authority, approvals, prunes)?,
            codes,
            custody,
        })
    }
}

/// The records one approved plan holds, signed: its approvals with the key
/// grants each owes, its prune records, the join codes its person compared,
/// and every generation this authority started, the plan's new ones
/// included. Only [`ApprovalPlan::sign`] makes one.
#[derive(Clone)]
pub struct SignedPlan {
    records: ApprovedRecords,
    codes: Vec<(DeviceKey, JoinCode)>,
    custody: Custody,
}

impl SignedPlan {
    /// The vault it approves for.
    #[must_use]
    pub fn vault(&self) -> GroupId {
        self.records.group()
    }

    /// Each approval, with the key grants it owes.
    #[must_use]
    pub fn approvals(&self) -> &[SignedApproval] {
        self.records.approvals()
    }

    #[must_use]
    pub fn prunes(&self) -> &[PruneRecord] {
        self.records.prunes()
    }

    /// The portable records, without this home's custody or compared codes.
    #[must_use]
    pub fn records(&self) -> &ApprovedRecords {
        &self.records
    }

    /// Every generation the authority started, after this plan.
    #[must_use]
    pub fn custody(&self) -> &Custody {
        &self.custody
    }
}

impl Vault {
    /// The plan of what `asks` approve in this vault now, or `None` when
    /// the vault's state already settles every one of them: a removal
    /// already made, a committer already named, a setting it already has,
    /// no version past the limit. Reading it signs nothing and changes
    /// nothing.
    ///
    /// # Errors
    /// Rejects a frozen vault, missing requests or revisions, invalid committer
    /// changes, or removal of the current committer. Propagates storage, clock,
    /// key-grant, and history validation errors.
    pub fn plan(&self, asks: &[Ask]) -> Result<Option<ApprovalPlan>, VaultError> {
        self.require_unfrozen()?;
        let mut items = Vec::new();
        for ask in asks {
            self.plan_one(ask, &mut items)?;
        }
        if items.is_empty() {
            return Ok(None);
        }
        Ok(Some(ApprovalPlan {
            vault: self.session.group_id(),
            authority: self.session.authority(),
            items,
            custody: self.store.starts()?,
        }))
    }

    fn plan_one(&self, ask: &Ask, items: &mut Vec<Item>) -> Result<(), VaultError> {
        match ask {
            Ask::Join(device) => self.plan_join(*device, items),
            Ask::Removal(id) => self.plan_removal(*id, items),
            Ask::OwnRemoval => self.plan_own_removal(items),
            Ask::Committer(device) => self.plan_committer(*device, items),
            Ask::Settings(change) => self.plan_settings(*change, items),
            Ask::Prune { name, revisions } => self.plan_prune(name, revisions, items),
            Ask::DuePrunes => self.asked_prunes(items),
        }
    }

    /// The join of `device`, from its request waiting for approval.
    fn plan_join(&self, device: DeviceKey, items: &mut Vec<Item>) -> Result<(), VaultError> {
        let provider = self.session.provider();
        let (signed, admission, code) = self
            .unapproved_requests()?
            .into_iter()
            .find_map(|(signed, asked)| match asked {
                Asked::Join { admission, code } if admission.device == device => {
                    Some((signed, admission, code))
                }
                Asked::Join { .. } | Asked::Removal { .. } => None,
            })
            .ok_or(VaultError::NotFound)?;
        items.push(Item::Join {
            admission,
            code,
            owed: signed.owed(provider)?,
        });
        Ok(())
    }

    /// The removal `id` names, queued here or asked by a member.
    fn plan_removal(&self, id: RemovalId, items: &mut Vec<Item>) -> Result<(), VaultError> {
        let provider = self.session.provider();
        if self.store.has_receipt(&MembershipRequestId::Removal(id))? {
            return Ok(());
        }
        let queued = self
            .store
            .pending_membership()?
            .into_iter()
            .find_map(|queued| queued.removal().filter(|removal| removal.id() == id))
            .map(|removal| removal.target());
        let (device, admitted, owed) = if let Some(device) = queued {
            let Some(admitted) = self.session.roster().admitted(device) else {
                return Ok(());
            };
            (device, admitted, self.session.remaining_after(device)?)
        } else {
            {
                let (signed, asked) = self
                    .unapproved_requests()?
                    .into_iter()
                    .find(|(_, asked)| {
                        matches!(asked, Asked::Removal { id: queued, .. } if *queued == id)
                    })
                    .ok_or(VaultError::NotFound)?;
                let Asked::Removal {
                    device, admitted, ..
                } = asked
                else {
                    return Err(VaultError::NotFound);
                };
                (device, admitted, signed.owed(provider)?)
            }
        };
        items.push(Item::Removal {
            device,
            admitted,
            owed,
            own: false,
        });
        Ok(())
    }

    /// This device leaving the vault.
    fn plan_own_removal(&self, items: &mut Vec<Item>) -> Result<(), VaultError> {
        let device = self.device_id()?;
        if self.session.committer() == device {
            return Err(VaultError::CommitterStays);
        }
        let Action::Remove { admitted, .. } = self.session.removal_of(device)? else {
            return Err(VaultError::Invalid);
        };
        items.push(Item::Removal {
            device,
            admitted,
            owed: self.session.remaining_after(device)?,
            own: true,
        });
        Ok(())
    }

    /// Moving the committer's role to `device`.
    fn plan_committer(&self, device: DeviceKey, items: &mut Vec<Item>) -> Result<(), VaultError> {
        if device == self.session.committer() {
            return Ok(());
        }
        if !self.session.contains_device(device) {
            return Err(VaultError::Invalid);
        }
        items.push(Item::Committer {
            device,
            replaces: self.session.roster().committer_since(),
        });
        Ok(())
    }

    /// A settings change, with the prunes its history rules call due.
    fn plan_settings(
        &self,
        change: SettingsChange,
        items: &mut Vec<Item>,
    ) -> Result<(), VaultError> {
        let unchanged = match change {
            SettingsChange::VersionLimit(limit) => self.session.version_limit() == limit,
            SettingsChange::OnionRetention(retention) => {
                self.session.onion_retention() == retention
            }
            SettingsChange::Retention(retention) => self.session.retention() == retention,
        };
        if unchanged {
            return Ok(());
        }
        items.push(Item::Settings {
            change,
            replaces: self.session.roster().settings_since(),
        });
        self.rule_prunes(
            crate::history::HistoryRules::of(&self.session).with(change),
            items,
        )?;
        Ok(())
    }

    /// The person's chosen prune of earlier versions of `name`.
    fn plan_prune(
        &self,
        name: &EntryPath,
        revisions: &BTreeSet<RevisionId>,
        items: &mut Vec<Item>,
    ) -> Result<(), VaultError> {
        let (held, pruned) = self.store.history(name)?;
        let view = VaultView::project(&held, &pruned);
        let current: BTreeSet<_> = view
            .versions(name)
            .iter()
            .map(vor_core::vault::SecretVersion::revision)
            .collect();
        let chosen: Vec<EntryVersion> = held
            .into_iter()
            .filter(|version| revisions.contains(&version.revision()))
            .collect();
        if chosen.len() != revisions.len()
            || chosen
                .iter()
                .any(|version| current.contains(&version.revision()))
        {
            return Err(VaultError::NotFound);
        }
        let Some(entry) = chosen.first().map(EntryVersion::entry) else {
            return Err(VaultError::NotFound);
        };
        items.push(Item::Prune {
            name: name.clone(),
            entry,
            versions: left_behind(chosen.iter().map(|version| (version, Ending::Replaced))),
            reason: PruneReason::Chosen,
        });
        Ok(())
    }

    /// A prune item for each entry the committer asked to prune: of the
    /// versions it asked for, those the vault's history rules, as this
    /// device reads them now, also call due, and those this device already
    /// erased from itself, signed from what each left behind here, so an
    /// authority whose own device erased a due version still prunes it for
    /// every device.
    fn asked_prunes(&self, items: &mut Vec<Item>) -> Result<(), VaultError> {
        let rules = crate::history::HistoryRules::of(&self.session);
        let now = self.session.provider().unix_seconds()?;
        for (_, signed) in self.store.prune_asks()? {
            let Ok(ask) = self.session.verify_prune_ask(&signed) else {
                continue;
            };
            let entry = ask.entry();
            let (held, left) = self.store.history_of(entry)?;
            let Some(name) = held.first().map(|version| version.name().clone()) else {
                continue;
            };
            let due: BTreeSet<(RevisionId, Ending)> = self
                .due_in(entry, rules, now)?
                .map(|(_, due)| {
                    due.into_iter()
                        .map(|(version, ending)| (version.revision(), ending))
                        .collect()
                })
                .unwrap_or_default();
            let erased = self.store.erased_only(entry)?;
            let mut versions = Vec::new();
            for (revision, ending) in ask.due() {
                if due.contains(&(revision, ending)) {
                    if let Some(version) =
                        held.iter().find(|version| version.revision() == revision)
                    {
                        versions.push((revision, PrunedVersion::of(version.sealed(), ending)));
                    }
                } else if erased.contains(&revision) {
                    if let Some(behind) = left.get(&revision) {
                        let parents = behind.parents().collect();
                        let pruned = PrunedVersion::new(behind.writer(), parents, ending)
                            .map_err(vor_core::vault::VaultError::from)?;
                        versions.push((revision, pruned));
                    }
                }
            }
            if !versions.is_empty() {
                items.push(Item::Prune {
                    name,
                    entry,
                    versions,
                    reason: PruneReason::Rules,
                });
            }
        }
        Ok(())
    }

    /// A prune item for each entry where `rules` call versions due now.
    fn rule_prunes(
        &self,
        rules: crate::history::HistoryRules,
        items: &mut Vec<Item>,
    ) -> Result<(), VaultError> {
        for (name, versions) in self.due_under(rules)? {
            let Some(entry) = versions.first().map(|(version, _)| version.entry()) else {
                continue;
            };
            items.push(Item::Prune {
                name,
                entry,
                versions: left_behind(versions.iter().map(|(version, ending)| (version, *ending))),
                reason: PruneReason::Rules,
            });
        }
        Ok(())
    }

    /// Take in `signed`, an approved plan for this vault, as every record
    /// it holds is taken in when it arrives: each approval checked under
    /// the vault's authority key, each key grant and prune record as it is
    /// kept, the join codes its person compared kept verified. Then act on
    /// it: the committer applies each approval at once, and any other
    /// member relays it as it syncs. A plan of another vault is refused and
    /// changes nothing.
    ///
    /// # Errors
    /// Rejects a frozen vault, a plan for another vault, or invalid approvals.
    /// Propagates storage, clock, grant/prune validation, and membership application
    /// errors. Earlier records in the plan may already have been persisted.
    pub fn publish(&mut self, signed: &SignedPlan) -> Result<(), VaultError> {
        self.check_records(&signed.records)?;
        let known: Vec<_> = self.store.starts()?.starts().copied().collect();
        for start in signed
            .custody
            .starts()
            .filter(|start| !known.contains(start))
        {
            self.store.record_start(start)?;
        }
        for (device, code) in &signed.codes {
            self.store.record_verified_code(*device, code)?;
        }
        self.take_signed_plan(&signed.records)
    }

    fn check_records(&self, records: &ApprovedRecords) -> Result<(), VaultError> {
        self.require_unfrozen()?;
        records.require_scope(self.session.group_id(), self.session.authority())?;
        Ok(())
    }

    /// Apply portable records through the same path as a locally approved plan.
    ///
    /// # Errors
    /// Rejects a frozen vault or wrong scope. Propagates storage, clock,
    /// grant, pruning and membership errors; earlier records may be persisted.
    pub fn take_signed_plan(&mut self, records: &ApprovedRecords) -> Result<(), VaultError> {
        self.check_records(records)?;
        let authority = self.session.authority();
        let settings = records
            .approvals()
            .iter()
            .any(|signed| matches!(signed.approval.action(), Action::Settings { .. }));
        if !settings {
            let now = self.session.provider().unix_seconds()?;
            for record in records.prunes() {
                self.store.apply_prune(record, authority, now)?;
            }
        }
        for approval in records.approvals() {
            let prunes = match approval.approval.action() {
                Action::Settings { .. } => records.prunes(),
                Action::Admit(_) | Action::Remove { .. } | Action::Committer { .. } => &[],
            };
            self.publish_signed(approval, prunes)?;
        }
        Ok(())
    }

    /// Carry `signed`, an approval checked under the vault's authority key,
    /// as every record is carried: its key grants kept, the approval kept
    /// here, relayed to every member, and applied by the committer it
    /// reaches, this device at once when it is that committer.
    fn publish_signed(
        &mut self,
        signed: &SignedApproval,
        prunes: &[PruneRecord],
    ) -> Result<(), VaultError> {
        let current = (self.session.data_generation(), self.session.data_chain());
        let authority = self.session.authority();
        for grant in &signed.grants {
            self.store.apply_grant(grant, authority, current)?;
        }
        let approval = signed.approval;
        let action = approval.action();
        let now = self.session.provider().unix_seconds()?;
        // The committer applies what its own device approves at once, so a
        // failure leaves the vault as it was and the person approves again;
        // an admission keeps its approval, so the joiner's next poll admits
        // it. Every other approval travels to its committer as a record; a
        // committer change is committed only by the device it names.
        let applies_here = !matches!(action, Action::Committer { .. }) && !self.handing_over()?;
        if applies_here {
            if let crate::authority::Role::Committer(mut committer) = self.access_mut()?.role() {
                let Err(error) = committer.apply_approval(&approval, prunes) else {
                    return self.settle_keys();
                };
                if matches!(action, Action::Admit(_)) {
                    self.store
                        .keep_record(&AuthorityRecord::Approval(approval), now)?;
                }
                return Err(error);
            }
        }
        for record in prunes {
            self.store.apply_prune(record, authority, now)?;
        }
        self.store
            .keep_record(&AuthorityRecord::Approval(approval), now)?;
        self.act_on_approvals(crate::approvals::Focus::Background)?;
        self.settle_keys()
    }
}
