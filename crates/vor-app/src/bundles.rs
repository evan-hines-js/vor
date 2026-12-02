//! The app's side of bundles (`vor-bundle`): this home's bundle keys, the
//! computers it is paired with, the bundles waiting in its inbox and
//! outbox, what each one means in plain words, and the record of every
//! bundle it applied.
//!
//! A home applies a bundle at most once. Each vault of the home keeps the
//! ids of the bundles applied into it in its own encrypted store, in this
//! layer's tables (`ext_bundles_applied`); an entry copy records its id in
//! the very transaction that writes its entry, and a pairing bundle in the
//! private vault once the home's record keeps the pairing. Before a bundle
//! is taken in or applied, every vault of the home is asked.
//!
//! Between two paired computers of one person, approvals cross as bundles
//! too: the computer running a shared vault carries the approval requests
//! it holds to the computer that keeps the vault's authority key, which
//! shows each in plain words, with the join code it derives itself, and
//! carries the person's approval back. A home keeps approvals for a vault
//! once its own member device left it ([`KeptApprovals`]); the home running
//! the vault learns which computer that is from the first approval that
//! checks out under the vault's authority key ([`ApprovalsOn`]).
//!
//! The inbox and outbox live in memory while the home is open: a bundle
//! not applied before the home locks can be read again from wherever it
//! came, and one not yet carried can be made again. An entry copy in the
//! inbox is read again from where it came as it applies, its files record
//! by record; one in the outbox is sealed afresh each time it is carried,
//! its files read again from this home's encrypted storage.
use crate::{values, AppError, FileJobId, VaultName};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};
use vor_bundle::{
    AttachmentStream, Body, BundleError, BundleId, BundleKey, BundleKeyId, BundleStream, Courier,
    HomeKeys, Pairing, Pairings, Received, Sealed, Signed,
};
use vor_core::vault::{EntryPath, MemberAccess, RevisionId};
use vor_crypto::approvals::{Action, Asked, SignedApprovalRequest};
use vor_files::payload::{FileName, SharedFileId};
use vor_ids::{hex_id::HexId, DeviceKey, GroupId};
use vor_vault::{
    extension::{ExtensionNamespace, ExtensionTables, ExtensionWrite},
    home::{Home, SharedId, MAX_SHARED_VAULTS},
    local::{LocalVault, LocalVaultError},
    DeviceSetting, SettingName,
};

/// The namespace of this layer's tables in each vault's store.
pub(crate) const NAMESPACE: ExtensionNamespace = match ExtensionNamespace::new("bundles") {
    Ok(namespace) => namespace,
    Err(_) => panic!("bundles is a namespace"),
};

const TABLES: ExtensionTables = ExtensionTables::new(
    NAMESPACE,
    "CREATE TABLE IF NOT EXISTS ext_bundles_applied (
        id BLOB PRIMARY KEY CHECK(typeof(id)='blob' AND length(id)=32)
    ) WITHOUT ROWID;",
);

const RECORD: &str = "INSERT INTO ext_bundles_applied (id) VALUES (?1)";
const APPLIED: &str = "SELECT EXISTS(SELECT 1 FROM ext_bundles_applied WHERE id = ?1)";

/// This home's bundle keys, derived from its private root.
pub(crate) fn keys(home: &Home) -> HomeKeys {
    HomeKeys::from_seeds(&home.bundle_seeds())
}

/// The computers this home is paired with, as its record keeps them.
pub(crate) fn pairings(home: &Home) -> Result<Pairings, AppError> {
    Ok(home
        .setting::<StoredPairings>()?
        .map(|stored| stored.0)
        .unwrap_or_default())
}

/// Keep `pairings` in the home's record.
pub(crate) fn save(
    home: &mut Home,
    pairings: Pairings,
    provider: &vor_crypto::Provider,
) -> Result<(), AppError> {
    Ok(home.save_setting(&StoredPairings(pairings), provider)?)
}

struct StoredPairings(Pairings);

impl DeviceSetting for StoredPairings {
    const NAME: SettingName = SettingName::Pairings;
    type Error = vor_bundle::PairingError;
    fn encode(&self) -> Vec<u8> {
        self.0.encode()
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        Pairings::decode(bytes).map(Self)
    }
}

/// One vault this home keeps approvals for after its member device left
/// it: the paired computer and the authenticated policy retained at departure.
#[derive(Clone)]
pub(crate) struct Kept {
    pub(crate) computer: BundleKeyId,
    pub(crate) policy: vor_crypto::policy_checkpoint::PolicyCheckpoint,
}

/// The vaults this home keeps approvals for on this computer, each a
/// shared vault of the home, kept in the home's record.
#[derive(Clone, Default)]
pub(crate) struct KeptApprovals(BTreeMap<GroupId, Kept>);

impl KeptApprovals {
    pub(crate) fn get(&self, group: GroupId) -> Option<Kept> {
        self.0.get(&group).cloned()
    }

    pub(crate) fn keep(&mut self, group: GroupId, kept: Kept) {
        self.0.insert(group, kept);
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&GroupId, &Kept)> {
        self.0.iter()
    }
}

/// Bytes that are not a home's kept approvals.
#[derive(Debug)]
pub(crate) struct InvalidKeptApprovals;

impl DeviceSetting for KeptApprovals {
    const NAME: SettingName = SettingName::KeptApprovals;
    type Error = InvalidKeptApprovals;
    fn encode(&self) -> Vec<u8> {
        let records: Vec<_> = self
            .0
            .iter()
            .map(|(group, kept)| {
                (
                    *group,
                    *kept.computer.as_bytes(),
                    kept.policy.encode_stored(),
                )
            })
            .collect();
        vor_ids::encoding::borsh(&records)
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        let records: Vec<(GroupId, [u8; 32], Vec<u8>)> =
            borsh::from_slice(bytes).map_err(|_| InvalidKeptApprovals)?;
        if records.len() > usize::from(MAX_SHARED_VAULTS) {
            return Err(InvalidKeptApprovals);
        }
        let mut kept = BTreeMap::new();
        for (group, computer, policy) in records {
            let computer = BundleKeyId::from_id_bytes(computer).ok_or(InvalidKeptApprovals)?;
            let policy =
                vor_crypto::policy_checkpoint::PolicyCheckpoint::restore_stored(&policy, group)
                    .map_err(|_| InvalidKeptApprovals)?;
            if kept.insert(group, Kept { computer, policy }).is_some() {
                return Err(InvalidKeptApprovals);
            }
        }
        Ok(Self(kept))
    }
}

/// The vaults this home keeps approvals for, as its record keeps them.
pub(crate) fn kept_approvals(home: &Home) -> Result<KeptApprovals, AppError> {
    Ok(home.setting::<KeptApprovals>()?.unwrap_or_default())
}

/// Every device whose removal from a vault this home's authority approved,
/// per vault, kept sealed in the home's record before the approval is
/// signed. Every removal needs the authority's approval, so this is the
/// authority's own account of who was removed, whoever asks it next: a
/// join from one of these devices asks to let a returning device back in.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ApprovedRemovals(BTreeMap<GroupId, BTreeSet<DeviceKey>>);

impl ApprovedRemovals {
    /// Whether this home's authority approved removing `device` from vault
    /// `group`.
    pub(crate) fn returning(&self, group: GroupId, device: DeviceKey) -> bool {
        self.0
            .get(&group)
            .is_some_and(|devices| devices.contains(&device))
    }

    /// Count the removal of `device` from vault `group` approved; whether
    /// this record changed.
    pub(crate) fn approving(&mut self, group: GroupId, device: DeviceKey) -> bool {
        self.0.entry(group).or_default().insert(device)
    }
}

/// Bytes that are not a home's approved removals.
#[derive(Debug)]
pub(crate) struct InvalidApprovedRemovals;

impl DeviceSetting for ApprovedRemovals {
    const NAME: SettingName = SettingName::ApprovedRemovals;
    type Error = InvalidApprovedRemovals;
    /// Each vault: its id, its device count as four little-endian bytes,
    /// then its devices.
    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (group, devices) in &self.0 {
            bytes.extend_from_slice(group.as_bytes());
            bytes.extend_from_slice(
                &u32::try_from(devices.len())
                    .expect("a vault's removals are counted in four bytes")
                    .to_le_bytes(),
            );
            for device in devices {
                bytes.extend_from_slice(device.as_bytes());
            }
        }
        bytes
    }
    fn decode(mut bytes: &[u8]) -> Result<Self, Self::Error> {
        let mut removals = BTreeMap::new();
        while let Some((group, rest)) = bytes.split_first_chunk::<32>() {
            let (count, mut rest) = rest
                .split_first_chunk::<4>()
                .ok_or(InvalidApprovedRemovals)?;
            let count =
                usize::try_from(u32::from_le_bytes(*count)).map_err(|_| InvalidApprovedRemovals)?;
            if count == 0 {
                return Err(InvalidApprovedRemovals);
            }
            let mut devices = BTreeSet::new();
            for _ in 0..count {
                let (device, after) = rest
                    .split_first_chunk::<32>()
                    .ok_or(InvalidApprovedRemovals)?;
                let device =
                    DeviceKey::try_from(&device[..]).map_err(|_| InvalidApprovedRemovals)?;
                if !devices.insert(device) {
                    return Err(InvalidApprovedRemovals);
                }
                rest = after;
            }
            if removals
                .insert(GroupId::from_bytes(*group), devices)
                .is_some()
            {
                return Err(InvalidApprovedRemovals);
            }
            bytes = rest;
        }
        if !bytes.is_empty() {
            return Err(InvalidApprovedRemovals);
        }
        Ok(Self(removals))
    }
}

/// The devices whose removal this home's authority approved, as its record
/// keeps them.
pub(crate) fn approved_removals(home: &Home) -> Result<ApprovedRemovals, AppError> {
    Ok(home.setting::<ApprovedRemovals>()?.unwrap_or_default())
}

/// Keep the removal of `device` from vault `group` in the home's record
/// of approved removals, before the authority signs its approval.
pub(crate) fn approving(
    home: &mut Home,
    group: GroupId,
    device: DeviceKey,
    provider: &vor_crypto::Provider,
) -> Result<(), AppError> {
    let mut removals = approved_removals(home)?;
    if removals.approving(group, device) {
        home.save_setting(&removals, provider)?;
    }
    Ok(())
}

/// Every data-key generation this home's authority started for each vault
/// it keeps approvals for: what it rebuilds a keyring from to grant it
/// (`vor_vault::custody::Custody`), moved here from the vault as its
/// member device leaves.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct AuthorityCustody(BTreeMap<GroupId, vor_vault::custody::Custody>);

impl AuthorityCustody {
    /// The custody of vault `group`: none before its first removal.
    pub(crate) fn of(&self, group: GroupId) -> vor_vault::custody::Custody {
        self.0.get(&group).cloned().unwrap_or_default()
    }

    pub(crate) fn keep(&mut self, group: GroupId, custody: vor_vault::custody::Custody) {
        self.0.insert(group, custody);
    }
}

/// Bytes that are not a home's authority custody.
#[derive(Debug)]
pub(crate) struct InvalidAuthorityCustody;

impl DeviceSetting for AuthorityCustody {
    const NAME: SettingName = SettingName::AuthorityCustody;
    type Error = InvalidAuthorityCustody;
    fn encode(&self) -> Vec<u8> {
        let vaults: Vec<(GroupId, Vec<vor_vault::custody::Start>)> = self
            .0
            .iter()
            .map(|(group, custody)| (*group, custody.starts().copied().collect()))
            .collect();
        borsh::to_vec(&vaults).expect("fixed custody encoding")
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        let vaults: Vec<(GroupId, Vec<vor_vault::custody::Start>)> =
            borsh::from_slice(bytes).map_err(|_| InvalidAuthorityCustody)?;
        if vaults.len() > usize::from(MAX_SHARED_VAULTS) {
            return Err(InvalidAuthorityCustody);
        }
        let mut custody = BTreeMap::new();
        for (group, starts) in vaults {
            if custody
                .insert(group, vor_vault::custody::Custody::of(starts))
                .is_some()
            {
                return Err(InvalidAuthorityCustody);
            }
        }
        Ok(Self(custody))
    }
}

/// The generations this home's authority started, as its record keeps
/// them.
pub(crate) fn authority_custody(home: &Home) -> Result<AuthorityCustody, AppError> {
    Ok(home.setting::<AuthorityCustody>()?.unwrap_or_default())
}

/// Remove the forgotten group's home-level approval state before its storage
/// record disappears. Pairings and every other group's state stay intact.
#[cfg(feature = "networked")]
pub(crate) fn forget_shared_settings(
    home: &mut Home,
    group: GroupId,
    provider: &vor_crypto::Provider,
) -> Result<(), AppError> {
    let mut kept = kept_approvals(home)?;
    let mut custody = authority_custody(home)?;
    let mut removals = approved_removals(home)?;
    let mut shortcuts = home
        .setting::<crate::shortcuts::Shortcuts>()?
        .unwrap_or_default();
    kept.0.remove(&group);
    custody.0.remove(&group);
    removals.0.remove(&group);
    shortcuts.forget(group);
    home.save_setting(&shortcuts, provider)?;
    home.save_setting(&custody, provider)?;
    home.save_setting(&removals, provider)?;
    home.save_setting(&kept, provider)?;
    Ok(())
}

/// Keep `kept` in the home's record.
pub(crate) fn save_kept(
    home: &mut Home,
    kept: &KeptApprovals,
    provider: &vor_crypto::Provider,
) -> Result<(), AppError> {
    Ok(home.save_setting(kept, provider)?)
}

/// The paired computer that keeps a shared vault's authority key, kept in
/// that vault on the computer running it, as the first approval that
/// checked out under the vault's authority key named it.
#[cfg(feature = "networked")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ApprovalsOn {
    pub(crate) computer: BundleKeyId,
    pub(crate) observed: vor_core::EpochId,
}

#[cfg(feature = "networked")]
impl DeviceSetting for ApprovalsOn {
    const NAME: SettingName = SettingName::ApprovalsOn;
    type Error = InvalidKeptApprovals;
    fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(&(*self.computer.as_bytes(), self.observed))
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        let (computer, observed): ([u8; 32], vor_core::EpochId) =
            borsh::from_slice(bytes).map_err(|_| InvalidKeptApprovals)?;
        let computer = BundleKeyId::from_id_bytes(computer).ok_or(InvalidKeptApprovals)?;
        Ok(Self { computer, observed })
    }
}

/// A shared vault of a home, in plain words.
pub(crate) fn vault_words(shared_id: SharedId) -> String {
    format!("shared vault {}", u64::from(shared_id.value()) + 1)
}

pub(crate) fn access_words(access: MemberAccess) -> &'static str {
    match access {
        MemberAccess::ReadWrite => "read and write",
        MemberAccess::Contributor => "add files and edit only their own",
        MemberAccess::ReadOnly => "read only",
        MemberAccess::Mailbox => "hold and relay what it cannot read, as the vault's mailbox",
    }
}

/// What `asked` asks of the authority in vault `shared_id`, in plain words,
/// without a closing period.
pub(crate) fn asked_meaning(asked: &Asked, shared_id: SharedId) -> String {
    match asked {
        Asked::Join { admission, .. } => format!(
            "Let a device into {} with this access: {}",
            vault_words(shared_id),
            access_words(admission.access)
        ),
        Asked::Removal { .. } => format!("Remove a device from {}", vault_words(shared_id)),
    }
}

/// What an approval of `action` in vault `shared_id` does, in plain words,
/// without a closing period.
pub(crate) fn approval_meaning(action: Action, shared_id: SharedId) -> String {
    let vault = vault_words(shared_id);
    match action {
        Action::Admit(admission) => format!(
            "An approval to let a device into {vault} with this access: {}",
            access_words(admission.access)
        ),
        Action::Remove { .. } => format!("An approval to remove a device from {vault}"),
        Action::Settings { .. } => format!("An approval to change a setting of {vault}"),
        Action::Committer { .. } => {
            format!("An approval to name the device that orders the changes of {vault}")
        }
    }
}

/// Identity of the complete portable plan, including its grants and prunes.
pub(crate) fn plan_record(
    plan: &vor_crypto::approved::ApprovedRecords,
    observed: vor_core::EpochId,
) -> Vec<u8> {
    use sha2::Digest;
    let mut digest = sha2::Sha256::new();
    digest.update(b"vor-approved-plan-v2");
    digest.update(observed.get().to_le_bytes());
    digest.update(plan.group().as_bytes());
    digest.update(plan.authority().as_bytes());
    for approved in plan.approvals() {
        digest.update([0]);
        digest.update(approved.approval.encode());
        for grant in &approved.grants {
            digest.update([1]);
            digest.update(grant.id().as_bytes());
        }
    }
    for prune in plan.prunes() {
        digest.update([2]);
        digest.update(prune.id().as_bytes());
    }
    digest.finalize().to_vec()
}

pub(crate) fn plan_meaning(
    plan: &vor_crypto::approved::ApprovedRecords,
    shared_id: SharedId,
) -> String {
    if let [approved] = plan.approvals() {
        if plan.prunes().is_empty() {
            return approval_meaning(approved.approval.action(), shared_id);
        }
    }
    format!(
        "Approved changes for {}: {} membership or settings changes and {} history prune records",
        vault_words(shared_id),
        plan.approvals().len(),
        plan.prunes().len()
    )
}

/// Whether the bundle `id` was applied into `local`. A vault still joining
/// holds nothing a bundle wrote; one this device cannot open now, locked or
/// copied, takes no bundle either, so it is not asked.
pub(crate) fn applied_in(local: &LocalVault, id: BundleId) -> Result<bool, AppError> {
    let home = match local.extension_home() {
        Ok(home) => home,
        Err(LocalVaultError::Joining | LocalVaultError::Locked | LocalVaultError::Copied) => {
            return Ok(false)
        }
        Err(error) => return Err(error.into()),
    };
    let store = home.open(TABLES)?;
    store
        .query_row(
            APPLIED,
            rusqlite::params![id.as_bytes().as_slice()],
            |row| row.get::<_, bool>(0),
        )
        .map_err(store_error)
}

/// Record the bundle `id` applied, inside the transaction of the entry
/// write it came with.
pub(crate) fn record(write: &ExtensionWrite<'_>, id: &BundleId) -> rusqlite::Result<()> {
    write
        .execute(RECORD, rusqlite::params![id.as_bytes().as_slice()])
        .map(drop)
}

fn store_error(error: rusqlite::Error) -> AppError {
    AppError::from(vor_vault::VaultError::from(vor_vault::StoreError::from(
        error,
    )))
}

/// Record the bundle `id` applied in `local`, once what it carried is kept:
/// a pairing or an approval made here in the private vault, once the
/// home's record keeps the pairing or the outbox holds the approval; an
/// approval taken in, in the shared vault that kept it.
pub(crate) fn record_applied(local: &LocalVault, id: BundleId) -> Result<(), AppError> {
    let store = local.extension_home()?.open(TABLES)?;
    store
        .execute(RECORD, rusqlite::params![id.as_bytes().as_slice()])
        .map(drop)
        .map_err(store_error)
}

/// Who sent a bundle in the inbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Sender {
    ThisHome,
    Computer(BundleKeyId),
}

/// Where a file of an entry copy this home makes is read from, each time
/// its bundle is carried: the version of a vault of this home that holds
/// it, and the file.
#[derive(Clone, Copy)]
pub(crate) struct StoredFile {
    pub(crate) vault: VaultName,
    pub(crate) revision: RevisionId,
    pub(crate) file: SharedFileId,
}

/// One file of an entry copy, decoded at the boundary: its plaintext, read
/// from the bundle record by record as it is encrypted again.
pub(crate) struct CopiedFile {
    pub(crate) field: values::Text,
    pub(crate) name: FileName,
    pub(crate) source: vor_files::transfer::Source,
}

/// An entry copy as this app applies it: a document of text fields, and
/// each file it carries for one of the document's other fields.
pub(crate) struct CopiedEntry {
    name: EntryPath,
    document: values::Document,
    files: Vec<CopiedFile>,
}

impl CopiedEntry {
    pub(crate) fn into_parts(self) -> (values::Document, Vec<CopiedFile>) {
        (self.document, self.files)
    }
}

/// What an entry copy is, in plain words, without a closing period.
fn copy_meaning(name: &EntryPath, files: usize) -> String {
    format!("A copy of “{}”{}", name.as_str(), files_phrase(files))
}

fn files_phrase(files: usize) -> String {
    match files {
        0 => String::new(),
        1 => ", with 1 file".to_owned(),
        many => format!(", with {many} files"),
    }
}

/// A bundle this home took in, decoded and checked; an entry copy's files
/// are still to be read from it as it applies, and an approval request or
/// approval is still to be checked against the vault it names.
pub(crate) enum Taken {
    Offer {
        from: BundleKey,
    },
    Accept {
        from: BundleKey,
    },
    Entry {
        from: Sender,
        copy: CopiedEntry,
    },
    PruneRequest {
        from: BundleKeyId,
        request: Box<vor_bundle::PruneRequest>,
    },
    PolicyHistory {
        from: BundleKeyId,
        policy: Box<vor_crypto::policy_batch::PolicyBatch>,
    },
    #[cfg(feature = "networked")]
    PolicyObserved {
        from: BundleKeyId,
        group: GroupId,
        observed: vor_core::EpochId,
    },
    ApprovalRequest {
        from: BundleKeyId,
        request: Box<SignedApprovalRequest>,
        policy: Box<vor_crypto::policy_batch::PolicyBatch>,
    },
    #[cfg(feature = "networked")]
    Approval {
        from: BundleKeyId,
        approval: Box<vor_crypto::approved::ApprovedRecords>,
        observed: vor_core::EpochId,
    },
}

impl Taken {
    /// The bundle `received` holds, in this app's own types: the one place
    /// an entry copy's value becomes a document.
    pub(crate) fn of(received: Received, own: &BundleKey) -> Result<(BundleId, Self), AppError> {
        match received {
            Received::Offer(offer) => Ok((
                offer.id(),
                Self::Offer {
                    from: offer.from().clone(),
                },
            )),
            Received::Sealed(opened) => {
                let id = opened.id();
                let from = opened.from().clone();
                let incoming = match opened.into_body() {
                    Body::PairingAccept => Self::Accept { from },
                    Body::EntryCopy(copy) => Self::Entry {
                        from: if from == *own {
                            Sender::ThisHome
                        } else {
                            Sender::Computer(from.id())
                        },
                        copy: decode_copy(copy)?,
                    },
                    Body::PruneRequest(request) => Self::PruneRequest {
                        from: from.id(),
                        request,
                    },
                    Body::PolicyHistory(policy) => Self::PolicyHistory {
                        from: from.id(),
                        policy,
                    },
                    #[cfg(feature = "networked")]
                    Body::PolicyObserved { group, observed } => Self::PolicyObserved {
                        from: from.id(),
                        group,
                        observed,
                    },
                    Body::ApprovalRequest { request, policy } => Self::ApprovalRequest {
                        from: from.id(),
                        request,
                        policy,
                    },
                    #[cfg(feature = "networked")]
                    Body::SignedPlan {
                        records: approval,
                        observed,
                    } => Self::Approval {
                        from: from.id(),
                        approval,
                        observed,
                    },
                    // A private-only home runs no shared vault an approval
                    // could enter.
                    #[cfg(not(feature = "networked"))]
                    Body::SignedPlan { .. } | Body::PolicyObserved { .. } => {
                        return Err(AppError::NoSharedVault)
                    }
                };
                Ok((id, incoming))
            }
        }
    }
}

/// A bundle waiting in the inbox to be applied.
#[derive(Clone)]
pub(crate) enum Incoming {
    /// Another home asks to pair; applying it answers.
    Offer { from: BundleKey },
    /// Another home answered this home's offer.
    Accept { from: BundleKey },
    /// An entry copy of `name` with `files` files, read again from
    /// `source` as it applies.
    Entry {
        from: Sender,
        name: EntryPath,
        files: usize,
        source: Source,
    },
    /// A request for the approval of the authority this home keeps for
    /// vault `group`, at `shared_id` here, from the computer running it, with
    /// what it asks as this home checked it, and whether this home's
    /// authority approved removing the device a join names
    /// ([`ApprovedRemovals`]); applying it approves.
    ApprovalRequest {
        from: BundleKeyId,
        group: GroupId,
        shared_id: SharedId,
        asked: Box<Asked>,
        owed: Option<vor_crypto::approvals::Owed>,
        returning: bool,
    },
    PruneRequest {
        from: BundleKeyId,
        group: GroupId,
        shared_id: SharedId,
        observed: std::sync::Arc<vor_vault::approve::ObservedPrunes>,
    },
    /// An approval for the shared vault `shared`, from the computer that
    /// keeps its authority key; applying it takes it into the vault.
    #[cfg(feature = "networked")]
    Approval {
        from: BundleKeyId,
        shared: crate::SharedRef,
        approval: Box<vor_crypto::approved::ApprovedRecords>,
        observed: vor_core::EpochId,
    },
}

impl Incoming {
    /// The entry copy `copy` from `from`, waiting to be read again from
    /// `source` as it applies.
    pub(crate) fn entry(from: Sender, copy: CopiedEntry, source: Source) -> Self {
        Self::Entry {
            from,
            files: copy.files.len(),
            name: copy.name,
            source,
        }
    }

    /// The computer this bundle came from, when another one sent it.
    fn computer(&self) -> Option<BundleKeyId> {
        match self {
            Self::Offer { from } | Self::Accept { from } => Some(from.id()),
            Self::Entry {
                from: Sender::Computer(from),
                ..
            }
            | Self::ApprovalRequest { from, .. }
            | Self::PruneRequest { from, .. } => Some(*from),
            #[cfg(feature = "networked")]
            Self::Approval { from, .. } => Some(*from),
            Self::Entry {
                from: Sender::ThisHome,
                ..
            } => None,
        }
    }
}

fn decode_copy(copy: vor_bundle::EntryCopy<AttachmentStream>) -> Result<CopiedEntry, AppError> {
    let (name, value, attachments) = copy.into_parts();
    let value = vor_core::vault::EntryValue::new(value.as_bytes().to_vec())
        .map_err(|_| BundleError::TooLarge)?;
    let document = match values::classify(&name, &value) {
        values::Value::Document(document) => document,
        values::Value::Holdings => return Err(BundleError::Malformed.into()),
        values::Value::Damaged => return Err(AppError::DamagedVersion),
    };
    if !document.attachments().is_empty() {
        return Err(BundleError::Malformed.into());
    }
    let mut files: Vec<CopiedFile> = Vec::with_capacity(attachments.len());
    for attachment in attachments {
        let (field, file_name, size, stream) = attachment.into_parts();
        let field = values::Text::from(field);
        let taken = document.names(field.as_str()) || files.iter().any(|file| file.field == field);
        if taken {
            return Err(BundleError::Malformed.into());
        }
        files.push(CopiedFile {
            field,
            name: FileName::new(file_name).map_err(|_| AppError::InvalidFileName)?,
            source: vor_files::transfer::Source::new(Box::new(stream), size),
        });
    }
    Ok(CopiedEntry {
        name,
        document,
        files,
    })
}

/// Where an entry copy is applied: a vault of this home, the key it takes
/// there, and the revision set of that key the person reviewed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub(crate) vault: VaultName,
    #[serde(deserialize_with = "crate::decode_key")]
    pub(crate) key: EntryPath,
    #[serde(deserialize_with = "crate::decode_revisions")]
    pub(crate) expected: std::collections::BTreeSet<RevisionId>,
}

/// The `apply_bundle` command: one inbox bundle, and for an entry copy,
/// where it goes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Apply {
    pub(crate) bundle: BundleId,
    #[serde(default)]
    pub(crate) into: Option<Destination>,
}

/// Where a bundle to take in comes from: a file on a drive, or the frames
/// of a QR sequence, read in any order.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Source {
    File(PathBuf),
    Frames(Vec<String>),
}

impl Source {
    /// The bundle this source holds, as it arrives.
    pub(crate) fn open(&self) -> Result<BundleStream, AppError> {
        match self {
            Self::File(path) => {
                let folder = path
                    .parent()
                    .map(std::path::Path::to_owned)
                    .ok_or(AppError::FileNameRequired)?;
                DriveFile { folder }.unpack(path.clone())
            }
            Self::Frames(frames) => Ok(vor_bundle::QrSequence.unpack(frames.clone())?),
        }
    }
}

/// A computer's name, from the text a person typed.
pub(crate) fn decode_name<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<vor_bundle::ComputerName, D::Error> {
    vor_bundle::ComputerName::new(String::deserialize(decoder)?).map_err(serde::de::Error::custom)
}

/// Who a bundle in the outbox is for.
enum Addressee {
    /// A pairing offer, for whichever computer the person pairs with.
    AnyComputer,
    Computer(BundleKeyId),
}

struct Outgoing {
    group: Option<GroupId>,
    to: Addressee,
    meaning: String,
    /// The encoding of the approval request or approval it carries.
    record: Option<Vec<u8>>,
    bundle: Signed<StoredFile>,
}

/// This open home's bundles: those taken in and not yet applied, those
/// made and not yet discarded, and the entry copies whose file job is
/// still writing them.
#[derive(Default)]
pub(crate) struct Bundles {
    inbox: BTreeMap<BundleId, Incoming>,
    outbox: BTreeMap<BundleId, Outgoing>,
    applying: BTreeMap<BundleId, (VaultName, FileJobId)>,
}

impl Bundles {
    pub(crate) fn take_in(&mut self, id: BundleId, incoming: Incoming) {
        self.inbox.insert(id, incoming);
    }

    pub(crate) fn take(&mut self, id: BundleId) -> Result<Incoming, AppError> {
        self.inbox.remove(&id).ok_or(AppError::NoSuchBundle)
    }

    pub(crate) fn offer(&mut self, bundle: Signed<StoredFile>) {
        self.outbox.insert(
            bundle.id(),
            Outgoing {
                group: None,
                to: Addressee::AnyComputer,
                meaning: "This home's pairing offer, for your other computer".to_owned(),
                record: None,
                bundle,
            },
        );
    }

    pub(crate) fn answer(&mut self, to: BundleKeyId, bundle: Signed<StoredFile>) {
        self.outbox.insert(
            bundle.id(),
            Outgoing {
                group: None,
                to: Addressee::Computer(to),
                meaning: "This home's answer to a pairing offer".to_owned(),
                record: None,
                bundle,
            },
        );
    }

    pub(crate) fn send_copy(
        &mut self,
        to: BundleKeyId,
        name: &EntryPath,
        files: usize,
        bundle: Signed<StoredFile>,
    ) {
        self.outbox.insert(
            bundle.id(),
            Outgoing {
                group: None,
                to: Addressee::Computer(to),
                meaning: copy_meaning(name, files),
                record: None,
                bundle,
            },
        );
    }

    /// Carry the approval request or approval `record`, meaning `meaning`,
    /// to the paired computer `to`, as `bundle`.
    pub(crate) fn send_record(
        &mut self,
        group: GroupId,
        to: BundleKeyId,
        record: Vec<u8>,
        meaning: String,
        bundle: Signed<StoredFile>,
    ) {
        self.outbox.insert(
            bundle.id(),
            Outgoing {
                group: Some(group),
                to: Addressee::Computer(to),
                meaning,
                record: Some(record),
                bundle,
            },
        );
    }

    /// Whether a bundle in the outbox carries `record` already.
    pub(crate) fn carries(&self, group: GroupId, record: &[u8]) -> bool {
        self.outbox.values().any(|outgoing| {
            outgoing.group == Some(group) && outgoing.record.as_deref() == Some(record)
        })
    }

    pub(crate) fn outgoing(&self, id: BundleId) -> Result<&Signed<StoredFile>, AppError> {
        self.outbox
            .get(&id)
            .map(|outgoing| &outgoing.bundle)
            .ok_or(AppError::NoSuchBundle)
    }

    /// Drop the bundle `id` from the inbox or the outbox.
    pub(crate) fn discard(&mut self, id: BundleId) -> Result<(), AppError> {
        let found = self.inbox.remove(&id).is_some() | self.outbox.remove(&id).is_some();
        if found {
            Ok(())
        } else {
            Err(AppError::NoSuchBundle)
        }
    }

    /// Forget every bundle from and for the computer `computer`, which the
    /// home no longer pairs with.
    pub(crate) fn unpaired(&mut self, computer: BundleKeyId) {
        self.inbox
            .retain(|_, incoming| incoming.computer() != Some(computer));
        self.outbox.retain(|_, outgoing| match outgoing.to {
            Addressee::Computer(to) => to != computer,
            Addressee::AnyComputer => true,
        });
    }

    /// Retire requests, grants and active imports owned by this adoption.
    #[cfg(feature = "networked")]
    pub(crate) fn forget_shared(&mut self, shared: crate::SharedRef, group: GroupId) {
        self.inbox.retain(|_, incoming| match incoming {
            Incoming::ApprovalRequest { group: asked, .. }
            | Incoming::PruneRequest { group: asked, .. } => *asked != group,
            Incoming::Approval { shared: target, .. } => *target != shared,
            Incoming::Offer { .. } | Incoming::Accept { .. } | Incoming::Entry { .. } => true,
        });
        self.outbox
            .retain(|_, outgoing| outgoing.group != Some(group));
        self.applying
            .retain(|_, (vault, _)| *vault != VaultName::Shared(shared));
    }

    pub(crate) fn applying(&mut self, id: BundleId, vault: VaultName, job: FileJobId) {
        self.applying.insert(id, (vault, job));
    }

    pub(crate) fn applying_job(&self, id: BundleId) -> Option<(VaultName, FileJobId)> {
        self.applying.get(&id).copied()
    }

    pub(crate) fn finished(&mut self, id: BundleId) {
        self.applying.remove(&id);
    }

    pub(crate) fn reply(&self, pairings: &Pairings) -> BundlesReply {
        let computer = |id: BundleKeyId| ComputerRef::of(id, pairings.get(&id));
        let inbox = self
            .inbox
            .iter()
            .map(|(id, incoming)| inbox_row(*id, incoming, pairings))
            .collect();
        let outbox = self
            .outbox
            .iter()
            .map(|(id, outgoing)| {
                let (to, meaning) = match outgoing.to {
                    Addressee::AnyComputer => (None, format!("{}.", outgoing.meaning)),
                    Addressee::Computer(to) => {
                        let receiver = computer(to);
                        let meaning = match &receiver.name {
                            Some(name) => format!("{}, for {name}.", outgoing.meaning),
                            None => format!("{}, for the computer that asked.", outgoing.meaning),
                        };
                        (Some(receiver), meaning)
                    }
                };
                let bytes = outgoing.bundle.wire_bytes();
                OutboxReply {
                    bundle: *id,
                    to,
                    meaning,
                    bytes,
                    qr: vor_bundle::QrSequence::fits(bytes),
                }
            })
            .collect();
        BundlesReply { inbox, outbox }
    }
}

/// One inbox row: what `incoming`, bundle `id`, says in plain words.
fn inbox_row(id: BundleId, incoming: &Incoming, pairings: &Pairings) -> InboxReply {
    let computer = |id: BundleKeyId| ComputerRef::of(id, pairings.get(&id));
    match incoming {
        Incoming::Offer { .. } => InboxReply {
            bundle: id,
            kind: BundleKind::PairingOffer,
            from: None,
            meaning: "A computer asks to pair with this home.".to_owned(),
            key: None,
            code: None,
            returning: None,
        },
        Incoming::Accept { from } => InboxReply {
            bundle: id,
            kind: BundleKind::PairingAccept,
            from: Some(computer(from.id())),
            meaning: "A computer answered this home's pairing offer.".to_owned(),
            key: None,
            code: None,
            returning: None,
        },
        Incoming::PruneRequest {
            from, shared_id, ..
        } => InboxReply {
            bundle: id,
            kind: BundleKind::ApprovalRequest,
            from: Some(computer(*from)),
            meaning: format!(
                "Review encrypted history for pruning in {}. Nothing is deleted until you approve.",
                vault_words(*shared_id)
            ),
            key: None,
            code: None,
            returning: None,
        },
        Incoming::ApprovalRequest {
            from,
            shared_id,
            asked,
            returning,
            ..
        } => request_row(id, computer(*from), *shared_id, asked, *returning),
        #[cfg(feature = "networked")]
        Incoming::Approval {
            from,
            shared,
            approval,
            ..
        } => {
            let sender = computer(*from);
            let words = sender
                .name
                .clone()
                .unwrap_or_else(|| "a paired computer".to_owned());
            InboxReply {
                bundle: id,
                kind: BundleKind::Approval,
                meaning: format!("{}, from {words}.", plan_meaning(approval, shared.0)),
                from: Some(sender),
                key: None,
                code: None,
                returning: None,
            }
        }
        Incoming::Entry {
            from, name, files, ..
        } => {
            let (sender, words) = match from {
                Sender::ThisHome => (None, "this home".to_owned()),
                Sender::Computer(id) => {
                    let sender = computer(*id);
                    let words = sender
                        .name
                        .clone()
                        .unwrap_or_else(|| "a paired computer".to_owned());
                    (Some(sender), words)
                }
            };
            InboxReply {
                bundle: id,
                kind: BundleKind::EntryCopy,
                from: sender,
                meaning: format!("{}, from {words}.", copy_meaning(name, *files)),
                key: Some(name.as_str().to_owned()),
                code: None,
                returning: None,
            }
        }
    }
}

/// The inbox row of an approval request from `from` for the vault at
/// `shared_id`, asking `asked`, `returning` when it asks a device this home's
/// authority approved removing back in.
fn request_row(
    id: BundleId,
    from: ComputerRef,
    shared_id: SharedId,
    asked: &Asked,
    returning: bool,
) -> InboxReply {
    InboxReply {
    bundle: id,
    kind: BundleKind::ApprovalRequest,
    from: Some(from),
    meaning: match asked {
        Asked::Join { .. } if returning => format!(
            "{}. {RETURNING} Compare its join code with the person you invited before you approve.",
            asked_meaning(asked, shared_id)
        ),
        Asked::Join { .. } => format!(
            "{}. Compare its join code with the person you invited before you approve.",
            asked_meaning(asked, shared_id)
        ),
        Asked::Removal { .. } => format!(
            "{}. Once removed, it stops receiving the vault's changes; what it already saw stays with it.",
            asked_meaning(asked, shared_id)
        ),
    },
    key: None,
    code: match asked {
        Asked::Join { code, .. } => Some(code.to_string()),
        Asked::Removal { .. } => None,
    },
    returning: match asked {
        Asked::Join { .. } => Some(returning),
        Asked::Removal { .. } => None,
    },
}
}

/// What kind of bundle an inbox row holds.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleKind {
    PairingOffer,
    PairingAccept,
    EntryCopy,
    ApprovalRequest,
    Approval,
}

/// A paired computer as a reply names it: its id, and the name the person
/// gave it once they compared its code.
#[derive(Serialize)]
pub struct ComputerRef {
    #[serde(with = "vor_ids::hex_id")]
    computer: BundleKeyId,
    name: Option<String>,
}

impl ComputerRef {
    pub(crate) fn of(computer: BundleKeyId, pairing: Option<&Pairing>) -> Self {
        Self {
            computer,
            name: pairing
                .and_then(Pairing::name)
                .map(|name| name.as_str().to_owned()),
        }
    }
}

#[derive(Serialize)]
pub struct InboxReply {
    #[serde(with = "vor_ids::hex_id")]
    bundle: BundleId,
    kind: BundleKind,
    /// The sender, unless this home sent it or it is a pairing offer.
    from: Option<ComputerRef>,
    meaning: String,
    /// An entry copy's key on the home it came from.
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    /// A join's code, derived on this home from the request itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    /// For a join: whether this home's authority approved removing its
    /// device from the vault before ([`ApprovedRemovals`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    returning: Option<bool>,
}

/// What a join from a device removed from the vault before says, wherever
/// it waits for the authority's approval.
pub(crate) const RETURNING: &str =
    "This device was removed from the vault before. Letting it back in gives it everything the vault holds.";

#[derive(Serialize)]
pub struct OutboxReply {
    #[serde(with = "vor_ids::hex_id")]
    bundle: BundleId,
    /// The computer it is for; none for a pairing offer.
    to: Option<ComputerRef>,
    meaning: String,
    bytes: u64,
    /// Whether it is small enough to show as QR codes.
    qr: bool,
}

#[derive(Serialize)]
pub struct BundlesReply {
    inbox: Vec<InboxReply>,
    outbox: Vec<OutboxReply>,
}

/// One computer this home exchanged keys with, as the `computers` reply
/// lists it.
#[derive(Serialize)]
pub struct ComputerReply {
    #[serde(with = "vor_ids::hex_id")]
    computer: BundleKeyId,
    name: Option<String>,
    code: String,
    status: PairingStatus,
    /// The shared vaults that run on that computer while this home keeps
    /// their approvals, by number.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    kept: Vec<u32>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingStatus {
    /// The keys are exchanged; the person has not yet compared the codes.
    Comparing,
    Paired,
}

/// Every computer `home` exchanged keys with, each with the vaults that
/// run on it while this home keeps their approvals.
pub(crate) fn computers(home: &Home) -> Result<Vec<ComputerReply>, AppError> {
    let kept = kept_approvals(home)?;
    Ok(pairings(home)?
        .iter()
        .map(|(id, pairing)| ComputerReply {
            computer: *id,
            name: pairing.name().map(|name| name.as_str().to_owned()),
            code: pairing.code().to_string(),
            status: match pairing {
                Pairing::Comparing { .. } => PairingStatus::Comparing,
                Pairing::Paired { .. } => PairingStatus::Paired,
            },
            kept: kept
                .iter()
                .filter(|(_, kept)| kept.computer == *id)
                .filter_map(|(group, _)| home.shared_id(*group))
                .map(SharedId::value)
                .collect(),
        })
        .collect())
}

/// The drive carrier: a bundle as a file in a folder the person chose,
/// named by the start of a digest of its id, so the name says nothing and a
/// bundle saved twice is one file. It is written under a partial name as
/// it is sealed, then takes its name once whole: a partial bundle on a
/// drive is ciphertext, like a whole one.
pub(crate) struct DriveFile {
    pub(crate) folder: PathBuf,
}

impl Courier for DriveFile {
    type Parcel = PathBuf;
    type Error = AppError;

    fn pack(&self, mut bundle: Sealed) -> Result<PathBuf, AppError> {
        if !self.folder.is_absolute() || !self.folder.is_dir() {
            return Err(AppError::DirectoryRequired);
        }
        let name = bundle.file_name();
        let path = self.folder.join(&name);
        let partial = self.folder.join(format!("{name}.partial"));
        match std::fs::remove_file(&partial) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut file = vor_fs::create_new_owner_file(&partial)?;
        let written = std::io::copy(&mut bundle, &mut file).and_then(|_| file.sync_all());
        drop(file);
        if let Err(error) = written {
            std::fs::remove_file(&partial)?;
            return Err(carried(error));
        }
        std::fs::rename(&partial, &path)?;
        vor_fs::sync_directory(&self.folder)?;
        Ok(path)
    }

    fn unpack(&self, path: PathBuf) -> Result<BundleStream, AppError> {
        let file = std::fs::File::open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(BundleError::Malformed.into());
        }
        Ok(BundleStream::new(Box::new(std::io::BufReader::new(file))))
    }
}

/// What a failed read of a bundle's stream means: what the bundle holds,
/// when that is why, or the read itself.
fn carried(error: std::io::Error) -> AppError {
    match BundleError::carried(&error) {
        Some(bundle) => bundle.into(),
        None => error.into(),
    }
}

/// Every bundle `local` recorded applied, for a test.
#[cfg(all(test, feature = "networked"))]
pub(crate) fn applied_ids(local: &LocalVault) -> Result<Vec<BundleId>, AppError> {
    let store = local.extension_home()?.open(TABLES)?;
    let mut statement = store
        .prepare("SELECT id FROM ext_bundles_applied")
        .map_err(store_error)?;
    let ids = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .map_err(store_error)?
        .map(|id| {
            let bytes: [u8; 32] = id
                .map_err(store_error)?
                .try_into()
                .map_err(|_| BundleError::Malformed)?;
            BundleId::from_id_bytes(bytes).ok_or(AppError::Bundle(BundleError::Malformed))
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On the home that keeps a vault's authority key away from the vault,
    /// a join request from a device whose removal that authority approved
    /// waits marked returning, from the home's own record: approving the
    /// removal counts its device once, the record reads back as the home
    /// keeps it, and the join then carries `returning: true` and the plain
    /// warning, while a join from a new device carries neither.
    #[test]
    fn a_join_request_for_a_device_the_authority_removed_waits_returning() {
        let group = GroupId::from_bytes([64; 32]);
        let removed = vor_test_fixtures::clock::fixture_device(3);
        let fresh = vor_test_fixtures::clock::fixture_device(4);
        let mut removals = ApprovedRemovals::default();
        assert!(removals.approving(group, removed));
        assert!(!removals.approving(group, removed));
        let removals = ApprovedRemovals::decode(&removals.encode()).unwrap();
        assert!(!removals.returning(GroupId::from_bytes([65; 32]), removed));
        let from = BundleKeyId::from_id_bytes([7; 32]).unwrap();
        let row = |device: DeviceKey| {
            let asked = Asked::Join {
                admission: vor_crypto::approvals::Admission {
                    request: vor_crypto::pairing::AccessRequestId::from_bytes([1; 32]),
                    join_code: [2; 32],
                    device,
                    access: MemberAccess::ReadWrite,
                    replaces: vor_core::EpochId::FIRST,
                    keys: vor_core::keys::KeyChain::from_bytes([3; 32]),
                },
                code: vor_crypto::pairing::JoinCode::from_bytes([2; 32]),
            };
            let incoming = Incoming::ApprovalRequest {
                from,
                group,
                shared_id: SharedId::new(0),
                returning: crate::approvals::returning(&removals, group, &asked),
                asked: Box::new(asked),
                owed: None,
            };

            let id = BundleId::from_id_bytes([9; 32]).unwrap();
            serde_json::to_value(inbox_row(id, &incoming, &Pairings::default())).unwrap()
        };
        let returning = row(removed);
        assert_eq!(returning["returning"], true);
        assert!(returning["meaning"].as_str().unwrap().contains(RETURNING));
        let new = row(fresh);
        assert_eq!(new["returning"], false);
        assert!(!new["meaning"].as_str().unwrap().contains(RETURNING));
    }

    /// Bytes that are not a whole record of approved removals are refused.
    #[test]
    fn approved_removals_decode_only_whole_records() {
        let mut removals = ApprovedRemovals::default();
        removals.approving(
            GroupId::from_bytes([66; 32]),
            vor_test_fixtures::clock::fixture_device(5),
        );
        let bytes = removals.encode();
        assert_eq!(ApprovedRemovals::decode(&bytes).unwrap(), removals);
        assert!(ApprovedRemovals::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut empty = bytes[..32].to_vec();
        empty.extend_from_slice(&0u32.to_le_bytes());
        assert!(ApprovedRemovals::decode(&empty).is_err());
        let mut twice = bytes.clone();
        twice.extend_from_slice(&bytes);
        assert!(ApprovedRemovals::decode(&twice).is_err());
    }
}
