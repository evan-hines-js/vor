//! Shared application commands for the desktop and integration clients.
#![forbid(unsafe_code)]
mod error;
pub use error::{AppError, FileFault};
pub mod appearance;
mod approvals;
pub mod approve;
pub mod auto_lock;
#[cfg(feature = "networked")]
pub mod auto_sync;
pub mod backups;
pub mod blocking_pool;
#[cfg(feature = "networked")]
mod bridges;
pub mod bundles;
pub mod cleaner;
pub mod computer;
pub mod files;
#[cfg(not(feature = "networked"))]
mod offline;
#[cfg(feature = "networked")]
mod tor_relays;
pub use files::{FileHostingStatus, FileJobId, FileJobSnapshot, FileJobStatus};
pub mod diagnostics;
pub mod fields;
pub mod generator;
mod history_sweep;
#[cfg(feature = "networked")]
mod invitation;
pub mod keepass;
#[cfg(feature = "networked")]
pub mod members;
#[cfg(feature = "networked")]
pub mod network;
mod private;
pub mod refusal;
mod requests;
pub mod security_keys;
#[cfg(feature = "networked")]
mod session;
pub mod shortcuts;
pub mod totp;
pub mod values;
#[cfg(feature = "networked")]
pub use session::{MemberProgress, MemberSync, SyncReport};
pub mod native_host;
pub mod native_secrets;
pub mod stdio;

use crate::error::CommandPhase;
use crate::refusal::{refuse, Refusal};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};
use vor_core::vault::{EntryContent, RevisionId, Selection};
#[cfg(feature = "networked")]
use vor_crypto::pairing::Invitation;
use vor_crypto::Provider;
use vor_vault::history::Erase;
#[cfg(feature = "networked")]
use vor_vault::local::LocalVaultStatus;
use vor_vault::{home::Home, local::LocalVault, location::Homes};
use zeroize::Zeroizing;

#[cfg(feature = "networked")]
pub use network::{
    AddressReach, ConnectingStep, Connectivity, NetworkBootstrap, NetworkEnd, NetworkEnded,
    NetworkFailure, NetworkStop,
};

pub struct Application {
    maintenance: vor_vault::location::OpenMaintenance,
    /// The home this application holds; only [`Application::hold`]
    /// changes it.
    local: Slot,
    /// Stops every security key's wait begun while the home was as it is
    /// now; each change of `local` stops it and starts a fresh one.
    touches: std::sync::Arc<vor_authenticator::Stop>,
    provider: Provider,
    /// Where homes live: Vor's own folder on this computer and the drives,
    /// or the one drive the portable build runs from.
    roots: vor_vault::location::Roots,
    runtime: tokio::runtime::Handle,
    /// The file system file sharing reads from and stores on.
    disk: std::sync::Arc<dyn vor_files::transfer::Disk>,
    /// Where file jobs run.
    pool: std::sync::Arc<dyn blocking_pool::BlockingPool>,
    /// The security keys this device can use.
    authenticator: std::sync::Arc<dyn vor_authenticator::Authenticator>,
    /// Set when the computer slept before a lock finished.
    sleep: computer::SleepNotice,
}

/// A request, by what it may do. The class is the request's own type, so
/// a host's access rule names the class and every new request must pick
/// one.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Request {
    Read(ReadRequest),
    Session(SessionRequest),
    Change(Box<ChangeRequest>),
}

/// A request that changes nothing this device keeps and starts nothing:
/// it reads the open vault, or what this device knows.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReadRequest {
    /// The plan shown for approval whose digest is `plan`, as the secure
    /// window shows it.
    ApprovalPlan {
        #[serde(deserialize_with = "decode_plan")]
        plan: vor_vault::approve::PlanDigest,
    },
    /// The drives mounted now, where a new vault can also be kept.
    Drives {},
    /// What this computer may write of Vor's memory to its disk, and
    /// whether sleep came before the last lock finished.
    ComputerCheck {},
    /// This device's bridge settings for one shared vault.
    #[cfg(feature = "networked")]
    Bridges {
        shared: SharedRef,
    },
    /// The directory. `since` names, for any of the home's vaults, the
    /// generation an earlier directory named for it; that vault's entries
    /// are `unchanged` while it and its stored files stay as they were then.
    List {
        #[serde(default, deserialize_with = "decode_since")]
        since: Since,
    },
    /// Every version one entry of `vault` keeps, oldest first.
    History {
        vault: VaultName,
        #[serde(deserialize_with = "decode_key")]
        key: vor_core::vault::EntryPath,
    },
    /// What keeping earlier versions and deleted entries of `vault` for
    /// `retention` would remove now, for the confirm the owner sees.
    RetentionPreview {
        vault: VaultName,
        retention: RetentionKept,
    },
    /// One shared vault's members, as this device knows them.
    #[cfg(feature = "networked")]
    Members {
        shared: SharedRef,
    },
    /// What one version's document holds, its secret fields by name only.
    Entry {
        vault: VaultName,
        #[serde(deserialize_with = "decode_revision")]
        revision: RevisionId,
    },
    /// The text of exactly one named field of a version's document.
    Reveal {
        vault: VaultName,
        #[serde(deserialize_with = "decode_revision")]
        revision: RevisionId,
        field: values::Text,
    },
    FileJobStatus {
        vault: VaultName,
        job: FileJobId,
    },
    /// The current entries whose key path holds `query`, in the private
    /// vault and in every shared vault this device can read, one section
    /// per vault.
    Search {
        #[serde(deserialize_with = "fields::decode_query")]
        query: fields::Query,
    },
    /// The entry list's columns for every current entry of `vault`: its
    /// username and site, from the fields search may read, and when it was
    /// saved ([`fields::Summary`]).
    Summaries {
        vault: VaultName,
    },
    /// The key a new entry titled `title` gets in `folder`, the one place
    /// a folder and a title become a key path.
    #[serde(deserialize_with = "requests::entry_key")]
    EntryKey {
        key: vor_core::vault::EntryPath,
    },
    /// The 2FA code of one version's `totp` field, now.
    Totp {
        vault: VaultName,
        #[serde(deserialize_with = "decode_revision")]
        revision: RevisionId,
    },
    /// A new random password.
    GeneratePassword {
        #[serde(deserialize_with = "generator::decode_length")]
        length: generator::Length,
        #[serde(deserialize_with = "generator::decode_characters")]
        characters: generator::CharacterSets,
    },
    /// Run `cleaner` on a small built-in photo, to see that it works
    /// before this device shares files through it.
    #[cfg(feature = "networked")]
    TestCleaner {
        cleaner: cleaner::Cleaner,
    },
    /// exiftool, when it is on this computer's `PATH`, with its arguments.
    #[cfg(feature = "networked")]
    SuggestCleaner {},
    /// The computers this home exchanged keys with, each with its pairing
    /// code.
    Computers {},
    /// The bundles in this home's inbox and outbox, each in plain words.
    Bundles {},
    /// The QR codes of one small outbox bundle, to show in turn.
    ShowBundle {
        bundle: vor_bundle::BundleId,
    },
    /// The entries pinned and used last in each vault of the open home, on
    /// this device ([`shortcuts::Shortcuts`]).
    Shortcuts {},
    /// This build's version and the commit it was made from, so a person
    /// can match it against the release checksums.
    About {},
}

/// Opening or locking a vault, which a read-only client may also do.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionRequest {
    /// Open the vault the password opens. It stays offline unless this
    /// device's "Go online when I open this vault" setting is on; online, it
    /// enters Tor as it saved.
    Open {
        #[serde(deserialize_with = "decode_password")]
        password: vor_keys::Password,
    },
    /// Unlock the vault an `open` found with the security key plugged in
    /// now, and its PIN when its keys were added with one.
    UnlockWithKey {
        #[serde(default, deserialize_with = "security_keys::decode_pin")]
        pin: Option<vor_authenticator::Pin>,
    },
    /// Unlock the vault an `open` found with its recovery code.
    UnlockWithRecoveryCode {
        #[serde(deserialize_with = "security_keys::decode_recovery_code")]
        recovery_code: vor_keys::header::RecoveryCode,
    },
    Lock {},
}

/// The `copy_entry` command ([`crate::EntryChange::CopyEntry`]): the version
/// `revision` of `from`, copied into `to`, another vault of the home.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "networked")]
pub struct CopyEntry {
    from: VaultName,
    to: VaultName,
    #[serde(deserialize_with = "decode_revision")]
    revision: RevisionId,
    #[serde(deserialize_with = "decode_key")]
    key: vor_core::vault::EntryPath,
    #[serde(deserialize_with = "decode_revisions")]
    expected: BTreeSet<RevisionId>,
}

/// The `save_copy` command ([`crate::FileChange::SaveCopy`]).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveCopy {
    vault: VaultName,
    #[serde(deserialize_with = "decode_revision")]
    revision: RevisionId,
    #[serde(deserialize_with = "decode_file")]
    file: vor_files::payload::SharedFileId,
    directory: PathBuf,
}

/// Every request that changes what this device keeps, its settings, its
/// file jobs, or its network.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum ChangeRequest {
    Approval(ApprovalChange),
    Home(HomeChange),
    Entry(EntryChange),
    Settings(SettingsChange),
    #[cfg(feature = "networked")]
    Network(NetworkChange),
    #[cfg(feature = "networked")]
    Membership(MembershipChange),
    File(FileChange),
    Bundle(BundleChange),
}

/// Changes to the approval domain, executed through the application.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApprovalChange {
    /// Explicit native confirmation of an already authenticated exact review.
    ConfirmApproval {
        #[serde(deserialize_with = "decode_plan")]
        plan: vor_vault::approve::PlanDigest,
    },
    /// Dispose of the named review and its one-use authorization.
    CancelApproval {
        #[serde(deserialize_with = "decode_plan")]
        plan: vor_vault::approve::PlanDigest,
    },
    /// Approve the shown plan `plan` with the home's password: what every
    /// change needing the vault's authority takes, given only in Vor's
    /// secure window.
    Approve {
        #[serde(deserialize_with = "decode_plan")]
        plan: vor_vault::approve::PlanDigest,
        #[serde(deserialize_with = "decode_password")]
        password: vor_keys::Password,
    },
    /// Approve the shown plan `plan` with the password and the security
    /// key plugged in now, with its PIN when its keys were added with one.
    ApproveWithKey {
        #[serde(deserialize_with = "decode_plan")]
        plan: vor_vault::approve::PlanDigest,
        #[serde(deserialize_with = "decode_password")]
        password: vor_keys::Password,
        #[serde(default, deserialize_with = "security_keys::decode_pin")]
        pin: Option<vor_authenticator::Pin>,
    },
    /// Approve the shown plan `plan` with the password and the recovery
    /// code.
    ApproveWithRecoveryCode {
        #[serde(deserialize_with = "decode_plan")]
        plan: vor_vault::approve::PlanDigest,
        #[serde(deserialize_with = "decode_password")]
        password: vor_keys::Password,
        #[serde(deserialize_with = "security_keys::decode_recovery_code")]
        recovery_code: vor_keys::header::RecoveryCode,
    },
}

/// Changes to the home domain, executed through the application.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HomeChange {
    /// A new home, open, with its private vault and no shared vault yet.
    /// `place` says where the home is kept: this computer, or a mounted
    /// drive the `drives` request listed.
    #[serde(deserialize_with = "requests::create")]
    Create {
        password: vor_keys::Password,
        place: vor_vault::location::Place,
    },
    /// Rewrap the open vault's key under `new_password`; the vault stays open.
    ChangePassword {
        #[serde(deserialize_with = "decode_password")]
        password: vor_keys::Password,
        #[serde(deserialize_with = "decode_password")]
        new_password: vor_keys::Password,
    },
    AddSecurityKey(security_keys::AddKey),
    /// Remove a security key from the open vault, unless that leaves a
    /// single key without a recovery code.
    RemoveSecurityKey {
        #[serde(deserialize_with = "decode_password")]
        password: vor_keys::Password,
        #[serde(deserialize_with = "security_keys::decode_key_id")]
        key: vor_keys::header::CredentialId,
    },
    /// Make a new recovery code for the open vault, replacing any earlier
    /// one. It is shown once.
    CreateRecoveryCode {
        #[serde(deserialize_with = "decode_password")]
        password: vor_keys::Password,
    },
    /// Erase the open home from this device, both its vaults, after its
    /// current password.
    ForgetHome {
        #[serde(deserialize_with = "decode_password")]
        password: vor_keys::Password,
    },
    /// Forget one local shared vault, without waiting for membership removal.
    #[cfg(feature = "networked")]
    ForgetShared {
        shared: SharedRef,
        #[serde(deserialize_with = "decode_password")]
        password: vor_keys::Password,
    },
    /// How long this device waits without activity before locking the open
    /// home.
    SetAutoLock {
        minutes: auto_lock::AutoLock,
    },
    /// How the open home looks on this device.
    SetAppearance {
        appearance: appearance::Appearance,
    },
    /// Clean each file this device shares with a vault's members with
    /// `cleaner` first, or, with none, share each file as it is.
    #[cfg(feature = "networked")]
    SetCleaner {
        cleaner: Option<cleaner::Cleaner>,
    },
}

/// Changes to the entry domain, executed through the application.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EntryChange {
    /// Pin the entry `key` of `vault` on this device, or take its pin off.
    SetPinned {
        vault: VaultName,
        #[serde(deserialize_with = "decode_key")]
        key: vor_core::vault::EntryPath,
        pinned: bool,
    },
    /// The entry `key` of `vault` was used just now on this device: opened
    /// or copied from.
    MarkUsed {
        vault: VaultName,
        #[serde(deserialize_with = "decode_key")]
        key: vor_core::vault::EntryPath,
    },
    /// Save `value`, the form's text fields, as `key`'s new version. With
    /// `keep`, each field it names is filled from a saved version the
    /// person reviewed, in the same save, so a secret field the person
    /// never showed, or an attachment, is kept as it is without reaching
    /// them. Each of `attach` is a local file, encrypted first and saved as
    /// an attachment field of the same version.
    SetValue {
        vault: VaultName,
        #[serde(deserialize_with = "decode_key")]
        key: vor_core::vault::EntryPath,
        value: values::Draft,
        #[serde(default)]
        keep: Option<values::Keep>,
        #[serde(default)]
        attach: Vec<files::Attach>,
        #[serde(deserialize_with = "decode_revisions")]
        expected: BTreeSet<RevisionId>,
    },
    Delete {
        vault: VaultName,
        #[serde(deserialize_with = "decode_key")]
        key: vor_core::vault::EntryPath,
        #[serde(deserialize_with = "decode_revisions")]
        expected: BTreeSet<RevisionId>,
    },
    Resolve {
        vault: VaultName,
        #[serde(deserialize_with = "decode_key")]
        key: vor_core::vault::EntryPath,
        #[serde(deserialize_with = "decode_revision")]
        selected: RevisionId,
        #[serde(deserialize_with = "decode_revisions")]
        expected: BTreeSet<RevisionId>,
    },
    /// Erase `key` from this device alone: every version it keeps here,
    /// once its current versions are `expected`. Every other device keeps
    /// its own copy.
    Erase {
        vault: VaultName,
        #[serde(deserialize_with = "decode_key")]
        key: vor_core::vault::EntryPath,
        #[serde(deserialize_with = "decode_revisions")]
        expected: BTreeSet<RevisionId>,
    },
    /// Erase `revisions`, earlier versions of `key`, from this device alone.
    EraseVersions {
        vault: VaultName,
        #[serde(deserialize_with = "decode_key")]
        key: vor_core::vault::EntryPath,
        #[serde(deserialize_with = "decode_revisions")]
        revisions: BTreeSet<RevisionId>,
    },
    /// Keep the history of `key`, an entry someone else deleted, so it no
    /// longer shows as a deletion notice, once its current versions are
    /// `expected`.
    KeepHistory {
        vault: VaultName,
        #[serde(deserialize_with = "decode_key")]
        key: vor_core::vault::EntryPath,
        #[serde(deserialize_with = "decode_revisions")]
        expected: BTreeSet<RevisionId>,
    },
    /// Remove old versions of `key` from its history on every device; the
    /// owner's device only.
    RemoveVersions {
        vault: VaultName,
        #[serde(deserialize_with = "decode_key")]
        key: vor_core::vault::EntryPath,
        #[serde(deserialize_with = "decode_revisions")]
        revisions: BTreeSet<RevisionId>,
    },
    /// Copy the version `revision` of `from` into `to` as `key`, a new
    /// entry of its own: a document's value, or a stored file's bytes.
    /// `expected` is the revision set of `key` in `to` the person reviewed.
    #[cfg(feature = "networked")]
    CopyEntry(CopyEntry),
}

/// Changes to the settings domain, executed through the application.
#[derive(Clone, Copy, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SettingsChange {
    /// Limit one shared vault's superseded onion hosting; the owner's
    /// device only.
    #[cfg(feature = "networked")]
    SetOnionRetention {
        shared: SharedRef,
        retention: OnionRetention,
    },
    /// Keep at most `limit` versions of each entry, or every version for
    /// `null`; the owner's device only.
    SetVersionLimit {
        vault: VaultName,
        limit: Option<std::num::NonZeroU16>,
    },
    /// Keep earlier versions and deleted entries of `vault` for
    /// `retention`; the owner's device only.
    SetRetention {
        vault: VaultName,
        retention: RetentionKept,
    },
    /// Approve, in one plan, the prunes the committer asked for of every
    /// old version of `vault` its history rules call due: they leave every
    /// device once approved.
    ApproveDuePrunes { vault: VaultName },
}

/// Changes to the network domain, executed through the application.
#[cfg(feature = "networked")]
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkChange {
    /// Start a new shared vault in the open home, owned by this device,
    /// offline. `bridges` and `programs` follow the `SetBridges` rules and
    /// are saved with it, before its first network start. A home holds at
    /// most `vor_vault::home::MAX_SHARED_VAULTS` shared vaults.
    #[serde(deserialize_with = "requests::create_shared")]
    CreateShared { tor: vor_onion::bridges::TorEntry },
    /// Add the vault `invitation` names to the open home's shared vaults,
    /// and take that vault online to reach its owner. `bridges` and
    /// `programs` are as for `CreateShared`.
    #[serde(deserialize_with = "requests::join")]
    Join {
        invitation: Box<Invitation>,
        tor: vor_onion::bridges::TorEntry,
        dispatch_within_seconds: vor_crypto::pairing::DispatchWindow,
    },
    /// Replace one shared vault's bridges; empty text means connecting to
    /// Tor directly. They apply from that vault's next network start, which
    /// follows right away while it is online.
    #[serde(deserialize_with = "requests::set_bridges")]
    SetBridges {
        shared: SharedRef,
        tor: vor_onion::bridges::TorEntry,
    },
    /// Turn one of this device's toggles for one shared vault on or off.
    /// `online_on_open` works while the vault joins; the others need it
    /// unlocked.
    SetToggle {
        shared: SharedRef,
        #[serde(deserialize_with = "decode_toggle")]
        setting: vor_vault::Toggle,
        #[serde(deserialize_with = "decode_switch")]
        on: vor_vault::Switch,
    },
    /// Take one shared vault online: its own Tor client, onion services
    /// and file hosting start.
    GoOnline { shared: SharedRef },
    /// Take one shared vault offline: its network stops, and the vault stays
    /// open on this device.
    GoOffline { shared: SharedRef },
    /// Start a Sync goal on an online shared vault. Outbound sync starts
    /// only here and from the automatic Sync, which takes the same path.
    Sync { shared: SharedRef },
    /// Stop the shared vault's live Sync goal; what it already saved stays.
    CancelSync { shared: SharedRef },
}

/// Changes to the membership domain, executed through the application.
#[cfg(feature = "networked")]
#[derive(Clone, Copy, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MembershipChange {
    /// Invite a device into one shared vault with the chosen access. Its
    /// join code must be verified by the owner before it receives vault keys.
    #[serde(deserialize_with = "invitation::share")]
    Share {
        shared: SharedRef,
        access: vor_core::vault::MemberAccess,
    },
    RequestRemoval {
        shared: SharedRef,
        #[serde(deserialize_with = "members::decode_device")]
        device: vor_ids::DeviceKey,
    },
    ApproveRemoval {
        shared: SharedRef,
        #[serde(deserialize_with = "members::decode_removal")]
        request: vor_crypto::membership::RemovalId,
    },
    /// This person compared `device`'s join code and found it the same. On
    /// the device holding the vault's authority key it also approves a
    /// joiner waiting for that check.
    MarkVerified {
        shared: SharedRef,
        #[serde(deserialize_with = "members::decode_device")]
        device: vor_ids::DeviceKey,
    },
    /// On the device holding the vault's authority key: name `device`, a
    /// current member, the vault's committer, the device that answers
    /// invitations and orders every change, each under this device's
    /// approval.
    NameCommitter {
        shared: SharedRef,
        #[serde(deserialize_with = "members::decode_device")]
        device: vor_ids::DeviceKey,
    },
    /// The owner ends one of its open invitations before its device joins.
    CancelInvitation {
        shared: SharedRef,
        #[serde(deserialize_with = "members::decode_invitation")]
        invitation: vor_crypto::pairing::InvitationId,
    },
}

/// Changes to the file domain, executed through the application.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileChange {
    /// Download a file one member of a shared vault shares, from that
    /// member's device.
    #[cfg(feature = "networked")]
    Download {
        shared: SharedRef,
        #[serde(deserialize_with = "decode_revision")]
        revision: RevisionId,
        #[serde(deserialize_with = "decode_file")]
        file: vor_files::payload::SharedFileId,
    },
    /// Save an ordinary, unprotected copy of a stored file into `directory`.
    SaveCopy(SaveCopy),
    /// Save an encrypted private archive, optionally with shared catch-up credentials.
    Backup(backups::Backup),
    /// Restore a private archive into a fresh home while locked.
    RestoreBackup(backups::RestoreBackup),
    /// Cancel a file job.
    CancelFileJob {
        vault: VaultName,
        job: FileJobId,
    },
    ForgetFileJob {
        vault: VaultName,
        job: FileJobId,
    },
    /// Import the `KeePass` database at `database` into `vault`, opened with
    /// its `password`, its `key_file`, or both ([`keepass`]).
    ImportKeepass(keepass::Import),
}

/// Changes to the bundle domain, executed through the application.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BundleChange {
    /// Make a pairing offer of this home's bundle key, in the outbox.
    PairComputer {},
    /// Take in one bundle, from a file on a drive or the frames of a QR
    /// sequence, once it decodes and checks out; it waits in the inbox.
    ReceiveBundle { from: bundles::Source },
    /// Apply one inbox bundle; an entry copy names where it goes.
    ApplyBundle(bundles::Apply),
    /// Drop one bundle from the inbox or the outbox.
    DiscardBundle { bundle: vor_bundle::BundleId },
    /// Save one outbox bundle as a file in `directory`, such as a drive.
    SaveBundle {
        bundle: vor_bundle::BundleId,
        directory: PathBuf,
    },
    /// This person found the pairing code of `computer` the same on both
    /// screens, and names it `name`.
    MarkPaired {
        computer: vor_bundle::BundleKeyId,
        #[serde(deserialize_with = "bundles::decode_name")]
        name: vor_bundle::ComputerName,
    },
    /// Forget the paired computer `computer`.
    Unpair { computer: vor_bundle::BundleKeyId },
    /// Copy the version `revision` of `vault` for the paired computer
    /// `computer`, as an outbox bundle.
    SendEntry {
        vault: VaultName,
        #[serde(deserialize_with = "decode_revision")]
        revision: RevisionId,
        computer: vor_bundle::BundleKeyId,
    },
    /// Keep the approvals of the shared vault `shared` on this computer
    /// and let the vault run on the paired computer `computer`, whose
    /// device is its committer: this home approves its own member device's
    /// removal, carried to `computer` as an outbox bundle, takes the vault
    /// offline for good, and keeps its copy of what the vault held.
    #[cfg(feature = "networked")]
    KeepApprovals {
        shared: SharedRef,
        computer: vor_bundle::BundleKeyId,
    },
    /// Put each approval request the shared vault `shared` holds for its
    /// authority on another computer in the outbox, for that computer.
    #[cfg(feature = "networked")]
    SendApprovalRequests { shared: SharedRef },
}

/// One vault of the open home, named by every request that reads or
/// changes entries: `"private"`, or `{"shared": n}` for the shared vault
/// [`SharedRef`] `n`. A request that reaches the network names one shared
/// vault by its [`SharedRef`] alone, so it can never name the private vault.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum VaultName {
    /// The vault of the person's own, which never connects to anything.
    Private,
    /// One of the vaults that sync with their members.
    #[cfg(feature = "networked")]
    Shared(SharedRef),
}

/// One adoption of a shared vault in the open home. This local identity
/// survives reopening but is never reused when a vault is forgotten. It
/// is not a storage slot and is never sent to another device.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[cfg(feature = "networked")]
pub struct SharedRef(vor_vault::home::SharedId);

#[cfg(feature = "networked")]
impl SharedRef {
    /// The shared vault a home adds first.
    pub const FIRST: Self = Self(vor_vault::home::SharedId::new(0));
}

#[cfg(feature = "networked")]
impl From<vor_vault::home::SharedId> for SharedRef {
    fn from(id: vor_vault::home::SharedId) -> Self {
        Self(id)
    }
}

#[cfg(feature = "networked")]
impl<'de> Deserialize<'de> for SharedRef {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        u32::deserialize(decoder)
            .map(|value| Self(vor_vault::home::SharedId::new(value)))
            .map_err(|_| refuse(Refusal::SharedVault))
    }
}

#[cfg(feature = "networked")]
impl Serialize for SharedRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(self.0.value())
    }
}

/// Where a file share goes: the private vault, or one shared vault.
#[derive(Clone, Copy, Debug)]
pub enum FileTarget {
    Private,
    #[cfg(feature = "networked")]
    Shared(SharedRef),
}

impl FileTarget {
    fn of(vault: VaultName) -> Self {
        match vault {
            VaultName::Private => Self::Private,
            #[cfg(feature = "networked")]
            VaultName::Shared(shared) => Self::Shared(shared),
        }
    }

    fn vault(self) -> VaultName {
        match self {
            Self::Private => VaultName::Private,
            #[cfg(feature = "networked")]
            Self::Shared(shared) => VaultName::Shared(shared),
        }
    }
}

/// For each vault a `list` names, the generation an earlier directory
/// named for it.
pub type Since = BTreeMap<VaultName, EntriesGeneration>;

/// One vault's generation in a `list` request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultSince {
    vault: VaultName,
    generation: EntriesGeneration,
}

/// The generations a `list` names, each vault at most once.
fn decode_since<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Since, D::Error> {
    let mut since = Since::new();
    for VaultSince { vault, generation } in Vec::<VaultSince>::deserialize(decoder)? {
        if since.insert(vault, generation).is_some() {
            return Err(refuse(Refusal::Command));
        }
    }
    Ok(since)
}

/// What a request does to the home's networks. A network starts only where
/// this says so; nothing else takes a shared vault online.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(feature = "networked")]
pub enum Network {
    /// Every network stays as it is: online or offline.
    Keep,
    /// The shared vault's network starts again once the request is done,
    /// when it was online; an offline vault stays offline.
    Restart(SharedRef),
    /// The request opens the home: each shared vault whose "Go online when
    /// I open this vault" setting is on goes online.
    Open,
    /// The shared vault goes online once the request is done, unless it
    /// already is.
    Online(SharedRef),
    /// The request adds a shared vault, which goes online once it is added.
    Added,
    /// The shared vault goes offline and stays open.
    Offline(SharedRef),
    /// The request locks the home: every network stops with it.
    Lock,
}

impl From<ReadRequest> for Request {
    fn from(request: ReadRequest) -> Self {
        Self::Read(request)
    }
}

impl From<SessionRequest> for Request {
    fn from(request: SessionRequest) -> Self {
        Self::Session(request)
    }
}

impl From<ChangeRequest> for Request {
    fn from(request: ChangeRequest) -> Self {
        Self::Change(Box::new(request))
    }
}

#[cfg(feature = "networked")]
impl Request {
    /// What this request does to the open vault's network.
    #[must_use]
    pub const fn network(&self) -> Network {
        match self {
            Self::Read(_) => Network::Keep,
            Self::Session(
                SessionRequest::Open { .. }
                | SessionRequest::UnlockWithKey { .. }
                | SessionRequest::UnlockWithRecoveryCode { .. },
            ) => Network::Open,
            Self::Session(SessionRequest::Lock {}) => Network::Lock,
            Self::Change(change) => change.network(),
        }
    }
}

#[cfg(feature = "networked")]
impl ChangeRequest {
    #[must_use]
    pub const fn network(&self) -> Network {
        match self {
            ChangeRequest::Network(crate::NetworkChange::SetBridges { shared, .. }) => {
                Network::Restart(*shared)
            }
            ChangeRequest::Network(crate::NetworkChange::GoOnline { shared }) => {
                Network::Online(*shared)
            }
            ChangeRequest::Network(crate::NetworkChange::Join { .. }) => Network::Added,
            ChangeRequest::Network(crate::NetworkChange::GoOffline { shared })
            | ChangeRequest::Bundle(crate::BundleChange::KeepApprovals { shared, .. }) => {
                Network::Offline(*shared)
            }
            ChangeRequest::Home(crate::HomeChange::ForgetHome { .. })
            | ChangeRequest::File(crate::FileChange::RestoreBackup(_)) => Network::Lock,
            ChangeRequest::Home(
                crate::HomeChange::Create { .. }
                | crate::HomeChange::ChangePassword { .. }
                | crate::HomeChange::AddSecurityKey { .. }
                | crate::HomeChange::RemoveSecurityKey { .. }
                | crate::HomeChange::CreateRecoveryCode { .. }
                | crate::HomeChange::SetAutoLock { .. }
                | crate::HomeChange::SetAppearance { .. }
                | crate::HomeChange::SetCleaner { .. }
                | crate::HomeChange::ForgetShared { .. },
            )
            | ChangeRequest::Approval(
                crate::ApprovalChange::Approve { .. }
                | crate::ApprovalChange::ConfirmApproval { .. }
                | crate::ApprovalChange::CancelApproval { .. }
                | crate::ApprovalChange::ApproveWithKey { .. }
                | crate::ApprovalChange::ApproveWithRecoveryCode { .. },
            )
            | ChangeRequest::Network(
                crate::NetworkChange::CreateShared { .. }
                | crate::NetworkChange::SetToggle { .. }
                | crate::NetworkChange::Sync { .. }
                | crate::NetworkChange::CancelSync { .. },
            )
            | ChangeRequest::Entry(
                crate::EntryChange::CopyEntry(_)
                | crate::EntryChange::SetPinned { .. }
                | crate::EntryChange::MarkUsed { .. }
                | crate::EntryChange::SetValue { .. }
                | crate::EntryChange::Delete { .. }
                | crate::EntryChange::Resolve { .. }
                | crate::EntryChange::Erase { .. }
                | crate::EntryChange::EraseVersions { .. }
                | crate::EntryChange::KeepHistory { .. }
                | crate::EntryChange::RemoveVersions { .. },
            )
            | ChangeRequest::Membership(
                crate::MembershipChange::Share { .. }
                | crate::MembershipChange::RequestRemoval { .. }
                | crate::MembershipChange::ApproveRemoval { .. }
                | crate::MembershipChange::MarkVerified { .. }
                | crate::MembershipChange::NameCommitter { .. }
                | crate::MembershipChange::CancelInvitation { .. },
            )
            | ChangeRequest::Settings(
                crate::SettingsChange::SetOnionRetention { .. }
                | crate::SettingsChange::SetVersionLimit { .. }
                | crate::SettingsChange::SetRetention { .. }
                | crate::SettingsChange::ApproveDuePrunes { .. },
            )
            | ChangeRequest::File(
                crate::FileChange::Download { .. }
                | crate::FileChange::SaveCopy(_)
                | crate::FileChange::Backup(_)
                | crate::FileChange::CancelFileJob { .. }
                | crate::FileChange::ForgetFileJob { .. }
                | crate::FileChange::ImportKeepass(_),
            )
            | ChangeRequest::Bundle(
                crate::BundleChange::PairComputer {}
                | crate::BundleChange::ReceiveBundle { .. }
                | crate::BundleChange::ApplyBundle(_)
                | crate::BundleChange::DiscardBundle { .. }
                | crate::BundleChange::SaveBundle { .. }
                | crate::BundleChange::MarkPaired { .. }
                | crate::BundleChange::Unpair { .. }
                | crate::BundleChange::SendEntry { .. }
                | crate::BundleChange::SendApprovalRequests { .. },
            ) => Network::Keep,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Reply {
    /// A plan waiting for the person's approval in Vor's secure window.
    Approval {
        approval: approve::PlanReply,
    },
    #[cfg(feature = "networked")]
    Members {
        membership: members::MembershipReply,
    },
    /// What a retention period would remove now.
    RetentionPreview {
        versions: usize,
        entries: usize,
    },
    FileJob {
        job: FileJobId,
        #[serde(flatten)]
        status: FileJobStatus,
    },
    #[cfg(feature = "networked")]
    Invitation {
        invitation: Zeroizing<String>,
        qr_svg: Zeroizing<String>,
    },
    #[cfg(feature = "networked")]
    Bridges {
        bridges: String,
        programs: String,
    },
    /// The drives mounted now.
    Drives {
        drives: Vec<DriveReply>,
    },
    /// What this computer may write of Vor's memory to its disk.
    Computer {
        #[serde(flatten)]
        computer: computer::ComputerReply,
    },
    /// The home: whether it is open, and once it is, how it is kept, its
    /// private vault, and each of its shared vaults with its own network.
    Directory {
        #[serde(flatten)]
        vault: VaultReply,
    },
    /// What one version holds: field names without their values, attachment
    /// metadata, or an owned entry's download offer. Field values require an
    /// explicit reveal or copy.
    Entry {
        #[serde(flatten)]
        shape: EntryShape,
    },
    /// The text of one explicitly requested field.
    Field {
        value: Zeroizing<String>,
    },
    /// The keys `search` found: one section per vault, the private vault
    /// first and then each shared vault in order, each in key order.
    Matches {
        sections: Vec<MatchSection>,
    },
    /// What `summaries` lists, in key order.
    Summaries {
        entries: Vec<SummaryReply>,
    },
    /// Each vault's pinned and last used entries on this device.
    Shortcuts {
        vaults: Vec<ShortcutsReply>,
    },
    /// This build's version, and the commit it was made from when the
    /// build says so (a release build always does).
    About {
        version: &'static str,
        commit: Option<&'static str>,
    },
    /// The key `entry_key` made of a folder and a title.
    EntryKey {
        key: String,
    },
    Totp {
        #[serde(flatten)]
        totp: TotpReply,
    },
    Password {
        password: Zeroizing<String>,
    },
    /// A cleaner ran on the built-in photo: whether the hidden details it
    /// carries were gone from what came back.
    #[cfg(feature = "networked")]
    CleanerTest {
        removed: bool,
    },
    /// The cleaner this computer's `PATH` offers, if any.
    #[cfg(feature = "networked")]
    CleanerSuggestion {
        cleaner: Option<cleaner::Cleaner>,
    },
    /// Every version `key` keeps, oldest first, and how many the owner
    /// removed.
    History {
        key: String,
        versions: Vec<HistoryReply>,
        removed: usize,
        erased: usize,
    },
    /// The vault is offline, so `action` started nothing; going online lets
    /// it run.
    #[cfg(feature = "networked")]
    Offline {
        action: NeedsNetwork,
    },
    /// A new recovery code, shown this once.
    RecoveryCode {
        recovery_code: Zeroizing<String>,
    },
    /// What a `KeePass` import saved and skipped.
    Imported {
        #[serde(flatten)]
        summary: keepass::Summary,
    },
    /// The computers this home exchanged keys with.
    Computers {
        computers: Vec<bundles::ComputerReply>,
    },
    /// This home's inbox and outbox.
    Bundles {
        #[serde(flatten)]
        bundles: bundles::BundlesReply,
    },
    /// One outbox bundle's QR codes, as SVG, to show in turn.
    BundleFrames {
        frames: Vec<String>,
    },
    /// Where an outbox bundle was saved.
    SavedBundle {
        path: PathBuf,
    },
}

/// The keys one vault's entries matched in a `search`.
#[derive(Serialize)]
pub struct MatchSection {
    pub vault: VaultName,
    pub keys: Vec<String>,
}

/// A version's 2FA code, or that its document holds no `totp` field, or
/// an empty one.
#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TotpReply {
    Absent,
    /// The code now, and the seconds until the next one.
    Code {
        code: Zeroizing<String>,
        remaining: u64,
        period: u64,
    },
}

/// What one version holds, as an `entry` reply names it.
#[derive(Serialize)]
#[serde(tag = "shape", rename_all = "snake_case")]
pub enum EntryShape {
    /// A document: its fields and its files, each in order.
    Fields {
        fields: Vec<FieldReply>,
        files: Vec<FileReply>,
    },
}

/// One file of a document: its name and the file.
#[derive(Serialize)]
pub struct FileReply {
    pub name: String,
    pub file: FileSummary,
}

/// One field as the page sees it: a plain field with its text, or a secret
/// or one-time code field by name and kind alone, with no capacity to carry
/// its value, which leaves the vault only through an explicit reveal or copy.
pub enum FieldReply {
    Plain {
        name: String,
        value: Zeroizing<String>,
    },
    Hidden {
        name: String,
        kind: values::Kind,
    },
}

impl FieldReply {
    fn of(field: &values::Field) -> Self {
        let name = field.name().as_str().to_owned();
        match field.kind() {
            values::Kind::Plain => Self::Plain {
                name,
                value: Zeroizing::new(field.value().to_owned()),
            },
            kind @ (values::Kind::Secret | values::Kind::Totp | values::Kind::Json) => {
                Self::Hidden { name, kind }
            }
        }
    }
}

impl Serialize for FieldReply {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        match self {
            Self::Plain { name, value } => {
                let mut field = serializer.serialize_map(Some(3))?;
                field.serialize_entry("name", name)?;
                field.serialize_entry("kind", &values::Kind::Plain)?;
                field.serialize_entry("value", value.as_str())?;
                field.end()
            }
            Self::Hidden { name, kind } => {
                let mut field = serializer.serialize_map(Some(2))?;
                field.serialize_entry("name", name)?;
                field.serialize_entry("kind", kind)?;
                field.end()
            }
        }
    }
}

/// Where an unlocked vault's files are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Storage {
    /// Only this person's account on this computer can change them.
    Private,
    /// On a drive that cannot keep other people on this computer from
    /// changing them. The contents stay encrypted, but someone with this
    /// computer could swap in an older copy.
    Removable,
}

impl From<vor_fs::StorageKind> for Storage {
    fn from(kind: vor_fs::StorageKind) -> Self {
        match kind {
            vor_fs::StorageKind::Private => Self::Private,
            vor_fs::StorageKind::Removable => Self::Removable,
        }
    }
}

/// One mounted drive: the name the person knows it by, and the root a
/// `create` or `join` request names to keep the vault there.
#[derive(Serialize)]
pub struct DriveReply {
    pub name: String,
    pub root: PathBuf,
}

/// The homes this device can find, for one command: once the command is
/// done with them, every key derivation it started has ended and wiped what
/// it held, before the command answers.
pub(crate) struct Scanning {
    homes: Homes,
    workers: std::sync::Arc<blocking_pool::Workers>,
}

impl std::ops::Deref for Scanning {
    type Target = Homes;
    fn deref(&self) -> &Homes {
        &self.homes
    }
}

impl Drop for Scanning {
    fn drop(&mut self) {
        self.workers.settle();
    }
}

/// How far a request went while the application was held.
pub(crate) enum Step<T = Reply> {
    /// It is done: with its own answer, or with `None` for the directory.
    Done(T),
    /// It waits for a security key's touch.
    Touch(security_keys::Touch),
    /// Read the import source files outside the application mutex.
    ReadImport(keepass::ReadImport),
}

impl Step<Option<Reply>> {
    fn reply(reply: Reply) -> Self {
        Self::Done(Some(reply))
    }
}

impl From<Option<Reply>> for Step<Option<Reply>> {
    fn from(answered: Option<Reply>) -> Self {
        Self::Done(answered)
    }
}

/// The home this application holds.
pub(crate) enum Slot {
    Empty,
    Open(Box<OpenHome>),
    /// The password found a home that one of its security keys or its
    /// recovery code unlocks.
    Unlocking(Box<security_keys::PendingOpen>),
    /// The person locked the home: both its vaults locked with it.
    Locked,
    /// The open home's files went away, as when the drive holding it is
    /// pulled out, so it locked.
    StoreLost,
}

/// The open home, what unlocks it, and its vaults: the private vault, and
/// the session of each of its shared vaults, by [`SharedRef`].
pub(crate) struct OpenHome {
    home: Home,
    protection: security_keys::Protecting,
    private: private::PrivateVault,
    /// The home owns credentials until each pending import returns or the home locks.
    imports: Vec<std::sync::Arc<keepass::Credentials>>,
    bundles: bundles::Bundles,
    /// The one plan shown for approval, waiting for its person's proof.
    shown: Option<approve::ShownPlan>,
    #[cfg(feature = "networked")]
    shared: BTreeMap<SharedRef, session::Session>,
}

impl Slot {
    fn home(&self) -> Result<&OpenHome, AppError> {
        match self {
            Self::Open(open) => Ok(open),
            Self::Empty | Self::Locked | Self::StoreLost | Self::Unlocking(_) => {
                Err(AppError::NoVault)
            }
        }
    }

    fn home_mut(&mut self) -> Result<&mut OpenHome, AppError> {
        match self {
            Self::Open(open) => Ok(open),
            Self::Empty | Self::Locked | Self::StoreLost | Self::Unlocking(_) => {
                Err(AppError::NoVault)
            }
        }
    }

    /// The session of every shared vault of the open home, in order.
    #[cfg(feature = "networked")]
    fn sessions(&self) -> impl Iterator<Item = (SharedRef, &session::Session)> + '_ {
        self.home().ok().into_iter().flat_map(|open| {
            open.shared
                .iter()
                .map(|(shared, session)| (*shared, session))
        })
    }

    #[cfg(feature = "networked")]
    fn sessions_mut(&mut self) -> impl Iterator<Item = &mut session::Session> + '_ {
        self.home_mut()
            .ok()
            .into_iter()
            .flat_map(|open| open.shared.values_mut())
    }

    /// The session of the shared vault `shared`, or why there is none.
    #[cfg(feature = "networked")]
    fn shared(&self, shared: SharedRef) -> Result<&session::Session, AppError> {
        self.home()?
            .shared
            .get(&shared)
            .ok_or(AppError::NoSharedVault)
    }

    #[cfg(feature = "networked")]
    fn shared_mut(&mut self, shared: SharedRef) -> Result<&mut session::Session, AppError> {
        self.home_mut()?
            .shared
            .get_mut(&shared)
            .ok_or(AppError::NoSharedVault)
    }

    fn private(&self) -> Result<&private::PrivateVault, AppError> {
        Ok(&self.home()?.private)
    }

    fn private_mut(&mut self) -> Result<&mut private::PrivateVault, AppError> {
        Ok(&mut self.home_mut()?.private)
    }

    pub(crate) fn is_open(&self) -> bool {
        matches!(self, Self::Open(_))
    }
}

/// A command that needs the vault online.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg(feature = "networked")]
pub enum NeedsNetwork {
    Sync,
    Share,
}
/// Why an unlocked vault's membership froze.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg(feature = "networked")]
pub enum MembershipFrozen {
    /// The owner's device runs on two machines: two commits signed for one
    /// epoch, or a member ahead of this owner device.
    OwnerCopied,
}

/// The home as this device holds it. Each state carries exactly the facts
/// it has: an open home how it is kept, its private vault and each of its
/// shared vaults.
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VaultReply {
    Closed,
    Locked,
    /// The open home's files went away, as when the drive holding it was
    /// pulled out, so it locked.
    StoreLost,
    /// The home is open.
    Open(Box<OpenReply>),
    /// The password found this vault; one of its security keys or its
    /// recovery code unlocks it.
    NeedsFactor(security_keys::FactorReply),
}

impl VaultReply {
    /// How long the home may go unused before it locks, while it is open
    /// or, waiting for a security key or recovery code, holds the password
    /// that found it. A home waiting for one has not opened its own setting
    /// yet, so it waits the default.
    #[must_use]
    pub fn auto_lock(&self) -> Option<auto_lock::AutoLock> {
        match self {
            Self::Open(open) => Some(open.auto_lock_minutes),
            Self::NeedsFactor(_) => Some(auto_lock::AutoLock::DEFAULT),
            Self::Closed | Self::Locked | Self::StoreLost => None,
        }
    }
}

/// An open home: how it is kept, what unlocks it, its private vault, and
/// each of its shared vaults in order.
#[derive(Serialize)]
pub struct OpenReply {
    /// Whether other people on this computer could change the home's
    /// files: `removable` for a drive whose file system cannot keep them out.
    pub storage: Storage,
    /// What unlocks the home: its password, or its password and a key.
    pub protection: security_keys::ProtectionReply,
    pub auto_lock_minutes: auto_lock::AutoLock,
    pub appearance: appearance::Appearance,
    /// The cleaner this device runs on each file it shares, if any.
    #[cfg(feature = "networked")]
    pub cleaner: Option<cleaner::Cleaner>,
    pub private: PrivateReply,
    /// Every shared vault of the home, by its [`SharedRef`], each with its
    /// own network.
    #[cfg(feature = "networked")]
    pub shared: Vec<SharedReply>,
    /// The private-only build never opens a shared vault. A retained
    /// checkpoint may be carried into another encrypted backup without
    /// interpreting its MLS state.
    #[cfg(not(feature = "networked"))]
    pub retained_shared_access: bool,
}

/// The private vault of an open home: its entries and its file jobs, which
/// never reach the network.
#[derive(Serialize)]
pub struct PrivateReply {
    pub file_jobs: Vec<FileJobSnapshot>,
    /// What the entries below were built from; a `list` naming it for the
    /// private vault answers `unchanged` until the private vault or its
    /// stored files change.
    pub generation: EntriesGeneration,
    pub entries: Entries,
}

/// One shared vault of an open home: the handle requests name it by, its
/// network, and its own state.
#[derive(Serialize)]
#[cfg(feature = "networked")]
pub struct SharedReply {
    pub shared: SharedRef,
    pub connectivity: Connectivity,
    pub sync: SyncReport,
    pub file_hosting: FileHostingStatus,
    #[serde(flatten)]
    pub state: SharedState,
}

/// One shared vault as this device holds it: settings while it holds its
/// master key, and entries and jobs only while it is unlocked.
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[cfg(feature = "networked")]
pub enum SharedState {
    Locked,
    Joining(JoiningReply),
    Unlocked(Box<UnlockedReply>),
    Copied,
}

/// A vault this device is joining: it holds its master key and waits for
/// the owner.
#[derive(Serialize)]
#[cfg(feature = "networked")]
pub struct JoiningReply {
    /// The toggles a joining vault keeps: whether opening it takes it
    /// online.
    pub toggles: Toggles,
    /// The join code to compare with the owner.
    pub join_code: String,
}

/// An unlocked shared vault's settings, entries and file jobs.
#[derive(Serialize)]
#[cfg(feature = "networked")]
pub struct UnlockedReply {
    /// Every toggle of this device for the vault.
    pub toggles: Toggles,
    /// This device's own role.
    pub role: members::Role,
    /// How many versions of each entry the vault keeps.
    pub versions_kept: VersionsKept,
    /// How long the vault keeps earlier versions and deleted entries.
    pub retention: RetentionKept,
    /// How many old versions are due to leave the vault once its owner
    /// approves (`approve_due_prunes`).
    pub prunes_due: usize,
    pub onion_retention: OnionRetention,
    /// Why no one can be added or removed any more, once the vault's
    /// membership froze: the owner's device has been copied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub membership_frozen: Option<MembershipFrozen>,
    pub file_jobs: Vec<FileJobSnapshot>,
    /// What the entries below were built from; a `list` since it answers
    /// `unchanged` until the vault or its stored files change.
    pub generation: EntriesGeneration,
    pub entries: Entries,
    /// When this device last completed an exchange with anyone in the
    /// vault, by the vault's clock; `null` until it first does.
    pub last_reached: Option<vor_core::time::UnixSeconds>,
    /// This device, as the members list names it.
    pub this_device: String,
    /// Since when no member has answered, once this device has dialed for
    /// two weeks without finishing an exchange
    /// (`vor_vault::unanswered`). It may be an older copy of its device,
    /// or the others may be offline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unanswered_since: Option<vor_core::time::UnixSeconds>,
    /// Every current member device, in the members list's order: the
    /// desktop names a device by its place here, as `Device N`.
    pub member_devices: Vec<String>,
}

#[derive(Serialize)]
pub struct Row {
    key: String,
    /// Presentation of current write authority; writes recheck independently.
    can_change: bool,
    /// The versions to show: one for agreeing versions.
    versions: Vec<Version>,
    /// Every current revision, which the next write or resolution names.
    revisions: Vec<String>,
    selection: SelectionReply,
    /// Another device's deletion, shown until the person erases this
    /// device's copy or keeps its history.
    #[serde(skip_serializing_if = "Option::is_none")]
    notice: Option<NoticeReply>,
    /// A deleted entry explicitly kept on this device remains browsable.
    history_kept: bool,
}

/// A deletion notice: the device whose deletion an entry shows.
#[derive(Serialize)]
pub struct NoticeReply {
    by: String,
}

/// The state a directory's entries were built from: the vault's own
/// generation, and the generation of this device's stored files, `None`
/// while file state is unavailable. Every change to either moves it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntriesGeneration {
    vault: u64,
    files: Option<u64>,
}

/// An unlocked directory's entries: every row, `unchanged` for a `list`
/// since the generation they still have, or `awaiting_keys` while a device
/// that joined waits for the authority's key grant to read the vault.
#[derive(Serialize)]
#[serde(untagged)]
pub enum Entries {
    Rows(Vec<Row>),
    Unchanged(Unchanged),
    AwaitingKeys(AwaitingKeys),
}

/// Written as `"awaiting_keys"`.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AwaitingKeys {
    AwaitingKeys,
}

/// Written as `"unchanged"`.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unchanged {
    Unchanged,
}

/// Owner policy for old addresses; never removes MLS membership.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg(feature = "networked")]
pub enum OnionRetention {
    Indefinite {},
    Days { days: std::num::NonZeroU16 },
}
#[cfg(feature = "networked")]
impl From<OnionRetention> for vor_crypto::OnionRetention {
    fn from(value: OnionRetention) -> Self {
        match value {
            OnionRetention::Indefinite {} => Self::Indefinite,
            OnionRetention::Days { days } => Self::Days(days),
        }
    }
}
#[cfg(feature = "networked")]
impl From<vor_crypto::OnionRetention> for OnionRetention {
    fn from(value: vor_crypto::OnionRetention) -> Self {
        match value {
            vor_crypto::OnionRetention::Indefinite => Self::Indefinite {},
            vor_crypto::OnionRetention::Days(days) => Self::Days { days },
        }
    }
}

/// How many versions of each entry a vault keeps.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[cfg(feature = "networked")]
pub enum VersionsKept {
    All,
    AtMost { limit: u16 },
}
#[cfg(feature = "networked")]
impl VersionsKept {
    fn of(limit: vor_crypto::VersionLimit) -> Self {
        match limit {
            vor_crypto::VersionLimit::Unlimited => Self::All,
            vor_crypto::VersionLimit::AtMost(limit) => Self::AtMost { limit: limit.get() },
        }
    }
}

/// How long a vault keeps earlier versions and deleted entries: forever,
/// or a whole number of days from 1 to `vor_crypto::MAX_RETENTION_DAYS`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RetentionKept {
    Forever {},
    Days { days: RetentionPeriod },
}

impl From<RetentionKept> for vor_crypto::Retention {
    fn from(kept: RetentionKept) -> Self {
        match kept {
            RetentionKept::Forever {} => Self::Forever,
            RetentionKept::Days { days } => Self::Days(days.0),
        }
    }
}

impl From<vor_crypto::Retention> for RetentionKept {
    fn from(retention: vor_crypto::Retention) -> Self {
        match retention {
            vor_crypto::Retention::Forever => Self::Forever {},
            vor_crypto::Retention::Days(days) => Self::Days {
                days: RetentionPeriod(days),
            },
        }
    }
}

/// A retention period in days, decoded once at the boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(into = "u16")]
pub struct RetentionPeriod(vor_crypto::RetentionDays);

impl From<RetentionPeriod> for u16 {
    fn from(period: RetentionPeriod) -> Self {
        period.0.get()
    }
}

impl<'de> Deserialize<'de> for RetentionPeriod {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        vor_crypto::RetentionDays::new(u16::deserialize(decoder)?)
            .map(Self)
            .ok_or(refusal::Refusal::Retention)
            .map_err(refusal::refuse)
    }
}

/// One row of the entry list: an entry's key, its username and site when
/// its one shown version is a document holding them, and when that version
/// was saved. A conflict or a deletion shows no fields and no time.
#[derive(Serialize)]
pub struct SummaryReply {
    key: String,
    saved: Option<vor_core::time::UnixSeconds>,
    /// The plain fields of the one version it shows, for its row.
    plain: Vec<PlainField>,
    /// The name and kind of each of its hidden fields, never their text,
    /// so its row offers its main action.
    hidden: Vec<HiddenField>,
}

/// A hidden field as a list row names it: its name and kind alone.
#[derive(Serialize)]
pub struct HiddenField {
    name: String,
    kind: values::Kind,
}

/// One vault's shortcuts on this device, as the page shows them.
#[derive(Serialize)]
pub struct ShortcutsReply {
    vault: VaultName,
    pinned: Vec<String>,
    recent: Vec<String>,
}

/// A plain field's name and text, as a list row and search read it.
pub struct PlainField {
    name: String,
    value: Zeroizing<String>,
}

impl Serialize for PlainField {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut field = serializer.serialize_map(Some(2))?;
        field.serialize_entry("name", &self.name)?;
        field.serialize_entry("value", self.value.as_str())?;
        field.end()
    }
}

/// One kept version in an entry's history.
#[derive(Serialize)]
pub struct HistoryReply {
    /// Its place in the history, from 1 for the oldest kept version.
    number: usize,
    revision: String,
    /// The device that saved it.
    author: String,
    /// When its author saved it, by the author's clock.
    saved: vor_core::time::UnixSeconds,
    kind: Kind,
    /// Whether it is one of the entry's current versions.
    current: bool,
    /// The versions it replaced, by number; `null` for one the owner removed.
    replaced: Vec<Option<usize>>,
    /// Versions it replaced that this device has not received yet.
    missing: usize,
    /// For each device, how many of this entry's versions it saved at or
    /// before this one.
    clock: BTreeMap<String, usize>,
    /// How it first reached this device.
    arrival: ArrivalReply,
}

/// How a kept version first reached this device: `after_removal` when its
/// author was no longer a member, so any current member could have sent it
/// in that device's name.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArrivalReply {
    WhileMember,
    AfterRemoval,
}
impl From<vor_core::vault::Arrival> for ArrivalReply {
    fn from(arrival: vor_core::vault::Arrival) -> Self {
        match arrival {
            vor_core::vault::Arrival::WhileMember => Self::WhileMember,
            vor_core::vault::Arrival::AfterRemoval => Self::AfterRemoval,
        }
    }
}
#[derive(Serialize)]
pub struct Version {
    revision: String,
    #[serde(flatten)]
    kind: VersionKind,
}

/// What one shown version holds: a document with the files it attaches,
/// or a deletion.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VersionKind {
    Value { files: Vec<FileSummary> },
    Deleted,
}
#[derive(Serialize)]
pub struct FileSummary {
    /// The file's identity, which `download` and `save_copy` name.
    id: String,
    name: String,
    size: u64,
    /// Whether this device stores the whole file, so a copy can be saved.
    here: LocalCopy,
    /// The device that shared the file.
    from: String,
}
/// Whether this device stores a file's whole copy, as its file state says.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalCopy {
    Stored,
    /// The received copy belongs to the private vault.
    Private,
    Absent,
    /// File state is unavailable, so whether a copy is stored is not known.
    Unknown,
}
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SelectionReply {
    Single {
        revision: String,
    },
    /// `agreed_by` concurrent versions hold the content `revision` shows.
    Agreed {
        revision: String,
        agreed_by: usize,
    },
    Conflict,
}
impl From<Selection> for SelectionReply {
    fn from(selection: Selection) -> Self {
        match selection {
            Selection::Single(revision) => Self::Single {
                revision: vor_ids::hex_id::encode_bytes(revision.as_bytes()),
            },
            Selection::Agreed(agreed) => Self::Agreed {
                revision: vor_ids::hex_id::encode_bytes(agreed.shown().as_bytes()),
                agreed_by: agreed.count(),
            },
            Selection::Conflict => Self::Conflict,
        }
    }
}
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Value,
    Deleted,
}
impl From<&vor_files::payload::VersionContent> for Kind {
    fn from(content: &vor_files::payload::VersionContent) -> Self {
        use vor_files::payload::{Held, VersionContent};
        match content {
            VersionContent::Held(Held::Fields(_) | Held::Holdings(_) | Held::Damaged) => {
                Self::Value
            }
            VersionContent::Deleted => Self::Deleted,
        }
    }
}

#[cfg(feature = "networked")]
fn immediate_dispatch() -> vor_crypto::pairing::DispatchWindow {
    vor_crypto::pairing::DispatchWindow::IMMEDIATE
}
#[cfg(feature = "networked")]
fn decode_dispatch_window<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<vor_crypto::pairing::DispatchWindow, D::Error> {
    let seconds = u32::deserialize(decoder)?;
    vor_crypto::pairing::DispatchWindow::within_seconds(seconds)
        .map_err(|_| refuse(Refusal::DispatchWindow))
}

#[cfg(feature = "networked")]
fn decode_invitation<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Invitation, D::Error> {
    let encoded = Zeroizing::new(String::deserialize(decoder)?);
    Invitation::decode(&encoded).map_err(|_| refuse(Refusal::Invitation))
}

fn decode_key<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<vor_core::vault::EntryPath, D::Error> {
    vor_core::vault::EntryPath::new(String::deserialize(decoder)?).map_err(|error| match error {
        vor_core::vault::VaultError::InvalidName(problem) => refuse(Refusal::Key(problem)),
        _ => refuse(Refusal::Command),
    })
}

fn decode_revision<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<RevisionId, D::Error> {
    vor_ids::hex_id::decode(&String::deserialize(decoder)?).map_err(|_| refuse(Refusal::Revision))
}

/// A shared file identifier, as 64 hex digits.
fn decode_file<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<vor_files::payload::SharedFileId, D::Error> {
    crate::refusal::decode_hex32(decoder, Refusal::File).map(vor_files::payload::SharedFileId::new)
}

fn decode_revisions<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<BTreeSet<RevisionId>, D::Error> {
    #[derive(Deserialize)]
    struct DecodedRevision(#[serde(deserialize_with = "decode_revision")] RevisionId);
    struct Reviewed;
    impl<'de> serde::de::Visitor<'de> for Reviewed {
        type Value = BTreeSet<RevisionId>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a list of distinct reviewed revisions")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> Result<Self::Value, A::Error> {
            let mut revisions = BTreeSet::new();
            while let Some(DecodedRevision(revision)) = sequence.next_element()? {
                if !revisions.insert(revision) {
                    return Err(refuse(Refusal::DuplicateRevision));
                }
            }
            Ok(revisions)
        }
    }
    decoder.deserialize_seq(Reviewed)
}
impl Application {
    /// The application, on a desktop or a server alike: its homes hold the
    /// person's private vault, which never goes online, and one shared
    /// vault once they start or join one.
    #[must_use]
    pub fn new(home: PathBuf, provider: Provider, runtime: tokio::runtime::Handle) -> Self {
        Self::with_roots(
            vor_vault::location::Roots::Computer {
                own: diagnostics::vault_folder(home),
                drives: std::sync::Arc::new(vor_fs::SystemDrives),
            },
            provider,
            runtime,
        )
    }

    /// The portable application: its homes live on `stick`, the drive it
    /// runs from, and nowhere on the computer.
    #[must_use]
    pub fn on_stick(
        stick: vor_fs::Drive,
        provider: Provider,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self::with_roots(vor_vault::location::Roots::Stick(stick), provider, runtime)
    }

    fn with_roots(
        roots: vor_vault::location::Roots,
        provider: Provider,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            maintenance: vor_vault::location::OpenMaintenance::Apply,
            local: Slot::Empty,
            touches: std::sync::Arc::default(),
            provider,
            roots,
            runtime,
            disk: std::sync::Arc::new(vor_files::transfer::SystemDisk),
            pool: std::sync::Arc::new(blocking_pool::RuntimePool),
            authenticator: std::sync::Arc::new(vor_authenticator::Unavailable),
            sleep: computer::SleepNotice::default(),
        }
    }
    /// Use security keys through `authenticator`.
    #[must_use]
    pub fn with_authenticator(
        mut self,
        authenticator: std::sync::Arc<dyn vor_authenticator::Authenticator>,
    ) -> Self {
        self.authenticator = authenticator;
        self
    }
    /// Find mounted drives through `drives` rather than this computer's
    /// list. A portable application looks at its stick alone, whatever is
    /// mounted.
    #[must_use]
    pub fn with_drives(mut self, drives: std::sync::Arc<dyn vor_fs::Drives>) -> Self {
        if let vor_vault::location::Roots::Computer {
            drives: mounted, ..
        } = &mut self.roots
        {
            *mounted = drives;
        }
        self
    }
    /// Take the shared vault `shared` offline: every network attempt for it
    /// ends. Every other vault of the home keeps its network as it is.
    ///
    /// # Errors
    /// Returns an error if the shared vault is unavailable or its outstanding
    /// asynchronous work cannot be invalidated.
    #[cfg(feature = "networked")]
    pub fn go_offline(&mut self, shared: SharedRef) -> Result<(), AppError> {
        {
            let mut local = self.local.shared(shared)?.vault();
            if matches!(
                local.status(),
                LocalVaultStatus::Unlocked | LocalVaultStatus::Joining
            ) {
                local.invalidate_async_work()?;
            }
        }
        self.local.shared_mut(shared)?.go_offline();
        Ok(())
    }

    /// The shared vault `shared`, for one command.
    #[cfg(feature = "networked")]
    fn local(
        &self,
        shared: SharedRef,
    ) -> Result<tokio::sync::MutexGuard<'_, LocalVault>, AppError> {
        self.local.shared(shared).map(session::Session::vault)
    }

    /// `vault` of the open home, for one command.
    fn vault_of(
        &self,
        vault: VaultName,
    ) -> Result<tokio::sync::MutexGuard<'_, LocalVault>, AppError> {
        match vault {
            #[cfg(feature = "networked")]
            VaultName::Shared(shared) => self.local(shared),
            VaultName::Private => Ok(self.local.private()?.vault()),
        }
    }

    /// The file layer of `vault`, once its file state can open.
    fn file_layer(&self, vault: VaultName) -> Result<&files::FileLayer, AppError> {
        match vault {
            #[cfg(feature = "networked")]
            VaultName::Shared(shared) => self
                .local
                .shared(shared)?
                .file_layer()
                .ok_or(AppError::VaultLocked),
            VaultName::Private => Ok(self.local.private()?.file_layer()),
        }
    }

    /// Install the home `home` opened: its private vault, and the session
    /// of each of its shared vaults. None starts any network.
    fn install(
        &mut self,
        home: Home,
        protection: security_keys::Protecting,
    ) -> Result<(), AppError> {
        // Stop the previous home before the replacement can serve requests.
        self.hold(Slot::Empty);
        let private = private::PrivateVault::open(
            home.open_private(self.provider.fresh_storage())?,
            self.disk.clone(),
            self.pool.clone(),
        );
        #[cfg(feature = "networked")]
        let shared = {
            let mut sessions = BTreeMap::new();
            for slot in home.shared_slots() {
                if let Some(local) = home.open_shared(slot, self.provider.fresh_storage())? {
                    let id = home
                        .shared_id(local.group_id())
                        .ok_or(AppError::NoSharedVault)?;
                    sessions.insert(
                        SharedRef::from(id),
                        self.session_for_private(local, &private),
                    );
                }
            }
            sessions
        };
        self.hold(Slot::Open(Box::new(OpenHome {
            home,
            protection,
            private,
            imports: Vec::new(),
            bundles: bundles::Bundles::default(),
            shown: None,
            #[cfg(feature = "networked")]
            shared,
        })));
        Ok(())
    }

    #[cfg(feature = "networked")]
    fn session_for_private(
        &self,
        local: LocalVault,
        private: &private::PrivateVault,
    ) -> session::Session {
        let mut session = session::Session::new(
            local,
            self.disk.clone(),
            self.pool.clone(),
            self.runtime.clone(),
        );
        if let Some(files) = private.file_layer().files() {
            session.set_download_target(files.download_target());
        }
        session
    }

    #[cfg(feature = "networked")]
    fn session_for(&self, local: LocalVault) -> Result<session::Session, AppError> {
        Ok(self.session_for_private(local, self.local.private()?))
    }

    /// Record what unlocks the open vault after its header changed.
    pub(crate) fn set_protection(&mut self, protection: &vor_keys::header::VaultProtection) {
        if let Ok(open) = self.local.home_mut() {
            open.protection = protection.into();
        }
    }

    /// Blocking command API; asynchronous hosts must use their blocking pool.
    /// A request that waits for a security key's touch waits here; the
    /// native host waits without holding the application.
    ///
    /// # Errors
    /// Returns the request’s typed validation, access, storage, or operation
    /// error, including security-key failures and failures reading its reply.
    pub fn run(&mut self, request: Request) -> Result<Reply, AppError> {
        match self.begin(request)? {
            Step::Done(reply) => Ok(reply),
            Step::Touch(touch) => self.touched(touch.wait()),
            Step::ReadImport(request) => {
                let files = request.read();
                self.finish_import(&request, files)
            }
        }
    }

    /// Run until the request finishes or needs external input.
    pub(crate) fn begin(&mut self, request: Request) -> Result<Step, AppError> {
        self.lock_if_store_lost()?;
        let answered = match request {
            Request::Read(read) => {
                #[cfg(feature = "networked")]
                self.follow_session();
                return self.read(read).map(Step::Done);
            }
            Request::Session(SessionRequest::Open { password }) => {
                self.open(&password)?;
                None
            }
            Request::Session(SessionRequest::UnlockWithKey { pin }) => {
                return self.ask_unlock(pin).map(Step::Touch);
            }
            Request::Session(SessionRequest::UnlockWithRecoveryCode { recovery_code }) => {
                self.unlock_with_code(&recovery_code)?;
                None
            }
            Request::Session(SessionRequest::Lock {}) => {
                self.lock();
                None
            }
            Request::Change(change) => match self.change(*change)? {
                Step::Done(answered) => answered,
                Step::Touch(touch) => return Ok(Step::Touch(touch)),
                Step::ReadImport(request) => return Ok(Step::ReadImport(request)),
            },
        };
        self.answer(answered).map(Step::Done)
    }

    /// Finish the request a security key's touch answered. A lock, or any
    /// other change of the home, since the request began refuses it.
    pub(crate) fn touched(&mut self, touched: security_keys::Touched) -> Result<Reply, AppError> {
        self.lock_if_store_lost()?;
        self.finish_touch(touched)?;
        self.answer(None)
    }

    /// A request's own reply, or else the directory.
    fn answer(&mut self, answered: Option<Reply>) -> Result<Reply, AppError> {
        if let Some(reply) = answered {
            return Ok(reply);
        }
        #[cfg(feature = "networked")]
        self.follow_session();
        self.directory(&Since::new())
    }

    /// Hold `slot` as the home, returning the one held before. Every
    /// security key's wait begun under the earlier home stops.
    pub(crate) fn hold(&mut self, slot: Slot) -> Slot {
        let touches = std::mem::take(&mut self.touches);
        touches.stop();
        std::mem::replace(&mut self.local, slot)
    }

    /// The touch a security key gives for `asked`, stopped by the next
    /// change of the home.
    pub(crate) fn touch(&self, asked: security_keys::Asked) -> security_keys::Touch {
        security_keys::Touch::new(self.authenticator.clone(), self.touches.clone(), asked)
    }

    /// Answer a request that changes nothing.
    fn read(&self, request: ReadRequest) -> Result<Reply, AppError> {
        match request {
            ReadRequest::ApprovalPlan { plan } => self.shown_plan(plan),
            ReadRequest::Drives {} => self.drives(),
            ReadRequest::ComputerCheck {} => Ok(Reply::Computer {
                computer: computer::ComputerReply::new(&vor_fs::this_computer(), &self.sleep),
            }),
            #[cfg(feature = "networked")]
            ReadRequest::Bridges { shared } => self.bridges(shared),
            ReadRequest::List { since } => self.directory(&since),
            ReadRequest::History { vault, key } => self.history(vault, &key),
            ReadRequest::RetentionPreview { vault, retention } => {
                self.retention_preview(vault, retention)
            }
            #[cfg(feature = "networked")]
            ReadRequest::Members { shared } => self.membership(shared),
            ReadRequest::Entry { vault, revision } => self.entry(vault, revision),
            ReadRequest::Reveal {
                vault,
                revision,
                field,
            } => self.reveal(vault, revision, &field),
            ReadRequest::FileJobStatus { vault, job } => self.file_job_status(vault, job),
            ReadRequest::Search { query } => self.search(&query),
            ReadRequest::Summaries { vault } => self.summaries(vault),
            ReadRequest::EntryKey { key } => Ok(Reply::EntryKey {
                key: key.into_string(),
            }),
            ReadRequest::Totp { vault, revision } => self.totp(vault, revision),
            ReadRequest::GeneratePassword { length, characters } => Ok(Reply::Password {
                password: generator::generate(length, &characters, &self.provider)?,
            }),
            #[cfg(feature = "networked")]
            ReadRequest::TestCleaner { cleaner } => Ok(Reply::CleanerTest {
                removed: cleaner.test_sample(cleaner::STALL)?,
            }),
            #[cfg(feature = "networked")]
            ReadRequest::SuggestCleaner {} => Ok(Reply::CleanerSuggestion {
                cleaner: cleaner::suggestion(std::env::var_os("PATH").as_deref()),
            }),
            ReadRequest::Computers {} => self.computers(),
            ReadRequest::Bundles {} => self.inbox_and_outbox(),
            ReadRequest::ShowBundle { bundle } => self.show_bundle(bundle),
            ReadRequest::Shortcuts {} => self.shortcuts(),
            ReadRequest::About {} => Ok(Reply::About {
                version: env!("CARGO_PKG_VERSION"),
                commit: option_env!("VOR_BUILD_COMMIT"),
            }),
        }
    }

    /// Carry out one change. A change with its own answer returns it; every
    /// other change is answered with the directory. Adding a security key
    /// goes as far as the key's touch.
    fn change(&mut self, request: ChangeRequest) -> Result<Step<Option<Reply>>, AppError> {
        match request {
            ChangeRequest::Approval(command) => self.change_approval(command),
            ChangeRequest::Home(command) => self.change_home(command),
            ChangeRequest::Entry(command) => self.change_entry(command),
            ChangeRequest::Settings(command) => self.change_settings(command),
            #[cfg(feature = "networked")]
            ChangeRequest::Network(command) => self.change_network(command),
            #[cfg(feature = "networked")]
            ChangeRequest::Membership(command) => self.change_membership(command),
            ChangeRequest::File(command) => self.change_file(command),
            ChangeRequest::Bundle(command) => self.change_bundle(command),
        }
    }
    fn change_approval(
        &mut self,
        request: ApprovalChange,
    ) -> Result<Step<Option<Reply>>, AppError> {
        use ApprovalChange as C;
        match request {
            C::ConfirmApproval { plan } => self.confirm_approval(plan).map(Step::Done),
            C::CancelApproval { plan } => self.cancel_approval(plan).map(Step::Done),
            C::Approve { plan, password } => self
                .approve(plan, approve::Proof::Password(password))
                .map(Step::Done),
            C::ApproveWithKey {
                plan,
                password,
                pin,
            } => self.ask_approval(plan, password, pin).map(Step::Touch),
            C::ApproveWithRecoveryCode {
                plan,
                password,
                recovery_code,
            } => self
                .approve(plan, approve::Proof::RecoveryCode(password, recovery_code))
                .map(Step::Done),
        }
    }
    fn change_home(&mut self, request: HomeChange) -> Result<Step<Option<Reply>>, AppError> {
        use HomeChange as C;
        match request {
            C::Create { password, place } => self.create(&place, &password)?,
            C::ChangePassword {
                password,
                new_password,
            } => self.change_password(&password, &new_password)?,
            C::AddSecurityKey(add) => return self.ask_enroll(add).map(Step::Touch),
            C::RemoveSecurityKey { password, key } => self.remove_key(&password, &key)?,
            C::CreateRecoveryCode { password } => {
                return self.recovery_code(&password).map(Step::from)
            }
            C::ForgetHome { password } => self.forget_home(&password)?,
            #[cfg(feature = "networked")]
            C::ForgetShared { shared, password } => self.forget_shared(shared, &password)?,
            C::SetAutoLock { minutes } => self.set_auto_lock(minutes)?,
            C::SetAppearance { appearance } => self.set_appearance(appearance)?,
            #[cfg(feature = "networked")]
            C::SetCleaner { cleaner } => self.set_cleaner(&cleaner.into())?,
        }
        Ok(Step::Done(None))
    }
    fn change_entry(&mut self, request: EntryChange) -> Result<Step<Option<Reply>>, AppError> {
        use EntryChange as C;
        match request {
            C::SetPinned { vault, key, pinned } => {
                return self
                    .change_shortcuts(vault, |shortcuts, group| shortcuts.pin(group, key, pinned))
                    .map(Step::reply)
            }
            C::MarkUsed { vault, key } => {
                return self
                    .change_shortcuts(vault, |shortcuts, group| shortcuts.used(group, key))
                    .map(Step::reply)
            }
            C::SetValue {
                vault,
                key,
                value,
                keep,
                attach,
                expected,
            } => {
                return self
                    .set_value(vault, key, value, keep.as_ref(), attach, expected)
                    .map(Step::from)
            }
            C::Delete {
                vault,
                key,
                expected,
            } => self.delete(vault, &key, &expected)?,
            C::Resolve {
                vault,
                key,
                selected,
                expected,
            } => self.edit(vault, |engine| engine.resolve(&key, selected, &expected))?,
            C::Erase {
                vault,
                key,
                expected,
            } => self.erase(vault, &key, &Erase::Entry { reviewed: expected })?,
            C::EraseVersions {
                vault,
                key,
                revisions,
            } => self.erase(vault, &key, &Erase::Past(revisions))?,
            C::KeepHistory {
                vault,
                key,
                expected,
            } => self.keep_history(vault, &key, &expected)?,
            C::RemoveVersions {
                vault,
                key,
                revisions,
            } => {
                return self
                    .plan_for(
                        vault,
                        &vor_vault::approve::Ask::Prune {
                            name: key,
                            revisions,
                        },
                    )
                    .map(Step::from)
            }
            #[cfg(feature = "networked")]
            C::CopyEntry(copy) => return self.copy_entry(copy).map(Step::from),
        }
        Ok(Step::Done(None))
    }
    fn change_settings(
        &mut self,
        request: SettingsChange,
    ) -> Result<Step<Option<Reply>>, AppError> {
        use SettingsChange as C;
        match request {
            #[cfg(feature = "networked")]
            C::SetOnionRetention { shared, retention } => self
                .plan_for(
                    VaultName::Shared(shared),
                    &vor_vault::approve::Ask::Settings(
                        vor_crypto::approvals::SettingsChange::OnionRetention(retention.into()),
                    ),
                )
                .map(Step::from),
            C::SetVersionLimit { vault, limit } => self
                .plan_for(
                    vault,
                    &vor_vault::approve::Ask::Settings(
                        vor_crypto::approvals::SettingsChange::VersionLimit(limit.map_or(
                            vor_crypto::VersionLimit::Unlimited,
                            vor_crypto::VersionLimit::AtMost,
                        )),
                    ),
                )
                .map(Step::from),
            C::SetRetention { vault, retention } => self
                .plan_for(
                    vault,
                    &vor_vault::approve::Ask::Settings(
                        vor_crypto::approvals::SettingsChange::Retention(retention.into()),
                    ),
                )
                .map(Step::from),
            C::ApproveDuePrunes { vault } => self
                .plan_for(vault, &vor_vault::approve::Ask::DuePrunes)
                .map(Step::from),
        }
    }

    #[cfg(feature = "networked")]
    fn change_network(&mut self, request: NetworkChange) -> Result<Step<Option<Reply>>, AppError> {
        use NetworkChange as C;
        match request {
            C::CreateShared { tor } => self.create_shared(&tor)?,
            C::Join {
                invitation,
                tor,
                dispatch_within_seconds,
            } => self.join(&invitation, dispatch_within_seconds, &tor)?,
            C::SetBridges { shared, tor } => {
                return self.set_bridges(shared, &tor).map(Step::reply)
            }
            C::SetToggle {
                shared,
                setting,
                on,
            } => self.set_toggle(shared, setting, on)?,
            C::GoOnline { shared } => self.check_networkable(shared)?,
            C::GoOffline { shared } => self.go_offline(shared)?,
            C::Sync { shared } => return self.sync(shared).map(Step::from),
            C::CancelSync { shared } => self.session(shared)?.cancel_sync(),
        }
        Ok(Step::Done(None))
    }

    #[cfg(feature = "networked")]
    fn change_membership(
        &mut self,
        request: MembershipChange,
    ) -> Result<Step<Option<Reply>>, AppError> {
        use members::Command as Member;
        use MembershipChange as C;
        match request {
            C::Share { shared, access } => self
                .share(shared, &vor_core::admission::InvitationPolicy { access })
                .map(Step::reply),
            C::RequestRemoval { shared, device } => {
                self.member(shared, Member::Request(device)).map(Step::from)
            }
            C::ApproveRemoval { shared, request } => self
                .member(shared, Member::Approve(request))
                .map(Step::from),
            C::MarkVerified { shared, device } => self
                .member(shared, Member::MarkVerified(device))
                .map(Step::from),
            C::NameCommitter { shared, device } => self
                .member(shared, Member::NameCommitter(device))
                .map(Step::from),
            C::CancelInvitation { shared, invitation } => self
                .member(shared, Member::Cancel(invitation))
                .map(Step::from),
        }
    }
    fn change_file(&mut self, request: FileChange) -> Result<Step<Option<Reply>>, AppError> {
        use FileChange as C;
        match request {
            #[cfg(feature = "networked")]
            C::Download {
                shared,
                revision,
                file,
            } => return self.download(shared, revision, file).map(Step::reply),
            C::SaveCopy(save) => return self.save_copy(save).map(Step::reply),
            C::Backup(backup) => return self.backup(backup).map(Step::reply),
            C::RestoreBackup(restore) => self.restore_backup(restore)?,
            C::CancelFileJob { vault, job } => {
                return self.cancel_file_job(vault, job).map(Step::reply)
            }
            C::ForgetFileJob { vault, job } => self.forget_file_job(vault, job)?,
            C::ImportKeepass(import) => return self.begin_import(import).map(Step::ReadImport),
        }
        Ok(Step::Done(None))
    }
    fn change_bundle(&mut self, request: BundleChange) -> Result<Step<Option<Reply>>, AppError> {
        use BundleChange as C;
        match request {
            C::PairComputer {} => self.pair_computer().map(Step::reply),
            C::ReceiveBundle { from } => self.receive_bundle(from).map(Step::reply),
            C::ApplyBundle(apply) => self.apply_bundle(apply).map(Step::from),
            C::DiscardBundle { bundle } => {
                self.local.home_mut()?.bundles.discard(bundle)?;
                self.inbox_and_outbox().map(Step::reply)
            }
            C::SaveBundle { bundle, directory } => {
                self.save_bundle(bundle, directory).map(Step::reply)
            }
            C::MarkPaired { computer, name } => self.mark_paired(computer, name).map(Step::reply),
            C::Unpair { computer } => self.unpair(computer).map(Step::reply),
            C::SendEntry {
                vault,
                revision,
                computer,
            } => self.send_entry(vault, revision, computer).map(Step::reply),
            #[cfg(feature = "networked")]
            C::KeepApprovals { shared, computer } => {
                self.keep_approvals(shared, computer).map(Step::reply)
            }
            #[cfg(feature = "networked")]
            C::SendApprovalRequests { shared } => {
                self.send_approval_requests(shared).map(Step::reply)
            }
        }
    }

    /// Every vault's shortcuts on this device, Personal first, then each
    /// shared vault in order.
    fn shortcuts(&self) -> Result<Reply, AppError> {
        let kept = self
            .local
            .home()?
            .home
            .setting::<shortcuts::Shortcuts>()?
            .unwrap_or_default();
        let mut listed = Vec::new();
        for vault in self.vault_names() {
            let shown = kept.of(self.vault_of(vault)?.group_id());
            let text = |keys: &[vor_core::vault::EntryPath]| {
                keys.iter().map(|key| key.as_str().to_owned()).collect()
            };
            listed.push(ShortcutsReply {
                vault,
                pinned: text(shown.pinned()),
                recent: text(shown.recent()),
            });
        }
        Ok(Reply::Shortcuts { vaults: listed })
    }

    /// Change this device's shortcuts into `vault` with `change`, keep
    /// them, and answer every vault's.
    fn change_shortcuts(
        &mut self,
        vault: VaultName,
        change: impl FnOnce(&mut shortcuts::Shortcuts, vor_ids::GroupId),
    ) -> Result<Reply, AppError> {
        let group = self.vault_of(vault)?.group_id();
        let held = self
            .vault_names()
            .into_iter()
            .map(|vault| self.vault_of(vault).map(|local| local.group_id()))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let provider = self.provider.fresh_storage();
        let home = &mut self.local.home_mut()?.home;
        let mut kept = home.setting::<shortcuts::Shortcuts>()?.unwrap_or_default();
        change(&mut kept, group);
        kept.keep_only(&held);
        home.save_setting(&kept, &provider)?;
        self.shortcuts()
    }

    /// Keep `minutes` as the open home's auto-lock on this device.
    fn set_auto_lock(&mut self, minutes: auto_lock::AutoLock) -> Result<(), AppError> {
        let provider = self.provider.fresh_storage();
        auto_lock::save(&mut self.local.home_mut()?.home, minutes, &provider)
    }

    /// Keep `appearance` as how the open home looks on this device.
    fn set_appearance(&mut self, appearance: appearance::Appearance) -> Result<(), AppError> {
        let provider = self.provider.fresh_storage();
        appearance::save(&mut self.local.home_mut()?.home, appearance, &provider)
    }

    /// Keep `cleaning` as how this device cleans the files it shares.
    #[cfg(feature = "networked")]
    fn set_cleaner(&mut self, cleaning: &cleaner::Cleaning) -> Result<(), AppError> {
        let provider = self.provider.fresh_storage();
        cleaner::save(&mut self.local.home_mut()?.home, cleaning, &provider)
    }

    fn forget_file_job(&mut self, vault: VaultName, job: FileJobId) -> Result<(), AppError> {
        self.with_files(vault, |_, files| files.forget(job))
    }

    /// Lock the home, every vault at once: each shared vault's network
    /// stops and its session ends, then the private vault locks, and the
    /// home lets go of its folder. A home waiting for a key forgets it.
    fn lock(&mut self) {
        match self.hold(Slot::Empty) {
            Slot::Open(open) => {
                let OpenHome {
                    home,
                    protection,
                    private,
                    bundles,
                    imports: _,
                    shown,
                    #[cfg(feature = "networked")]
                    shared,
                } = *open;
                #[cfg(feature = "networked")]
                for mut session in shared.into_values() {
                    session.lock();
                }
                drop(private);
                drop((home, protection, bundles, shown));
                self.hold(Slot::Locked);
            }
            Slot::Locked => {
                self.hold(Slot::Locked);
            }
            Slot::StoreLost => {
                self.hold(Slot::StoreLost);
            }
            Slot::Empty | Slot::Unlocking(_) => {}
        }
    }

    /// An open home whose files went away locks before any request runs,
    /// and that request is refused: nothing is written anywhere else.
    fn lock_if_store_lost(&mut self) -> Result<(), AppError> {
        let lost = self.local.home().is_ok_and(|open| {
            !open.home.reachable() || !open.private.reachable() || {
                #[cfg(feature = "networked")]
                {
                    open.shared.values().any(|session| {
                        let local = session.vault();
                        matches!(
                            local.status(),
                            LocalVaultStatus::Unlocked | LocalVaultStatus::Joining
                        ) && !local.store_reachable()
                    })
                }
                #[cfg(not(feature = "networked"))]
                {
                    false
                }
            }
        });
        if lost {
            // Dropping the home locks every vault and ends every network.
            self.hold(Slot::StoreLost);
            return Err(AppError::StoreLost);
        }
        Ok(())
    }

    /// Finish every erasure an earlier run left, as a host starts.
    pub(crate) fn resume_erasures(&self) -> Result<(), AppError> {
        Ok(self.vaults().resume_erasures()?)
    }

    /// Where this device looks for homes: its own folder and the mounted
    /// drives, or the portable build's stick alone, deriving keys on the
    /// blocking pool.
    fn vaults(&self) -> Scanning {
        let workers = std::sync::Arc::new(blocking_pool::Workers::new(
            self.pool.clone(),
            self.runtime.clone(),
        ));
        Scanning {
            homes: match &self.roots {
                vor_vault::location::Roots::Computer { own, drives } => {
                    Homes::new(own.clone(), drives.clone(), workers.clone())
                }
                vor_vault::location::Roots::Stick(stick) => {
                    Homes::on_stick(stick.clone(), workers.clone())
                }
            },
            workers,
        }
    }

    fn drives(&self) -> Result<Reply, AppError> {
        let drives = self
            .vaults()
            .drives()?
            .into_iter()
            .map(|drive| DriveReply {
                name: drive.name().to_owned(),
                root: drive.root().to_owned(),
            })
            .collect();
        Ok(Reply::Drives { drives })
    }

    /// Turn `setting` of the shared vault `shared` on or off. The automatic
    /// Sync and automatic downloads belong to an unlocked vault; turning
    /// automatic downloads on starts the files already shared with this
    /// device at once, as after a pull.
    #[cfg(feature = "networked")]
    fn set_toggle(
        &mut self,
        shared: SharedRef,
        setting: vor_vault::Toggle,
        on: vor_vault::Switch,
    ) -> Result<(), AppError> {
        let mut local = self.local(shared)?;
        if toggle_needs_membership(setting) {
            local.view().member_for_command()?;
        }
        local.set_toggle(setting, on)?;
        drop(local);
        match (setting, on) {
            (vor_vault::Toggle::AutoSync, _) => self.session(shared)?.auto_sync_changed(),
            (vor_vault::Toggle::AutoDownload, vor_vault::Switch::On) => {
                self.session(shared)?.auto_download_enabled();
            }
            (vor_vault::Toggle::HelpShare, _) => self.session(shared)?.help_share_changed(),
            (vor_vault::Toggle::AutoDownload, vor_vault::Switch::Off)
            | (vor_vault::Toggle::OnlineOnOpen, _) => {}
        }
        Ok(())
    }

    #[cfg(feature = "networked")]
    fn set_bridges(
        &self,
        shared: SharedRef,
        tor: &vor_onion::bridges::TorEntry,
    ) -> Result<Reply, AppError> {
        bridges::save(&mut *self.local(shared)?, tor).map_err(AppError::from)?;
        Ok(bridges_reply(tor))
    }

    /// Store files in `target`'s vault: the one path every share takes.
    fn set_file(&mut self, target: FileTarget, request: files::SetFile) -> Result<Reply, AppError> {
        let runtime = self.runtime.clone();
        // The share writes its entry through the vault's handle, so no lock
        // is held while it starts.
        #[cfg(feature = "networked")]
        let members = if matches!(target, FileTarget::Shared(_)) {
            Some(files::ToMembers {
                originals: self
                    .local
                    .private()?
                    .file_layer()
                    .files_or_fault()?
                    .originals(),
                cleaner: cleaner::load(&self.local.home()?.home)?.cleaner().cloned(),
            })
        } else {
            None
        };
        #[cfg(not(feature = "networked"))]
        let members = None;
        let files = self.files_of(target.vault())?;
        let job = files.set_file(request, members, &runtime)?;
        Ok(Reply::FileJob {
            job,
            status: files.status(job)?,
        })
    }

    #[cfg(feature = "networked")]
    fn download(
        &mut self,
        shared: SharedRef,
        revision: RevisionId,
        file: vor_files::payload::SharedFileId,
    ) -> Result<Reply, AppError> {
        let runtime = self.runtime.clone();
        self.file_job(VaultName::Shared(shared), |local, files| {
            files.download(local, revision, file, &runtime)
        })
    }

    fn save_copy(
        &mut self,
        SaveCopy {
            vault,
            revision,
            file,
            directory,
        }: SaveCopy,
    ) -> Result<Reply, AppError> {
        let runtime = self.runtime.clone();
        self.file_job(vault, |local, files| {
            files.save_copy(local, revision, file, directory, &runtime)
        })
    }

    fn cancel_file_job(&mut self, vault: VaultName, job: FileJobId) -> Result<Reply, AppError> {
        let status = self.with_files(vault, |_, files| files.cancel(job))?;
        Ok(Reply::FileJob { job, status })
    }

    /// Start or look up one file job of `vault`, answered with its status.
    fn file_job(
        &mut self,
        vault: VaultName,
        operation: impl FnOnce(&LocalVault, &mut files::Files) -> Result<FileJobId, AppError>,
    ) -> Result<Reply, AppError> {
        self.with_files(vault, |local, files| {
            let job = operation(local, files)?;
            Ok(Reply::FileJob {
                job,
                status: files.status(job)?,
            })
        })
    }

    /// One operation on `vault` and its open file state, while this device
    /// has access to it.
    fn with_files<T>(
        &mut self,
        vault: VaultName,
        operation: impl FnOnce(&LocalVault, &mut files::Files) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let files = self.files_of(vault)?;
        let handle = files.vault();
        let local = handle.blocking_lock();
        read_access(&local)?;
        operation(&local, files)
    }

    /// The open file state of `vault`.
    fn files_of(&mut self, vault: VaultName) -> Result<&mut files::Files, AppError> {
        match vault {
            #[cfg(feature = "networked")]
            VaultName::Shared(shared) => self.session(shared)?.files_mut(),
            VaultName::Private => self.local.private_mut()?.file_layer_mut().files_mut(),
        }
    }

    /// The session of the shared vault `shared`, once every session followed
    /// its vault's own lifecycle.
    #[cfg(feature = "networked")]
    fn session(&mut self, shared: SharedRef) -> Result<&mut session::Session, AppError> {
        self.follow_session();
        self.local.shared_mut(shared)
    }

    /// A new home, open, with its private vault and no shared vault.
    fn create(
        &mut self,
        place: &vor_vault::location::Place,
        password: &vor_keys::Password,
    ) -> Result<(), AppError> {
        let home = self
            .vaults()
            .create(place, password, &self.provider.fresh_storage())
            .map_err(AppError::from)?;
        self.install(home, security_keys::Protecting::new_home())
    }

    /// Start a new shared vault in the open home, owned by this device, with
    /// the bridges its first network start takes. A home that already holds
    /// `MAX_SHARED_VAULTS` shared vaults refuses it.
    #[cfg(feature = "networked")]
    fn create_shared(&mut self, tor: &vor_onion::bridges::TorEntry) -> Result<(), AppError> {
        let provider = self.provider.fresh_storage();
        let (_, local) = self
            .local
            .home_mut()?
            .home
            .create_shared(provider, |local| bridges::save(local, tor))?;
        self.add_session(local)
    }

    /// Add the vault `invitation` names to the open home's shared vaults:
    /// the access request is kept before any transport may send it.
    #[cfg(feature = "networked")]
    fn join(
        &mut self,
        invitation: &Invitation,
        dispatch_within_seconds: vor_crypto::pairing::DispatchWindow,
        tor: &vor_onion::bridges::TorEntry,
    ) -> Result<(), AppError> {
        let provider = self.provider.fresh_storage();
        let (_, local) = self.local.home_mut()?.home.join_shared(
            invitation,
            dispatch_within_seconds,
            provider,
            |local| bridges::save(local, tor),
        )?;
        self.add_session(local)
    }

    /// Hold the session under the identity the home assigned on adoption.
    #[cfg(feature = "networked")]
    fn add_session(&mut self, local: LocalVault) -> Result<(), AppError> {
        let id = self
            .local
            .home()?
            .home
            .shared_id(local.group_id())
            .ok_or(AppError::NoSharedVault)?;
        let session = self.session_for(local)?;
        self.local
            .home_mut()?
            .shared
            .insert(SharedRef::from(id), session);
        Ok(())
    }

    /// The shared vaults of the open home, in order.
    #[cfg(feature = "networked")]
    pub(crate) fn shared_refs(&self) -> BTreeSet<SharedRef> {
        self.local.sessions().map(|(shared, _)| shared).collect()
    }

    /// Find the vault `password` belongs to. One its password alone
    /// unlocks opens now; one with security keys waits for a key or its
    /// recovery code, and any bridges to save wait with it.
    fn open(&mut self, password: &vor_keys::Password) -> Result<(), AppError> {
        let found = self
            .vaults()
            .unlock_with_maintenance(password, self.maintenance)
            .map_err(AppError::from)?;
        match found {
            vor_vault::location::Unlocking::Open(opened) => self.finish_open(*opened),
            vor_vault::location::Unlocking::NeedsFactor(unlock) => {
                self.hold(Slot::Unlocking(Box::new(security_keys::PendingOpen::Home(
                    unlock,
                ))));
                Ok(())
            }
        }
    }

    #[cfg(feature = "networked")]
    fn share(
        &mut self,
        shared: SharedRef,
        policy: &vor_core::admission::InvitationPolicy,
    ) -> Result<Reply, AppError> {
        self.local(shared)?.view().member_for_command()?;
        // An online vault hosts the invitation's address once its network is
        // ready.
        if !self.is_online(shared) {
            return Ok(Reply::Offline {
                action: NeedsNetwork::Share,
            });
        }
        let invitation = self
            .local(shared)?
            .state()
            .member_for_command()?
            .create_invitation(policy)
            .map_err(AppError::from)?;
        let invitation = invitation.encode().map_err(AppError::from)?;
        let qr_svg = Zeroizing::new(
            qr_svg(qrcode::EcLevel::Q, 360, &invitation).ok_or(AppError::InvitationRendering)?,
        );
        Ok(Reply::Invitation { invitation, qr_svg })
    }

    fn change_password(
        &mut self,
        password: &vor_keys::Password,
        new_password: &vor_keys::Password,
    ) -> Result<(), AppError> {
        let key = self.local.home()?.home.header_key();
        let protection = self
            .vaults()
            .change_password(&key, password, new_password, &self.provider)
            .map_err(AppError::from)?;
        self.set_protection(&protection);
        Ok(())
    }

    /// One change to the entries of `vault`.
    fn edit(
        &self,
        vault: VaultName,
        change: impl FnOnce(&mut vor_vault::Vault) -> Result<RevisionId, vor_vault::VaultError>,
    ) -> Result<(), AppError> {
        change(&mut *self.vault_of(vault)?.state().member_for_command()?)
            .map(drop)
            .map_err(AppError::from)
    }

    /// Save `value`, its kept fields filled from the version of `key` that
    /// `keep` names, the one the draft started from. The write still
    /// replaces exactly the reviewed set `expected`, compared with the
    /// entry's current one as it is written.
    /// Save `draft` as `key`'s new version, each field `keep` names kept
    /// from the reviewed version it names. With files to `attach`, the
    /// version is written once they are encrypted, each one an attachment
    /// field of it.
    fn set_value(
        &mut self,
        vault: VaultName,
        key: vor_core::vault::EntryPath,
        draft: values::Draft,
        keep: Option<&values::Keep>,
        attach: Vec<files::Attach>,
        expected: BTreeSet<RevisionId>,
    ) -> Result<Option<Reply>, AppError> {
        let document = match keep {
            None => draft.into_document(None)?,
            Some(keep) => {
                let saved = self.document_of(vault, keep.from, |name| {
                    if *name == key {
                        Ok(())
                    } else {
                        Err(Refusal::KeptElsewhere.into())
                    }
                })?;
                draft.into_document(Some(&saved))?
            }
        };
        let encoded = values::checked(&key, &document)?;
        if attach.is_empty() {
            drop(document);
            self.write_value(vault, &key, encoded, &expected)?;
            return Ok(None);
        }
        drop(encoded);
        // Each attachment takes a name of its own.
        let mut named = BTreeSet::new();
        if !attach
            .iter()
            .all(|file| !document.names(file.field.as_str()) && named.insert(file.field.as_str()))
        {
            return Err(Refusal::KeptField.into());
        }
        let (fields, sources): (Vec<_>, Vec<_>) = attach
            .into_iter()
            .map(|files::Attach { field, source }| (field, files::FileSource::Path(source)))
            .unzip();
        self.set_file(
            FileTarget::of(vault),
            files::SetFile::attaching(key, expected, document, fields, sources),
        )
        .map(Some)
    }

    fn write_value(
        &self,
        vault: VaultName,
        key: &vor_core::vault::EntryPath,
        value: vor_core::vault::EntryValue,
        expected: &BTreeSet<RevisionId>,
    ) -> Result<(), AppError> {
        self.edit(vault, |engine| {
            engine.write(key, EntryContent::Value(value), expected)
        })
    }

    /// The plan of what `ask` approves in `vault`, shown for approval on a
    /// home that governs it.
    pub(crate) fn plan_for(
        &mut self,
        vault: VaultName,
        ask: &vor_vault::approve::Ask,
    ) -> Result<Option<Reply>, AppError> {
        let plan = {
            let mut local = self.vault_of(vault)?;
            let mut engine = local.state().member_for_command()?;
            self.require_governed(&engine)?;
            let plan = engine
                .plan(std::slice::from_ref(ask))
                .map_err(AppError::from)?;
            // What the vault's state already settles needs no approval:
            // the vault acts on it now, as after an exchange.
            if plan.is_none() {
                engine.act_now().map_err(AppError::from)?;
            }
            plan
        };
        self.show(plan, vault, approve::After::Publish(vault))
    }

    /// Refuse, as only the owner's to do, a change of a vault this home
    /// does not govern.
    pub(crate) fn require_governed(&self, vault: &vor_vault::Vault) -> Result<(), AppError> {
        if self.governs(vault)? {
            Ok(())
        } else {
            Err(vor_vault::VaultError::OwnerOnly(vor_vault::OwnerAction::Membership).into())
        }
    }

    /// Whether this home's authority approves for `vault`.
    pub(crate) fn governs(&self, vault: &vor_vault::Vault) -> Result<bool, AppError> {
        let home = &self.local.home()?.home;
        Ok(home.governs(vault.group_id(), vault.authority()))
    }

    /// Copy the version `revision` of `from` into `to`, another vault of the
    /// home, as `key`, by the one path every copy takes: the version becomes
    /// an entry copy bundle this home seals to itself, carried in memory,
    /// taken in and checked as every bundle is, and applied. A document's
    /// value is written at once, as a new entry with no tie to the one it
    /// came from; a stored file streams from `from`'s encrypted storage
    /// through the bundle's records into `to`'s own, one record at a time,
    /// free, and its entry is written once that is done.
    #[cfg(feature = "networked")]
    fn copy_entry(
        &mut self,
        CopyEntry {
            from,
            to,
            revision,
            key,
            expected,
        }: CopyEntry,
    ) -> Result<Option<Reply>, AppError> {
        use vor_bundle::Courier as _;
        if from == to {
            return Err(AppError::CopyIntoItself);
        }
        let body = vor_bundle::Body::EntryCopy(self.entry_copy(from, revision)?);
        let keys = bundles::keys(&self.local.home()?.home);
        let signed = vor_bundle::sign(&keys, keys.public(), body, &self.provider)?;
        let sealed = self.sealed(&signed)?;
        let carried = vor_bundle::InMemory.unpack(vor_bundle::InMemory.pack(sealed)?)?;
        let (id, taken) = self.take_in(carried)?;
        let bundles::Taken::Entry { copy, .. } = taken else {
            return Err(vor_bundle::BundleError::Malformed.into());
        };
        self.apply_entry(
            id,
            copy,
            bundles::Destination {
                vault: to,
                key,
                expected,
            },
        )
    }

    /// The version `revision` of `vault` as an entry copy: its document's
    /// text fields, and each file it holds that this device stores, named
    /// by its size and digest and read from encrypted storage each time the
    /// bundle is carried ([`Self::sealed`]).
    fn entry_copy(
        &self,
        vault: VaultName,
        revision: RevisionId,
    ) -> Result<vor_bundle::EntryCopy<bundles::StoredFile>, AppError> {
        let (name, document) = {
            let local = self.vault_of(vault)?;
            let entry = read_access(&local)?
                .reveal(revision)
                .map_err(AppError::from)?;
            let value = entry.content().value().ok_or(AppError::DeletedVersion)?;
            match values::classify(entry.name(), value) {
                values::Value::Document(document) => (entry.name().clone(), document),
                values::Value::Holdings => return Err(AppError::HoldingsEntry),
                values::Value::Damaged => return Err(AppError::DamagedVersion),
            }
        };
        let attachments: Vec<_> = document
            .attachments()
            .into_iter()
            .map(|(field, signed)| (field.clone(), signed))
            .collect();
        let mut text = document;
        for (field, _) in &attachments {
            text = text.without(field.as_str());
        }
        let encoded = text.encode()?;
        drop(text);
        let value = Zeroizing::new(
            String::from_utf8(encoded.as_bytes().to_vec()).map_err(|_| AppError::DamagedVersion)?,
        );
        let mut copied = Vec::with_capacity(attachments.len());
        if !attachments.is_empty() {
            let local = self.vault_of(vault)?;
            let layer = self.file_layer(vault)?;
            let layer = layer.files_or_fault()?;
            for (field, signed) in attachments {
                let file = signed.id();
                let facts = layer.stored_facts(&local, revision, file)?;
                copied.push(vor_bundle::Attachment::new(
                    field.into_inner(),
                    facts.name().as_str().to_owned(),
                    facts.size(),
                    facts.sha256(),
                    bundles::StoredFile {
                        vault,
                        revision,
                        file,
                    },
                )?);
            }
        }
        Ok(vor_bundle::EntryCopy::new(name, value, copied)?)
    }

    /// One stream of the bundle `signed`, sealed afresh, each file it
    /// carries read from this device's encrypted storage one record at a
    /// time as the stream is read.
    fn sealed(
        &self,
        signed: &vor_bundle::Signed<bundles::StoredFile>,
    ) -> Result<vor_bundle::Sealed, AppError> {
        signed.stream(
            |stored: &bundles::StoredFile| -> Result<Box<dyn std::io::Read + Send>, AppError> {
                let local = self.vault_of(stored.vault)?;
                let layer = self.file_layer(stored.vault)?;
                Ok(layer
                    .files_or_fault()?
                    .stored_source(&local, stored.revision, stored.file)?
                    .into_reader())
            },
            &self.provider,
        )
    }

    /// The bundle `bundle` decodes to once it checks out as every bundle
    /// must ([`vor_bundle::receive`]): the one way a bundle comes into
    /// this home. One this home already applied is refused. An entry
    /// copy's files are read from the rest of `bundle` as it applies.
    fn take_in(
        &mut self,
        bundle: vor_bundle::BundleStream,
    ) -> Result<(vor_bundle::BundleId, bundles::Taken), AppError> {
        let (id, taken) = {
            let home = &self.local.home()?.home;
            let keys = bundles::keys(home);
            let pairings = bundles::pairings(home)?;
            bundles::Taken::of(
                vor_bundle::receive(&keys, &pairings, bundle)?,
                keys.public(),
            )?
        };
        self.unapplied(id)?;
        Ok((id, taken))
    }

    /// That no vault of this home applied the bundle `id`, and no file job
    /// is applying it now: the one check that a bundle applies at most once.
    fn unapplied(&mut self, id: vor_bundle::BundleId) -> Result<(), AppError> {
        if let Some((vault, job)) = self.local.home()?.bundles.applying_job(id) {
            let running = matches!(
                self.files_of(vault).and_then(|files| files.status(job)),
                Ok(files::FileJobStatus::Sharing(
                    files::SharingStatus::Starting | files::SharingStatus::Running(_)
                ))
            );
            if running {
                return Err(AppError::BundleApplying);
            }
            self.local.home_mut()?.bundles.finished(id);
        }
        for vault in self.vault_names() {
            if bundles::applied_in(&*self.vault_of(vault)?, id)? {
                return Err(AppError::BundleApplied);
            }
        }
        Ok(())
    }

    /// Every vault of the open home, the private vault first.
    #[cfg(feature = "networked")]
    fn vault_names(&self) -> Vec<VaultName> {
        std::iter::once(VaultName::Private)
            .chain(self.shared_refs().into_iter().map(VaultName::Shared))
            .collect()
    }

    /// Every vault of the open home: its private vault.
    #[cfg(not(feature = "networked"))]
    fn vault_names(&self) -> Vec<VaultName> {
        self.local
            .is_open()
            .then_some(VaultName::Private)
            .into_iter()
            .collect()
    }

    /// Apply the entry copy `copy`, from the bundle `id`, into `destination`:
    /// the one path a copy on this computer and one from a paired computer
    /// both take. The bundle is recorded applied in the same transaction
    /// that writes its entry.
    fn apply_entry(
        &mut self,
        id: vor_bundle::BundleId,
        copy: bundles::CopiedEntry,
        bundles::Destination {
            vault,
            key,
            expected,
        }: bundles::Destination,
    ) -> Result<Option<Reply>, AppError> {
        let (document, copied) = copy.into_parts();
        if copied.is_empty() {
            let encoded = document.encode()?;
            drop(document);
            self.edit(vault, |engine| {
                engine.write_with_extension(
                    &key,
                    EntryContent::Value(encoded),
                    &expected,
                    bundles::NAMESPACE,
                    &mut |write| bundles::record(write, &id),
                )
            })?;
            return Ok(None);
        }
        let (fields, sources): (Vec<_>, Vec<_>) = copied
            .into_iter()
            .map(|file| {
                let source = files::FileSource::Copied {
                    name: file.name,
                    source: file.source,
                };
                (file.field, source)
            })
            .unzip();
        let reply = self.set_file(
            FileTarget::of(vault),
            files::SetFile::attaching(key, expected, document, fields, sources).applying(id),
        )?;
        if let Reply::FileJob { job, .. } = &reply {
            self.local.home_mut()?.bundles.applying(id, vault, *job);
        }
        Ok(Some(reply))
    }

    /// Apply one inbox bundle. One that fails to apply waits in the inbox
    /// again.
    fn apply_bundle(
        &mut self,
        bundles::Apply { bundle, into }: bundles::Apply,
    ) -> Result<Option<Reply>, AppError> {
        self.unapplied(bundle)?;
        let incoming = self.local.home_mut()?.bundles.take(bundle)?;
        let kept = incoming.clone();
        let applied = match (incoming, into) {
            (bundles::Incoming::Entry { from, source, .. }, Some(destination)) => {
                self.apply_waiting(bundle, from, &source, destination)
            }
            (bundles::Incoming::Entry { .. }, None) => Err(AppError::BundleDestination),
            (bundles::Incoming::Offer { from }, None) => {
                self.accept_pairing(bundle, &from).map(Some)
            }
            (bundles::Incoming::Accept { from }, None) => {
                self.pairing_answered(bundle, &from).map(Some)
            }
            (
                bundles::Incoming::PruneRequest {
                    from,
                    group,
                    shared_id,
                    observed,
                },
                None,
            ) => self
                .review_prune_request(bundle, from, group, shared_id, observed)
                .map(Some),
            (
                bundles::Incoming::ApprovalRequest {
                    from,
                    group,
                    shared_id,
                    asked,
                    owed,
                    ..
                },
                None,
            ) => self
                .approve_request(bundle, from, (group, shared_id), (*asked, owed))
                .map(Some),
            #[cfg(feature = "networked")]
            (
                bundles::Incoming::Approval {
                    from,
                    shared,
                    approval,
                    observed,
                },
                None,
            ) => self
                .take_signed_plan(bundle, from, shared, &approval, observed)
                .map(Some),
            (
                bundles::Incoming::Offer { .. }
                | bundles::Incoming::Accept { .. }
                | bundles::Incoming::ApprovalRequest { .. }
                | bundles::Incoming::PruneRequest { .. },
                Some(_),
            ) => Err(AppError::BundleNotAnEntry),
            #[cfg(feature = "networked")]
            (bundles::Incoming::Approval { .. }, Some(_)) => Err(AppError::BundleNotAnEntry),
        };
        if applied.is_err() {
            self.local.home_mut()?.bundles.take_in(bundle, kept);
        }
        applied
    }

    /// Apply the entry copy `id` from `from`, read again from `source` as it
    /// applies: taken in and checked as every bundle is, its files read
    /// from the bundle record by record. A source that now holds another
    /// bundle applies nothing.
    fn apply_waiting(
        &mut self,
        id: vor_bundle::BundleId,
        from: bundles::Sender,
        source: &bundles::Source,
        destination: bundles::Destination,
    ) -> Result<Option<Reply>, AppError> {
        match self.take_in(source.open()?)? {
            (read, bundles::Taken::Entry { from: sender, copy })
                if read == id && sender == from =>
            {
                self.apply_entry(id, copy, destination)
            }
            _ => Err(AppError::BundleChanged),
        }
    }

    /// Answer the pairing offer `id` of the home whose key is `from`: keep
    /// its key for the person to compare, and put this home's answer in
    /// the outbox.
    fn accept_pairing(
        &mut self,
        id: vor_bundle::BundleId,
        from: &vor_bundle::BundleKey,
    ) -> Result<Reply, AppError> {
        let provider = self.provider.fresh_storage();
        let open = self.local.home_mut()?;
        let keys = bundles::keys(&open.home);
        let mut pairings = bundles::pairings(&open.home)?;
        pairings.compare(
            keys.public(),
            from.clone(),
            vor_bundle::PairingCode::derive(from, keys.public()),
        )?;
        let answer =
            vor_bundle::sign(&keys, from, vor_bundle::Body::PairingAccept, &self.provider)?;
        bundles::save(&mut open.home, pairings, &provider)?;
        open.bundles.answer(from.id(), answer);
        bundles::record_applied(&open.private.vault(), id)?;
        self.computers()
    }

    /// Keep the key of the home whose answer `id`, from `from`, came back
    /// to this home's pairing offer, for the person to compare.
    fn pairing_answered(
        &mut self,
        id: vor_bundle::BundleId,
        from: &vor_bundle::BundleKey,
    ) -> Result<Reply, AppError> {
        let provider = self.provider.fresh_storage();
        let open = self.local.home_mut()?;
        let keys = bundles::keys(&open.home);
        let mut pairings = bundles::pairings(&open.home)?;
        pairings.compare(
            keys.public(),
            from.clone(),
            vor_bundle::PairingCode::derive(keys.public(), from),
        )?;
        bundles::save(&mut open.home, pairings, &provider)?;
        bundles::record_applied(&open.private.vault(), id)?;
        self.computers()
    }

    /// A pairing offer of this home's bundle key, in the outbox.
    fn pair_computer(&mut self) -> Result<Reply, AppError> {
        let open = self.local.home_mut()?;
        let keys = bundles::keys(&open.home);
        let offer = vor_bundle::offer(&keys, &self.provider)?;
        open.bundles.offer(offer);
        self.inbox_and_outbox()
    }

    /// Take in the bundle `from` holds; it waits in the inbox. An entry
    /// copy's files are read from `from` again, record by record, as it
    /// applies.
    fn receive_bundle(&mut self, from: bundles::Source) -> Result<Reply, AppError> {
        let (id, taken) = self.take_in(from.open()?)?;
        let incoming = match taken {
            bundles::Taken::PruneRequest { from, request } => {
                self.prune_request_waiting(from, *request)?
            }
            bundles::Taken::PolicyHistory { from, policy } => {
                return self.receive_policy_history(from, &policy)
            }
            #[cfg(feature = "networked")]
            bundles::Taken::PolicyObserved {
                from,
                group,
                observed,
            } => return self.receive_policy_observed(from, group, observed),
            bundles::Taken::Offer { from } => bundles::Incoming::Offer { from },
            bundles::Taken::Accept { from } => bundles::Incoming::Accept { from },
            bundles::Taken::Entry { from: sender, copy } => {
                bundles::Incoming::entry(sender, copy, from)
            }
            bundles::Taken::ApprovalRequest {
                from,
                request,
                policy,
            } => self.approval_request_waiting(from, &request, &policy)?,
            #[cfg(feature = "networked")]
            bundles::Taken::Approval {
                from,
                approval,
                observed,
            } => self.approval_waiting(from, *approval, observed)?,
        };
        self.local.home_mut()?.bundles.take_in(id, incoming);
        self.inbox_and_outbox()
    }

    /// Save the outbox bundle `bundle` in `directory`, such as a drive.
    fn save_bundle(
        &self,
        bundle: vor_bundle::BundleId,
        directory: PathBuf,
    ) -> Result<Reply, AppError> {
        use vor_bundle::Courier as _;
        let sealed = self.sealed(self.local.home()?.bundles.outgoing(bundle)?)?;
        let path = bundles::DriveFile { folder: directory }.pack(sealed)?;
        Ok(Reply::SavedBundle { path })
    }

    /// The QR codes of the outbox bundle `bundle`.
    fn show_bundle(&self, bundle: vor_bundle::BundleId) -> Result<Reply, AppError> {
        use vor_bundle::Courier as _;
        let sealed = self.sealed(self.local.home()?.bundles.outgoing(bundle)?)?;
        let frames = vor_bundle::QrSequence
            .pack(sealed)?
            .iter()
            .map(|frame| qr_svg(qrcode::EcLevel::M, 360, frame).ok_or(AppError::BundleRendering))
            .collect::<Result<_, _>>()?;
        Ok(Reply::BundleFrames { frames })
    }

    /// The person compared the pairing code of `computer` on both screens
    /// and named it `name`.
    fn mark_paired(
        &mut self,
        computer: vor_bundle::BundleKeyId,
        name: vor_bundle::ComputerName,
    ) -> Result<Reply, AppError> {
        let provider = self.provider.fresh_storage();
        let open = self.local.home_mut()?;
        let mut pairings = bundles::pairings(&open.home)?;
        pairings.confirm(&computer, name)?;
        bundles::save(&mut open.home, pairings, &provider)?;
        self.computers()
    }

    /// Forget the paired computer `computer`, and every bundle from it or
    /// for it.
    fn unpair(&mut self, computer: vor_bundle::BundleKeyId) -> Result<Reply, AppError> {
        let provider = self.provider.fresh_storage();
        let open = self.local.home_mut()?;
        let mut pairings = bundles::pairings(&open.home)?;
        pairings.remove(&computer)?;
        bundles::save(&mut open.home, pairings, &provider)?;
        // A later pairing with this same home cannot revive an old review or
        // the fresh proof retained for its prepared confirmation.
        if open
            .shown
            .as_ref()
            .is_some_and(|shown| shown.for_computer(computer))
        {
            open.shown = None;
        }
        open.bundles.unpaired(computer);
        self.computers()
    }

    /// The version `revision` of `vault`, as an entry copy for the paired
    /// computer `computer`, in the outbox.
    fn send_entry(
        &mut self,
        vault: VaultName,
        revision: RevisionId,
        computer: vor_bundle::BundleKeyId,
    ) -> Result<Reply, AppError> {
        let to = bundles::pairings(&self.local.home()?.home)?
            .paired(&computer)
            .cloned()
            .ok_or(vor_bundle::PairingError::Unknown)?;
        let copy = self.entry_copy(vault, revision)?;
        let (name, files) = (copy.name().clone(), copy.attachments().len());
        let keys = bundles::keys(&self.local.home()?.home);
        let signed = vor_bundle::sign(
            &keys,
            &to,
            vor_bundle::Body::EntryCopy(copy),
            &self.provider,
        )?;
        self.local
            .home_mut()?
            .bundles
            .send_copy(computer, &name, files, signed);
        self.inbox_and_outbox()
    }

    /// The computers this home exchanged keys with.
    fn computers(&self) -> Result<Reply, AppError> {
        Ok(Reply::Computers {
            computers: bundles::computers(&self.local.home()?.home)?,
        })
    }

    /// The home's inbox and outbox, each bundle in plain words.
    fn inbox_and_outbox(&self) -> Result<Reply, AppError> {
        let open = self.local.home()?;
        Ok(Reply::Bundles {
            bundles: open.bundles.reply(&bundles::pairings(&open.home)?),
        })
    }

    fn delete(
        &self,
        vault: VaultName,
        key: &vor_core::vault::EntryPath,
        expected: &BTreeSet<RevisionId>,
    ) -> Result<(), AppError> {
        self.edit(vault, |engine| {
            engine.write(key, EntryContent::Tombstone, expected)
        })
    }

    #[cfg(feature = "networked")]
    fn member(
        &mut self,
        shared: SharedRef,
        command: members::Command,
    ) -> Result<Option<Reply>, AppError> {
        self.members(shared, command).map(Some)
    }

    /// Erase `erase` of `key` from this device alone.
    fn erase(
        &self,
        vault: VaultName,
        key: &vor_core::vault::EntryPath,
        erase: &Erase,
    ) -> Result<(), AppError> {
        self.change_history(vault, |engine| engine.erase(key, erase))
    }

    /// Keep the history of `key`, a deletion someone else made, once its
    /// current versions are exactly `expected`.
    fn keep_history(
        &self,
        vault: VaultName,
        key: &vor_core::vault::EntryPath,
        expected: &BTreeSet<RevisionId>,
    ) -> Result<(), AppError> {
        self.change_history(vault, |engine| engine.keep_history(key, expected))
    }

    pub(crate) fn change_history(
        &self,
        vault: VaultName,
        change: impl FnOnce(&mut vor_vault::Vault) -> Result<(), vor_vault::VaultError>,
    ) -> Result<(), AppError> {
        change(&mut *self.vault_of(vault)?.state().member_for_command()?).map_err(AppError::from)
    }

    /// What `retention` would remove from `vault` now, with its version
    /// limit as it stands.
    fn retention_preview(
        &self,
        vault: VaultName,
        retention: RetentionKept,
    ) -> Result<Reply, AppError> {
        let local = self.vault_of(vault)?;
        let access = read_access(&local)?;
        let removal = access
            .removed_by(vor_vault::history::HistoryRules {
                versions: access.version_limit(),
                retention: retention.into(),
            })
            .map_err(AppError::from)?;
        Ok(Reply::RetentionPreview {
            versions: removal.versions,
            entries: removal.entries,
        })
    }

    /// Apply each unlocked vault's history rules on this device: the
    /// local sweep (`history_sweep`). It touches no network and keeps no
    /// engine between runs; a vault that is locked or not yet a member is
    /// left for the next run.
    pub(crate) fn settle_histories(&self) {
        let Ok(open) = self.local.home() else {
            return;
        };
        #[cfg(feature = "networked")]
        let shared: Vec<VaultName> = open.shared.keys().copied().map(VaultName::Shared).collect();
        #[cfg(not(feature = "networked"))]
        let shared: Vec<VaultName> = {
            let _ = open;
            Vec::new()
        };
        for vault in std::iter::once(VaultName::Private).chain(shared) {
            if self
                .change_history(vault, vor_vault::Vault::settle_history)
                .is_err()
            {
                tracing::warn!(target: "vor_app", "a vault's history sweep waits for the next run");
            }
        }
    }

    /// One file job's status.
    fn file_job_status(&self, vault: VaultName, job: FileJobId) -> Result<Reply, AppError> {
        read_access(&*self.vault_of(vault)?)?;
        let files = self.file_layer(vault)?.files_or_fault()?;
        Ok(Reply::FileJob {
            job,
            status: files.status(job)?,
        })
    }

    /// The document `revision` of `vault` holds.
    fn document(
        &self,
        vault: VaultName,
        revision: RevisionId,
    ) -> Result<values::Document, AppError> {
        self.document_of(vault, revision, |_| Ok(()))
    }

    /// The document `revision` of `vault` holds, once `check` accepts the
    /// key it is a version of.
    fn document_of(
        &self,
        vault: VaultName,
        revision: RevisionId,
        check: impl FnOnce(&vor_core::vault::EntryPath) -> Result<(), AppError>,
    ) -> Result<values::Document, AppError> {
        let entry = read_access(&*self.vault_of(vault)?)?
            .reveal(revision)
            .map_err(AppError::from)?;
        check(entry.name())?;
        let value = entry.content().value().ok_or(AppError::DeletedVersion)?;
        match values::classify(entry.name(), value) {
            values::Value::Document(value) => Ok(value),
            values::Value::Holdings => Err(AppError::HoldingsEntry),
            values::Value::Damaged => Err(AppError::DamagedVersion),
        }
    }

    /// What `revision` holds: its fields in order, each plain one with its
    /// text and every secret one by name and kind alone, and its files.
    fn entry(&self, vault: VaultName, revision: RevisionId) -> Result<Reply, AppError> {
        let local = self.vault_of(vault)?;
        let entry = read_access(&local)?
            .reveal(revision)
            .map_err(AppError::from)?;
        let value = entry.content().value().ok_or(AppError::DeletedVersion)?;
        let files = self.file_layer(vault)?;
        let files = files.files();
        let shape = match values::classify(entry.name(), value) {
            values::Value::Damaged => return Err(AppError::DamagedVersion),
            values::Value::Holdings => return Err(AppError::HoldingsEntry),
            values::Value::Document(document) => EntryShape::Fields {
                fields: document.fields().iter().map(FieldReply::of).collect(),
                files: document
                    .attachments()
                    .into_iter()
                    .map(|(name, signed)| {
                        Ok(FileReply {
                            name: name.as_str().to_owned(),
                            file: file_summary(files, &signed)?,
                        })
                    })
                    .collect::<Result<_, AppError>>()?,
            },
        };
        Ok(Reply::Entry { shape })
    }

    /// Reveal exactly one named field's text; files remain opaque.
    fn reveal(
        &self,
        vault: VaultName,
        revision: RevisionId,
        field: &values::Text,
    ) -> Result<Reply, AppError> {
        let document = self.document(vault, revision)?;
        // A JSON field shows laid out for reading.
        let value = document
            .field(field.as_str())
            .map(|found| match found.kind() {
                values::Kind::Json => values::pretty_json(found.value()),
                values::Kind::Plain | values::Kind::Secret | values::Kind::Totp => {
                    Zeroizing::new(found.value().to_owned())
                }
            })
            .ok_or(AppError::NoSuchField)?;
        Ok(Reply::Field { value })
    }

    /// The code of `revision`'s one-time code field at the provider's time.
    fn totp(&self, vault: VaultName, revision: RevisionId) -> Result<Reply, AppError> {
        let document = self.document(vault, revision)?;
        let Some(secret) = document
            .totp()
            .map(values::Field::value)
            .filter(|secret| !secret.trim().is_empty())
        else {
            return Ok(Reply::Totp {
                totp: TotpReply::Absent,
            });
        };
        let code = totp::Totp::parse(secret)?.code(self.provider.unix_seconds()?.as_secs());
        Ok(Reply::Totp {
            totp: TotpReply::Code {
                code: code.code,
                remaining: code.remaining,
                period: code.period,
            },
        })
    }

    /// Current entries whose key paths or plain fields match, never a
    /// secret field: the private vault's, then each shared vault's this
    /// device can read, one section per vault.
    fn search(&self, query: &fields::Query) -> Result<Reply, AppError> {
        let private = self.local.private()?.vault();
        let first = MatchSection {
            vault: VaultName::Private,
            keys: matching_keys(&read_access(&private)?, query)?,
        };
        drop(private);
        #[cfg(feature = "networked")]
        let shared = self.shared_matches(query)?;
        #[cfg(not(feature = "networked"))]
        let shared = Vec::new();
        let sections = std::iter::once(first).chain(shared).collect();
        Ok(Reply::Matches { sections })
    }

    /// One section for each shared vault this device can read.
    #[cfg(feature = "networked")]
    fn shared_matches(&self, query: &fields::Query) -> Result<Vec<MatchSection>, AppError> {
        let mut sections = Vec::new();
        for (shared, session) in self.local.sessions() {
            let local = session.vault();
            if let Ok(access) = read_access(&local) {
                sections.push(MatchSection {
                    vault: VaultName::Shared(shared),
                    keys: matching_keys(&access, query)?,
                });
            }
        }
        Ok(sections)
    }

    /// Entry metadata for the list, with each entry's plain fields.
    fn summaries(&self, vault: VaultName) -> Result<Reply, AppError> {
        let local = self.vault_of(vault)?;
        let access = read_access(&local)?;
        let mut entries = Vec::new();
        for entry in access.directory()? {
            if is_holdings(&access, entry.name()) {
                continue;
            }
            let mut shown = entry.versions().shown();
            let saved = match (shown.next(), shown.next()) {
                (Some(version), None) => {
                    Some(access.reveal(version.revision())?.authorship().saved())
                }
                _ => None,
            };
            let fields = row_fields(&access, &entry)?;
            entries.push(SummaryReply {
                key: entry.name().as_str().to_owned(),
                saved,
                plain: fields.plain,
                hidden: fields.hidden,
            });
        }
        Ok(Reply::Summaries { entries })
    }

    /// Bring each shared vault's own lifecycle into its session
    /// (`Session::follow`): a granted join, a lock or a copy.
    #[cfg(feature = "networked")]
    fn follow_session(&mut self) {
        let runtime = self.runtime.clone();
        for session in self.local.sessions_mut() {
            session.follow(&runtime);
        }
    }

    /// Every version `key` of `vault` keeps, with what each holds.
    fn history(
        &self,
        vault: VaultName,
        key: &vor_core::vault::EntryPath,
    ) -> Result<Reply, AppError> {
        let local = self.vault_of(vault)?;
        let access = read_access(&local)?;
        let history = access.history(key).map_err(AppError::from)?;
        Ok(Reply::History {
            key: key.as_str().to_owned(),
            versions: history
                .versions
                .iter()
                .map(|version| history_reply(&access, version))
                .collect::<Result<_, _>>()?,
            removed: history.removed,
            erased: history.erased,
        })
    }

    /// The directory reply: whether the home is open, and once it is, how
    /// it is kept, its private vault, and each shared vault with its own
    /// network. Each vault's entries are `unchanged` when built from the
    /// generation `since` names for it.
    pub(crate) fn directory(&self, since: &Since) -> Result<Reply, AppError> {
        let vault = match &self.local {
            Slot::Empty => VaultReply::Closed,
            Slot::Locked => VaultReply::Locked,
            Slot::StoreLost => VaultReply::StoreLost,
            Slot::Unlocking(pending) => VaultReply::NeedsFactor(pending.reply()),
            Slot::Open(open) => VaultReply::Open(Box::new(OpenReply {
                storage: open.home.storage().into(),
                protection: (&open.protection).into(),
                auto_lock_minutes: auto_lock::load(&open.home)?,
                appearance: appearance::load(&open.home)?,
                #[cfg(feature = "networked")]
                cleaner: cleaner::load(&open.home)?.cleaner().cloned(),
                private: private_reply(&open.private, since.get(&VaultName::Private).copied())?,
                #[cfg(feature = "networked")]
                shared: open
                    .shared
                    .iter()
                    .map(|(shared, session)| {
                        shared_reply(
                            *shared,
                            session,
                            since.get(&VaultName::Shared(*shared)).copied(),
                        )
                    })
                    .collect::<Result<_, _>>()?,
                #[cfg(not(feature = "networked"))]
                retained_shared_access: !open.home.has_shared()
                    && open.home.retained_shared_recovery()?.is_some(),
            })),
        };
        Ok(Reply::Directory { vault })
    }
}

/// The read grant of one command on `local`: the one check, shared by every
/// command, that this device is a current member allowed to read secrets.
pub(crate) fn read_access(local: &LocalVault) -> Result<vor_vault::VaultAccess<'_>, AppError> {
    Ok(local.view().member_for_command()?.access()?)
}

/// The current keys of one vault whose key path holds `query`, in key
/// order, read without any field value.
/// Whether directory row `name` is a member's holdings entry, which the
/// file layer keeps and no listing shows the person.
fn is_holdings(access: &vor_vault::VaultAccess<'_>, name: &vor_core::vault::EntryPath) -> bool {
    vor_files::payload::holdings_device(name).is_some_and(|device| access.is_member(device))
}

fn matching_keys(
    access: &vor_vault::VaultAccess<'_>,
    query: &fields::Query,
) -> Result<Vec<String>, AppError> {
    let mut keys = Vec::new();
    for entry in access.directory()? {
        if is_holdings(access, entry.name()) {
            continue;
        }
        let found = query.matches(entry.name().as_str())
            || row_fields(access, &entry)?
                .plain
                .iter()
                .any(|field| query.matches(&field.value));
        if found {
            keys.push(entry.name().as_str().to_owned());
        }
    }
    Ok(keys)
}

/// What a list row and search read of the one version an entry shows:
/// its plain fields with their text, and its hidden fields by name and kind.
#[derive(Default)]
struct RowFields {
    plain: Vec<PlainField>,
    hidden: Vec<HiddenField>,
}

/// The fields of the one version `entry` shows, in order: none for a
/// conflict, a deletion or a damaged version. A hidden field's text is
/// never read into the row.
fn row_fields(
    access: &vor_vault::VaultAccess<'_>,
    entry: &vor_vault::directory::DirectoryEntry,
) -> Result<RowFields, AppError> {
    let mut shown = entry.versions().shown();
    let (Some(version), None) = (shown.next(), shown.next()) else {
        return Ok(RowFields::default());
    };
    let revealed = access.reveal(version.revision())?;
    let Some(value) = revealed.content().value() else {
        return Ok(RowFields::default());
    };
    let values::Value::Document(document) = values::classify(revealed.name(), value) else {
        return Ok(RowFields::default());
    };
    let mut fields = RowFields::default();
    for field in document.fields() {
        let name = field.name().as_str().to_owned();
        match field.kind() {
            values::Kind::Plain => fields.plain.push(PlainField {
                name,
                value: Zeroizing::new(field.value().to_owned()),
            }),
            kind => fields.hidden.push(HiddenField { name, kind }),
        }
    }
    Ok(fields)
}

/// `text` as an SVG QR code at `level`, at least `side` pixels square, for a
/// scanner; `None` when it does not fit one.
pub(crate) fn qr_svg(level: qrcode::EcLevel, side: u32, text: &str) -> Option<String> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), level).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color>()
            .min_dimensions(side, side)
            .build(),
    )
}

/// The generation a vault's entries are at, with its file state's, and the
/// entries: `unchanged` when a reply built from `since` already holds them.
fn entries_since(
    access: &vor_vault::VaultAccess<'_>,
    files: Option<&files::Files>,
    since: Option<EntriesGeneration>,
) -> Result<(EntriesGeneration, Entries), AppError> {
    let generation = EntriesGeneration {
        vault: access.generation().map_err(AppError::from)?.get(),
        files: files.map(files::Files::stored_generation).transpose()?,
    };
    let entries = if !access.reads_now() {
        Entries::AwaitingKeys(AwaitingKeys::AwaitingKeys)
    } else if since == Some(generation) {
        Entries::Unchanged(Unchanged::Unchanged)
    } else {
        Entries::Rows(directory_rows(access, files)?)
    };
    Ok((generation, entries))
}

/// The private vault's entries and file jobs; its entries are `unchanged`
/// when built from `since`.
fn private_reply(
    private: &private::PrivateVault,
    since: Option<EntriesGeneration>,
) -> Result<PrivateReply, AppError> {
    let local = private.vault();
    let access = read_access(&local)?;
    let files = private.file_layer().files();
    if let Some(files) = files {
        files.cleanup(&access, true)?;
    }
    let (generation, entries) = entries_since(&access, files, since)?;
    Ok(PrivateReply {
        file_jobs: files.map_or_else(Vec::new, files::Files::snapshot),
        generation,
        entries,
    })
}

/// Whether `toggle` belongs to an unlocked vault, rather than also to one
/// still joining.
#[cfg(feature = "networked")]
const fn toggle_needs_membership(toggle: vor_vault::Toggle) -> bool {
    match toggle {
        vor_vault::Toggle::AutoSync
        | vor_vault::Toggle::AutoDownload
        | vor_vault::Toggle::HelpShare => true,
        vor_vault::Toggle::OnlineOnOpen => false,
    }
}

/// The open vault's toggles: every one for a member, and for a joining
/// vault only those that need no membership.
#[cfg(feature = "networked")]
fn toggles(local: &LocalVault, member: bool) -> Result<Toggles, AppError> {
    vor_vault::Toggle::ALL
        .into_iter()
        .filter(|toggle| member || !toggle_needs_membership(*toggle))
        .map(|toggle| {
            Ok((
                toggle.name(),
                local.toggle(toggle)? == vor_vault::Switch::On,
            ))
        })
        .collect()
}

/// Each toggle by its name, and whether it is on.
#[cfg(feature = "networked")]
pub type Toggles = BTreeMap<&'static str, bool>;

/// A toggle, by the name it is kept under.
#[cfg(feature = "networked")]
fn decode_toggle<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<vor_vault::Toggle, D::Error> {
    let name = String::deserialize(decoder)?;
    vor_vault::Toggle::ALL
        .into_iter()
        .find(|toggle| toggle.name() == name)
        .ok_or_else(|| {
            serde::de::Error::unknown_variant(
                &name,
                &["auto_download", "help_share", "auto_sync", "online_on_open"],
            )
        })
}

/// A toggle's new state, as `true` or `false`.
#[cfg(feature = "networked")]
fn decode_switch<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<vor_vault::Switch, D::Error> {
    bool::deserialize(decoder).map(vor_vault::Switch::from)
}

/// One shared vault of the open home: its handle, its own network, and its
/// state; its entries are `unchanged` when built from `since`.
#[cfg(feature = "networked")]
fn shared_reply(
    shared: SharedRef,
    session: &session::Session,
    since: Option<EntriesGeneration>,
) -> Result<SharedReply, AppError> {
    Ok(SharedReply {
        shared,
        connectivity: session.connectivity(),
        sync: session.sync_report(),
        file_hosting: session
            .file_layer()
            .map_or(FileHostingStatus::Offline, files::FileLayer::hosting_status),
        state: shared_state(session, since)?,
    })
}

/// A shared vault's state, with the facts that state has; its entries are
/// `unchanged` when built from `since`.
#[cfg(feature = "networked")]
fn shared_state(
    session: &session::Session,
    since: Option<EntriesGeneration>,
) -> Result<SharedState, AppError> {
    let local = session.vault();
    Ok(match local.view() {
        vor_vault::local::PhaseRef::Locked => SharedState::Locked,
        vor_vault::local::PhaseRef::Copied => SharedState::Copied,
        vor_vault::local::PhaseRef::Joining(joining) => SharedState::Joining(JoiningReply {
            toggles: toggles(&local, false)?,
            join_code: joining.join_code()?.to_string(),
        }),
        vor_vault::local::PhaseRef::Unlocked(vault) => {
            let access = vault.access().map_err(AppError::from)?;
            let membership = vault.membership_view().map_err(AppError::from)?;
            if let Some(files) = session.files() {
                files.cleanup(&access, false)?;
            }

            let (generation, entries) = entries_since(&access, session.files(), since)?;
            SharedState::Unlocked(Box::new(UnlockedReply {
                toggles: toggles(&local, true)?,
                role: vault.access_level().map_err(AppError::from)?.into(),
                versions_kept: VersionsKept::of(access.version_limit()),
                retention: access.retention().into(),
                prunes_due: access.prunes_due().map_err(AppError::from)?,
                onion_retention: access.onion_retention().into(),
                membership_frozen: access
                    .membership_frozen()
                    .map_err(AppError::from)?
                    .map(|_| MembershipFrozen::OwnerCopied),
                file_jobs: session
                    .files()
                    .map_or_else(Vec::new, files::Files::snapshot),
                generation,
                entries,
                last_reached: access.last_reached().map_err(AppError::from)?,
                unanswered_since: access.unanswered_since().map_err(AppError::from)?,
                this_device: vor_ids::hex_id::encode_bytes(membership.local.as_bytes()),
                member_devices: membership
                    .members
                    .iter()
                    .map(|member| vor_ids::hex_id::encode_bytes(member.device.as_bytes()))
                    .collect(),
            }))
        }
    })
}

/// A password the person typed, refused when empty.
/// A shown plan's digest: 32 bytes in their one text form.
fn decode_plan<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<vor_vault::approve::PlanDigest, D::Error> {
    refusal::decode_hex32(decoder, refusal::Refusal::Command)
        .map(vor_vault::approve::PlanDigest::from_bytes)
}

pub(crate) fn decode_password<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<vor_keys::Password, D::Error> {
    vor_keys::Password::new(String::deserialize(decoder)?).map_err(refuse)
}

#[cfg(feature = "networked")]
fn bridges_reply(tor: &vor_onion::bridges::TorEntry) -> Reply {
    Reply::Bridges {
        bridges: tor.bridges_text(),
        programs: tor.programs_text(),
    }
}

/// What the kept version `revision` holds, from its own content: the same
/// on every device that holds it, whether or not file state is open.
fn version_content(
    access: &vor_vault::VaultAccess<'_>,
    revision: RevisionId,
) -> Result<vor_files::payload::VersionContent, AppError> {
    Ok(vor_files::payload::VersionContent::of(
        &access.reveal(revision).map_err(AppError::from)?,
    ))
}

/// One kept version of an entry's history, as the `history` reply names it.
fn history_reply(
    access: &vor_vault::VaultAccess<'_>,
    version: &vor_vault::history::HistoryRow,
) -> Result<HistoryReply, AppError> {
    let kind = Kind::from(&version_content(access, version.revision)?);
    Ok(HistoryReply {
        number: version.number,
        revision: vor_ids::hex_id::encode_bytes(version.revision.as_bytes()),
        author: vor_ids::hex_id::encode_bytes(version.author.as_bytes()),
        saved: version.saved,
        kind,
        current: version.state == vor_vault::history::RowState::Current,
        replaced: version
            .replaced
            .iter()
            .map(|replaced| match replaced {
                vor_vault::history::Replaced::Kept(number) => Some(*number),
                vor_vault::history::Replaced::Removed => None,
            })
            .collect(),
        missing: version.missing,
        clock: version
            .clock
            .iter()
            .map(|(device, count)| (vor_ids::hex_id::encode_bytes(device.as_bytes()), *count))
            .collect(),
        arrival: version.arrival.into(),
    })
}

/// Every directory row of an unlocked vault, with each version's kind and,
/// for a file, its facts and whether this device stores it.
fn directory_rows(
    access: &vor_vault::VaultAccess<'_>,
    files: Option<&files::Files>,
) -> Result<Vec<Row>, AppError> {
    let rows = access.directory()?;
    rows.iter()
        .filter(|row| !is_holdings(access, row.name()))
        .map(|row| {
            let versions = row
                .versions()
                .shown()
                .map(|v| -> Result<Version, AppError> {
                    Ok(Version {
                        revision: vor_ids::hex_id::encode_bytes(v.revision().as_bytes()),
                        kind: version_kind(access, files, v)?,
                    })
                })
                .collect::<Result<_, _>>()?;
            Ok(Row {
                key: row.name().as_str().to_owned(),
                can_change: row.can_change(),
                selection: row.selection().into(),
                revisions: row
                    .revisions()
                    .iter()
                    .map(|revision| vor_ids::hex_id::encode_bytes(revision.as_bytes()))
                    .collect(),
                versions,
                history_kept: row.history_kept(),
                notice: row.notice().map(|notice| NoticeReply {
                    by: hex::encode(notice.by().as_bytes()),
                }),
            })
        })
        .collect()
}

/// What one shown version holds: each file's facts and whether this
/// device stores it, which is unknown while file state is unavailable.
fn version_kind(
    access: &vor_vault::VaultAccess<'_>,
    files: Option<&files::Files>,
    version: &vor_vault::directory::VersionSummary,
) -> Result<VersionKind, AppError> {
    use vor_files::payload::VersionContent;
    Ok(match version_content(access, version.revision())? {
        VersionContent::Deleted => VersionKind::Deleted,
        VersionContent::Held(held) => VersionKind::Value {
            files: held
                .descriptors()
                .iter()
                .map(|signed| file_summary(files, signed))
                .collect::<Result<_, _>>()?,
        },
    })
}

/// One file's facts and whether this device stores it.
fn file_summary(
    files: Option<&files::Files>,
    descriptor: &vor_files::payload::SignedDescriptor,
) -> Result<FileSummary, AppError> {
    let here = match files {
        None => LocalCopy::Unknown,
        Some(files) if files.is_stored(descriptor)? => LocalCopy::Stored,
        Some(files) if files.is_downloaded(descriptor)? => LocalCopy::Private,
        Some(_) => LocalCopy::Absent,
    };
    Ok(FileSummary {
        id: vor_ids::hex_id::encode_bytes(descriptor.id().as_bytes()),
        name: descriptor.file().name().as_str().to_owned(),
        size: descriptor.file().size().get(),
        here,
        from: vor_ids::hex_id::encode_bytes(descriptor.from().as_bytes()),
    })
}
#[cfg(all(test, feature = "networked"))]
mod tests {
    fn decoded_draft(json: &serde_json::Value) -> values::Draft {
        values::Draft::from_json(json).expect("valid draft fixture")
    }

    use super::*;

    fn password_only() -> security_keys::Protecting {
        security_keys::Protecting::new_home()
    }

    /// Hold `local` as the shared vault of a new home of `app`'s.
    fn install(app: &mut Application, local: LocalVault) {
        let home = app
            .vaults()
            .create(
                &vor_vault::location::Place::ThisComputer,
                &vor_keys::Password::new("unit test home".into()).unwrap(),
                &app.provider.fresh_storage(),
            )
            .unwrap();
        let private = private::PrivateVault::open(
            home.open_private(app.provider.fresh_storage()).unwrap(),
            app.disk.clone(),
            app.pool.clone(),
        );
        let shared = BTreeMap::from([(SharedRef::FIRST, app.session_for_private(local, &private))]);
        app.hold(Slot::Open(Box::new(OpenHome {
            home,
            protection: password_only(),
            private,
            imports: Vec::new(),
            bundles: bundles::Bundles::default(),
            shown: None,
            #[cfg(feature = "networked")]
            shared,
        })));
    }

    /// A new home of `app`'s, opened by `password`, whose shared
    /// vault this device owns.
    /// Approve the plan `reply` shows, as the person does in the secure
    /// window with `password`.
    fn approved(app: &mut Application, reply: Reply, password: &str) -> Reply {
        let Reply::Approval { approval } = reply else {
            panic!("a plan to approve");
        };
        app.run(
            refusal::decode_value(&serde_json::json!({
                "kind": "approve", "plan": approval.plan, "password": password,
            }))
            .unwrap(),
        )
        .unwrap()
    }

    fn create_home(app: &mut Application, password: vor_keys::Password) -> Result<Reply, AppError> {
        app.run(Request::Change(Box::new(ChangeRequest::Home(
            crate::HomeChange::Create {
                password,
                place: vor_vault::location::Place::ThisComputer,
            },
        ))))?;
        app.run(Request::Change(Box::new(ChangeRequest::Network(
            crate::NetworkChange::CreateShared {
                tor: vor_onion::bridges::TorEntry::Direct,
            },
        ))))
    }

    /// A joining vault names only its network, settings and join code: no
    /// entries, jobs or role. The home's private vault shows beside it.
    fn assert_joining_directory(reply: &Reply) {
        let Reply::Directory {
            vault: VaultReply::Open(open),
        } = reply
        else {
            panic!("an open home");
        };
        assert!(matches!(
            open.shared.as_slice(),
            [SharedReply {
                state: SharedState::Joining(_),
                ..
            }]
        ));
        assert_eq!(
            directory_fields(reply),
            [
                "appearance",
                "auto_lock_minutes",
                "cleaner",
                "kind",
                "private",
                "protection",
                "shared",
                "status",
                "storage"
            ]
        );
        assert_eq!(
            fields_of(&serde_json::to_value(reply).unwrap()["shared"][0]),
            [
                "connectivity",
                "file_hosting",
                "join_code",
                "shared",
                "status",
                "sync",
                "toggles"
            ]
        );
    }

    /// The fields a directory reply names, sorted.
    fn directory_fields(reply: &Reply) -> Vec<String> {
        fields_of(&serde_json::to_value(reply).unwrap())
    }

    /// The fields of one JSON object, sorted.
    fn fields_of(value: &serde_json::Value) -> Vec<String> {
        let mut fields: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        fields.sort();
        fields
    }

    /// The directory names every member device in the members list's order
    /// and which of them is this device, so the page names each device one
    /// way everywhere, whether or not file sharing is open.
    #[test]
    fn the_directory_names_this_device_and_every_member_in_list_order() {
        let dir = vor_test_fixtures::vault_directory();
        let clock = vor_test_fixtures::clock();
        let mut locals = vor_test_fixtures::local_group(
            &dir.path().join("vaults"),
            vor_ids::GroupId::from_bytes([96; 32]),
            2,
            |i, stream| vor_test_fixtures::provider(8403, &format!("member-{i}-{stream}"), &clock),
        )
        .into_iter();
        for name in ["owner", "member"] {
            let mut app = Application::new(
                dir.path().join(name),
                vor_test_fixtures::provider(1101, name, &vor_test_fixtures::clock()),
                vor_test_fixtures::command_runtime().handle().clone(),
            );
            install(&mut app, locals.next().unwrap());
            let directory = serde_json::to_value(
                app.run(Request::Read(ReadRequest::List {
                    since: crate::Since::new(),
                }))
                .unwrap(),
            )
            .unwrap();
            let members = serde_json::to_value(
                app.run(Request::Read(ReadRequest::Members {
                    shared: crate::SharedRef::FIRST,
                }))
                .unwrap(),
            )
            .unwrap();
            let membership = &members["membership"];
            let listed: Vec<_> = membership["members"]
                .as_array()
                .unwrap()
                .iter()
                .map(|member| member["device"].clone())
                .collect();
            assert_eq!(listed.len(), 2);
            assert_eq!(
                directory["shared"][0]["member_devices"],
                serde_json::Value::from(listed)
            );
            assert_eq!(directory["shared"][0]["this_device"], membership["local"]);
        }
    }

    /// The directory names this device's own role while the vault is open,
    /// and only the owner's device can issue an invitation.
    #[test]
    fn the_directory_reports_this_devices_role_and_only_the_owner_shares() {
        let dir = vor_test_fixtures::vault_directory();
        let clock = vor_test_fixtures::clock();
        let mut locals = vor_test_fixtures::local_group(
            &dir.path().join("vaults"),
            vor_ids::GroupId::from_bytes([95; 32]),
            2,
            |i, stream| vor_test_fixtures::provider(8402, &format!("member-{i}-{stream}"), &clock),
        )
        .into_iter();
        let application = |name: &str| {
            Application::new(
                dir.path().join(name),
                vor_test_fixtures::provider(1101, name, &vor_test_fixtures::clock()),
                vor_test_fixtures::command_runtime().handle().clone(),
            )
        };
        let role = |app: &mut Application| {
            serde_json::to_value(
                app.run(Request::Read(ReadRequest::List {
                    since: crate::Since::new(),
                }))
                .unwrap(),
            )
            .unwrap()["shared"][0]["role"]
                .clone()
        };
        let mut owner = application("owner");
        assert_eq!(
            directory_fields(
                &owner
                    .run(Request::Read(ReadRequest::List {
                        since: crate::Since::new(),
                    }))
                    .unwrap()
            ),
            ["kind", "status"],
            "with no vault open the directory names nothing a vault holds"
        );
        assert_eq!(role(&mut owner), serde_json::Value::Null);
        install(&mut owner, locals.next().unwrap());
        assert_eq!(role(&mut owner), "admin");
        let mut member = application("member");
        install(&mut member, locals.next().unwrap());
        assert_eq!(role(&mut member), "read_write");

        let network = vor_onion::MockNetwork::new();
        let runtime = member.runtime.clone();
        member
            .session(SharedRef::FIRST)
            .unwrap()
            .go_online(
                network::NetworkRun::new(runtime.spawn(std::future::pending()), || {}),
                tokio::sync::watch::channel(ConnectingStep::Tor).1,
            )
            .unwrap();
        member
            .session(SharedRef::FIRST)
            .unwrap()
            .attach(
                session::Network {
                    ports: network::Launched {
                        dial: network.dial_port(0),
                        host: network.host_port(0),

                        relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
                    },
                    ended: crate::NetworkEnded::default(),
                },
                &runtime,
            )
            .unwrap();
        let refusal = |reply: Result<Reply, AppError>| match reply {
            Err(AppError::Vault(vor_vault::VaultError::OwnerOnly(action))) => action,
            Ok(_) => panic!("a member's device was allowed an owner-only command"),
            Err(error) => panic!("unexpected refusal: {error}"),
        };
        let invite = refusal(
            member.run(Request::Change(Box::new(ChangeRequest::Membership(
                crate::MembershipChange::Share {
                    shared: SharedRef::FIRST,
                    access: vor_core::vault::MemberAccess::ReadWrite,
                },
            )))),
        );
        assert_eq!(invite, vor_vault::OwnerAction::Invite);
        assert_eq!(
            AppError::from(vor_vault::VaultError::OwnerOnly(invite)).to_string(),
            "Only the device that answers for this vault can invite people: the owner's device, or the server the owner named."
        );
        member
            .run(Request::Session(SessionRequest::Lock {}))
            .unwrap();
        assert_eq!(role(&mut member), serde_json::Value::Null);
        network.kill_all();
    }

    #[test]
    fn revision_commands_decode_before_execution_and_reject_duplicate_aliases() {
        let id = "ab".repeat(32);
        let reveal = serde_json::json!({"kind":"reveal", "vault": {"shared": 0}, "revision":id, "field": "notes"});
        assert!(
            matches!(serde_json::from_value::<Request>(reveal.clone()).unwrap(),
            Request::Read(ReadRequest::Reveal { vault: crate::VaultName::Shared(crate::SharedRef::FIRST), revision, field: _ }) if revision == RevisionId::from_bytes([0xab; 32]))
        );
        let write = serde_json::json!({"kind":"set_value", "vault": {"shared": 0}, "key":"key", "value": vor_test_fixtures::entry::secret_text(&[("notes", "secret")]), "expected":[id]});
        let resolve = serde_json::json!({"kind":"resolve", "vault": {"shared": 0}, "key":"key", "selected":id, "expected":[id]});
        assert!(serde_json::from_value::<Request>(write.clone()).is_ok());
        assert!(serde_json::from_value::<Request>(resolve.clone()).is_ok());
        for (invalid, refusal) in [
            (
                serde_json::json!("private malformed revision"),
                "Invalid revision",
            ),
            (serde_json::json!("ab".repeat(31)), "Invalid revision"),
            (serde_json::json!("ab".repeat(33)), "Invalid revision"),
            (serde_json::json!("AB".repeat(32)), "Invalid revision"),
            (serde_json::json!(42), "Invalid command"),
            (serde_json::json!(null), "Invalid command"),
        ] {
            for (mut command, field) in
                [(reveal.clone(), "revision"), (resolve.clone(), "selected")]
            {
                command[field] = invalid.clone();
                let mut executed = false;
                let mut output = Vec::new();
                stdio::serve(
                    stdio::request,
                    |_| -> Result<Reply, String> {
                        executed = true;
                        panic!("unexpected execution")
                    },
                    std::io::Cursor::new(format!("{command}\n")),
                    &mut output,
                )
                .unwrap();
                assert!(!executed);
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&output).unwrap()["error"],
                    refusal
                );
            }
            let mut command = write.clone();
            command["expected"] = serde_json::json!([invalid]);
            assert!(serde_json::from_value::<Request>(command).is_err());
        }
        for command in [write, resolve] {
            for (expected, refusal) in [
                (serde_json::json!([id, id]), "Duplicate reviewed revision"),
                (
                    serde_json::json!([id, id.to_uppercase()]),
                    "Invalid revision",
                ),
            ] {
                let mut command = command.clone();
                command["expected"] = expected;
                let error = match refusal::decode_value(&command) {
                    Ok(_) => panic!("a revision alias or duplicate was accepted"),
                    Err(error) => error.to_string(),
                };
                assert!(error.contains(refusal), "{error}");
            }
        }
    }

    /// A value to save decodes into a draft of fields, and is encoded
    /// as the vault keeps it, within the size bound, or the plain reason it
    /// is refused.
    #[test]
    fn set_value_decodes_its_value_into_a_draft_the_vault_can_keep() {
        let encoded = |value: serde_json::Value| {
            let request = match refusal::decode_value(&serde_json::json!({
                "kind": "set_value", "vault": {"shared": 0}, "key": "Work/Email", "value": value, "expected": [],
            })) {
                Ok(request) => request,
                Err(refusal) => return Err(refusal.to_string()),
            };
            let Request::Change(change) = request else {
                panic!("expected a change");
            };
            let ChangeRequest::Entry(crate::EntryChange::SetValue {
                vault: crate::VaultName::Shared(crate::SharedRef::FIRST),
                value,
                keep: None,
                ..
            }) = *change
            else {
                panic!("expected set_value");
            };
            value
                .into_document(None)
                .and_then(|document| document.encode())
                .map(|value| value.as_bytes().to_vec())
                .map_err(|refusal| refusal.to_string())
        };
        assert_eq!(
            encoded(
                serde_json::json!({"fields": [{"name": "User", "kind": "plain", "value": "a"}], "files": []})
            ),
            Ok(br#"{"fields":[{"name":"User","kind":"plain","value":"a"}],"files":[]}"#.to_vec())
        );
        for refused in [
            serde_json::json!({"fields": [{"name": "F", "kind": "plain", "value": {"type": "vor", "name": "a.txt"}}], "files": []}),
            serde_json::json!({"user": "a"}),
            serde_json::json!("a secret"),
        ] {
            assert_eq!(
                encoded(refused).err(),
                Some("Each field of an entry holds text.".to_owned())
            );
        }
        assert_eq!(
            encoded(serde_json::json!({"fields": [{"name": "Notes", "kind": "secret", "value": "x".repeat(vor_core::vault::MAX_VALUE_BYTES)}], "files": []}))
                .err(),
            Some("This value is too large. Store it as a file instead.".to_owned())
        );
    }

    #[test]
    fn invitation_command_decodes_at_the_boundary_without_echoing_the_capability() {
        let command = serde_json::json!({
            "kind": "join",
            "invitation": "private malformed invitation",
        });
        let error = match refusal::decode_value(&command) {
            Ok(_) => panic!("malformed invitation accepted"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("Invalid invitation"));
        assert!(!error.contains("private"));
    }

    /// A join command takes a dispatch window of whole seconds from 0 to a
    /// day, and nothing else.
    fn assert_dispatch_windows(command: &serde_json::Value) {
        for invalid_window in [
            serde_json::json!(-1),
            serde_json::json!(86401),
            serde_json::json!(1.5),
            serde_json::json!("30"),
        ] {
            let mut invalid = command.clone();
            invalid["dispatch_within_seconds"] = invalid_window;
            assert!(serde_json::from_value::<Request>(invalid).is_err());
        }
        for seconds in [0, 30, 86400] {
            let mut scheduled = command.clone();
            scheduled["dispatch_within_seconds"] = serde_json::json!(seconds);
            let Request::Change(change) = serde_json::from_value::<Request>(scheduled).unwrap()
            else {
                panic!("expected a change");
            };
            let ChangeRequest::Network(crate::NetworkChange::Join {
                dispatch_within_seconds,
                ..
            }) = *change
            else {
                panic!("expected join");
            };
            assert_eq!(
                dispatch_within_seconds,
                vor_crypto::pairing::DispatchWindow::within_seconds(seconds).unwrap()
            );
        }
    }

    fn assert_read_only_refusal(client: &native_host::NativeHost, command: &serde_json::Value) {
        let mut output = Vec::new();
        stdio::serve(
            stdio::request,
            |request| client.execute(request).map_err(|error| error.to_string()),
            std::io::Cursor::new(format!("{command}\n")),
            &mut output,
        )
        .unwrap();
        let denied: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(denied["error"], "This client has read-only access");
    }

    #[test]
    fn invitation_command_persists_before_polling_and_reopens_without_the_invite() {
        let home = vor_test_fixtures::vault_directory();
        let mut owner = LocalVault::create(
            &home.path().join("owner.db"),
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(1104, "inviting-owner", &vor_test_fixtures::clock()),
        )
        .unwrap();
        let invite = owner
            .state()
            .member_for_command()
            .unwrap()
            .create_invitation(&vor_test_fixtures::policy(
                vor_core::vault::MemberAccess::ReadWrite,
            ))
            .unwrap();
        let vaults = home.path().join(".vor");
        let command = serde_json::json!({
            "kind": "join",
            "invitation": invite.encode().unwrap().as_str(),
        });
        assert_dispatch_windows(&command);
        let mut app = Application::new(
            home.path().to_owned(),
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        let client = native_host::NativeHost::read_only(
            home.path().to_owned(),
            vor_test_fixtures::command_runtime().handle().clone(),
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        );
        assert_read_only_refusal(&client, &command);
        assert!(!vaults.exists());
        app.run(Request::Change(Box::new(ChangeRequest::Home(
            crate::HomeChange::Create {
                password: vor_keys::Password::new("test password".into()).unwrap(),
                place: vor_vault::location::Place::ThisComputer,
            },
        ))))
        .unwrap();
        let reply = app.run(serde_json::from_value(command).unwrap()).unwrap();
        assert_joining_directory(&reply);
        assert_eq!(
            serde_json::to_value(&reply).unwrap()["auto_lock_minutes"],
            10,
            "a joining device holds its master key, so it locks after inactivity"
        );
        let local = app.local(SharedRef::FIRST).unwrap();
        let request = local.view().joining().unwrap().request().encode();
        let endpoint = invite.committer().address();
        assert_eq!(
            local
                .pending_coordinator_for(&local.join_lease().unwrap())
                .unwrap()
                .address(),
            endpoint
        );
        drop(local);
        drop(app);
        drop(invite);
        let mut app = Application::new(
            home.path().to_owned(),
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        app.run(Request::Session(SessionRequest::Open {
            password: vor_keys::Password::new("test password".into()).unwrap(),
        }))
        .unwrap();
        let local = app.local(SharedRef::FIRST).unwrap();
        assert_eq!(local.view().joining().unwrap().request().encode(), request);
        assert_eq!(
            local
                .pending_coordinator_for(&local.join_lease().unwrap())
                .unwrap()
                .address(),
            endpoint
        );
        drop(local);
        assert!(app
            .run(Request::Change(Box::new(ChangeRequest::Entry(
                crate::EntryChange::SetValue {
                    vault: crate::VaultName::Shared(crate::SharedRef::FIRST),
                    key: vor_core::vault::EntryPath::new("premature".into()).unwrap(),
                    value: decoded_draft(&vor_test_fixtures::entry::secret_text(&[(
                        "notes", "secret"
                    )])),
                    keep: None,
                    attach: Vec::new(),
                    expected: std::collections::BTreeSet::default()
                }
            ))))
            .is_err());
    }

    /// Opening reads each shared vault's "Go online when I open this
    /// vault". One it cannot read stays offline, stopped on this device's
    /// own state, where Go online tries again; the open itself goes on.
    #[test]
    fn a_go_online_setting_that_cannot_be_read_keeps_that_vault_offline() {
        let dir = vor_test_fixtures::vault_directory();
        let path = dir.path().join("vault.db");
        let key = vor_test_fixtures::test_master_key_arc();
        let mut local = LocalVault::create(
            &path,
            key.clone(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(3510, "online-on-open", &vor_test_fixtures::clock()),
        )
        .unwrap();
        local
            .set_toggle(vor_vault::Toggle::OnlineOnOpen, vor_vault::Switch::On)
            .unwrap();
        let damaged = vor_test_fixtures::faults::raw_store(&path, &key, local.group_id())
            .unwrap()
            .execute(
                "UPDATE device_settings SET encoded = x'05' WHERE encoded = x'01'",
                [],
            )
            .unwrap();
        assert!(damaged > 0, "the setting is damaged");
        let mut app = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        install(&mut app, local);
        assert_eq!(app.opens_online(), Vec::<SharedRef>::new());
        assert_eq!(
            app.local.shared(SharedRef::FIRST).unwrap().connectivity(),
            Connectivity::Stopped {
                stop: NetworkStop::LocalState
            }
        );
    }

    #[test]
    fn unreadable_entry_reports_format_error_without_replacing_vault() {
        use vor_core::vault::EntryValue;
        let dir = vor_test_fixtures::vault_directory();
        let path = dir.path().join("vault.db");
        let key = vor_test_fixtures::test_master_key_arc();
        let mut local = LocalVault::create(
            &path,
            key.clone(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(3501, "local-1", &vor_test_fixtures::clock()),
        )
        .unwrap();
        local
            .state()
            .member_for_command()
            .unwrap()
            .write(
                &vor_test_fixtures::clock::path("entry"),
                vor_core::vault::EntryContent::Value(EntryValue::new(vec![1]).unwrap()),
                &std::collections::BTreeSet::default(),
            )
            .unwrap();
        let connection =
            vor_test_fixtures::faults::raw_store(&path, &key, local.group_id()).unwrap();
        connection
            .execute("UPDATE entries SET sealed = zeroblob(17)", [])
            .unwrap();
        let mut app = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        install(&mut app, local);
        let Err(error) = app.run(Request::Read(ReadRequest::List {
            since: crate::Since::new(),
        })) else {
            panic!("an unreadable entry listed");
        };
        assert_eq!(error.to_string(), "This vault contains data this version of Vor cannot read. It may be from an incompatible version or damaged. Your vault has not been replaced.");
        let sealed: Vec<u8> = connection
            .query_row("SELECT sealed FROM entries", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            sealed, [0; 17],
            "reporting failure must not reset stored data"
        );
    }

    #[test]
    fn connectivity_reports_each_startup_step_and_why_a_failed_start_retries() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        create_home(
            &mut app,
            vor_keys::Password::new("UAT test password".into()).unwrap(),
        )
        .unwrap();
        let connectivity = |app: &mut Application| {
            serde_json::to_value(
                app.run(Request::Read(ReadRequest::List {
                    since: crate::Since::new(),
                }))
                .unwrap(),
            )
            .unwrap()["shared"][0]["connectivity"]
                .clone()
        };
        assert_eq!(
            connectivity(&mut app),
            serde_json::json!({"kind": "offline"})
        );
        let runtime = app.runtime.clone();
        let bootstrap = app
            .go_online(SharedRef::FIRST, |_| {
                network::NetworkRun::new(runtime.spawn(std::future::pending()), || {})
            })
            .unwrap();
        let progress = app.retry_network_for(&bootstrap).unwrap();
        // Startup is entering Tor, directly or through bridges.
        assert_eq!(
            connectivity(&mut app),
            serde_json::json!({"kind": "connecting", "step": "tor"})
        );
        progress.send_replace(ConnectingStep::Bridge);
        assert_eq!(
            connectivity(&mut app),
            serde_json::json!({"kind": "connecting", "step": "bridge"})
        );
        for (failure, kind) in [
            (NetworkFailure::Tor, "tor"),
            (NetworkFailure::Bridges, "bridges"),
            (NetworkFailure::Lost, "lost"),
        ] {
            app.network_failed_for(&bootstrap, failure).unwrap();
            assert_eq!(
                connectivity(&mut app),
                serde_json::json!({"kind": "retrying", "failure": {"kind": kind}})
            );
        }
        // A retry starts again from the first step.
        app.retry_network_for(&bootstrap).unwrap();
        assert_eq!(
            connectivity(&mut app),
            serde_json::json!({"kind": "connecting", "step": "tor"})
        );
        app.run(Request::Session(SessionRequest::Lock {})).unwrap();
        assert!(
            app.retry_network_for(&bootstrap).is_err(),
            "a locked vault's attempt is retired"
        );
    }

    /// The owner cancels an open invitation by its id: it leaves the members
    /// list, and cancelling it again says plainly that nothing is left to
    /// cancel.
    #[test]
    fn the_owner_cancels_an_invitation_by_its_id() {
        let dir = vor_test_fixtures::vault_directory();
        let mut desktop = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1111, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        create_home(
            &mut desktop,
            vor_keys::Password::new("cancel test password".into()).unwrap(),
        )
        .unwrap();
        desktop
            .local(SharedRef::FIRST)
            .unwrap()
            .state()
            .member_for_command()
            .unwrap()
            .create_invitation(&vor_test_fixtures::policy(
                vor_core::vault::MemberAccess::ReadWrite,
            ))
            .unwrap();
        let members = |desktop: &mut Application| {
            serde_json::to_value(
                desktop
                    .run(Request::Read(ReadRequest::Members {
                        shared: crate::SharedRef::FIRST,
                    }))
                    .unwrap(),
            )
            .unwrap()
        };
        let listed = members(&mut desktop);
        let invitation = listed["membership"]["invitations"][0]["invitation"].clone();
        assert!(invitation.is_string());
        let cancel = || {
            serde_json::from_value::<Request>(serde_json::json!({
                "kind": "cancel_invitation", "shared": 0, "invitation": invitation,
            }))
            .unwrap()
        };
        let reply = serde_json::to_value(desktop.run(cancel()).unwrap()).unwrap();
        assert_eq!(reply["membership"]["invitations"], serde_json::json!([]));
        assert_eq!(
            members(&mut desktop)["membership"]["invitations"],
            serde_json::json!([])
        );
        let again = desktop.run(cancel()).err().unwrap();
        assert_eq!(again.to_string(), "This invitation has already ended.");
        assert!(serde_json::from_value::<Request>(serde_json::json!({
            "kind": "cancel_invitation", "shared": 0, "invitation": "not an id",
        }))
        .is_err());
    }

    /// `id`, a version `key` replaced, stays in its history until the
    /// owner removes it, and then no longer reveals.
    fn assert_removed_versions_leave_history(
        desktop: &mut Application,
        key: &vor_core::vault::EntryPath,
        id: RevisionId,
    ) {
        let history = |desktop: &mut Application| {
            serde_json::to_value(
                desktop
                    .run(Request::Read(ReadRequest::History {
                        vault: crate::VaultName::Shared(crate::SharedRef::FIRST),
                        key: key.clone(),
                    }))
                    .unwrap(),
            )
            .unwrap()
        };
        let entry = history(desktop);
        assert_eq!(entry["kind"], "history");
        assert_eq!(entry["key"], "Email");
        assert_eq!(entry["versions"].as_array().unwrap().len(), 2);
        assert_eq!(
            entry["versions"][0]["revision"],
            vor_ids::hex_id::encode_bytes(id.as_bytes())
        );
        assert_eq!(entry["versions"][0]["current"], false);
        assert_eq!(entry["versions"][1]["replaced"], serde_json::json!([1]));
        let shown = desktop
            .run(Request::Change(Box::new(ChangeRequest::Entry(
                crate::EntryChange::RemoveVersions {
                    vault: crate::VaultName::Shared(crate::SharedRef::FIRST),
                    key: key.clone(),
                    revisions: [id].into(),
                },
            ))))
            .unwrap();
        approved(desktop, shown, "UAT test password");
        let entry = history(desktop);
        assert_eq!(entry["versions"].as_array().unwrap().len(), 1);
        assert_eq!(entry["removed"], 1);
        assert_eq!(entry["versions"][0]["replaced"], serde_json::json!([null]));
        assert!(desktop
            .run(Request::Read(ReadRequest::Reveal {
                vault: crate::VaultName::Shared(crate::SharedRef::FIRST),
                revision: id,
                field: "notes".into(),
            }))
            .is_err());
    }

    /// A desktop home whose private vault holds `documents` at their keys,
    /// on `clock`.
    fn vault_holding(
        dir: &std::path::Path,
        clock: &std::sync::Arc<vor_sim::Clock>,
        documents: &[(&str, serde_json::Value)],
    ) -> Application {
        let mut app = Application::new(
            dir.to_owned(),
            vor_test_fixtures::provider(1121, "password-manager", clock),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        app.run(Request::Change(Box::new(ChangeRequest::Home(
            crate::HomeChange::Create {
                password: vor_keys::Password::new("UAT test password".into()).unwrap(),
                place: vor_vault::location::Place::ThisComputer,
            },
        ))))
        .unwrap();
        for (key, document) in documents {
            app.run(Request::Change(Box::new(ChangeRequest::Entry(
                crate::EntryChange::SetValue {
                    vault: VaultName::Private,
                    key: vor_core::vault::EntryPath::new((*key).into()).unwrap(),
                    value: decoded_draft(document),
                    keep: None,
                    attach: Vec::new(),
                    expected: std::collections::BTreeSet::default(),
                },
            ))))
            .unwrap();
        }
        app
    }
    fn decoded(request: &serde_json::Value) -> Request {
        refusal::decode_value(request).unwrap()
    }
    fn answer(app: &mut Application, request: &serde_json::Value) -> serde_json::Value {
        serde_json::to_value(app.run(decoded(request)).unwrap()).unwrap()
    }
    fn current_revision(app: &mut Application, key: &str) -> String {
        let listed = answer(app, &serde_json::json!({"kind": "list"}));
        listed["private"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == key)
            .map(|entry| {
                entry["versions"][0]["revision"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .unwrap()
    }

    /// A copy across the vaults of one home takes the one bundle path: the
    /// version is sealed into an entry copy bundle, carried in memory, taken
    /// in and applied, and the vault it went into records that bundle
    /// applied in the write of its entry. Nothing copies around it, and a
    /// bundle once applied is refused again.
    #[test]
    fn a_copy_on_one_computer_is_an_entry_copy_bundle_applied_once() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = vault_holding(
            dir.path(),
            &vor_test_fixtures::clock(),
            &[(
                "Wifi",
                vor_test_fixtures::entry::secret_text(&[("password", "hunter2")]),
            )],
        );
        answer(&mut app, &serde_json::json!({"kind": "create_shared"}));
        let revision = current_revision(&mut app, "Wifi");
        let applied = |app: &Application, vault: VaultName| {
            bundles::applied_ids(&app.vault_of(vault).unwrap()).unwrap()
        };
        let shared = VaultName::Shared(SharedRef::FIRST);
        for (copies, key) in ["Home/Wifi", "Home/Wifi again"].into_iter().enumerate() {
            answer(
                &mut app,
                &serde_json::json!({
                    "kind": "copy_entry", "from": "private", "to": {"shared": 0},
                    "revision": revision, "key": key, "expected": [],
                }),
            );
            assert_eq!(applied(&app, shared).len(), copies + 1);
        }
        assert_eq!(applied(&app, VaultName::Private).len(), 0);
        let first = applied(&app, shared)[0];
        assert!(matches!(app.unapplied(first), Err(AppError::BundleApplied)));
    }

    /// The fields of a document, each `(name, kind, value)`, in order.
    fn kinds(fields: &[(&str, &str, &str)]) -> serde_json::Value {
        serde_json::json!({
            "fields": fields
                .iter()
                .map(|(name, kind, value)| serde_json::json!({"name": name, "kind": kind, "value": value}))
                .collect::<Vec<_>>(),
            "files": [],
        })
    }

    /// Search reads entry names and plain fields, never a secret field or a
    /// one-time code's secret.
    #[test]
    fn search_finds_entry_names_and_plain_fields_and_never_secret_ones() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = vault_holding(
            dir.path(),
            &vor_test_fixtures::clock(),
            &[
                (
                    "Work/Mail",
                    kinds(&[
                        ("Username", "plain", "ada@example.org"),
                        ("Password", "secret", "hunter2"),
                        ("Website", "plain", "https://mail.example"),
                    ]),
                ),
                (
                    "Bank",
                    kinds(&[
                        ("Username", "plain", "lovelace"),
                        ("Password", "secret", "correct horse"),
                        ("2FA", "totp", "JBSWY3DPEHPK3PXP"),
                    ]),
                ),
                (
                    "Card",
                    kinds(&[
                        ("Cardholder", "plain", "Ada L"),
                        ("Number", "secret", "4111111111111111"),
                        ("CVC", "secret", "737"),
                    ]),
                ),
                ("Plain", kinds(&[("Password", "secret", "hunter2")])),
            ],
        );
        let found = |app: &mut Application, query: &str| {
            answer(app, &serde_json::json!({"kind": "search", "query": query}))["sections"][0]
                ["keys"]
                .clone()
        };
        assert_eq!(
            found(&mut app, "ADA"),
            serde_json::json!(["Card", "Work/Mail"])
        );
        assert_eq!(
            found(&mut app, "mail.example"),
            serde_json::json!(["Work/Mail"])
        );
        assert_eq!(found(&mut app, "bank"), serde_json::json!(["Bank"]));
        assert_eq!(found(&mut app, "lovelace"), serde_json::json!(["Bank"]));
        for secret in ["hunter2", "horse", "JBSWY3", "4111", "737"] {
            assert_eq!(found(&mut app, secret), serde_json::json!([]), "{secret}");
        }
        assert!(
            refusal::decode_value(&serde_json::json!({"kind": "search", "query": " "})).is_err()
        );
        app.run(Request::Session(SessionRequest::Lock {})).unwrap();
        assert!(app
            .run(decoded(
                &serde_json::json!({"kind": "search", "query": "ada"})
            ))
            .is_err());
    }

    fn refused(app: &mut Application, request: &serde_json::Value) -> AppError {
        app.run(decoded(request))
            .err()
            .expect("the request is refused")
    }

    /// The list names each hidden field by its name and kind alone, so a
    /// row offers its main action without any hidden text in the page.
    #[test]
    fn the_list_names_each_hidden_field_by_its_kind_alone() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = vault_holding(
            dir.path(),
            &vor_test_fixtures::clock(),
            &[(
                "Mail",
                kinds(&[
                    ("Username", "plain", "ada"),
                    ("Password", "secret", "hunter2-canary"),
                    ("2FA", "totp", "JBSWY3DPEHPK3PXP"),
                ]),
            )],
        );
        let summaries = answer(
            &mut app,
            &serde_json::json!({"kind":"summaries", "vault":"private"}),
        );
        assert_eq!(
            summaries["entries"][0]["hidden"],
            serde_json::json!([{"name": "Password", "kind": "secret"}, {"name": "2FA", "kind": "totp"}])
        );
        let text = summaries.to_string();
        assert!(!text.contains("hunter2-canary") && !text.contains("JBSWY3DPEHPK3PXP"));
    }

    /// Pins and recent entries are this device's own, per vault: a pin
    /// stays until it is taken off, the last used come first, at most
    /// eight, and both survive locking.
    #[test]
    fn pinned_and_recent_entries_are_kept_on_this_device_per_vault() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = vault_holding(dir.path(), &vor_test_fixtures::clock(), &[]);
        let shortcuts = |reply: &serde_json::Value| {
            assert_eq!(reply["kind"], "shortcuts");
            (
                reply["vaults"][0]["pinned"].clone(),
                reply["vaults"][0]["recent"].clone(),
            )
        };
        let listed = answer(&mut app, &serde_json::json!({"kind": "shortcuts"}));
        assert_eq!(listed["vaults"][0]["vault"], "private");
        assert_eq!(
            shortcuts(&listed),
            (serde_json::json!([]), serde_json::json!([]))
        );
        let pinned = answer(
            &mut app,
            &serde_json::json!({"kind": "set_pinned", "vault": "private", "key": "Mail", "pinned": true}),
        );
        assert_eq!(shortcuts(&pinned).0, serde_json::json!(["Mail"]));
        for key in ["Mail", "Bank", "Mail"] {
            answer(
                &mut app,
                &serde_json::json!({"kind": "mark_used", "vault": "private", "key": key}),
            );
        }
        let used = answer(&mut app, &serde_json::json!({"kind": "shortcuts"}));
        assert_eq!(shortcuts(&used).1, serde_json::json!(["Mail", "Bank"]));
        for index in 0..10 {
            answer(
                &mut app,
                &serde_json::json!({"kind": "mark_used", "vault": "private", "key": format!("Work/{index}")}),
            );
        }
        let recent = shortcuts(&answer(&mut app, &serde_json::json!({"kind": "shortcuts"}))).1;
        assert_eq!(
            recent,
            serde_json::json!([
                "Work/9", "Work/8", "Work/7", "Work/6", "Work/5", "Work/4", "Work/3", "Work/2"
            ])
        );
        assert!(refusal::decode_value(
            &serde_json::json!({"kind": "set_pinned", "vault": "private", "key": "", "pinned": true})
        )
        .is_err());
        app.run(Request::Session(SessionRequest::Lock {})).unwrap();
        assert!(app
            .run(decoded(&serde_json::json!({"kind": "shortcuts"})))
            .is_err());
        app.run(Request::Session(SessionRequest::Open {
            password: vor_keys::Password::new("UAT test password".into()).unwrap(),
        }))
        .unwrap();
        let reopened = answer(&mut app, &serde_json::json!({"kind": "shortcuts"}));
        assert_eq!(shortcuts(&reopened).0, serde_json::json!(["Mail"]));
        assert_eq!(shortcuts(&reopened).1, recent);
        let unpinned = answer(
            &mut app,
            &serde_json::json!({"kind": "set_pinned", "vault": "private", "key": "Mail", "pinned": false}),
        );
        assert_eq!(shortcuts(&unpinned).0, serde_json::json!([]));
    }

    /// The build says which version of Vor it is and the commit it was
    /// made from, so a person can match it against the release checksums.
    #[test]
    fn about_names_this_builds_version_and_commit() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1131, "about", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        let about = answer(&mut app, &serde_json::json!({"kind": "about"}));
        assert_eq!(about["kind"], "about");
        assert_eq!(about["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(
            about["commit"],
            serde_json::json!(option_env!("VOR_BUILD_COMMIT"))
        );
    }

    /// A secret field stays out of the entry, the list and search until it
    /// is explicitly revealed; a plain field is in all three.
    #[test]
    fn a_secret_field_stays_out_of_every_listing_until_revealed() {
        let dir = vor_test_fixtures::vault_directory();
        let fields = [
            ("Username", "plain", "user-canary"),
            ("Website", "plain", "https://url-canary"),
            ("Notes", "secret", "notes-canary"),
            ("Custom", "secret", "custom-canary"),
            ("2FA", "totp", "JBSWY3DPEHPK3PXP"),
        ];
        let mut app = vault_holding(
            dir.path(),
            &vor_test_fixtures::clock(),
            &[("Opaque", kinds(&fields))],
        );
        let revision = current_revision(&mut app, "Opaque");
        let opened = answer(
            &mut app,
            &serde_json::json!({"kind":"entry", "vault":"private", "revision":revision}),
        )
        .to_string();
        let summaries = answer(
            &mut app,
            &serde_json::json!({"kind":"summaries", "vault":"private"}),
        )
        .to_string();
        for (name, kind, value) in fields {
            let plain = kind == "plain";
            assert_eq!(opened.contains(value), plain, "{name} in the entry");
            assert_eq!(summaries.contains(value), plain, "{name} in the list");
            let found = answer(
                &mut app,
                &serde_json::json!({"kind":"search", "query":value}),
            );
            let keys = if plain {
                serde_json::json!(["Opaque"])
            } else {
                serde_json::json!([])
            };
            assert_eq!(found["sections"][0]["keys"], keys, "{name} in search");
            let revealed = answer(
                &mut app,
                &serde_json::json!({"kind":"reveal", "vault":"private", "revision":revision, "field":name}),
            );
            assert_eq!(revealed["value"], value);
        }
    }

    #[test]
    fn an_entry_opens_with_its_fields_in_order_and_reveals_one_secret_at_a_time() {
        let dir = vor_test_fixtures::vault_directory();
        let clock = vor_test_fixtures::clock();
        let mut app = vault_holding(
            dir.path(),
            &clock,
            &[(
                "Mail",
                kinds(&[
                    ("username", "plain", "ada"),
                    ("password", "secret", "hun\"ter2"),
                    ("notes", "secret", "pin 1234"),
                ]),
            )],
        );
        let mail = current_revision(&mut app, "Mail");
        let open = |app: &mut Application, revision: &str| {
            answer(
                app,
                &serde_json::json!({"kind": "entry", "vault": "private", "revision": revision}),
            )
        };
        assert_eq!(
            open(&mut app, &mail),
            serde_json::json!({"kind": "entry", "shape": "fields", "fields": [
                {"name": "username", "kind": "plain", "value": "ada"},
                {"name": "password", "kind": "secret"},
                {"name": "notes", "kind": "secret"},
            ], "files": []})
        );
        let reveal = |field: Option<&str>, revision: &str| {
            let mut request =
                serde_json::json!({"kind": "reveal", "vault": "private", "revision": revision});
            if let Some(field) = field {
                request["field"] = field.into();
            }
            request
        };
        assert_eq!(
            answer(&mut app, &reveal(Some("password"), &mail)),
            serde_json::json!({"kind": "field", "value": "hun\"ter2"})
        );
        assert!(matches!(
            refused(&mut app, &reveal(Some("pin"), &mail)),
            AppError::NoSuchField
        ));
        // A document's text comes one field at a time.
        assert!(serde_json::from_value::<Request>(reveal(None, &mail)).is_err());
    }

    /// A `set_value` of Mail in the private vault, keeping `keep`.
    fn save_kept(
        value: &serde_json::Value,
        keep: &serde_json::Value,
        expected: &[&str],
    ) -> serde_json::Value {
        serde_json::json!({"kind": "set_value", "vault": "private", "key": "Mail",
            "value": value, "keep": keep, "expected": expected})
    }

    /// A draft: each field `(name, kind, value)` typed, or `(name, kind,
    /// "kept:<saved name>")` kept from the version the save names.
    fn draft(fields: &[(&str, &str, &str)]) -> serde_json::Value {
        serde_json::json!({
            "fields": fields
                .iter()
                .map(|(name, kind, value)| match value.strip_prefix("kept:") {
                    Some(kept) => serde_json::json!({"name": name, "kind": kind, "kept": kept}),
                    None => serde_json::json!({"name": name, "kind": kind, "value": value}),
                })
                .collect::<Vec<_>>(),
            "files": [],
        })
    }

    /// The text of `name` in Mail's current version.
    fn mail_field(app: &mut Application, name: &str) -> serde_json::Value {
        let revision = current_revision(app, "Mail");
        answer(
            app,
            &serde_json::json!({"kind": "reveal", "vault": "private", "revision": revision, "field": name}),
        )["value"]
            .clone()
    }

    fn mail_and_bank(dir: &std::path::Path, clock: &std::sync::Arc<vor_sim::Clock>) -> Application {
        vault_holding(
            dir,
            clock,
            &[
                (
                    "Mail",
                    kinds(&[
                        ("username", "plain", "ada"),
                        ("password", "secret", "hunter2"),
                        ("notes", "secret", "old"),
                    ]),
                ),
                ("Bank", kinds(&[("password", "secret", "elsewhere")])),
            ],
        )
    }

    /// A save keeps the fields the person never showed: the app fills each
    /// from the version of the entry the draft started from, in the same
    /// write that compares the reviewed set with the entry's current one.
    #[test]
    fn a_save_fills_unchanged_fields_from_the_version_the_draft_started_from() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = mail_and_bank(dir.path(), &vor_test_fixtures::clock());
        let first = current_revision(&mut app, "Mail");
        answer(
            &mut app,
            &save_kept(
                &draft(&[
                    ("username", "plain", "ada"),
                    ("password", "secret", "kept:password"),
                    ("notes", "secret", "new"),
                ]),
                &serde_json::json!({"from": first}),
                &[&first],
            ),
        );
        assert_eq!(mail_field(&mut app, "password"), "hunter2");
        assert_eq!(mail_field(&mut app, "notes"), "new");
        // A kept field may take a new name.
        let second = current_revision(&mut app, "Mail");
        answer(
            &mut app,
            &save_kept(
                &draft(&[
                    ("username", "plain", "ada"),
                    ("pass", "secret", "kept:password"),
                    ("notes", "secret", "kept:notes"),
                ]),
                &serde_json::json!({"from": second}),
                &[&second],
            ),
        );
        assert_eq!(mail_field(&mut app, "pass"), "hunter2");
        // A draft that started before a change the person reviewed keeps
        // its unchanged fields as the version it started from held them.
        let third = current_revision(&mut app, "Mail");
        answer(
            &mut app,
            &save_kept(
                &draft(&[
                    ("username", "plain", "ada"),
                    ("notes", "secret", "kept:notes"),
                ]),
                &serde_json::json!({"from": first}),
                &[&third],
            ),
        );
        assert_eq!(mail_field(&mut app, "notes"), "old");
    }

    /// A kept field the version it names cannot fill, a name the draft uses
    /// twice, or a field from another entry, is refused, and so is a reviewed set
    /// that is no longer the entry's current one; nothing is saved.
    #[test]
    fn a_save_refuses_unchanged_fields_it_cannot_fill() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = mail_and_bank(dir.path(), &vor_test_fixtures::clock());
        let first = current_revision(&mut app, "Mail");
        let bank = current_revision(&mut app, "Bank");
        for (request, refusal) in [
            (
                save_kept(
                    &draft(&[("password", "secret", "kept:password")]),
                    &serde_json::json!({"from": bank}),
                    &[&first],
                ),
                Refusal::KeptElsewhere,
            ),
            (
                save_kept(
                    &draft(&[("pin", "secret", "kept:pin")]),
                    &serde_json::json!({"from": first}),
                    &[&first],
                ),
                Refusal::KeptField,
            ),
            (
                save_kept(
                    &draft(&[
                        ("notes", "secret", "typed"),
                        ("notes", "secret", "kept:notes"),
                    ]),
                    &serde_json::json!({"from": first}),
                    &[&first],
                ),
                Refusal::FieldNames,
            ),
        ] {
            assert!(
                matches!(refused(&mut app, &request), AppError::Refused(found) if found == refusal)
            );
        }
        assert!(matches!(
            refused(
                &mut app,
                &save_kept(
                    &draft(&[
                        ("username", "plain", "ada"),
                        ("notes", "secret", "kept:notes")
                    ]),
                    &serde_json::json!({"from": first}),
                    &[],
                ),
            ),
            AppError::Vault(_)
        ));
        assert_eq!(current_revision(&mut app, "Mail"), first);
    }

    #[test]
    fn a_totp_field_shows_its_code_at_the_vaults_time_and_its_countdown() {
        let dir = vor_test_fixtures::vault_directory();
        let clock = vor_test_fixtures::clock();
        // RFC 6238's SHA-1 seed, "12345678901234567890", in base32.
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let mut app = vault_holding(
            dir.path(),
            &clock,
            &[
                (
                    "Bank",
                    kinds(&[("username", "plain", "ada"), ("2FA", "totp", secret)]),
                ),
                (
                    "Mail",
                    kinds(&[("username", "plain", "ada"), ("2FA", "totp", " ")]),
                ),
                ("Broken", kinds(&[("2FA", "totp", "not a secret!")])),
            ],
        );
        let at = |seconds| {
            totp::Totp::parse(secret)
                .unwrap()
                .code(seconds)
                .code
                .to_string()
        };
        let bank = current_revision(&mut app, "Bank");
        let code = |app: &mut Application| {
            answer(
                app,
                &serde_json::json!({"kind": "totp", "vault": "private", "revision": bank}),
            )
        };
        let base = vor_test_fixtures::BASE_TIME;
        let turn = 30 - base % 30;
        assert_eq!(
            code(&mut app),
            serde_json::json!({"kind": "totp", "state": "code", "code": at(base), "remaining": turn, "period": 30})
        );
        assert!(clock.advance(std::time::Duration::from_secs(turn)));
        assert_eq!(code(&mut app)["code"], at(base + turn));
        assert_ne!(at(base + turn), at(base));
        assert_eq!(code(&mut app)["remaining"], 30);
        let mail = current_revision(&mut app, "Mail");
        assert_eq!(
            answer(
                &mut app,
                &serde_json::json!({"kind": "totp", "vault": "private", "revision": mail})
            ),
            serde_json::json!({"kind": "totp", "state": "absent"})
        );
        let broken = current_revision(&mut app, "Broken");
        assert_eq!(
            app.run(decoded(
                &serde_json::json!({"kind": "totp", "vault": "private", "revision": broken})
            ))
            .err()
            .map(|error| error.to_string()),
            Some(totp::TotpError::Secret.to_string())
        );
        app.run(Request::Session(SessionRequest::Lock {})).unwrap();
        assert!(app
            .run(decoded(
                &serde_json::json!({"kind": "totp", "vault": "private", "revision": bank})
            ))
            .is_err());
    }

    #[test]
    fn generate_password_answers_a_new_password_of_the_asked_length_and_kinds() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = vault_holding(dir.path(), &vor_test_fixtures::clock(), &[]);
        let request = serde_json::json!({"kind": "generate_password", "length": 24, "characters": ["digits"]});
        let first = answer(&mut app, &request.clone());
        assert_eq!(first["kind"], "password");
        let password = first["password"].as_str().unwrap();
        assert_eq!(password.len(), 24);
        assert!(password.bytes().all(|byte| byte.is_ascii_digit()));
        assert_ne!(answer(&mut app, &request)["password"], first["password"]);
        for refused in [
            serde_json::json!({"kind": "generate_password", "length": 7, "characters": ["letters"]}),
            serde_json::json!({"kind": "generate_password", "length": 20, "characters": []}),
            serde_json::json!({"kind": "generate_password", "length": 20, "characters": ["emoji"]}),
        ] {
            assert!(
                refusal::decode_value(&refused.clone()).is_err(),
                "{refused}"
            );
        }
        assert_eq!(
            refusal::decode_value(&serde_json::json!({"kind": "generate_password", "length": 200, "characters": ["letters"]}))
                .err()
                .map(|refusal| refusal.to_string()),
            Some("Choose a password length from 8 to 128 characters.".to_owned())
        );
    }

    #[test]
    fn application_commands_create_edit_lock_and_reopen_the_real_vault() {
        let dir = vor_test_fixtures::vault_directory();
        let mut desktop = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        create_home(
            &mut desktop,
            vor_keys::Password::new("UAT test password".into()).unwrap(),
        )
        .unwrap();
        let email = || vor_core::vault::EntryPath::new("Email".into()).unwrap();
        let reply = desktop
            .run(Request::Change(Box::new(ChangeRequest::Entry(
                crate::EntryChange::SetValue {
                    vault: crate::VaultName::Shared(crate::SharedRef::FIRST),
                    key: email(),
                    value: decoded_draft(&vor_test_fixtures::entry::secret_text(&[(
                        "notes",
                        "a private password",
                    )])),
                    keep: None,
                    attach: Vec::new(),
                    expected: std::collections::BTreeSet::default(),
                },
            ))))
            .unwrap();
        let encoded = serde_json::to_value(&reply).unwrap();
        assert!(!encoded.to_string().contains("a private password"));
        let Request::Read(ReadRequest::Reveal { vault: crate::VaultName::Shared(crate::SharedRef::FIRST), revision: id, .. }) =
            serde_json::from_value(serde_json::json!({
                "kind": "reveal", "vault": {"shared": 0}, "revision": encoded["shared"][0]["entries"][0]["versions"][0]["revision"], "field": "notes",
            }))
            .unwrap()
        else {
            panic!("expected reveal");
        };
        assert!(
            matches!(desktop.run(Request::Read(ReadRequest::Reveal { vault: crate::VaultName::Shared(crate::SharedRef::FIRST), revision: id, field: "notes".into() })).unwrap(), Reply::Field { value } if value.as_str() == "a private password")
        );
        assert!(desktop
            .run(Request::Change(Box::new(ChangeRequest::Entry(
                crate::EntryChange::SetValue {
                    vault: crate::VaultName::Shared(crate::SharedRef::FIRST),
                    key: email(),
                    value: decoded_draft(&vor_test_fixtures::entry::secret_text(&[(
                        "notes",
                        "unreviewed"
                    )])),
                    keep: None,
                    attach: Vec::new(),
                    expected: std::collections::BTreeSet::default()
                }
            ))))
            .is_err());
        desktop
            .run(Request::Session(SessionRequest::Lock {}))
            .unwrap();
        assert!(desktop
            .run(Request::Read(ReadRequest::Reveal {
                vault: crate::VaultName::Shared(crate::SharedRef::FIRST),
                revision: id,
                field: "notes".into(),
            }))
            .is_err());
        assert!(desktop
            .run(Request::Session(SessionRequest::Open {
                password: vor_keys::Password::new("wrong".into()).unwrap(),
            }))
            .is_err());
        assert!(matches!(
            desktop
                .run(Request::Read(ReadRequest::List {
                    since: crate::Since::new(),
                }))
                .unwrap(),
            Reply::Directory {
                vault: VaultReply::Locked,
                ..
            }
        ));
        desktop
            .run(Request::Session(SessionRequest::Open {
                password: vor_keys::Password::new("UAT test password".into()).unwrap(),
            }))
            .unwrap();
        desktop
            .run(Request::Change(Box::new(ChangeRequest::Entry(
                crate::EntryChange::Resolve {
                    vault: crate::VaultName::Shared(crate::SharedRef::FIRST),
                    key: email(),
                    selected: id,
                    expected: [id].into(),
                },
            ))))
            .unwrap();
        // The replaced version stays in the entry's history, readable,
        // until the owner removes it.
        assert!(
            matches!(desktop.run(Request::Read(ReadRequest::Reveal { vault: crate::VaultName::Shared(crate::SharedRef::FIRST), revision: id, field: "notes".into() })).unwrap(), Reply::Field { value } if value.as_str() == "a private password")
        );
        assert_removed_versions_leave_history(&mut desktop, &email(), id);
    }

    fn assert_current_entry_schema(row: &serde_json::Value) {
        let mut fields: Vec<_> = row.as_object().unwrap().keys().cloned().collect();
        fields.sort();
        assert_eq!(
            fields,
            [
                "can_change",
                "history_kept",
                "key",
                "revisions",
                "selection",
                "versions"
            ]
        );
        assert_eq!(row["can_change"], true);
        assert_eq!(row["history_kept"], false);
    }

    /// A long history adds nothing to `list`: its rows carry each entry's
    /// current versions only, and `history` lists every version one entry
    /// keeps when asked. A `list` since the generation a directory named
    /// says its entries are unchanged, without building them, until the
    /// vault changes.
    #[test]
    fn list_carries_current_versions_and_history_comes_on_request() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        create_home(
            &mut app,
            vor_keys::Password::new("history test password".into()).unwrap(),
        )
        .unwrap();
        let bank = || vor_core::vault::EntryPath::new("Bank".into()).unwrap();
        let edit = |app: &mut Application, number: u32| {
            let listed = serde_json::to_value(
                app.run(Request::Read(ReadRequest::List {
                    since: crate::Since::new(),
                }))
                .unwrap(),
            )
            .unwrap();
            let expected = listed["shared"][0]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|row| row["revisions"].as_array().unwrap().clone())
                .map(|revision| vor_ids::hex_id::decode(revision.as_str().unwrap()).unwrap())
                .collect();
            app.run(Request::Change(Box::new(ChangeRequest::Entry(
                crate::EntryChange::SetValue {
                    vault: crate::VaultName::Shared(crate::SharedRef::FIRST),
                    key: bank(),
                    value: decoded_draft(&vor_test_fixtures::entry::secret_text(&[(
                        "number",
                        &number.to_string(),
                    )])),
                    keep: None,
                    attach: Vec::new(),
                    expected,
                },
            ))))
            .unwrap();
        };
        for number in 0..40 {
            edit(&mut app, number);
        }
        let listed = serde_json::to_value(
            app.run(Request::Read(ReadRequest::List {
                since: crate::Since::new(),
            }))
            .unwrap(),
        )
        .unwrap();
        let rows = listed["shared"][0]["entries"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_current_entry_schema(&rows[0]);
        let history = serde_json::to_value(
            app.run(Request::Read(ReadRequest::History {
                vault: crate::VaultName::Shared(crate::SharedRef::FIRST),
                key: bank(),
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(history["versions"].as_array().unwrap().len(), 40);
        assert_eq!(history["removed"], 0);
        let since: EntriesGeneration =
            serde_json::from_value(listed["shared"][0]["generation"].clone()).unwrap();
        let shared_since = || Since::from([(VaultName::Shared(SharedRef::FIRST), since)]);
        let again = serde_json::to_value(
            app.run(Request::Read(ReadRequest::List {
                since: shared_since(),
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(again["shared"][0]["entries"], "unchanged");
        assert_eq!(
            again["shared"][0]["generation"],
            listed["shared"][0]["generation"]
        );
        edit(&mut app, 40);
        let changed = serde_json::to_value(
            app.run(Request::Read(ReadRequest::List {
                since: shared_since(),
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(changed["shared"][0]["entries"].as_array().unwrap().len(), 1);
        assert_ne!(
            changed["shared"][0]["generation"],
            listed["shared"][0]["generation"]
        );
    }

    /// Old versions past the vault's history rules wait for the owner: the
    /// directory shows how many are due to leave the vault, one
    /// `approve_due_prunes` shows them as one plan, a wrong password approves
    /// nothing, and the home's password removes the whole batch.
    #[test]
    fn the_owner_approves_the_old_versions_due_to_leave_in_one_batch() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1133, "due prunes", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        let password = "due prunes password";
        create_home(&mut app, vor_keys::Password::new(password.into()).unwrap()).unwrap();
        let shown = app
            .run(decoded(
                &serde_json::json!({"kind":"set_version_limit", "vault": {"shared": 0}, "limit": 1}),
            ))
            .unwrap();
        approved(&mut app, shown, password);
        let shared = |app: &mut Application| {
            answer(app, &serde_json::json!({"kind": "list"}))["shared"][0].clone()
        };
        let mut expected = serde_json::json!([]);
        for text in ["one", "two", "three"] {
            answer(
                &mut app,
                &serde_json::json!({
                    "kind": "set_value", "vault": {"shared": 0}, "key": "Bank",
                    "value": vor_test_fixtures::entry::secret_text(&[("notes", text)]),
                    "expected": expected,
                }),
            );
            let listed = shared(&mut app);
            let revision = listed["entries"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["key"] == "Bank")
                .unwrap()["versions"][0]["revision"]
                .clone();
            expected = serde_json::json!([revision]);
        }
        app.settle_histories();
        assert_eq!(shared(&mut app)["prunes_due"], 2);
        let reply = answer(
            &mut app,
            &serde_json::json!({"kind": "approve_due_prunes", "vault": {"shared": 0}}),
        );
        assert_eq!(reply["kind"], "approval", "{reply}");
        let plan = reply["approval"]["plan"].clone();
        assert!(app
            .run(decoded(
                &serde_json::json!({"kind": "approve", "plan": plan, "password": "not it"}),
            ))
            .is_err());
        assert_eq!(shared(&mut app)["prunes_due"], 2);
        app.run(decoded(
            &serde_json::json!({"kind": "approve", "plan": plan, "password": password}),
        ))
        .unwrap();
        assert_eq!(shared(&mut app)["prunes_due"], 0);
        let history = answer(
            &mut app,
            &serde_json::json!({"kind": "history", "vault": {"shared": 0}, "key": "Bank"}),
        );
        assert_eq!(
            history["versions"].as_array().unwrap().len(),
            1,
            "{history}"
        );
        assert_eq!(history["removed"], 2);
    }

    /// An unlocked home approves nothing without a fresh proof: a command
    /// that changes a vault's settings or history answers with the plan to
    /// approve and changes nothing. A wrong password, or another plan than
    /// the one shown, approves nothing; the shown plan with the home's
    /// password takes effect, once.
    #[test]
    fn an_unlocked_home_approves_nothing_without_a_fresh_proof() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1132, "approval", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        let password = "approval password";
        create_home(&mut app, vor_keys::Password::new(password.into()).unwrap()).unwrap();
        let shared = |app: &mut Application| {
            answer(app, &serde_json::json!({"kind": "list"}))["shared"][0].clone()
        };
        let policy = serde_json::json!({"kind":"days","days":7});
        let asked = [
            serde_json::json!({"kind":"set_onion_retention", "shared": 0, "retention": policy}),
            serde_json::json!({"kind":"set_version_limit", "vault": {"shared": 0}, "limit": 3}),
        ];
        let mut shown = Vec::new();
        for request in &asked {
            let reply = answer(&mut app, request);
            assert_eq!(reply["kind"], "approval", "{request}: {reply}");
            assert_eq!(reply["approval"]["factor"], "password");
            assert_ne!(reply["approval"]["lines"].as_array().unwrap().len(), 0);
            shown.push(reply["approval"]["plan"].clone());
            assert_eq!(
                shared(&mut app)["onion_retention"],
                serde_json::json!({"kind":"indefinite"})
            );
            assert_eq!(
                shared(&mut app)["versions_kept"],
                serde_json::json!({"kind":"all"})
            );
        }
        let approve = |app: &mut Application, plan: &serde_json::Value, password: &str| {
            app.run(decoded(
                &serde_json::json!({"kind":"approve", "plan": plan, "password": password}),
            ))
        };
        assert!(matches!(
            approve(&mut app, &shown[0], password),
            Err(AppError::PlanChanged)
        ));
        assert!(approve(&mut app, &shown[1], "not the password").is_err());
        assert_eq!(
            shared(&mut app)["versions_kept"],
            serde_json::json!({"kind":"all"})
        );
        approve(&mut app, &shown[1], password).unwrap();
        assert_eq!(
            shared(&mut app)["versions_kept"],
            serde_json::json!({"kind":"at_most","limit":3})
        );
        assert!(matches!(
            approve(&mut app, &shown[1], password),
            Err(AppError::PlanChanged)
        ));
        assert_eq!(
            shared(&mut app)["onion_retention"],
            serde_json::json!({"kind":"indefinite"})
        );
    }

    #[test]
    fn onion_retention_is_explicit_bounded_and_survives_reopen() {
        let dir = vor_test_fixtures::vault_directory();
        let mut app = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1131, "retention", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        let value = |reply: Reply| {
            serde_json::to_value(reply).unwrap()["shared"][0]["onion_retention"].clone()
        };
        let password = || vor_keys::Password::new("retention password".into()).unwrap();
        assert_eq!(
            value(create_home(&mut app, password()).unwrap()),
            serde_json::json!({"kind":"indefinite"})
        );
        for retention in [
            serde_json::json!({"kind":"days","days":0}),
            serde_json::json!({"kind":"days","days":65536}),
            serde_json::json!({"kind":"days"}),
            serde_json::json!({"kind":"indefinite","days":1}),
        ] {
            assert!(serde_json::from_value::<Request>(
                serde_json::json!({"kind":"set_onion_retention", "shared": 0,"retention":retention})
            )
            .is_err());
        }
        let policy = serde_json::json!({"kind":"days","days":7});
        let request = serde_json::from_value(
            serde_json::json!({"kind":"set_onion_retention", "shared": 0,"retention":policy}),
        )
        .unwrap();
        let shown = app.run(request).unwrap();
        assert_eq!(
            value(approved(&mut app, shown, "retention password")),
            policy
        );
        app.run(Request::Session(SessionRequest::Lock {})).unwrap();
        assert_eq!(
            value(
                app.run(Request::Session(SessionRequest::Open {
                    password: password()
                }))
                .unwrap()
            ),
            policy
        );
    }

    #[test]
    fn auto_lock_defaults_to_ten_minutes_and_is_kept_per_vault_on_this_device() {
        let dir = vor_test_fixtures::vault_directory();
        let mut desktop = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        let minutes =
            |reply: Reply| serde_json::to_value(reply).unwrap()["auto_lock_minutes"].clone();
        assert_eq!(
            minutes(
                desktop
                    .run(Request::Read(ReadRequest::List {
                        since: crate::Since::new(),
                    }))
                    .unwrap()
            ),
            serde_json::Value::Null
        );
        let created = create_home(
            &mut desktop,
            vor_keys::Password::new("auto lock password".into()).unwrap(),
        )
        .unwrap();
        assert_eq!(minutes(created), 10);
        for refused in [0, 1441] {
            assert!(serde_json::from_value::<Request>(
                serde_json::json!({"kind": "set_auto_lock", "minutes": refused})
            )
            .is_err());
        }
        let set: Request =
            serde_json::from_value(serde_json::json!({"kind": "set_auto_lock", "minutes": 5}))
                .unwrap();
        assert_eq!(minutes(desktop.run(set).unwrap()), 5);
        let locked = desktop
            .run(Request::Session(SessionRequest::Lock {}))
            .unwrap();
        assert_eq!(minutes(locked), serde_json::Value::Null);
        let reopened = desktop
            .run(Request::Session(SessionRequest::Open {
                password: vor_keys::Password::new("auto lock password".into()).unwrap(),
            }))
            .unwrap();
        assert_eq!(minutes(reopened), 5);
    }

    #[test]
    fn appearance_defaults_to_system_and_is_kept_sealed_in_the_home_on_this_device() {
        let dir = vor_test_fixtures::vault_directory();
        let mut desktop = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1102, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        let appearance = |reply: Reply| serde_json::to_value(reply).unwrap()["appearance"].clone();
        let created = create_home(
            &mut desktop,
            vor_keys::Password::new("appearance password".into()).unwrap(),
        )
        .unwrap();
        assert_eq!(appearance(created), "system");
        assert!(serde_json::from_value::<Request>(
            serde_json::json!({"kind": "set_appearance", "appearance": "sepia"})
        )
        .is_err());
        for choice in ["dark", "light"] {
            let set: Request = serde_json::from_value(
                serde_json::json!({"kind": "set_appearance", "appearance": choice}),
            )
            .unwrap();
            assert_eq!(appearance(desktop.run(set).unwrap()), choice);
        }
        let locked = desktop
            .run(Request::Session(SessionRequest::Lock {}))
            .unwrap();
        assert_eq!(appearance(locked), serde_json::Value::Null);
        let reopened = desktop
            .run(Request::Session(SessionRequest::Open {
                password: vor_keys::Password::new("appearance password".into()).unwrap(),
            }))
            .unwrap();
        assert_eq!(appearance(reopened), "light");
    }

    /// Every toggle is off by default and kept per vault on this device:
    /// one `set_toggle` names it, turns only it on or off, survives a lock,
    /// and leaves another vault's own setting alone.
    #[test]
    fn every_toggle_is_off_by_default_and_kept_per_vault_on_this_device() {
        let homes = [0, 1].map(|_| vor_test_fixtures::vault_directory());
        let [mut first, mut second] = [0, 1].map(|index| {
            Application::new(
                homes[index].path().to_owned(),
                vor_test_fixtures::provider(
                    1105,
                    &format!("toggles-{index}"),
                    &vor_test_fixtures::clock(),
                ),
                vor_test_fixtures::command_runtime().handle().clone(),
            )
        });
        let toggles =
            |reply: Reply| serde_json::to_value(reply).unwrap()["shared"][0]["toggles"].clone();
        let off = serde_json::json!({"auto_sync": false, "auto_download": false, "help_share": false, "online_on_open": false});
        let list = |app: &mut Application| {
            app.run(
                ReadRequest::List {
                    since: crate::Since::new(),
                }
                .into(),
            )
            .unwrap()
        };
        assert_eq!(toggles(list(&mut first)), serde_json::Value::Null);
        for app in [&mut first, &mut second] {
            let created = create_home(
                app,
                vor_keys::Password::new("toggle password".into()).unwrap(),
            )
            .unwrap();
            assert_eq!(toggles(created), off);
        }
        for refused in [
            serde_json::json!({"kind": "set_toggle", "shared": 0, "on": true}),
            serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "auto_sync"}),
            serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "auto_sync", "on": 1}),
            serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "auto_sync", "on": "on"}),
            serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "auto_lock", "on": true}),
            serde_json::json!({"kind": "set_auto_sync", "enabled": true}),
        ] {
            assert!(refusal::decode_value(&refused).is_err());
        }
        let set = |app: &mut Application, setting: &str, on: bool| {
            let request = refusal::decode_value(
                &serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": setting, "on": on}),
            )
            .unwrap();
            toggles(app.run(request).unwrap())
        };
        let mut expected = off.clone();
        for setting in ["auto_sync", "auto_download", "help_share", "online_on_open"] {
            expected[setting] = serde_json::json!(true);
            assert_eq!(set(&mut first, setting, true), expected, "{setting}");
        }
        first.run(SessionRequest::Lock {}.into()).unwrap();
        let reopened = first
            .run(
                SessionRequest::Open {
                    password: vor_keys::Password::new("toggle password".into()).unwrap(),
                }
                .into(),
            )
            .unwrap();
        assert_eq!(toggles(reopened), expected, "the settings survive a lock");
        assert_eq!(
            toggles(list(&mut second)),
            off,
            "another vault keeps its own"
        );
        expected["auto_download"] = serde_json::json!(false);
        assert_eq!(set(&mut first, "auto_download", false), expected);
    }

    #[test]
    fn change_password_rewraps_the_open_vault_and_keeps_it_open() {
        let dir = vor_test_fixtures::vault_directory();
        let mut desktop = Application::new(
            dir.path().to_owned(),
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        create_home(
            &mut desktop,
            vor_keys::Password::new("first vault password".into()).unwrap(),
        )
        .unwrap();
        let change: Request = serde_json::from_value(serde_json::json!({
            "kind": "change_password",
            "password": "first vault password",
            "new_password": "new vault password",
        }))
        .unwrap();
        assert!(matches!(
            desktop.run(change).unwrap(),
            Reply::Directory {
                vault: VaultReply::Open(_),
                ..
            }
        ));
        let wrong: Request = serde_json::from_value(serde_json::json!({
            "kind": "change_password",
            "password": "first vault password",
            "new_password": "another password",
        }))
        .unwrap();
        assert_eq!(
            desktop.run(wrong).err().unwrap().to_string(),
            "That is not this vault's current password. Nothing was changed."
        );
        desktop
            .run(Request::Session(SessionRequest::Lock {}))
            .unwrap();
        assert!(desktop
            .run(Request::Session(SessionRequest::Open {
                password: vor_keys::Password::new("first vault password".into()).unwrap(),
            }))
            .is_err());
        desktop
            .run(Request::Session(SessionRequest::Open {
                password: vor_keys::Password::new("new vault password".into()).unwrap(),
            }))
            .unwrap();
    }
}
