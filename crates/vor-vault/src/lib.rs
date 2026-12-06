//! Local-first vault engine. Entry edits converge independently of the ordered
//! membership chain. The committer the roster names orders membership
//! commits, through the one port in `authority`, and the vault's authority
//! key approves each membership action in them.
//!
//! Persistence mutations belong to the vault engine.
//!
//! ```compile_fail
//! use vor_vault::store::vault::EntryStore;
//! ```
#![forbid(unsafe_code)]
use crate::store::vault::{EntryChange, EntryStore, Ingest, Merged};
use std::{collections::BTreeSet, path::Path, sync::Arc};
use vor_core::vault::{EntryContent, EntryPath, EntryVersion, Objects, RevisionId};
use vor_crypto::GroupSession;
use vor_ids::{DeviceKey, GroupId};
use vor_keys::MasterKey;

mod store;
#[cfg(any(test, feature = "test-utils"))]
pub use store::database::raw_for_test as raw_store_for_test;
pub use store::{
    AdmissionRefusal, Column, ConflictKind, InvalidArgument, Queue, StaleState, StoreError,
    StoreFormat, Table, VAULT_STORE_FORMAT,
};
pub mod layout;
/// The names [`layout`] gives a home's files, for tests that check what a
/// home keeps on disk.
#[cfg(any(test, feature = "test-utils"))]
pub mod disk_names {
    /// How many random bytes name a home's folder.
    pub const FOLDER_BYTES: usize = crate::layout::FOLDER_BYTES;
    pub const HEADER: &str = crate::layout::HEADER;
    pub const HEADER_REPLACEMENT: &str = crate::layout::HEADER_REPLACEMENT;
    pub const RECORD: &str = crate::layout::RECORD;
    pub const RECORD_REPLACEMENT: &str = crate::layout::RECORD_REPLACEMENT;
    pub const RECOVERY: &str = crate::layout::RECOVERY;
    pub const RECOVERY_REPLACEMENT: &str = crate::layout::RECOVERY_REPLACEMENT;
    pub const HOME_LOCK: &str = crate::layout::HOME_LOCK;
    /// The process lock in a vault's state folder.
    pub const STATE_LOCK: &str = crate::layout::LOCK;
    /// The device-local database in a vault's state folder.
    pub const LOCAL_DATABASE: &str = crate::layout::LOCAL_DATABASE;
    /// What follows a vault database's name in its rollback journal's: the
    /// store keeps SQLite's `journal_mode=DELETE`.
    pub const JOURNAL_SUFFIX: &str = "-journal";
}

mod approvals;
pub mod approve;
mod authority;
pub mod backup;
pub mod connection;
pub mod custody;
pub mod directory;
mod erasure;
pub mod evidence;
pub mod exchanges;
pub mod extension;
pub mod frozen;
pub mod generation;
pub mod history;
pub mod home;
pub mod lifetime;
pub mod local;
pub mod location;
pub mod lock;
pub mod pacing;
mod read_error;
pub use approvals::RevocationLag;
pub use read_error::VaultReadError;
pub mod members;
mod membership_commit;
pub mod pairing;
pub mod plan;
mod protocol;
pub mod refresh;
pub mod sweep;
pub mod transfer;
pub mod unanswered;
use membership_commit::StagedMembership;
use protocol::Payload;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("Shared-vault ownership recovery is not supported. Choose a private-only backup for this owner device.")]
    OwnerRecoveryUnsupported,
    #[error("access grant differs from the installed membership")]
    AccessGrantMismatch,
    #[error("this device has read-only vault access")]
    ReadOnly,
    #[error(transparent)]
    Refused(#[from] vor_crypto::AuthorRefusal),
    #[error("This copy is older than its device's last key refresh, so it needs a new invitation. Its entries stay on this device.")]
    Copied,
    #[error("storage: {0}")]
    Storage(#[from] StoreError),
    #[error("cryptography: {0}")]
    Crypto(#[from] vor_crypto::CryptoError),
    #[error("entry: {0}")]
    Entry(#[from] vor_core::vault::VaultError),
    #[error("invalid vault state or sync payload")]
    Invalid,
    #[error("membership request is queued for the designated device")]
    NotCommitter,
    #[error("{0}")]
    OwnerOnly(OwnerAction),
    #[error("entry revision not found")]
    NotFound,
    #[error("Only earlier versions can be erased one at a time. To erase the current version, erase the whole entry from this device.")]
    CurrentVersion,
    #[error("Nobody else deleted this entry, so there is no deletion to keep.")]
    NoDeleteNotice,
    #[error("This vault is already open in another Vor window")]
    AlreadyOpen,
    #[error("This vault is full.")]
    Full,
    #[error("Vor could not lock this vault's files for use. Check that its folder is available and writable, then try opening it again.")]
    Lock(#[source] std::io::Error),
    #[error("This invitation has already ended.")]
    InvitationEnded,
    #[error("This device keeps no join code for that device.")]
    NoJoinCode,
    #[error("This vault already has {} open invitations. Cancel one, or wait until one is used or ends.", pairing::MAX_OPEN_INVITATIONS)]
    TooManyInvitations,
    #[error("This invitation's device was already let in. Remove it from the members instead.")]
    InvitationAdmitted,
    #[error("The owner's device has been copied. No one can be added or removed until the owner starts a new vault.")]
    MembershipFrozen,
    #[error("This device still orders this vault's changes. Make your other computer's device the committer first, and sync until it takes the role.")]
    CommitterStays,
    #[error("This vault is locked.")]
    Locked,
    #[error("This computer doesn't hold the vault keys this request names. Sync the vault, then try again.")]
    UnknownKeys,
}

use vor_crypto::membership::{
    MembershipAction, MembershipOutcome, MembershipReceipt, MembershipRequest, Removal, RemovalId,
};

/// A stored vault as opening finds it.
pub(crate) enum Loaded {
    Member(Box<Vault>),
    /// The committer showed this state to be an older copy of this device;
    /// only the process lock remains.
    Copied(lock::VaultLock),
}

pub struct Vault {
    /// What this engine issued its extensions, dropped first as the
    /// engine drops.
    extensions: extension::Extensions,
    lock: lock::VaultLock,
    store: EntryStore,
    session: GroupSession,
    master_key: Arc<MasterKey>,
    /// This device's transport secrets in this vault, derived at open and
    /// equal to the public keys its credential carries.
    secrets: vor_crypto::device::DeviceSecrets,
    /// Told whenever the service plan may have changed.
    services_changed: Option<ServicesChanged>,
    /// The extension told of every stored version and membership change.
    observer: Option<Arc<dyn extension::VaultObserver>>,
    transfer_checkpoints: std::collections::BTreeMap<DeviceKey, transfer::TransferCursor>,
    membership_generation: generation::MembershipGeneration,
    finished_exchanges: exchanges::FinishedExchanges,
    /// Each member's pace window, as responder and as caller.
    pacing: pacing::Windows,
}

/// A current, borrowed grant to read a vault. Construction is private; holding
/// this grant prevents a mutable membership transition on the same vault.
/// Callers must acquire a fresh grant for each UI read, including conflicts.
///
/// ```compile_fail
/// fn stale_grant(vault: &mut vor_vault::Vault, member: vor_ids::DeviceKey) {
///     let access = vault.access().unwrap();
///     vault.request_removal(member).unwrap();
///     let leaked = access.directory().unwrap();
/// }
/// ```
#[derive(Clone, Copy)]
pub struct VaultAccess<'a> {
    vault: &'a Vault,
    device: DeviceKey,
}

/// A current, borrowed grant to change a vault, checked exactly as
/// [`VaultAccess`] is. Construction is private; it ends with its borrow.
pub struct VaultAccessMut<'a> {
    vault: &'a mut Vault,
    device: DeviceKey,
}

impl VaultAccessMut<'_> {
    /// The same grant, to read.
    #[must_use]
    pub fn read(&self) -> VaultAccess<'_> {
        VaultAccess {
            vault: &*self.vault,
            device: self.device,
        }
    }
}

impl Vault {
    /// Assemble an engine from checked session material after its durable install.
    fn assemble(
        lock: lock::VaultLock,
        store: EntryStore,
        material: VaultMaterial,
        services_changed: Option<ServicesChanged>,
        generation: vor_core::EpochId,
    ) -> Self {
        let VaultMaterial {
            session,
            master_key,
            secrets,
        } = material;
        Self {
            extensions: extension::Extensions::new(),
            lock,
            store,
            session,
            master_key,
            secrets,
            services_changed,
            observer: None,
            transfer_checkpoints: std::collections::BTreeMap::new(),
            membership_generation: generation::MembershipGeneration::new(generation),
            finished_exchanges: exchanges::FinishedExchanges::new(),
            pacing: pacing::Windows::default(),
        }
    }

    /// Create the vault `identity`'s keys were derived for, owned by it: its
    /// committer, whose authority key `root` derives for it. The key signs
    /// the creator's writer grant and its grant of the vault's first data
    /// key, and is dropped before this returns.
    ///
    /// # Errors
    /// Propagates process-lock, MLS creation, entropy, clock, sealing, database,
    /// and initial key-grant errors. Failed creation may leave a partial store
    /// for the caller's staging cleanup.
    pub fn create(
        path: &Path,
        master_key: Arc<MasterKey>,
        identity: vor_crypto::Identity,
        root: vor_keys::AuthorityRoot<'_>,
    ) -> Result<Self, VaultError> {
        let lock = lock::VaultLock::acquire(path)?;
        let material = VaultMaterial::new(GroupSession::create(identity, root)?, master_key)?;
        let signer =
            vor_crypto::approvals::AuthoritySigner::derive(root, material.session.group_id());
        let session = &material.session;
        let master_key = &material.master_key;
        let sealed = seal_member(
            session,
            &material.secrets,
            &session.start_address_generation()?,
            master_key,
        )?;
        let mut store = EntryStore::create(path, session.group_id(), master_key)?;
        let epoch = session.epoch();
        store.initialize_member(
            epoch,
            &sealed,
            session.provider().unix_seconds()?,
            &generation_start(session)?,
        )?;
        let mut vault = Self::assemble(lock, store, material, None, epoch);
        let device = vault.device_id()?;
        let keys = vault
            .session
            .transport_keys(device)
            .ok_or(VaultError::Invalid)?
            .clone();
        let keyring = signer.first_keyring();
        vault.grant(&signer, &keyring, &[(device, keys)].into())?;
        drop(signer);
        vault.settle_keys()?;
        Ok(vault)
    }

    /// Wrap every key `keyring` holds to each of `readers` with the vault's
    /// authority key `signer`, and keep each grant to travel as every grant
    /// does: the creator's grant of the vault's first key. Every later grant
    /// travels with the approval that owes it (`custody::Custody::sign`).
    fn grant(
        &mut self,
        signer: &vor_crypto::approvals::AuthoritySigner,
        keyring: &vor_core::keys::Keyring,
        readers: &std::collections::BTreeMap<DeviceKey, vor_crypto::device::TransportKeys>,
    ) -> Result<(), VaultError> {
        let current = (self.session.data_generation(), self.session.data_chain());
        for (reader, transport) in readers {
            let provider = self.session.provider();
            let entropy = vor_crypto::keys::GrantEntropy {
                ephemeral: zeroize::Zeroizing::new(provider.random_array()?),
                encapsulation: zeroize::Zeroizing::new(provider.random_array()?),
            };
            let grant =
                vor_crypto::keys::KeyGrant::issue(signer, keyring, (*reader, transport), &entropy)?;
            self.store
                .apply_grant(&grant, self.session.authority(), current)?;
        }
        Ok(())
    }

    /// Whether this device reads the vault: every level but the mailbox's.
    /// A reader stores only the versions it opens; the mailbox stores every
    /// version as it arrives and opens none.
    fn reads(&self) -> Result<bool, VaultError> {
        Ok(self.access_level()?.reads())
    }

    /// The one settlement of the vault's data keys, as the vault opens,
    /// after every change of who reads it, and on every key grant that
    /// arrives: grants that can no longer name the vault's keys go
    /// (`EntryStore::settle_grants`), and this device reads with its grant
    /// of the keys governance names. Until that grant reaches it, after a
    /// removal started a generation, it reads with its newest earlier
    /// grant, which opens everything it read before. Grants are signed only
    /// as the authority approves (`custody::Custody::sign`); none is issued
    /// here.
    fn settle_keys(&mut self) -> Result<(), VaultError> {
        let current = (self.session.data_generation(), self.session.data_chain());
        let members = self
            .session
            .roster()
            .members()
            .map(|(_, device)| device)
            .collect();
        self.store.settle_grants(current, &members)?;
        let device = self.device_id()?;
        let held = self
            .store
            .keyring()
            .ok()
            .map(vor_core::keys::Keyring::chain);
        if held == Some(current.1) {
            return Ok(());
        }
        let grant = match self.store.grant_to(device, current.1)? {
            Some(grant) => Some(grant),
            None if held.is_none() => self.store.earlier_grant_to(device, current.0)?,
            None => None,
        };
        if let Some(grant) = grant {
            if let Ok(keyring) = grant.open(device, &self.secrets) {
                self.store.read_with(keyring);
            }
        }
        Ok(())
    }

    /// Snapshot this vault's database into a caller-owned staging directory.
    /// Attachments are separate: the archive coordinator must freeze file mutations
    /// and collect them before publishing a complete backup.
    ///
    /// # Errors
    /// Propagates database snapshot, destination creation, and durability errors.
    pub fn snapshot_storage(
        &self,
        directory: &vor_fs::StorageDir,
        name: vor_fs::FileName<'_>,
    ) -> Result<(), VaultError> {
        Ok(self.store.snapshot(directory, name, &self.master_key)?)
    }

    /// Open the vault stored at `path`. It holds no authority key: an
    /// approval derives one for itself (`approve`).
    ///
    /// # Errors
    /// Rejects copied, missing, corrupt, or inconsistent membership state.
    /// Propagates process-lock, database, checkpoint authentication, key-settlement,
    /// and history-settlement errors.
    pub fn open(
        path: &Path,
        group_id: GroupId,
        master_key: Arc<MasterKey>,
        provider: vor_crypto::Provider,
    ) -> Result<Self, VaultError> {
        let lock = lock::VaultLock::acquire(path)?;
        let store = EntryStore::open(path, group_id, &master_key)?;
        match Self::load_store(
            lock,
            store,
            group_id,
            master_key,
            provider,
            location::OpenMaintenance::Apply,
        )? {
            Loaded::Member(vault) => Ok(*vault),
            Loaded::Copied(_) => Err(VaultError::Copied),
        }
    }

    /// The stored vault, or only its lock when its state is a copy. A device
    /// whose stored session no longer holds its own membership opens
    /// nothing.
    pub(crate) fn load_store(
        lock: lock::VaultLock,
        store: EntryStore,
        group_id: GroupId,
        master_key: Arc<MasterKey>,
        provider: vor_crypto::Provider,
        maintenance: location::OpenMaintenance,
    ) -> Result<Loaded, VaultError> {
        let (epoch, sealed) = match store.crypto_state()? {
            Some(crate::store::vault::CryptoState::Member { epoch, sealed, .. }) => (epoch, sealed),
            Some(crate::store::vault::CryptoState::Copied { .. }) => {
                return Ok(Loaded::Copied(lock))
            }
            Some(crate::store::vault::CryptoState::Joining { .. }) | None => {
                return Err(crate::store::StoreError::Corrupt {
                    table: crate::store::Table::Membership,
                    column: crate::store::Column::Epoch,
                }
                .into())
            }
        };
        let recovered =
            vor_crypto::recovery::MemberCheckpoint::from_bytes(sealed.as_bytes().to_vec())
                .map_err(vor_crypto::CryptoError::from)?
                .restore(&master_key, provider)
                .map_err(|_| crate::store::StoreError::Corrupt {
                    table: crate::store::Table::Membership,
                    column: crate::store::Column::Sealed,
                })?;
        let (session, secrets, restored_generation) = recovered.into_parts();
        if session.group_id() != group_id {
            return Err(crate::store::StoreError::Corrupt {
                table: crate::store::Table::Membership,
                column: crate::store::Column::Sealed,
            }
            .into());
        }
        if session.epoch() != epoch {
            return Err(crate::store::StoreError::Corrupt {
                table: crate::store::Table::Membership,
                column: crate::store::Column::Epoch,
            }
            .into());
        }
        if session
            .device_id()
            .and_then(|device| session.member_level(device))
            .is_err()
        {
            return Err(crate::store::StoreError::Corrupt {
                table: crate::store::Table::Membership,
                column: crate::store::Column::Sealed,
            }
            .into());
        }
        store.require_meeting_records(&others_of(&session)?)?;
        let current = store.current_generation()?;
        if current.epoch() != restored_generation.epoch()
            || current.secret().to_bytes() != restored_generation.secret().to_bytes()
        {
            return Err(VaultError::Invalid);
        }
        let material = VaultMaterial {
            session,
            master_key,
            secrets,
        };
        let generation = current.epoch();
        let mut vault = Self::assemble(lock, store, material, None, generation);
        vault.settle_keys()?;
        if maintenance == location::OpenMaintenance::Apply {
            vault.settle_history()?;
        }
        Ok(Loaded::Member(Box::new(vault)))
    }

    /// Whether this vault's files sit where other people on this computer
    /// can change them.
    #[must_use]
    pub fn storage(&self) -> vor_fs::StorageKind {
        self.lock.storage()
    }

    ///
    /// # Errors
    /// Propagates errors resolving this device from the current MLS session.
    pub fn device_id(&self) -> Result<DeviceKey, VaultError> {
        Ok(self.session.device_id()?)
    }

    #[must_use]
    pub fn epoch(&self) -> vor_core::EpochId {
        self.session.epoch()
    }

    /// The one check behind every grant: this device is a current member.
    /// An engine shown to be a copy is dropped by its owner
    /// ([`local::EngineMut::receive`]) before anything else can ask.
    fn granted_device(&self) -> Result<DeviceKey, VaultError> {
        Ok(self.session.device_id()?)
    }

    ///
    /// # Errors
    /// Rejects a session that cannot establish this device's current membership.
    pub fn access(&self) -> Result<VaultAccess<'_>, VaultError> {
        let device = self.granted_device()?;
        Ok(VaultAccess {
            vault: self,
            device,
        })
    }

    ///
    /// # Errors
    /// Rejects a session that cannot establish this device's current membership.
    pub fn access_mut(&mut self) -> Result<VaultAccessMut<'_>, VaultError> {
        let device = self.granted_device()?;
        Ok(VaultAccessMut {
            vault: self,
            device,
        })
    }

    /// This device's level in the vault.
    ///
    /// # Errors
    /// Propagates current-membership and member-level lookup errors.
    pub fn access_level(&self) -> Result<vor_core::vault::AccessLevel, VaultError> {
        let device = self.access()?.device;
        Ok(self.session.member_level(device)?)
    }

    /// This device, holding a current grant and a level that writes
    /// (`GroupSession::writer`).
    fn writer(&self) -> Result<DeviceKey, VaultError> {
        let device = self.access()?.device;
        self.session
            .writer(device)
            .map_err(|_| VaultError::ReadOnly)?;
        Ok(device)
    }

    ///
    /// # Errors
    /// Rejects lost write access, a stale reviewed revision set, or content that
    /// fails extension or vault policy validation. Propagates clock, entropy,
    /// signing, sealing, and transaction errors.
    pub fn write(
        &mut self,
        name: &EntryPath,
        content: EntryContent,
        expected: &BTreeSet<RevisionId>,
    ) -> Result<RevisionId, VaultError> {
        let objects = self.objects_of(name, &content)?;
        self.save(name, EntryChange::Write(content, objects), expected)
    }

    /// Write an entry and its extension state in one transaction. A failed
    /// extension statement or entry write leaves both unchanged.
    ///
    /// # Errors
    /// Returns the validation and save errors of [`Self::write`], plus extension
    /// namespace, SQL, and callback errors. The entry and extension changes share
    /// one transaction.
    pub fn write_with_extension(
        &mut self,
        name: &EntryPath,
        content: EntryContent,
        expected: &BTreeSet<RevisionId>,
        namespace: extension::ExtensionNamespace,
        update: &mut dyn FnMut(&extension::ExtensionWrite<'_>) -> rusqlite::Result<()>,
    ) -> Result<RevisionId, VaultError> {
        let objects = self.objects_of(name, &content)?;
        let enabled = self.store.extension_scope(namespace)?;
        self.save_with(
            name,
            EntryChange::Write(content, objects),
            expected,
            &mut |change| {
                update(&change.extension(enabled.clone())).map_err(store::StoreError::from)?;
                Ok(())
            },
        )
    }

    /// The files `content` carries, as the extension layered on the vault
    /// reads them (`VaultObserver::objects`): the one place a written
    /// version learns the files signed beside its seal, so every holder,
    /// the mailbox included, serves a file only while a current version
    /// carries it. A vault with no extension writes versions that carry
    /// none.
    fn objects_of(&self, name: &EntryPath, content: &EntryContent) -> Result<Objects, VaultError> {
        match &self.observer {
            Some(observer) => Ok(observer.objects(name, content)?),
            None => Ok(Objects::none()),
        }
    }

    /// Whether the files `version` signs beside its seal are exactly the
    /// files its content carries, as a version written here would sign
    /// them: the one check a reader makes that no author attached files
    /// its content does not hold, or facts its content does not name.
    fn carries_its_content(&self, version: &EntryVersion) -> bool {
        self.objects_of(version.name(), version.content())
            .is_ok_and(|objects| objects == *version.sealed().objects())
    }

    /// Keep one reviewed version, superseding the entire reviewed revision set.
    /// Concurrent resolutions remain concurrent until a later resolution sees both.
    ///
    /// # Errors
    /// Rejects lost write access, a stale reviewed revision set, or an unavailable
    /// selected revision. Propagates clock, entropy, signing, sealing, policy,
    /// and transaction errors.
    pub fn resolve(
        &mut self,
        name: &EntryPath,
        selected: RevisionId,
        expected: &BTreeSet<RevisionId>,
    ) -> Result<RevisionId, VaultError> {
        self.save(name, EntryChange::Select(selected), expected)
    }

    /// The one local save: this device signs `change` to `name` over the
    /// reviewed `expected`, and the version is stored once vault policy
    /// authorizes its author.
    fn save(
        &mut self,
        name: &EntryPath,
        change: EntryChange,
        expected: &BTreeSet<RevisionId>,
    ) -> Result<RevisionId, VaultError> {
        self.save_with(name, change, expected, &mut |_| Ok(()))
    }

    fn save_with(
        &mut self,
        name: &EntryPath,
        change: EntryChange,
        expected: &BTreeSet<RevisionId>,
        update: &mut dyn FnMut(&store::vault::HistoryChange<'_>) -> Result<(), VaultError>,
    ) -> Result<RevisionId, VaultError> {
        let device = self.writer()?;
        let signer = self.session.entry_signer()?;
        let saved = self.session.provider().unix_seconds()?;
        let seed = self.session.provider().random_array()?;
        let staged = self
            .store
            .change(&signer, name, change, expected, (saved, seed))?;
        self.session
            .authorize_author(staged.entry().sealed(), device)?;
        let (entry, change) = staged.store()?;
        update(&change)?;
        change.commit()?;
        self.stored(&entry);
        Ok(entry.revision())
    }

    /// The one ingestion path, reached only through a connection's sweep,
    /// after `authorize_peer_frame` allowed `sender` to send `payload`. An
    /// authentic entry version that vault policy refuses is not stored, and
    /// the sweep continues with the next frame. An entry for another vault
    /// counts against `sender` (`evidence`) and ends the connection.
    fn ingest(&mut self, payload: &Payload, sender: DeviceKey) -> Result<(), VaultError> {
        match payload {
            Payload::Entry(entry) => {
                // A version of another vault, or under another authority,
                // is one no honest member accepts: it counts against its
                // sender.
                let scoped = match self.store.this_vaults(entry, self.session.authority()) {
                    Ok(scoped) => scoped,
                    Err(error) => return Err(self.refuse_foreign(sender, error)),
                };
                // A version its author's level, or for a device no longer a
                // member its relay's level, does not allow, or at an epoch
                // this device has not reached, is not stored, and the sweep
                // continues.
                let Ok(arrival) = self.session.authorize_author(entry, sender) else {
                    return Ok(());
                };
                // A reader keeps only what it opens: a version whose
                // generation it holds no key for yet, that does not open
                // as the entry it names, or whose signed files are not
                // exactly the files its content carries, is not stored, and
                // a later sync offers it again. The mailbox keeps every
                // version sealed.
                let opened =
                    if self.reads()? {
                        let Some(opened) = self.store.keyring().ok().and_then(|keyring| {
                            EntryVersion::open((**entry).clone(), keyring).ok()
                        }) else {
                            return Ok(());
                        };
                        if !self.carries_its_content(&opened) {
                            return Ok(());
                        }
                        Some(opened)
                    } else {
                        None
                    };
                let ingest = opened.as_ref().map_or(Ingest::Blind(entry), Ingest::Read);
                let now = self.session.provider().unix_seconds()?;
                let outcome = match self.store.merge(ingest, arrival, scoped, now) {
                    Ok((merged, change)) => {
                        change.commit()?;
                        Ok(merged)
                    }
                    Err(error) => Err(error),
                };
                let merged = match outcome {
                    Ok(merged) => merged,
                    Err(error) => return Err(self.refuse_foreign(sender, error)),
                };
                match (merged, &opened) {
                    (Merged::Stored | Merged::Displacing, Some(opened)) => self.stored(opened),
                    (Merged::Stored | Merged::Displacing, None)
                    | (Merged::Refused | Merged::Pruned, _) => {}
                }
            }
            Payload::Prune(record) => {
                let authority = self.session.authority();
                let now = self.session.provider().unix_seconds()?;
                if let Err(error) = self.store.apply_prune(record, authority, now) {
                    return Err(self.refuse_foreign(sender, error));
                }
            }
            Payload::Grant(grant) => {
                let authority = self.session.authority();
                let current = (self.session.data_generation(), self.session.data_chain());
                match self.store.apply_grant(grant, authority, current) {
                    Ok(_) => self.settle_keys()?,
                    Err(error) => return Err(self.refuse_foreign(sender, error)),
                }
            }
            Payload::MembershipRequest(request) => {
                self.store
                    .enqueue_membership(request, self.session.committer())?;
            }
            Payload::MembershipReceipt(receipt) => self.accept_receipt(receipt)?,
            Payload::Authority(record) => self.keep_record(record)?,
            Payload::MembershipCommit(commit) => {
                if commit.epoch() < self.epoch() {
                    // Only a byte-identical, previously applied commit is a
                    // successful retry; another commit its committer signed
                    // for that epoch proves a split.
                    let next = commit.epoch().next().ok_or(VaultError::Invalid)?;
                    return match self.store.membership_commit(next)? {
                        Some(accepted) if &accepted == commit => Ok(()),
                        _ if self.compare(commit.attestation())? => {
                            Err(VaultError::MembershipFrozen)
                        }
                        _ => Err(VaultError::Invalid),
                    };
                }
                self.require_unfrozen()?;
                if self.refreshes_another_copy(commit)? {
                    return Err(self.overtaken());
                }
                let mut staged = self.stage_session()?;
                commit.apply(&mut staged)?;
                self.commit_staged(StagedMembership::received(staged, commit))?;
            }
        }
        Ok(())
    }

    /// The error that ends `sender`'s connection when the store refused
    /// what it sent: a version or prune record of another vault or
    /// authority key counts against it as forged.
    fn refuse_foreign(&mut self, sender: DeviceKey, error: StoreError) -> VaultError {
        match error {
            StoreError::Refused(AdmissionRefusal::ForeignVault) => {
                self.refuse(sender, evidence::Refusal::Forged, VaultError::Invalid)
            }
            error => error.into(),
        }
    }

    /// Count `refusal` against current member `sender`. Returns the error
    /// that ends its connection: `error`, or the storage failure that kept
    /// the refusal from being counted.
    fn refuse(
        &mut self,
        sender: DeviceKey,
        refusal: evidence::Refusal,
        error: VaultError,
    ) -> VaultError {
        match self.store.record_refusal(sender, refusal) {
            Ok(()) => error,
            Err(error) => error.into(),
        }
    }

    /// This state is an older copy of a device that ran on elsewhere: the
    /// committer committed a refresh of this device's own leaf that this
    /// device never queued (`refreshes_another_copy`), whose keys only the
    /// other copy holds. The copy stops for good: the mark is durable, the
    /// MLS state is erased, and the receive that met it ends the engine
    /// ([`local::EngineMut::receive`]). A storage failure leaves it to the
    /// next meeting.
    fn overtaken(&mut self) -> VaultError {
        match self.store.record_copied(self.session.epoch()) {
            Ok(()) => {
                self.services_changed();
                VaultError::Copied
            }
            Err(error) => error.into(),
        }
    }

    /// Whether the committer's `commit` refreshes this device's own leaf
    /// with a proposal other than the one this device queued: only another
    /// copy of this device could have framed it.
    fn refreshes_another_copy(
        &self,
        commit: &vor_crypto::MembershipCommit,
    ) -> Result<bool, VaultError> {
        let Some(refresh) = commit.refresh_of(self.device_id()?) else {
            return Ok(false);
        };
        let queued = match self.store.last_refresh()? {
            crate::store::vault::LastRefresh::Queued { request, .. } => {
                match self.store.membership_request(&request)?.0.action() {
                    MembershipAction::Refresh(own) => Some(own.clone()),
                    _ => None,
                }
            }
            crate::store::vault::LastRefresh::Fresh { .. } => None,
        };
        Ok(queued.as_ref() != Some(refresh))
    }

    /// Require local membership catch-up first. An applied result must name
    /// exactly the transition this device accepted; a rejection must decline
    /// this device's own removal, decided at an epoch it has already reached.
    /// A receipt for a request this device no longer holds, as after a
    /// restore from backup, is accepted the same way.
    fn accept_receipt(&mut self, receipt: &MembershipReceipt) -> Result<(), VaultError> {
        let caught_up = match receipt.outcome() {
            MembershipOutcome::Applied(applied) => {
                self.store.membership_commit(applied.epoch())?.as_ref() == Some(applied.commit())
            }
            MembershipOutcome::Rejected(rejection) => {
                rejection.epoch() <= self.epoch() && rejection.requester() == self.device_id()?
            }
        };
        if !caught_up {
            return Err(VaultError::Invalid);
        }
        self.store.complete_membership(receipt)?;
        Ok(())
    }

    fn stage_session(&self) -> Result<GroupSession, VaultError> {
        Ok(GroupSession::load(
            &self.master_key,
            &self.session.save_sealed(&self.master_key)?,
            self.session.provider().fresh_storage(),
        )?)
    }

    /// The staged session, its commit, its receipts, and its catch-up record
    /// advance in one membership transition.
    fn commit_staged(&mut self, transition: StagedMembership<'_>) -> Result<(), VaultError> {
        self.require_unfrozen()?;
        let staged = transition.session();
        if staged.onion_retention() != self.session.onion_retention() {
            // Retire elapsed routes under the preceding policy before a
            // longer window can replace it, including after offline time.
            self.store.hosting_lifetimes(
                self.session.provider().unix_seconds()?,
                self.session.onion_retention(),
            )?;
        }
        let generation = self.generation_started_by(staged)?;
        let current = self.store.current_generation()?;
        let address = match &generation {
            Some(start) => start.generation(),
            None => &current,
        };
        let sealed = seal_member(staged, &self.secrets, address, &self.master_key)?;
        let roster = staged.roster().devices().collect::<Vec<_>>();
        let previous = self.session.retain_epoch();
        let previous_roster = self.session.roster().devices().collect::<Vec<_>>();
        let others = others_of(staged)?;
        let addresses = match &generation {
            Some(start) => crate::store::vault::AddressMove::Start(start),
            None => crate::store::vault::AddressMove::Keep { others: &others },
        };
        match &transition {
            StagedMembership::Committer(stage) => {
                self.store.commit_membership(
                    &sealed,
                    crate::store::vault::Membership::Committer {
                        committer: staged.committer(),
                        roster: &roster,
                        previous: &previous,
                        previous_roster: &previous_roster,
                        source: stage.source(),
                    },
                    addresses,
                )?;
            }
            StagedMembership::Member(stage) => {
                self.store.commit_membership(
                    &sealed,
                    crate::store::vault::Membership::Member {
                        roster: &roster,
                        commit: stage.commit(),
                    },
                    addresses,
                )?;
            }
        }
        self.session = transition.into_session();
        // Checkpoints belong to one epoch's snapshots and current members.
        self.transfer_checkpoints.clear();
        if let Some(generation) = generation {
            self.membership_generation.publish(generation.epoch());
        }
        self.membership_changed();
        self.settle_keys()
    }

    /// The one decision whether a commit moves addresses: the generation the
    /// commit leading to `staged` starts, exactly when it removes a device. A
    /// commit that only adds devices or refreshes keys keeps every address
    /// and every stream admitted under the membership it leaves.
    fn generation_started_by(
        &self,
        staged: &GroupSession,
    ) -> Result<Option<crate::store::vault::GenerationStart>, VaultError> {
        Ok(if staged.removes_from(&self.session) {
            Some(generation_start(staged)?)
        } else {
            None
        })
    }

    /// The address generation current at `staged`'s epoch, sealed for
    /// `joiner`, whom the commit leading there adds: the carry of its access
    /// grant.
    fn carry_for(
        &self,
        staged: &GroupSession,
        joiner: DeviceKey,
    ) -> Result<vor_crypto::addresses::CarriedGeneration, VaultError> {
        Ok(match self.generation_started_by(staged)? {
            Some(start) => staged.carry_generation(start.generation(), joiner)?,
            None => staged.carry_generation(&self.store.current_generation()?, joiner)?,
        })
    }

    /// The one notice that the service plan may have changed: every epoch
    /// change, every change of the catch-up record, every invitation change.
    fn services_changed(&self) {
        if let Some(notify) = &self.services_changed {
            notify();
        }
    }

    /// The one notice of a membership change, a commit applied or
    /// membership frozen: the service plan and the extension both hear it.
    fn membership_changed(&self) {
        self.services_changed();
        if let Some(observer) = &self.observer {
            observer.membership_changed();
        }
    }

    pub(crate) fn watch_services(&mut self, notify: Option<ServicesChanged>) {
        self.services_changed = notify;
    }

    fn stored(&self, entry: &vor_core::vault::EntryVersion) {
        if let Some(observer) = &self.observer {
            observer.stored(entry);
        }
    }

    /// Tell `observer` of every version this engine stores and every
    /// membership commit it applies, until replaced. It ends with the engine.
    pub fn observe(&mut self, observer: Option<Arc<dyn extension::VaultObserver>>) {
        self.observer = observer;
    }
}

impl VaultAccess<'_> {
    /// The evidence this device holds against current member `device`.
    ///
    /// # Errors
    /// Propagates stored evidence read and decoding errors.
    pub fn evidence(&self, device: DeviceKey) -> Result<evidence::Evidence, VaultError> {
        Ok(self.vault.store.evidence(device)?)
    }

    ///
    /// # Errors
    /// Propagates queued membership-request read and decoding errors.
    pub fn pending_membership(&self) -> Result<Vec<MembershipRequest>, VaultError> {
        Ok(self.vault.store.pending_membership()?)
    }
}

impl VaultAccessMut<'_> {
    /// Queue this device's request that the committer remove `target`. A
    /// device joins only through its invitation, and a refresh carries the
    /// session's own proposal: `refresh_keys` queues it together with the
    /// state that holds it.
    pub(crate) fn queue_removal(&mut self, target: DeviceKey) -> Result<RemovalId, VaultError> {
        let removal = Removal::new(self.device, target);
        let vault = &mut *self.vault;
        vault
            .store
            .enqueue_membership(&removal.request(), vault.session.committer())?;
        Ok(removal.id())
    }

    /// End every invitation that stopped answering by now, ending their
    /// addresses, and return how long until the
    /// service plan next changes on its own: an invitation expires, or the
    /// address switch starts or retires, on this vault's clock.
    ///
    /// # Errors
    /// Propagates clock, invitation cleanup, approval settlement, and service-plan
    /// errors. Cleanup may have completed before a later planning error.
    pub fn expire_invitations(&mut self) -> Result<Option<std::time::Duration>, VaultError> {
        self.vault.end_lapsed_invitations()?;
        let now = self.vault.session.provider().unix_seconds()?;
        Ok(self
            .read()
            .service_plan()?
            .next_change()
            .map(|at| now.duration_until(at).unwrap_or_default()))
    }
}

/// One durable member envelope, used for creation, admission and every update.
fn seal_member(
    session: &GroupSession,
    secrets: &vor_crypto::device::DeviceSecrets,
    generation: &vor_crypto::addresses::AddressGeneration,
    key: &MasterKey,
) -> Result<vor_crypto::SealedState, VaultError> {
    let checkpoint =
        vor_crypto::recovery::MemberCheckpoint::capture(session, secrets, generation, key)?;
    Ok(
        vor_crypto::SealedState::from_bytes(checkpoint.as_bytes().to_vec())
            .map_err(vor_crypto::CryptoError::from)?,
    )
}

/// The address generation `session`'s epoch starts, at the vault's creation
/// or a removal, with the session's other members, whose meeting records
/// start there.
pub(crate) fn generation_start(
    session: &GroupSession,
) -> Result<crate::store::vault::GenerationStart, VaultError> {
    Ok(crate::store::vault::GenerationStart::new(
        session.start_address_generation()?,
        others_of(session)?,
        session.provider().unix_seconds()?,
    ))
}

/// The members of `session`'s roster other than its own device.
fn others_of(session: &GroupSession) -> Result<BTreeSet<DeviceKey>, VaultError> {
    let local = session.device_id()?;
    Ok(session
        .roster()
        .devices()
        .filter(|device| *device != local)
        .collect())
}

/// What a vault calls when its service plan may have changed.
pub type ServicesChanged = Arc<dyn Fn() + Send + Sync>;

/// A session and its matching local secrets, validated before durable installation.
struct VaultMaterial {
    session: GroupSession,
    master_key: Arc<MasterKey>,
    secrets: vor_crypto::device::DeviceSecrets,
}
impl VaultMaterial {
    fn new(session: GroupSession, master_key: Arc<MasterKey>) -> Result<Self, VaultError> {
        let secrets = vor_crypto::device::DeviceSecrets::derive_for(&master_key, &session)?;
        Ok(Self {
            session,
            master_key,
            secrets,
        })
    }
}

/// What a person can do only on the vault owner's device: approve with the
/// vault's authority key, or, for invitations, as the committer it named.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerAction {
    Invite,
    History,
    OnionRetention,
    Membership,
}
impl std::fmt::Display for OwnerAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Membership => {
                "Only the vault owner's device can let people in, remove them, or choose which device orders the vault's changes."
            }
            Self::OnionRetention => {
                "Only the owner can change how long old onion addresses stay available."
            }
            Self::Invite => {
                "Only the device that answers for this vault can invite people: the owner's device, or the server the owner named."
            }
            Self::History => {
                "Only the vault owner's device can remove old versions or change how many are kept, or for how long."
            }
        })
    }
}

pub use crate::store::vault::device_settings::{DeviceSetting, Layer, SettingName, Switch, Toggle};

#[cfg(test)]
mod review_tests;
#[cfg(test)]
mod test_support;

pub mod recovery;
