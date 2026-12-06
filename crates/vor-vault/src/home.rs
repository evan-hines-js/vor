//! An open home: the vaults one password opens. Every home, a desktop's or
//! a server's, holds a private vault, which never connects to anything,
//! and up to [`MAX_SHARED_VAULTS`] shared vaults, each started by the
//! person or joined from someone else's invitation, each syncing with its
//! own members.
//!
//! The home's header unlocks its private root, the private vault's master
//! key. Each shared vault has its own independent random master key,
//! wrapped in the home's record.
//! Private backups must exclude the shared-key envelopes. One unlock opens
//! every vault of the home; a password change, a security key and the
//! recovery code apply to all of them at once.
//!
//! The home's record ([`crate::layout`]), sealed under the private root,
//! names its shared vaults and where each is kept, and keeps the home's own
//! settings on this device. It changes only by a staged replacement renamed
//! into place, so a crash leaves the old record or the new one.
use crate::location::OpenMaintenance;
use crate::{
    layout::{shared_database, PRIVATE_DATABASE, RECORD, RECORD_REPLACEMENT},
    local::{LocalVault, LocalVaultError},
    location::{HeaderKey, Holder, LocationError},
    lock::VaultLock,
    DeviceSetting, VaultError,
};
use borsh::{BorshDeserialize, BorshSerialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};
use vor_crypto::Provider;
use vor_fs::{StorageDir, StorageKind};
use vor_ids::GroupId;
use vor_keys::{MasterKey, SealPurpose, Sealed};

mod retained;

/// The most shared vaults one home holds. Each runs a Tor client of its
/// own while it is online, so a small bound keeps the clients, their
/// circuits and their memory bounded on one device.
pub const MAX_SHARED_VAULTS: u8 = 8;

/// The longest record a home keeps: its shared vaults, the computers it is
/// paired with (each about 1.3 KiB of keys), and a few small settings.
const MAX_RECORD_BYTES: u64 = 16 * 1024;

/// Where one shared vault of a home is kept on this device: its place
/// among the home's shared vaults, below [`MAX_SHARED_VAULTS`]. It names
/// the vault's database ([`crate::layout::shared_database`]) and is local
/// to this device: it says nothing about the vault, and two devices of one
/// vault may keep it in different places.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedSlot(u8);

impl SharedSlot {
    /// The first place, which a home's first shared vault takes.
    pub const FIRST: Self = Self(0);

    /// The place `index`, when a home has it.
    #[must_use]
    pub const fn new(index: u8) -> Option<Self> {
        if index < MAX_SHARED_VAULTS {
            Some(Self(index))
        } else {
            None
        }
    }

    /// The place's number, from 0.
    #[must_use]
    pub const fn index(self) -> u8 {
        self.0
    }

    /// Every place a home has, in order.
    pub fn all() -> impl Iterator<Item = Self> {
        (0..MAX_SHARED_VAULTS).map(Self)
    }
}

/// The identity of one adoption of a shared vault in a home. Unlike a
/// storage slot, this is never reused after a successful adoption, including
/// when the same group is joined again. It is local to this home.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedId(u32);

impl SharedId {
    /// Decode a requested identity. The home must still resolve it to a vault.
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The wire value, not a storage slot or a display ordinal.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
}

/// What a home's record says, sealed under its private root.
#[derive(BorshSerialize, BorshDeserialize)]
struct Record {
    format: u8,
    next_shared_id: u32,
    shared: BTreeMap<GroupId, StoredShared>,
    settings: BTreeMap<String, Vec<u8>>,
}

const RECORD_FORMAT: u8 = 5;

#[derive(BorshSerialize, BorshDeserialize)]
struct StoredShared {
    id: u32,
    slot: u8,
    wrapped_key: Vec<u8>,
}

struct SharedVault {
    id: SharedId,
    slot: SharedSlot,
    wrapped_key: Sealed,
}

impl SharedVault {
    fn key(&self, root: &MasterKey, home: GroupId) -> Result<Arc<MasterKey>, LocationError> {
        Ok(Arc::new(root.open_shared_key(home, &self.wrapped_key)?))
    }
}

/// A home's shared vaults, by vault: at most [`MAX_SHARED_VAULTS`], each
/// in a place of its own.
type SharedVaults = BTreeMap<GroupId, SharedVault>;

struct OpenedRecord {
    shared: SharedVaults,
    next_shared_id: u32,
    settings: BTreeMap<String, Vec<u8>>,
}

impl Record {
    fn into_parts(self) -> Result<OpenedRecord, LocationError> {
        if self.format != RECORD_FORMAT {
            return Err(LocationError::StaleVault);
        }
        if self.shared.len() > usize::from(MAX_SHARED_VAULTS) {
            return Err(LocationError::InvalidMetadata);
        }
        let mut places = BTreeSet::new();
        let mut identities = BTreeSet::new();
        let shared = self
            .shared
            .into_iter()
            .map(|(group, saved)| {
                if saved.id >= self.next_shared_id || !identities.insert(saved.id) {
                    return Err(LocationError::InvalidMetadata);
                }
                let slot = SharedSlot::new(saved.slot)
                    .filter(|slot| places.insert(*slot))
                    .ok_or(LocationError::InvalidMetadata)?;
                Ok::<_, LocationError>((
                    group,
                    SharedVault {
                        id: SharedId(saved.id),
                        slot,
                        wrapped_key: Sealed::new(saved.wrapped_key)?,
                    },
                ))
            })
            .collect::<Result<SharedVaults, _>>()?;
        Ok(OpenedRecord {
            shared,
            next_shared_id: self.next_shared_id,
            settings: self.settings,
        })
    }
}

/// An open home. It holds the home's lock while it lives, so no other
/// process or handle opens it meanwhile, and it holds the private root,
/// which keys only the private vault and derives the authority key of each
/// vault the home started.
pub struct Home {
    maintenance: OpenMaintenance,
    directory: PathBuf,
    holder: Holder,
    root: Arc<MasterKey>,
    id: GroupId,
    shared: SharedVaults,
    next_shared_id: u32,
    settings: BTreeMap<String, Vec<u8>>,
    lock: VaultLock,
}

impl std::fmt::Debug for Home {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Home").finish_non_exhaustive()
    }
}

impl Home {
    /// A new home in `directory`, with no shared vault yet. Its private
    /// vault is created with it; the home's identifier is the private
    /// vault's.
    pub(crate) fn create(
        directory: &StorageDir,
        holder: Holder,
        root: Arc<MasterKey>,
        provider: &Provider,
    ) -> Result<Self, LocationError> {
        let lock = VaultLock::home(directory)?;
        let id = LocalVault::create(
            &directory.path().join(PRIVATE_DATABASE),
            root.clone(),
            root.authority_root(),
            provider.fresh_storage(),
        )?
        .group_id();
        Self::record_private(directory, holder, root, id, lock, provider)
    }

    /// The private database has been authenticated by the archive and is opened
    /// before its new home record can be published. No original home record or
    /// shared database key is restored.
    pub(crate) fn restore_private<R: std::io::Read + std::io::Seek>(
        directory: &StorageDir,
        holder: Holder,
        root: Arc<MasterKey>,
        id: GroupId,
        provider: &Provider,
        archive: &mut crate::backup::Verified<R>,
    ) -> Result<(Self, LocalVault), LocationError> {
        let lock = VaultLock::home(directory)?;
        let mut database = directory
            .open_options()
            .write(true)
            .create_new(true)
            .open(PRIVATE_DATABASE)?;
        archive.copy(crate::backup::Part::PrivateDatabase, &mut database)?;
        database.sync_all()?;
        drop(database);
        let private = open_vault(
            &directory.path().join(PRIVATE_DATABASE),
            id,
            root.clone(),
            provider.fresh_storage(),
            OpenMaintenance::Apply,
        )?;
        let home = Self::record_private(directory, holder, root, id, lock, provider)?;
        Ok((home, private))
    }

    fn record_private(
        directory: &StorageDir,
        holder: Holder,
        root: Arc<MasterKey>,
        id: GroupId,
        lock: VaultLock,
        provider: &Provider,
    ) -> Result<Self, LocationError> {
        let home = Self {
            maintenance: OpenMaintenance::Apply,
            directory: directory.path().to_owned(),
            holder,
            root,
            id,
            shared: SharedVaults::new(),
            next_shared_id: 0,
            settings: BTreeMap::new(),
            lock,
        };
        home.write_record(provider, &mut vor_fs::no_checkpoint)?;
        Ok(home)
    }

    /// The home in `directory` that `root` and `id` unlocked, read from its
    /// record. A folder without a record was made by an older build.
    pub(crate) fn open(
        directory: &Path,
        holder: Holder,
        root: MasterKey,
        id: GroupId,
        maintenance: OpenMaintenance,
    ) -> Result<Self, LocationError> {
        let storage = holder.storage(directory)?;
        let lock = VaultLock::home(&storage)?;
        let OpenedRecord {
            shared,
            next_shared_id,
            settings,
        } = read_record(directory, &root)?.into_parts()?;
        let home = Self {
            maintenance,
            directory: directory.to_owned(),
            holder,
            root: Arc::new(root),
            id,
            shared,
            next_shared_id,
            settings,
            lock,
        };
        if maintenance == OpenMaintenance::Defer {
            return Ok(home);
        }
        let taken: BTreeSet<_> = home.shared.values().map(|shared| shared.slot).collect();
        for slot in SharedSlot::all().filter(|slot| !taken.contains(slot)) {
            home.discard_shared(slot)?;
        }
        Ok(home)
    }

    /// The home's identifier, which its header seals: its private vault's.
    pub(crate) fn id(&self) -> GroupId {
        self.id
    }

    /// The home's folder.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Whether only this person's account on this computer can change the
    /// home's files.
    #[must_use]
    pub fn storage(&self) -> StorageKind {
        self.lock.storage()
    }

    /// Whether the home's folder is still there, as it is unless the drive
    /// holding it was pulled out.
    #[must_use]
    pub fn reachable(&self) -> bool {
        self.directory.is_dir()
    }

    /// Whether the home holds any shared vault.
    #[must_use]
    pub fn has_shared(&self) -> bool {
        !self.shared.is_empty()
    }

    /// Where each of the home's shared vaults is kept, in order.
    #[must_use]
    pub fn shared_slots(&self) -> Vec<SharedSlot> {
        let mut slots: Vec<_> = self.shared.values().map(|shared| shared.slot).collect();
        slots.sort_unstable();
        slots
    }

    /// Where the home keeps its shared vault `group`, when it holds it.
    #[must_use]
    pub fn shared_slot(&self, group: GroupId) -> Option<SharedSlot> {
        self.shared.get(&group).map(|shared| shared.slot)
    }

    /// The current adoption identity of `group`, if this home holds it.
    #[must_use]
    pub fn shared_id(&self, group: GroupId) -> Option<SharedId> {
        self.shared.get(&group).map(|shared| shared.id)
    }

    /// Resolve an adoption identity without allowing a reused slot or a new
    /// adoption of the same group to satisfy an old request.
    #[must_use]
    pub fn shared_group(&self, id: SharedId) -> Option<GroupId> {
        self.shared
            .iter()
            .find_map(|(group, shared)| (shared.id == id).then_some(*group))
    }

    /// Forget this home's local storage key and files for `id`. The caller
    /// must stop its session and file workers first. This does not constitute
    /// a membership removal or revoke copies held by another device.
    ///
    /// The adoption identity, not a reusable slot or group, names the target.
    /// An absent identity returns false, including after rejoining the group.
    ///
    /// # Errors
    /// Refuses an open vault engine. Propagates durable record replacement and
    /// cleanup failures; a failed cleanup may leave unreferenced encrypted files.
    pub fn forget_shared_local(
        &mut self,
        id: SharedId,
        provider: &Provider,
    ) -> Result<bool, LocationError> {
        self.forget_shared_local_at(id, provider, &mut vor_fs::no_checkpoint)
    }

    fn forget_shared_local_at(
        &mut self,
        id: SharedId,
        provider: &Provider,
        checkpoint: vor_fs::Checkpoint<'_>,
    ) -> Result<bool, LocationError> {
        let Some(group) = self.shared_group(id) else {
            return Ok(false);
        };
        let slot = self.shared[&group].slot;
        // No engine may retain a writable handle while its files disappear.
        let lock = VaultLock::acquire(&self.shared_database(slot))?;
        // Adoption publishes before discarding an older recovery envelope. A
        // crash there can leave it behind. Remove it durably before the last
        // shared record can disappear and make private-only recovery available.
        self.discard_retained_recovery()?;
        self.forget_prune_observations(group, provider)?;
        let previous = self
            .shared
            .remove(&group)
            .ok_or(LocationError::InvalidMetadata)?;
        if let Err(error) = self.write_record(provider, checkpoint) {
            // A failed directory flush may follow a successful rename. Resolve
            // the visible record, but never delete files on an uncertain write.
            match read_record(&self.directory, &self.root).and_then(Record::into_parts) {
                Ok(record) => {
                    self.shared = record.shared;
                    self.next_shared_id = record.next_shared_id;
                }
                Err(_) => {
                    self.shared.insert(group, previous);
                }
            }
            return Err(error);
        }
        drop(previous);
        // The home lock excludes another slot allocation. Release the database
        // lock before removing its file, including on Windows.
        drop(lock);
        self.discard_shared(slot)?;
        Ok(true)
    }

    /// The key to rewrite this home's header with.
    #[must_use]
    pub fn header_key(&self) -> HeaderKey {
        HeaderKey::new(self.root.clone(), self.id)
    }

    /// The seeds of this home's bundle keys, derived from its private root
    /// for this home alone.
    #[must_use]
    pub fn bundle_seeds(&self) -> vor_keys::BundleSeeds {
        self.root.bundle_seeds(self.id)
    }

    /// Check that `presence` proves the person is here now: their
    /// password, with one of the home's security keys or its recovery code
    /// when it has them. A proof that does not open this home's header is
    /// refused. The confirmation approves one plan ([`Self::approve`]).
    ///
    /// # Errors
    /// Rejects an incorrect password, missing required factor, incorrect factor,
    /// or a different root. Propagates header read and decoding errors.
    pub fn confirm(
        &self,
        presence: &crate::approve::Presence,
    ) -> Result<crate::approve::Confirmed, LocationError> {
        crate::location::confirm_presence(&self.directory, presence, &self.root)?;
        Ok(crate::approve::Confirmed::new(&self.root))
    }

    /// Sign `plan` under a fresh confirmation of this open home.
    /// The authority key is derived for the plan's vault, signs
    /// exactly the plan, and is dropped before this returns.
    ///
    /// # Errors
    /// Rejects a plan whose authority does not match this home's derived key.
    /// Propagates plan signing, key-custody, and entropy errors.
    pub fn approve(
        &self,
        confirmed: crate::approve::Confirmed,
        plan: &crate::approve::ApprovalPlan,
        provider: &Provider,
    ) -> Result<crate::approve::SignedPlan, LocationError> {
        self.require_confirmation(&confirmed)?;
        drop(confirmed);
        self.with_authority(plan.vault(), |authority| plan.sign(authority, provider))
    }

    /// Open carried history after fresh presence and prepare its exact review.
    /// Both decrypted history and the derived authority key are dropped before
    /// returning. Cancelling the review drops its one-use confirmation.
    ///
    /// # Errors
    /// Rejects another open home's proof, wrong authority, invalid history or
    /// missing custody. Propagates local clock errors.
    pub fn prepare_prunes(
        &self,
        confirmed: crate::approve::Confirmed,
        observed: &crate::approve::ObservedPrunes,
        custody: &crate::custody::Custody,
        provider: &Provider,
    ) -> Result<Option<crate::approve::PreparedApproval>, LocationError> {
        self.require_confirmation(&confirmed)?;
        let plan = self.with_authority(observed.vault(), |authority| {
            observed.plan(authority, custody, provider)
        })?;
        Ok(plan.map(|plan| crate::approve::PreparedApproval::new(confirmed, plan)))
    }

    /// Sign the exact carried-history plan the person reviewed.
    ///
    /// # Errors
    /// Rejects a review from another opening of a home. Propagates signing errors.
    pub fn approve_prepared(
        &self,
        prepared: crate::approve::PreparedApproval,
        provider: &Provider,
    ) -> Result<crate::approve::SignedPlan, LocationError> {
        let (confirmed, plan) = prepared.into_parts();
        self.approve(confirmed, &plan, provider)
    }

    fn require_confirmation(
        &self,
        confirmed: &crate::approve::Confirmed,
    ) -> Result<(), LocationError> {
        if confirmed.belongs_to(&self.root) {
            Ok(())
        } else {
            Err(crate::VaultError::Invalid.into())
        }
    }

    fn with_authority<T>(
        &self,
        group: GroupId,
        action: impl FnOnce(&vor_crypto::approvals::AuthoritySigner) -> Result<T, crate::VaultError>,
    ) -> Result<T, LocationError> {
        let authority =
            vor_crypto::approvals::AuthoritySigner::derive(self.root.authority_root(), group);
        Ok(action(&authority)?)
    }

    /// Whether this home's authority approves for vault `group`, whose
    /// authority key is `authority`.
    #[must_use]
    pub fn governs(&self, group: GroupId, authority: vor_ids::AuthorityKey) -> bool {
        self.governed(group) == Some(authority)
    }

    /// The authority key this home approves vault `group` with, when it
    /// holds that vault.
    #[must_use]
    pub fn governed(&self, group: GroupId) -> Option<vor_ids::AuthorityKey> {
        (group == self.id || self.shared.contains_key(&group)).then(|| {
            vor_crypto::approvals::AuthoritySigner::derive(self.root.authority_root(), group)
                .public()
        })
    }

    /// A one-use backup capability retaining this home's existing protection.
    /// It exposes neither the private root nor any shared storage key.
    ///
    /// # Errors
    /// Rejects a password that does not open this home's current root and identity.
    /// Propagates header read and decoding errors.
    pub fn backup_plan(
        &self,
        password: &vor_keys::Password,
    ) -> Result<crate::backup::ExportPlan, LocationError> {
        let header =
            crate::location::backup_header(&self.directory, password, self.root.clone(), self.id)?;
        Ok(crate::backup::ExportPlan::new(
            header,
            self.root.clone(),
            self.id,
        ))
    }

    /// Open the home's private vault. It is the only vault the private
    /// root keys.
    ///
    /// # Errors
    /// Propagates process-lock, database, authentication, and local vault loading errors.
    pub fn open_private(&self, provider: Provider) -> Result<LocalVault, LocationError> {
        open_vault(
            &self.directory.join(PRIVATE_DATABASE),
            self.id,
            self.root.clone(),
            provider,
            self.maintenance,
        )
    }

    /// Open the shared vault kept at `slot` under its own retained key;
    /// `None` when the home keeps none there.
    ///
    /// # Errors
    /// Propagates shared-key authentication, process-lock, database, and local
    /// vault loading errors. An unused slot produces `None`.
    pub fn open_shared(
        &self,
        slot: SharedSlot,
        provider: Provider,
    ) -> Result<Option<LocalVault>, LocationError> {
        let Some((group, shared)) = self.shared.iter().find(|(_, shared)| shared.slot == slot)
        else {
            return Ok(None);
        };
        open_vault(
            &self.shared_database(slot),
            *group,
            shared.key(&self.root, self.id)?,
            provider,
            self.maintenance,
        )
        .map(Some)
    }

    /// Start a new shared vault of the home, owned by this device: its
    /// committer, holding the authority key the home's root derives for it.
    /// `prepare` runs on it before the record names it, so what it saves is
    /// there from its first use.
    ///
    /// # Errors
    /// Rejects exhausted shared slots or a duplicate vault. Propagates cleanup,
    /// key generation, vault creation, preparation, and record publication errors.
    /// A publication error may leave the new vault named by the saved record.
    pub fn create_shared(
        &mut self,
        provider: Provider,
        prepare: impl FnOnce(&mut LocalVault) -> Result<(), LocalVaultError>,
    ) -> Result<(SharedSlot, LocalVault), LocationError> {
        let (slot, key) = self.prepare_shared(&provider)?;
        let record = provider.fresh_storage();
        let local = LocalVault::create(
            &self.shared_database(slot),
            key.clone(),
            self.root.authority_root(),
            provider,
        )?;
        self.adopt_shared(local, slot, &key, prepare, &record)
    }

    /// Add the vault `invitation` names to this home's shared vaults: a
    /// join attempt, kept before any transport may send it.
    ///
    /// # Errors
    /// Rejects exhausted shared slots, invalid invitations, or a duplicate vault.
    /// Propagates cleanup, join preparation, key generation, and publication errors.
    /// A publication error may leave the pending vault named by the saved record.
    pub fn join_shared(
        &mut self,
        invitation: &vor_crypto::pairing::Invitation,
        window: vor_crypto::pairing::DispatchWindow,
        provider: Provider,
        prepare: impl FnOnce(&mut LocalVault) -> Result<(), LocalVaultError>,
    ) -> Result<(SharedSlot, LocalVault), LocationError> {
        let (slot, key) = self.prepare_shared(&provider)?;
        let record = provider.fresh_storage();
        let attempt =
            vor_crypto::pairing::JoinAttempt::from_invitation(invitation, window, &key, provider)
                .map_err(VaultError::from)?;
        let local =
            LocalVault::from_join_attempt(&self.shared_database(slot), key.clone(), attempt)?;
        self.adopt_shared(local, slot, &key, prepare, &record)
    }

    /// Seal only the membership credentials and catch-up progress of the
    /// shared vault `local`, one of this home's. The private root protects
    /// them; no shared storage key enters the result.
    ///
    /// # Errors
    /// Rejects a vault outside this home or one without an unlocked member engine.
    /// Propagates checkpoint capture errors, including unsupported committer recovery.
    pub fn shared_recovery(
        &self,
        local: &LocalVault,
    ) -> Result<crate::recovery::MemberRecovery, LocationError> {
        let shared = self
            .shared
            .get(&local.group_id())
            .ok_or(LocationError::InvalidMetadata)?;
        if local.path() != self.shared_database(shared.slot) {
            return Err(LocationError::InvalidMetadata);
        }
        let vault = local.view();
        let vault = vault.member().ok_or(LocalVaultError::Joining)?;
        Ok(vault.recovery_checkpoint(&self.root)?)
    }

    /// Recover shared membership into an empty store under a fresh independent
    /// key, as a new shared vault of this home. Authentication happens before
    /// any existing staging files are removed. Normal catch-up, including
    /// refusal after removal, supplies shared data.
    ///
    /// # Errors
    /// Rejects invalid recovery material, exhausted shared slots, or a duplicate
    /// vault. Propagates cleanup, key generation, restoration, preparation, and
    /// publication errors. A publication error may leave the restored vault named
    /// by the saved record.
    pub fn restore_shared(
        &mut self,
        checkpoint: &crate::recovery::MemberRecovery,
        provider: Provider,
        prepare: impl FnOnce(&mut LocalVault) -> Result<(), LocalVaultError>,
    ) -> Result<(SharedSlot, LocalVault), LocationError> {
        let record = provider.fresh_storage();
        let recovered = checkpoint.restore(&self.root, provider)?;
        let (slot, key) = self.prepare_shared(&record)?;
        let local =
            LocalVault::restore_member(&self.shared_database(slot), key.clone(), recovered)?;
        self.adopt_shared(local, slot, &key, prepare, &record)
    }

    /// The home's setting `C` on this device, if it saved one.
    ///
    /// # Errors
    /// Returns `InvalidMetadata` if the stored setting cannot be decoded.
    pub fn setting<C: DeviceSetting>(&self) -> Result<Option<C>, LocationError> {
        self.settings
            .get(C::NAME.key())
            .map(|bytes| C::decode(bytes).map_err(|_| LocationError::InvalidMetadata))
            .transpose()
    }

    /// Keep `setting` as the home's own on this device.
    ///
    /// # Errors
    /// Propagates record size, serialization, sealing, storage, and publication
    /// errors, including `ChangeUnconfirmed` if durability cannot be confirmed.
    pub fn save_setting<C: DeviceSetting>(
        &mut self,
        setting: &C,
        provider: &Provider,
    ) -> Result<(), LocationError> {
        self.save_setting_at(setting, provider, &mut vor_fs::no_checkpoint)
    }

    /// Keep `setting`, with `checkpoint` run after each durable step of
    /// the record's replacement; an error there stops it as a crash would.
    pub(crate) fn save_setting_at<C: DeviceSetting>(
        &mut self,
        setting: &C,
        provider: &Provider,
        checkpoint: vor_fs::Checkpoint<'_>,
    ) -> Result<(), LocationError> {
        let previous = self
            .settings
            .insert(C::NAME.key().to_owned(), setting.encode());
        let written = self.write_record(provider, checkpoint);
        if written.is_err() {
            match previous {
                Some(bytes) => self.settings.insert(C::NAME.key().to_owned(), bytes),
                None => self.settings.remove(C::NAME.key()),
            };
        }
        written
    }

    fn shared_database(&self, slot: SharedSlot) -> PathBuf {
        self.directory.join(shared_database(slot))
    }

    /// The place and key of a new shared vault, once nothing of an earlier,
    /// interrupted start is left there: the first place the record names no
    /// vault in, while the home holds fewer than [`MAX_SHARED_VAULTS`].
    fn prepare_shared(
        &self,
        provider: &Provider,
    ) -> Result<(SharedSlot, Arc<MasterKey>), LocationError> {
        if self.next_shared_id == u32::MAX {
            return Err(LocationError::InvalidMetadata);
        }
        let taken: BTreeSet<_> = self.shared.values().map(|shared| shared.slot).collect();
        let slot = SharedSlot::all()
            .find(|slot| !taken.contains(slot))
            .ok_or(LocationError::TooManySharedVaults)?;
        self.discard_shared(slot)?;
        Ok((slot, Arc::new(MasterKey::generate(&mut provider.rng())?)))
    }

    /// Name `local`, kept at `slot`, as one of the home's shared vaults once
    /// `prepare` ran on it. A vault the home already holds is refused, and
    /// preparation failure leaves no shared vault at `slot`. Once record
    /// publication starts, an error preserves the database until reopening
    /// resolves the record.
    fn adopt_shared(
        &mut self,
        local: LocalVault,
        slot: SharedSlot,
        key: &MasterKey,
        prepare: impl FnOnce(&mut LocalVault) -> Result<(), LocalVaultError>,
        provider: &Provider,
    ) -> Result<(SharedSlot, LocalVault), LocationError> {
        self.adopt_shared_at(
            local,
            slot,
            key,
            prepare,
            provider,
            &mut vor_fs::no_checkpoint,
        )
    }

    fn adopt_shared_at(
        &mut self,
        mut local: LocalVault,
        slot: SharedSlot,
        key: &MasterKey,
        prepare: impl FnOnce(&mut LocalVault) -> Result<(), LocalVaultError>,
        provider: &Provider,
        checkpoint: vor_fs::Checkpoint<'_>,
    ) -> Result<(SharedSlot, LocalVault), LocationError> {
        let group = local.group_id();
        let next_shared_id = self
            .next_shared_id
            .checked_add(1)
            .ok_or(LocationError::InvalidMetadata)?;
        let prepared = if self.shared.contains_key(&group) {
            Err(LocationError::SharedVaultExists)
        } else {
            prepare(&mut local)
                .map_err(LocationError::from)
                .and_then(|()| {
                    Ok(SharedVault {
                        id: SharedId(self.next_shared_id),
                        slot,
                        wrapped_key: self.root.wrap_shared_key(
                            self.id,
                            key,
                            &mut provider.rng(),
                        )?,
                    })
                })
        };
        let shared = match prepared {
            Ok(shared) => shared,
            Err(error) => {
                drop(local);
                let _ = self.discard_shared(slot);
                return Err(error);
            }
        };
        self.shared.insert(group, shared);
        self.next_shared_id = next_shared_id;
        if let Err(error) = self.write_record(provider, checkpoint) {
            // A failed flush may follow a successful rename. Never delete a
            // database which the visible (or durable) record might name.
            // If the drive is unreadable, retain the candidate in memory too;
            // reopening will resolve it. An unreferenced stage is cleaned by
            // the ordinary prepare_shared path, not by uncertain rollback.
            if let Ok(record) =
                read_record(&self.directory, &self.root).and_then(Record::into_parts)
            {
                self.shared = record.shared;
                self.next_shared_id = record.next_shared_id;
            }
            return Err(error);
        }
        self.discard_retained_recovery()?;
        Ok((slot, local))
    }

    /// Remove unreferenced storage left by an interrupted adoption or forget.
    /// The authenticated home record and the vault lock both exclude live data.
    fn discard_shared(&self, slot: SharedSlot) -> Result<(), LocationError> {
        if self.shared.values().any(|shared| shared.slot == slot) {
            return Err(LocationError::InvalidMetadata);
        }
        let database = self.shared_database(slot);
        let mut journal = database.as_os_str().to_owned();
        journal.push("-journal");
        let journal = PathBuf::from(journal);
        let state = crate::layout::state_dir(&database);
        let mut present = false;
        for path in [&database, &journal, &state] {
            match std::fs::symlink_metadata(path) {
                Ok(_) => present = true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        if !present {
            return Ok(());
        }
        let lock = VaultLock::acquire(&database)?;
        for file in [database, journal] {
            match std::fs::remove_file(&file) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error.into());
                }
                _ => {}
            }
        }
        // The home lock prevents reuse; Windows needs the lock file closed
        // before its containing state directory can be removed.
        drop(lock);
        match std::fs::remove_dir_all(state) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        vor_fs::sync_directory(&self.directory)?;
        Ok(())
    }

    /// Seal and write the record as it stands, by the one durable
    /// replacement: staged beside the current one, then renamed over it.
    fn write_record(
        &self,
        provider: &Provider,
        checkpoint: vor_fs::Checkpoint<'_>,
    ) -> Result<(), LocationError> {
        let record = Record {
            format: RECORD_FORMAT,
            next_shared_id: self.next_shared_id,
            shared: self
                .shared
                .iter()
                .map(|(group, shared)| {
                    (
                        *group,
                        StoredShared {
                            id: shared.id.value(),
                            slot: shared.slot.index(),
                            wrapped_key: shared.wrapped_key.as_bytes().to_vec(),
                        },
                    )
                })
                .collect(),
            settings: self.settings.clone(),
        };
        let plaintext = zeroize::Zeroizing::new(
            borsh::to_vec(&record).map_err(|_| LocationError::InvalidMetadata)?,
        );
        let sealed = self
            .root
            .seal(SealPurpose::HomeRecord, &plaintext, &mut provider.rng())?;
        if sealed.as_bytes().len() as u64 > MAX_RECORD_BYTES {
            return Err(LocationError::InvalidMetadata);
        }
        self.holder
            .storage(&self.directory)?
            .replace(RECORD, RECORD_REPLACEMENT, sealed.as_bytes(), checkpoint)
            .map_err(LocationError::from)
    }
}

/// The record of the home in `directory`, opened under its private root.
/// The bytes are read only when they fit a record; a folder without one was
/// made by an older build.
fn read_record(directory: &Path, root: &MasterKey) -> Result<Record, LocationError> {
    let path = directory.join(RECORD);
    let metadata = match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(LocationError::StaleVault);
        }
        metadata => metadata?,
    };
    if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES {
        return Err(LocationError::InvalidMetadata);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&path)?
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)?;
    let sealed = Sealed::new(bytes).map_err(|_| LocationError::InvalidMetadata)?;
    let plaintext = root
        .unseal(SealPurpose::HomeRecord, &sealed)
        .map_err(|_| LocationError::InvalidMetadata)?;
    borsh::from_slice(&plaintext).map_err(|_| LocationError::InvalidMetadata)
}

/// The database, key and identifier of the first shared vault of the home
/// in `directory` that `root` and `id` unlock, read without opening the
/// home, for a test that alters a shared vault's store before the app
/// opens it.
#[cfg(feature = "test-utils")]
pub(crate) fn shared_for_test(
    directory: &Path,
    root: &MasterKey,
    id: GroupId,
) -> Result<Option<(PathBuf, Arc<MasterKey>, GroupId)>, LocationError> {
    let OpenedRecord { shared, .. } = read_record(directory, root)?.into_parts()?;
    let Some((group, first)) = shared.iter().min_by_key(|(_, shared)| shared.slot) else {
        return Ok(None);
    };
    Ok(Some((
        directory.join(shared_database(first.slot)),
        first.key(root, id)?,
        *group,
    )))
}

/// Unlock the vault whose database is at `database`, with the plain answer
/// for a vault already open elsewhere, one an older build made, or one
/// that cannot be read.
fn open_vault(
    database: &Path,
    group: GroupId,
    key: Arc<MasterKey>,
    provider: Provider,
    maintenance: OpenMaintenance,
) -> Result<LocalVault, LocationError> {
    let mut local = LocalVault::at(database, group);
    local
        .state()
        .locked()
        .ok_or(LocalVaultError::SessionExpired)
        .and_then(|locked| locked.unlock_with_maintenance(key, provider, maintenance))
        .map_err(|error| match error {
            LocalVaultError::Vault(VaultError::AlreadyOpen) => {
                LocationError::Vault(VaultError::AlreadyOpen)
            }
            LocalVaultError::Vault(VaultError::Storage(
                crate::store::StoreError::StaleFormat { .. },
            )) => LocationError::StaleVault,
            LocalVaultError::Vault(error) => match crate::VaultReadError::from(error) {
                error @ crate::VaultReadError::Unreadable(_) => LocationError::Data(error),
                crate::VaultReadError::Unavailable(error) => {
                    LocationError::Unlock(LocalVaultError::Vault(error))
                }
            },
            error => LocationError::Unlock(error),
        })?;
    Ok(local)
}

#[cfg(test)]
mod backup_key_tests {
    use super::*;
    use crate::location::{Homes, Place};

    fn provider(label: &str) -> Provider {
        vor_test_fixtures::provider(8214, label, &vor_test_fixtures::clock())
    }

    #[test]
    fn private_root_cannot_open_the_shared_database() {
        let directory = tempfile::tempdir().unwrap();
        let homes = Homes::for_test(directory.path().join("homes"));
        let password = vor_keys::Password::new("private backup test".into()).unwrap();
        let mut home = homes
            .create(&Place::ThisComputer, &password, &provider("home"))
            .unwrap();
        let (slot, shared) = home.create_shared(provider("shared"), |_| Ok(())).unwrap();
        let group = shared.group_id();
        drop(shared);
        assert!(crate::Vault::open(
            &home.shared_database(slot),
            group,
            home.root.clone(),
            provider("wrong key")
        )
        .is_err());
        assert!(home
            .open_shared(slot, provider("correct key"))
            .unwrap()
            .is_some());
    }

    /// Two shared vaults of one home keep apart: each has its own place,
    /// database, state folder and master key, and neither key opens the
    /// other's database.
    #[test]
    fn each_shared_vault_has_its_own_place_and_key() {
        let directory = tempfile::tempdir().unwrap();
        let homes = Homes::for_test(directory.path().join("homes"));
        let password = vor_keys::Password::new("two shared vaults".into()).unwrap();
        let mut home = homes
            .create(&Place::ThisComputer, &password, &provider("home"))
            .unwrap();
        let (first, one) = home.create_shared(provider("first"), |_| Ok(())).unwrap();
        let (second, two) = home.create_shared(provider("second"), |_| Ok(())).unwrap();
        assert_ne!(first, second);
        assert_ne!(one.group_id(), two.group_id());
        assert_ne!(one.path(), two.path());
        assert_ne!(
            crate::layout::state_dir(one.path()),
            crate::layout::state_dir(two.path())
        );
        let (group_one, group_two) = (one.group_id(), two.group_id());
        drop((one, two));
        let key = |group: &GroupId| home.shared[group].key(&home.root, home.id).unwrap();
        assert!(crate::Vault::open(
            &home.shared_database(second),
            group_two,
            key(&group_one),
            provider("crossed key"),
        )
        .is_err());
        assert_eq!(home.shared_slots(), vec![first, second]);
        drop(home);
        let home = homes.unlock_password_only(&password).unwrap();
        assert_eq!(home.shared_slots(), vec![first, second]);
        for (slot, group) in [(first, group_one), (second, group_two)] {
            assert_eq!(
                home.open_shared(slot, provider("reopen"))
                    .unwrap()
                    .unwrap()
                    .group_id(),
                group
            );
        }
    }

    #[test]
    fn a_home_refuses_a_shared_vault_past_its_bound() {
        let directory = tempfile::tempdir().unwrap();
        let homes = Homes::for_test(directory.path().join("homes"));
        let password = vor_keys::Password::new("a full home".into()).unwrap();
        let mut home = homes
            .create(&Place::ThisComputer, &password, &provider("home"))
            .unwrap();
        for index in 0..MAX_SHARED_VAULTS {
            let (slot, _) = home
                .create_shared(provider(&format!("vault {index}")), |_| Ok(()))
                .unwrap();
            assert_eq!(slot.index(), index);
        }
        assert!(matches!(
            home.create_shared(provider("one too many"), |_| Ok(())),
            Err(LocationError::TooManySharedVaults)
        ));
        assert_eq!(home.shared_slots().len(), usize::from(MAX_SHARED_VAULTS));
        assert!(SharedSlot::new(MAX_SHARED_VAULTS).is_none());
    }

    #[test]
    fn forgetting_publication_errors_never_delete_a_still_named_shared_vault() {
        for crash in vor_fs::Replacement::STEPS {
            let directory = tempfile::tempdir().unwrap();
            let homes = Homes::for_test(directory.path().join("homes"));
            let password = vor_keys::Password::new("forget publication".into()).unwrap();
            let mut home = homes
                .create(&Place::ThisComputer, &password, &provider("home"))
                .unwrap();
            let (slot, local) = home.create_shared(provider("shared"), |_| Ok(())).unwrap();
            let group = local.group_id();
            let id = home.shared_id(group).unwrap();
            drop(local);
            // Model a crash after adoption publication but before its recovery
            // cleanup: a still-authentic envelope survives beside the vault.
            let envelope = home
                .root
                .seal(
                    SealPurpose::VaultRecovery,
                    b"old retained membership credentials",
                    &mut provider("recovery").rng(),
                )
                .unwrap();
            for name in [crate::layout::RECOVERY, crate::layout::RECOVERY_REPLACEMENT] {
                std::fs::write(home.directory.join(name), envelope.as_bytes()).unwrap();
            }
            assert!(home
                .forget_shared_local_at(id, &provider("forget"), &mut |step| {
                    if step == crash {
                        Err(std::io::Error::other("injected crash"))
                    } else {
                        Ok(())
                    }
                })
                .is_err());
            let published = matches!(
                crash,
                vor_fs::Replacement::Renamed | vor_fs::Replacement::DirectorySynced
            );
            assert_eq!(home.shared_slot(group).is_none(), published, "{crash:?}");
            for name in [crate::layout::RECOVERY, crate::layout::RECOVERY_REPLACEMENT] {
                assert!(!home.directory.join(name).exists(), "{crash:?}: {name}");
            }
            assert!(
                home.shared_database(slot).exists(),
                "an uncertain write deletes no database"
            );
            drop(home);
            let mut home = homes.unlock_password_only(&password).unwrap();
            if published {
                assert!(!home.shared_database(slot).exists());
                assert!(!crate::layout::state_dir(&home.shared_database(slot)).exists());
                assert!(home.retained_shared_recovery().unwrap().is_none());
                assert!(home
                    .open_shared(slot, provider("absent"))
                    .unwrap()
                    .is_none());
            } else {
                let local = home
                    .open_shared(slot, provider("survived"))
                    .unwrap()
                    .unwrap();
                assert_eq!(local.group_id(), group);
                drop(local);
                assert!(home.forget_shared_local(id, &provider("retry")).unwrap());
            }
            let (reused, local) = home
                .create_shared(provider("replacement"), |_| Ok(()))
                .unwrap();
            assert_eq!(reused, slot);
            assert_ne!(local.group_id(), group);
        }
    }

    #[test]
    fn a_record_publication_error_never_deletes_a_named_shared_vault() {
        for crash in vor_fs::Replacement::STEPS {
            let directory = tempfile::tempdir().unwrap();
            let homes = Homes::for_test(directory.path().join("homes"));
            let password = vor_keys::Password::new("publication test".into()).unwrap();
            let mut home = homes
                .create(&Place::ThisComputer, &password, &provider("home"))
                .unwrap();
            let (slot, key) = home.prepare_shared(&provider("key")).unwrap();
            let shared = LocalVault::create(
                &home.shared_database(slot),
                key.clone(),
                home.root.authority_root(),
                provider("shared"),
            )
            .unwrap();
            let group = shared.group_id();
            let result = home.adopt_shared_at(
                shared,
                slot,
                &key,
                |_| Ok(()),
                &provider("record"),
                &mut |step| {
                    if step == crash {
                        Err(std::io::Error::other("injected crash"))
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(result.is_err());
            let published = matches!(
                crash,
                vor_fs::Replacement::Renamed | vor_fs::Replacement::DirectorySynced
            );
            assert_eq!(home.has_shared(), published, "{crash:?}");
            drop(home);
            let mut home = homes.unlock_password_only(&password).unwrap();
            if published {
                assert_eq!(
                    home.open_shared(slot, provider("reopen"))
                        .unwrap()
                        .unwrap()
                        .group_id(),
                    group,
                    "{crash:?}"
                );
            } else {
                assert!(!home.has_shared());
                home.create_shared(provider("retry"), |_| Ok(())).unwrap();
            }
        }
    }

    #[test]
    fn reopening_never_cleans_a_live_unreferenced_engine() {
        let directory = tempfile::tempdir().unwrap();
        let homes = Homes::for_test(directory.path().join("homes"));
        let password = vor_keys::Password::new("orphan lock".into()).unwrap();
        let home = homes
            .create(&Place::ThisComputer, &password, &provider("home"))
            .unwrap();
        let (slot, key) = home.prepare_shared(&provider("key")).unwrap();
        let database = home.shared_database(slot);
        let local = LocalVault::create(
            &database,
            key,
            home.root.authority_root(),
            provider("unpublished"),
        )
        .unwrap();
        drop(home);
        assert!(matches!(
            homes.unlock_password_only(&password),
            Err(LocationError::Vault(VaultError::AlreadyOpen))
        ));
        assert!(database.exists());
        drop(local);
        let mut home = homes.unlock_password_only(&password).unwrap();
        assert!(!database.exists());
        assert!(!crate::layout::state_dir(&database).exists());
        let (reused, local) = home.create_shared(provider("new"), |_| Ok(())).unwrap();
        assert_eq!(reused, slot);
        assert!(matches!(
            home.discard_shared(slot),
            Err(LocationError::InvalidMetadata)
        ));
        assert!(local.path().exists());
    }

    #[test]
    fn other_home_record_formats_are_refused() {
        for format in [0, 1, 2, 3, 4, 6, 255] {
            assert!(matches!(
                Record {
                    format,
                    next_shared_id: 0,
                    shared: BTreeMap::new(),
                    settings: BTreeMap::new()
                }
                .into_parts(),
                Err(LocationError::StaleVault)
            ));
        }
    }

    #[test]
    fn exhausted_adoption_identities_never_wrap_to_an_old_identity() {
        let directory = tempfile::tempdir().unwrap();
        let homes = Homes::for_test(directory.path().join("homes"));
        let password = vor_keys::Password::new("identity exhaustion".into()).unwrap();
        let mut home = homes
            .create(&Place::ThisComputer, &password, &provider("home"))
            .unwrap();
        home.next_shared_id = u32::MAX - 1;
        let (slot, local) = home.create_shared(provider("last"), |_| Ok(())).unwrap();
        let group = local.group_id();
        let id = home.shared_id(group).unwrap();
        assert_eq!(id.value(), u32::MAX - 1);
        drop((local, home));
        let mut home = homes.unlock_password_only(&password).unwrap();
        assert!(matches!(
            home.create_shared(provider("exhausted"), |_| Ok(())),
            Err(LocationError::InvalidMetadata)
        ));
        assert_eq!(home.shared_group(id), Some(group));
        assert_eq!(home.shared_slots(), vec![slot]);
        assert!(home.forget_shared_local(id, &provider("forget")).unwrap());
        drop(home);
        let mut home = homes.unlock_password_only(&password).unwrap();
        assert!(matches!(
            home.create_shared(provider("still exhausted"), |_| Ok(())),
            Err(LocationError::InvalidMetadata)
        ));
        assert!(!home.has_shared());
    }

    #[test]
    fn a_record_cannot_alias_or_reissue_adoption_identities() {
        for (first, second, next) in [(0, 0, 1), (0, 1, 1), (0, 1, 0)] {
            let shared = [(first, 0), (second, 1)]
                .into_iter()
                .map(|(id, slot)| {
                    (
                        GroupId::from_bytes([slot; 32]),
                        StoredShared {
                            id,
                            slot,
                            wrapped_key: vec![0; 64],
                        },
                    )
                })
                .collect();
            assert!(matches!(
                Record {
                    format: RECORD_FORMAT,
                    next_shared_id: next,
                    shared,
                    settings: BTreeMap::new(),
                }
                .into_parts(),
                Err(LocationError::InvalidMetadata)
            ));
        }
    }

    #[test]
    fn a_record_naming_one_place_twice_or_past_the_bound_is_refused() {
        let stored = |slot, id| StoredShared {
            id,
            slot,
            wrapped_key: vec![0; 64],
        };
        for shared in [
            BTreeMap::from([
                (GroupId::from_bytes([1; 32]), stored(0, 0)),
                (GroupId::from_bytes([2; 32]), stored(0, 1)),
            ]),
            BTreeMap::from([(GroupId::from_bytes([1; 32]), stored(MAX_SHARED_VAULTS, 0))]),
        ] {
            assert!(matches!(
                Record {
                    format: RECORD_FORMAT,
                    next_shared_id: 2,
                    shared,
                    settings: BTreeMap::new(),
                }
                .into_parts(),
                Err(LocationError::InvalidMetadata)
            ));
        }
    }
}
