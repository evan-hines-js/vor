//! Owned local lifecycle for the embedded application. Locking drops the entire
//! engine, including its `SQLCipher` connection and master-key reference, and
//! so does a state shown to be a copy: it keeps only its process lock. No
//! engine handles are cloned out to background tasks; those tasks must borrow
//! through the same application-owned handle.
use crate::store::vault::{CryptoState, EntryStore};
use crate::{
    lifetime::{Lease, Lifetime},
    lock::VaultLock,
    Vault, VaultError,
};
use std::{
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::Arc,
};
use vor_crypto::{
    pairing::{JoinAttempt, SignedAccessGrant, SignedAccessRequest},
    Identity, Provider,
};
use vor_ids::{DeviceKey, GroupId};
use vor_keys::MasterKey;

#[derive(Debug, thiserror::Error)]
pub enum LocalVaultError {
    #[error("join handshake: {0}")]
    Handshake(#[from] crate::connection::PeerError),
    #[error("vault is locked")]
    Locked,
    #[error("this device is waiting for access approval")]
    Joining,
    #[error("this vault is not waiting for access")]
    NotJoining,
    #[error("vault was locked or reopened during this operation")]
    SessionExpired,
    #[error("This copy is older than its device's last key refresh, so it needs a new invitation. Its entries stay on this device.")]
    Copied,
    #[error(transparent)]
    Vault(#[from] VaultError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalVaultStatus {
    Locked,
    Joining,
    Unlocked,
    Copied,
}

struct PendingJoin {
    lock: VaultLock,
    store: EntryStore,
    key: Arc<MasterKey>,
    attempt: JoinAttempt,
    checkpoint: crate::store::vault::JoiningCheckpoint,
    lifetime: Lifetime,
}

enum State {
    Locked,
    Joining(Box<PendingJoin>),
    Unlocked {
        vault: Box<Vault>,
        lifetime: Lifetime,
    },
    /// The committer showed this state to be an older copy of a
    /// device that ran on elsewhere (`CryptoState::Copied`). Only the
    /// process lock stays, so the vault opens in one window at a time; the
    /// engine, its database connection and its master-key reference are
    /// gone.
    Copied(VaultLock),
}

/// A vault that holds a session: one joining, or one unlocked.
enum Live<'a> {
    Joining(&'a PendingJoin),
    Unlocked {
        vault: &'a Vault,
        lifetime: &'a Lifetime,
    },
}

enum LiveMut<'a> {
    Joining(&'a mut PendingJoin),
    Unlocked {
        vault: &'a mut Vault,
        lifetime: &'a mut Lifetime,
    },
}

impl State {
    /// The session this vault holds, or why it holds none.
    fn live(&self) -> Result<Live<'_>, NoSession> {
        match self {
            Self::Locked => Err(NoSession::Locked),
            Self::Copied(_) => Err(NoSession::Copied),
            Self::Joining(pending) => Ok(Live::Joining(pending)),
            Self::Unlocked { vault, lifetime } => Ok(Live::Unlocked { vault, lifetime }),
        }
    }

    fn live_mut(&mut self) -> Result<LiveMut<'_>, NoSession> {
        match self {
            Self::Locked => Err(NoSession::Locked),
            Self::Copied(_) => Err(NoSession::Copied),
            Self::Joining(pending) => Ok(LiveMut::Joining(pending)),
            Self::Unlocked { vault, lifetime } => Ok(LiveMut::Unlocked { vault, lifetime }),
        }
    }
}

/// The one mutable borrow of an unlocked engine. A frame the committer
/// showed this state to be a copy by ends it ([`EngineMut::receive`]).
pub struct EngineMut<'a> {
    guard: scopeguard::ScopeGuard<BorrowedEngine<'a>, fn(BorrowedEngine<'a>)>,
}

struct BorrowedEngine<'a> {
    destination: &'a mut State,
    vault: Box<Vault>,
    lifetime: Lifetime,
}

fn restore_engine(borrowed: BorrowedEngine<'_>) {
    let BorrowedEngine {
        destination,
        vault,
        lifetime,
    } = borrowed;
    *destination = State::Unlocked { vault, lifetime };
}

impl EngineMut<'_> {
    /// Confirm the exact grant already installed in this member phase.
    ///
    /// # Errors
    /// Propagates storage errors; returns `AccessGrantMismatch` unless this is the
    /// exact grant recorded when the vault joined.
    pub fn confirm_access(&self, grant: &SignedAccessGrant) -> Result<(), LocalVaultError> {
        LocalVault::already_installed(self, grant)
    }

    /// Take one frame from `sweep`'s peer into this engine. The one ending
    /// rule of a copy: once the committer showed this state to be an older
    /// copy of a device that ran on elsewhere, the receive consumes the
    /// engine like a lock, keeping only the process lock, and the vault
    /// reads as [`LocalVaultStatus::Copied`].
    ///
    /// # Errors
    /// Propagates peer frame validation and application errors. A `Copied` error
    /// also ends the engine and its lifetime, retaining only the process lock.
    pub fn receive(
        mut self,
        sweep: &mut crate::sweep::Sweep,
        received: crate::connection::channel::Received,
    ) -> Result<(), crate::connection::PeerError> {
        let taken = sweep.take(&mut self, received);
        if matches!(
            taken,
            Err(crate::connection::PeerError::Vault(VaultError::Copied))
        ) {
            let BorrowedEngine {
                destination, vault, ..
            } = scopeguard::ScopeGuard::into_inner(self.guard);
            let Vault { lock, .. } = *vault;
            *destination = State::Copied(lock);
        }
        taken
    }
}

impl Deref for EngineMut<'_> {
    type Target = Vault;
    fn deref(&self) -> &Vault {
        &self.guard.vault
    }
}

impl DerefMut for EngineMut<'_> {
    fn deref_mut(&mut self) -> &mut Vault {
        &mut self.guard.vault
    }
}

/// The operation capability for the local vault's current phase.
pub enum Phase<'a> {
    Locked(LockedVault<'a>),
    Joining(JoiningVault<'a>),
    Unlocked(EngineMut<'a>),
    Copied,
}

impl<'a> Phase<'a> {
    #[must_use]
    pub fn locked(self) -> Option<LockedVault<'a>> {
        match self {
            Self::Locked(locked) => Some(locked),
            _ => None,
        }
    }
    #[must_use]
    pub fn joining(self) -> Option<JoiningVault<'a>> {
        match self {
            Self::Joining(joining) => Some(joining),
            _ => None,
        }
    }
    #[must_use]
    pub fn member(self) -> Option<EngineMut<'a>> {
        match self {
            Self::Unlocked(member) => Some(member),
            _ => None,
        }
    }
}

pub enum PhaseRef<'a> {
    Locked,
    Joining(JoiningRef<'a>),
    Unlocked(&'a Vault),
    Copied,
}
impl<'a> PhaseRef<'a> {
    #[must_use]
    pub fn member(self) -> Option<&'a Vault> {
        match self {
            Self::Unlocked(vault) => Some(vault),
            _ => None,
        }
    }
    #[must_use]
    pub fn joining(self) -> Option<JoiningRef<'a>> {
        match self {
            Self::Joining(joining) => Some(joining),
            _ => None,
        }
    }
}
/// Read-only access to one pending attempt.
///
/// ```compile_fail
/// fn install(joining: vor_vault::local::JoiningRef<'_>,
///            grant: &vor_crypto::pairing::SignedAccessGrant) {
///     joining.install_access(grant);
/// }
/// ```
pub struct JoiningRef<'a> {
    pending: &'a PendingJoin,
}
impl<'a> JoiningRef<'a> {
    #[must_use]
    pub fn request(&self) -> &'a SignedAccessRequest {
        self.pending.attempt.request()
    }
    #[must_use]
    pub fn lease(&self) -> JoinLease {
        JoinLease(self.pending.lifetime.lease())
    }
    /// The join code this device shows for the owner it asks, kept since
    /// it asked.
    ///
    /// # Errors
    /// Propagates storage errors; returns `NoJoinCode` if the saved verification
    /// record is missing.
    pub fn join_code(&self) -> Result<vor_crypto::pairing::JoinCode, LocalVaultError> {
        let owner = self.pending.attempt.coordinator().device();
        Ok(self
            .pending
            .store
            .join_verification(owner)
            .map_err(VaultError::from)?
            .ok_or(VaultError::NoJoinCode)?
            .code)
    }
}

/// A locked location accepts a key and provider to open its next lifetime.
///
/// ```compile_fail
/// fn read(locked: vor_vault::local::LockedVault<'_>) {
///     let _ = locked.access();
/// }
/// ```
pub struct LockedVault<'a> {
    path: &'a Path,
    group: GroupId,
    state: &'a mut State,
    services_changed: &'a Option<crate::ServicesChanged>,
}

impl LockedVault<'_> {
    /// Unlock the vault under `key`.
    ///
    /// # Errors
    /// Propagates lock, database, checkpoint authentication, and membership loading
    /// errors. Rejects missing state or a checkpoint for another vault.
    pub fn unlock(self, key: Arc<MasterKey>, provider: Provider) -> Result<(), LocalVaultError> {
        self.unlock_with_maintenance(key, provider, crate::location::OpenMaintenance::Apply)
    }

    /// Unlock with the caller's policy for on-open erasure of expired history.
    ///
    /// # Errors
    /// Returns the same authentication and storage errors as [`Self::unlock`].
    pub fn unlock_with_maintenance(
        self,
        key: Arc<MasterKey>,
        provider: Provider,
        maintenance: crate::location::OpenMaintenance,
    ) -> Result<(), LocalVaultError> {
        let lock = VaultLock::acquire(self.path)?;
        let store = EntryStore::open(self.path, self.group, &key).map_err(VaultError::from)?;
        *self.state = match store.crypto_state().map_err(VaultError::from)? {
            Some(CryptoState::Joining { checkpoint }) => {
                let attempt = JoinAttempt::load(&key, checkpoint.sealed(), provider)
                    .map_err(VaultError::from)?;
                if attempt.group_id() != self.group {
                    return Err(VaultError::Invalid.into());
                }
                State::Joining(Box::new(PendingJoin {
                    lock,
                    store,
                    key,
                    attempt,
                    checkpoint,
                    lifetime: Lifetime::new(),
                }))
            }
            Some(CryptoState::Member { .. } | CryptoState::Copied { .. }) => {
                match Vault::load_store(lock, store, self.group, key, provider, maintenance)? {
                    crate::Loaded::Member(mut vault) => {
                        vault.watch_services(self.services_changed.clone());
                        State::Unlocked {
                            vault,
                            lifetime: Lifetime::new(),
                        }
                    }
                    crate::Loaded::Copied(lock) => State::Copied(lock),
                }
            }
            None => return Err(VaultError::Invalid.into()),
        };
        Ok(())
    }
}

pub struct JoiningVault<'a> {
    guard: scopeguard::ScopeGuard<BorrowedJoin<'a>, fn(BorrowedJoin<'a>)>,
    services_changed: Option<crate::ServicesChanged>,
}
struct BorrowedJoin<'a> {
    destination: &'a mut State,
    pending: Box<PendingJoin>,
}
fn restore_join(borrowed: BorrowedJoin<'_>) {
    *borrowed.destination = State::Joining(borrowed.pending);
}
impl JoiningVault<'_> {
    #[must_use]
    pub fn lease(&self) -> JoinLease {
        JoinLease(self.guard.pending.lifetime.lease())
    }
    #[must_use]
    pub fn request(&self) -> &SignedAccessRequest {
        self.guard.pending.attempt.request()
    }

    ///
    /// # Errors
    /// Propagates grant verification, key derivation, sealing, clock, and database
    /// errors. The joining phase is retained if installation fails.
    pub fn install_access(mut self, grant: &SignedAccessGrant) -> Result<(), LocalVaultError> {
        let material = LocalVault::accept_grant(&mut self.guard.pending, grant)?;
        let BorrowedJoin {
            destination,
            pending,
        } = scopeguard::ScopeGuard::into_inner(self.guard);
        let PendingJoin {
            lock,
            store,
            lifetime,
            ..
        } = *pending;
        // A join starts an address generation at the epoch joined.
        let generation = material.session.epoch();
        *destination = State::Unlocked {
            vault: Box::new(Vault::assemble(
                lock,
                store,
                material,
                self.services_changed.clone(),
                generation,
            )),
            lifetime,
        };
        if let Some(notify) = self.services_changed {
            notify();
        }
        Ok(())
    }
}

/// An opaque lease for asynchronous work. It owns no engine or key material.
pub struct UnlockLease(Lease);

/// A pending session lease owns no identity or key material.
pub struct JoinLease(Lease);

/// One checked access poll, built from one pending attempt and lifetime.
pub enum PollPlan {
    /// The first dispatch is this long away by this device's own clock.
    Wait(std::time::Duration),
    Ready(Box<JoinDial>),
    /// The invitation ended by this device's own clock: its signed expiry
    /// passed, or, once the owner answered this device, one bound lifetime
    /// after it. The owner answers it no more.
    Ended,
}

pub struct JoinDial {
    coordinator: vor_crypto::device::Contact,
    request: SignedAccessRequest,
    first: Vec<u8>,
    dialing: crate::connection::JoinDialing,
}

impl JoinDial {
    #[must_use]
    pub fn coordinator(&self) -> &vor_crypto::device::Contact {
        &self.coordinator
    }
    #[must_use]
    pub fn request(&self) -> &SignedAccessRequest {
        &self.request
    }
    #[must_use]
    pub fn into_exchange(self) -> (SignedAccessRequest, Vec<u8>, crate::connection::JoinDialing) {
        (self.request, self.first, self.dialing)
    }
}

/// Why the vault holds no session to lease network work under.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoSession {
    Locked,
    Copied,
}

impl From<NoSession> for LocalVaultError {
    fn from(none: NoSession) -> Self {
        match none {
            NoSession::Locked => Self::Locked,
            NoSession::Copied => Self::Copied,
        }
    }
}

/// Identifies one unlocked lifetime, for either a member or a pending admission.
/// It owns no vault key and cannot survive lock/reopen as an authorization token.
pub struct NetworkLease(Lease);

impl NetworkLease {
    /// Resolves on lock, revocation, reopen, or invalidation of this lifetime.
    pub async fn ended(&self) {
        self.0.ended().await;
    }
}

pub struct LocalVault {
    path: PathBuf,
    group: GroupId,
    state: State,
    /// Told whenever the open engine's service plan may have changed.
    services_changed: Option<crate::ServicesChanged>,
}

impl LocalVault {
    #[must_use]
    pub fn view(&self) -> PhaseRef<'_> {
        match &self.state {
            State::Locked => PhaseRef::Locked,
            State::Joining(pending) => PhaseRef::Joining(JoiningRef { pending }),
            State::Unlocked { vault, .. } => PhaseRef::Unlocked(vault),
            State::Copied(_) => PhaseRef::Copied,
        }
    }

    pub fn state(&mut self) -> Phase<'_> {
        match std::mem::replace(&mut self.state, State::Locked) {
            State::Locked => Phase::Locked(LockedVault {
                path: &self.path,
                group: self.group,
                state: &mut self.state,
                services_changed: &self.services_changed,
            }),
            State::Joining(pending) => Phase::Joining(JoiningVault {
                guard: scopeguard::guard(
                    BorrowedJoin {
                        destination: &mut self.state,
                        pending,
                    },
                    restore_join,
                ),
                services_changed: self.services_changed.clone(),
            }),
            State::Unlocked { vault, lifetime } => Phase::Unlocked(EngineMut {
                guard: scopeguard::guard(
                    BorrowedEngine {
                        destination: &mut self.state,
                        vault,
                        lifetime,
                    },
                    restore_engine,
                ),
            }),
            State::Copied(lock) => {
                self.state = State::Copied(lock);
                Phase::Copied
            }
        }
    }

    ///
    /// # Errors
    /// Returns `Locked` or `Copied` when there is no live session.
    pub fn network_bootstrap(&self) -> Result<NetworkLease, NoSession> {
        let lifetime = match self.state.live()? {
            Live::Joining(pending) => &pending.lifetime,
            Live::Unlocked { lifetime, .. } => lifetime,
        };
        Ok(NetworkLease(lifetime.lease()))
    }

    /// This device's setting `C` for this vault, if it was set. Readable
    /// while joining, so a device behind a censor can be admitted.
    ///
    /// # Errors
    /// Returns `Locked` or `Copied` without a live session. Propagates storage and
    /// setting-decoding errors.
    pub fn device_setting<C: crate::DeviceSetting>(&self) -> Result<Option<C>, LocalVaultError> {
        Ok(self
            .settings_store()?
            .device_setting()
            .map_err(VaultError::from)?)
    }

    /// Whether `toggle` is on for this vault on this device.
    ///
    /// # Errors
    /// Returns `Locked` or `Copied` without a live session. Propagates storage and
    /// toggle-decoding errors.
    pub fn toggle(&self, toggle: crate::Toggle) -> Result<crate::Switch, LocalVaultError> {
        Ok(self
            .settings_store()?
            .toggle(toggle)
            .map_err(VaultError::from)?)
    }

    /// Turn `toggle` on or off for this vault on this device.
    ///
    /// # Errors
    /// Returns `Locked` or `Copied` without a live session. Propagates storage errors.
    pub fn set_toggle(
        &mut self,
        toggle: crate::Toggle,
        switch: crate::Switch,
    ) -> Result<(), LocalVaultError> {
        self.settings_store_mut()?
            .set_toggle(toggle, switch)
            .map_err(VaultError::from)?;
        Ok(())
    }

    /// Replace this device's setting `C` for this vault.
    ///
    /// # Errors
    /// Returns `Locked` or `Copied` without a live session. Propagates setting
    /// encoding and storage errors.
    pub fn save_device_setting<C: crate::DeviceSetting>(
        &mut self,
        setting: &C,
    ) -> Result<(), LocalVaultError> {
        self.settings_store_mut()?
            .save_device_setting(setting)
            .map_err(VaultError::from)?;
        Ok(())
    }

    /// Remove this device's setting `C` for this vault.
    ///
    /// # Errors
    /// Returns `Locked` or `Copied` without a live session. Propagates storage errors.
    pub fn clear_device_setting<C: crate::DeviceSetting>(&mut self) -> Result<(), LocalVaultError> {
        self.settings_store_mut()?
            .clear_device_setting::<C>()
            .map_err(VaultError::from)?;
        Ok(())
    }

    fn settings_store_mut(&mut self) -> Result<&mut EntryStore, LocalVaultError> {
        Ok(match self.state.live_mut()? {
            LiveMut::Joining(pending) => &mut pending.store,
            LiveMut::Unlocked { vault, .. } => &mut vault.store,
        })
    }

    fn settings_store(&self) -> Result<&EntryStore, LocalVaultError> {
        Ok(match self.state.live()? {
            Live::Joining(pending) => &pending.store,
            Live::Unlocked { vault, .. } => &vault.store,
        })
    }

    /// Where an extension keeps its state in this vault: its tables in the
    /// vault's database and in its local database on this device. Requires
    /// an unlocked vault; the home, and what is kept from it, last as long
    /// as this unlock.
    ///
    /// # Errors
    /// Returns `Locked`, `Copied`, or `Joining` unless the vault is unlocked.
    /// Propagates errors issuing the home from the current engine.
    pub fn extension_home(&self) -> Result<crate::extension::ExtensionHome, LocalVaultError> {
        let Live::Unlocked { vault, .. } = self.state.live()? else {
            return Err(LocalVaultError::Joining);
        };
        Ok(crate::extension::ExtensionHome::new(
            &self.path,
            &vault.master_key,
            self.group,
            vault.extensions.issuer(),
        )?)
    }

    ///
    /// # Errors
    /// Returns `Locked` or `Copied` without a live session, or `SessionExpired`
    /// when the lease does not belong to its current lifetime.
    pub fn check_network_lease(&self, lease: &NetworkLease) -> Result<(), LocalVaultError> {
        let lifetime = match self.state.live()? {
            Live::Joining(pending) => &pending.lifetime,
            Live::Unlocked { lifetime, .. } => lifetime,
        };
        if lifetime.grants(&lease.0) {
            Ok(())
        } else {
            Err(LocalVaultError::SessionExpired)
        }
    }
    /// A locked location from the application's local vault catalog. A location
    /// is not evidence that the database exists or that the caller can open it.
    #[must_use]
    pub fn at(path: &Path, group: GroupId) -> Self {
        Self {
            path: path.to_owned(),
            group,
            state: State::Locked,
            services_changed: None,
        }
    }

    /// Start a new vault at `path` under `key`, whose authority key `root`
    /// derives.
    ///
    /// # Errors
    /// Propagates entropy, identity, vault initialization, lock, and storage errors.
    pub fn create(
        path: &Path,
        key: Arc<MasterKey>,
        root: vor_keys::AuthorityRoot<'_>,
        provider: Provider,
    ) -> Result<Self, LocalVaultError> {
        let group = GroupId::from_bytes(provider.random_array().map_err(VaultError::from)?);
        let identity = Identity::for_vault(&key, group, provider).map_err(VaultError::from)?;
        let vault = Vault::create(path, key, identity, root)?;
        Ok(Self::from_member(path, vault))
    }

    pub(crate) fn restore_member(
        path: &Path,
        key: Arc<MasterKey>,
        recovered: crate::recovery::RecoveredVault,
    ) -> Result<Self, LocalVaultError> {
        Ok(Self::from_member(
            path,
            Vault::restore_member(path, key, recovered)?,
        ))
    }

    fn from_member(path: &Path, vault: Vault) -> Self {
        Self {
            path: path.to_owned(),
            group: vault.session.group_id(),
            state: State::Unlocked {
                vault: Box::new(vault),
                lifetime: Lifetime::new(),
            },
            services_changed: None,
        }
    }

    /// Persist the exact authenticated request before any transport may send it.
    ///
    /// # Errors
    /// Propagates lock, checkpoint sealing, and database errors. Returns `Invalid`
    /// if the newly initialized store does not contain a joining checkpoint.
    pub fn from_join_attempt(
        path: &Path,
        key: Arc<MasterKey>,
        attempt: JoinAttempt,
    ) -> Result<Self, LocalVaultError> {
        let group = attempt.group_id();
        let lock = VaultLock::acquire(path)?;
        let checkpoint = attempt.save_sealed(&key).map_err(VaultError::from)?;
        let mut store = EntryStore::create(path, group, &key).map_err(VaultError::from)?;
        store
            .initialize_joining(
                &checkpoint,
                attempt.coordinator().device(),
                &attempt.join_code(),
            )
            .map_err(VaultError::from)?;
        let Some(CryptoState::Joining { checkpoint }) =
            store.crypto_state().map_err(VaultError::from)?
        else {
            return Err(VaultError::Invalid.into());
        };
        Ok(Self {
            path: path.to_owned(),
            group,
            state: State::Joining(Box::new(PendingJoin {
                lock,
                store,
                key,
                attempt,
                checkpoint,
                lifetime: Lifetime::new(),
            })),
            services_changed: None,
        })
    }

    ///
    /// # Errors
    /// Returns `Locked` or `Copied` without a live session, or `NotJoining` for
    /// an already admitted member.
    pub fn join_lease(&self) -> Result<JoinLease, LocalVaultError> {
        match self.state.live()? {
            Live::Joining(pending) => Ok(JoinLease(pending.lifetime.lease())),
            Live::Unlocked { .. } => Err(LocalVaultError::NotJoining),
        }
    }

    fn pending_state_for(&self, lease: &JoinLease) -> Result<&PendingJoin, LocalVaultError> {
        match self.state.live()? {
            Live::Joining(pending) => pending_lease(pending, lease),
            Live::Unlocked { .. } => Err(LocalVaultError::SessionExpired),
        }
    }

    fn pending_state_for_mut(
        &mut self,
        lease: &JoinLease,
    ) -> Result<&mut PendingJoin, LocalVaultError> {
        match self.state.live_mut()? {
            LiveMut::Joining(pending) => pending_lease(pending, lease),
            LiveMut::Unlocked { .. } => Err(LocalVaultError::SessionExpired),
        }
    }

    fn pending_for(&self, lease: &JoinLease) -> Result<&JoinAttempt, LocalVaultError> {
        Ok(&self.pending_state_for(lease)?.attempt)
    }
    /// The owner answered this device's join hello, before it sends its
    /// request: from then on the owner may hold that request.
    ///
    /// # Errors
    /// Returns `Locked`, `Copied`, or `SessionExpired` unless the lease belongs to
    /// the current pending join. Propagates checkpoint and storage errors.
    pub fn answered_for(&mut self, lease: &JoinLease) -> Result<(), LocalVaultError> {
        let pending = self.pending_state_for_mut(lease)?;
        pending
            .store
            .record_join_answered(&pending.checkpoint)
            .map_err(VaultError::from)?;
        Ok(())
    }

    ///
    /// # Errors
    /// Rejects a missing or expired joining lifetime. Propagates checkpoint,
    /// invitation time, clock, entropy, and handshake errors. An ended invitation
    /// is represented by `PollPlan::Ended`.
    pub fn pending_poll_for(&self, lease: &JoinLease) -> Result<PollPlan, LocalVaultError> {
        let pending = self.pending_state_for(lease)?;
        let attempt = &pending.attempt;
        let contact = pending
            .store
            .join_contact(&pending.checkpoint)
            .map_err(VaultError::from)?;
        let answered_until =
            crate::pairing::invitation_answers_until(attempt.invitation_expires_at(), contact)
                .map_err(VaultError::from)?;
        if attempt.reached(answered_until).map_err(VaultError::from)? {
            return Ok(PollPlan::Ended);
        }
        if let Some(wait) = attempt.dispatch_wait().map_err(VaultError::from)? {
            return Ok(PollPlan::Wait(wait));
        }
        let request = attempt.request().clone();
        let coordinator = attempt.coordinator().clone();
        let hello = attempt.hello();
        let ephemeral: zeroize::Zeroizing<[u8; 32]> =
            zeroize::Zeroizing::new(attempt.random_array().map_err(VaultError::from)?);
        let seed = attempt.random_array().map_err(VaultError::from)?;
        let (first, dialing) =
            crate::connection::initiate_join(&coordinator, &hello, &ephemeral, seed)?;
        Ok(PollPlan::Ready(Box::new(JoinDial {
            coordinator,
            request,
            first,
            dialing,
        })))
    }

    ///
    /// # Errors
    /// Returns `Locked`, `Copied`, or `SessionExpired` unless the lease belongs to
    /// the current pending join.
    pub fn pending_request_for(
        &self,
        lease: &JoinLease,
    ) -> Result<&SignedAccessRequest, LocalVaultError> {
        Ok(self.pending_for(lease)?.request())
    }

    /// The owner's device, onion address, and Noise and ML-KEM keys from the
    /// invitation.
    ///
    /// # Errors
    /// Returns `Locked`, `Copied`, or `SessionExpired` unless the lease belongs to
    /// the current pending join.
    pub fn pending_coordinator_for(
        &self,
        lease: &JoinLease,
    ) -> Result<vor_crypto::device::Contact, LocalVaultError> {
        Ok(self.pending_for(lease)?.coordinator().clone())
    }

    ///
    /// # Errors
    /// Rejects a missing or expired joining lifetime. Otherwise returns the grant
    /// validation and installation errors from [`JoiningVault::install_access`].
    pub fn install_access_for(
        &mut self,
        lease: &JoinLease,
        grant: &SignedAccessGrant,
    ) -> Result<(), LocalVaultError> {
        self.pending_request_for(lease)?;
        self.state()
            .joining()
            .ok_or(LocalVaultError::SessionExpired)?
            .install_access(grant)
    }

    /// Retrying the grant that installed this vault is a success; any other is not.
    fn already_installed(vault: &Vault, grant: &SignedAccessGrant) -> Result<(), LocalVaultError> {
        if matches!(vault.store.crypto_state().map_err(VaultError::from)?, Some(CryptoState::Member { origin: crate::store::vault::MemberOrigin::Joined(id), .. }) if id == grant.id())
        {
            Ok(())
        } else {
            Err(VaultError::AccessGrantMismatch.into())
        }
    }

    /// Verify and durably install a grant in the address generation it
    /// carries; the pending join stays untouched.
    fn accept_grant(
        pending: &mut PendingJoin,
        grant: &SignedAccessGrant,
    ) -> Result<crate::VaultMaterial, LocalVaultError> {
        let (session, generation) = pending.attempt.accept(grant).map_err(VaultError::from)?;
        let material = crate::VaultMaterial::new(session, Arc::clone(&pending.key))?;
        let session = &material.session;
        let sealed = crate::seal_member(session, &material.secrets, &generation, &pending.key)?;
        let now = session
            .provider()
            .unix_seconds()
            .map_err(VaultError::from)?;
        let start =
            crate::store::vault::GenerationStart::new(generation, crate::others_of(session)?, now);
        pending
            .store
            .install_membership(
                &pending.checkpoint,
                grant.id(),
                session.epoch(),
                &sealed,
                now,
                &start,
            )
            .map_err(VaultError::from)?;
        Ok(material)
    }

    #[must_use]
    pub fn group_id(&self) -> GroupId {
        self.group
    }
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the vault's database can still be read where it was opened;
    /// it cannot once its drive is pulled out or its folder is gone.
    #[must_use]
    pub fn store_reachable(&self) -> bool {
        std::fs::metadata(&self.path).is_ok()
    }

    #[must_use]
    pub fn status(&self) -> LocalVaultStatus {
        match &self.state {
            State::Locked => LocalVaultStatus::Locked,
            State::Joining(_) => LocalVaultStatus::Joining,
            State::Copied(_) => LocalVaultStatus::Copied,
            State::Unlocked { .. } => LocalVaultStatus::Unlocked,
        }
    }

    /// Call `notify` whenever the open engine's service plan may have
    /// changed, in this and every later unlocked lifetime.
    pub fn on_services_changed(&mut self, notify: crate::ServicesChanged) {
        if let State::Unlocked { vault, .. } = &mut self.state {
            vault.watch_services(Some(notify.clone()));
        }
        self.services_changed = Some(notify);
    }

    /// Read grants and in-flight engine borrows prevent locking at compile time.
    /// Previously returned plaintext must still be cleared by the UI.
    ///
    /// ```compile_fail
    /// fn stale_read(local: &mut vor_vault::local::LocalVault) {
    ///     let access = local.view().member().unwrap().access().unwrap();
    ///     local.lock();
    ///     let leaked = access.directory().unwrap();
    /// }
    /// ```
    pub fn lock(&mut self) {
        self.state = State::Locked;
    }

    /// Invalidate all outstanding work while retaining the unlocked engine.
    /// Call under the same local mutex as a configuration change, before any
    /// replacement network services are started.
    ///
    /// # Errors
    /// Returns `Locked` or `Copied` when there is no live session to invalidate.
    pub fn invalidate_async_work(&mut self) -> Result<(), LocalVaultError> {
        match self.state.live_mut()? {
            LiveMut::Unlocked { lifetime, .. } => *lifetime = Lifetime::new(),
            LiveMut::Joining(pending) => pending.lifetime = Lifetime::new(),
        }
        Ok(())
    }

    /// # Errors
    /// Returns `Locked`, `Copied`, or `Joining` unless the vault is unlocked.
    pub fn lease(&self) -> Result<UnlockLease, LocalVaultError> {
        match self.state.live()? {
            Live::Joining(_) => Err(LocalVaultError::Joining),
            Live::Unlocked { lifetime, .. } => Ok(UnlockLease(lifetime.lease())),
        }
    }

    /// When this device may next dial `member`; `None` when it may now.
    ///
    /// # Errors
    /// Rejects a copied vault or an expired unlock lease. Propagates membership
    /// and access errors while reading the pacing window.
    pub fn pull_opens(
        &mut self,
        lease: &UnlockLease,
        member: DeviceKey,
        now: std::time::Instant,
    ) -> Result<Option<std::time::Instant>, LocalVaultError> {
        Ok(self.engine_for(lease)?.pull_opens(member, now)?)
    }

    /// A first message to `member` is about to leave this device.
    ///
    /// # Errors
    /// Rejects a copied vault or an expired unlock lease. Propagates membership,
    /// access, and entropy errors while drawing the pacing window.
    pub fn pull_dialing(
        &mut self,
        lease: &UnlockLease,
        member: DeviceKey,
        now: std::time::Instant,
    ) -> Result<(), LocalVaultError> {
        Ok(self.engine_for(lease)?.pull_dialing(member, now)?)
    }

    /// When the next Sync may dial every other current member: the latest
    /// of the rest after the last Sync and their windows, or `None` when it
    /// may now.
    ///
    /// # Errors
    /// Rejects a copied vault or an expired unlock lease. Propagates membership
    /// and access errors while reading the pacing windows.
    pub fn pull_window(
        &mut self,
        lease: &UnlockLease,
        now: std::time::Instant,
    ) -> Result<Option<std::time::Instant>, LocalVaultError> {
        Ok(self.engine_for(lease)?.pull_window(now)?)
    }

    /// A Sync begun under `lease` ended now: the next one rests a freshly
    /// drawn window. A device still joining holds no windows to rest.
    ///
    /// # Errors
    /// Rejects a missing, copied, joining, or expired session. Propagates membership,
    /// access, and entropy errors while drawing the next pacing window.
    pub fn pull_ended(
        &mut self,
        lease: &NetworkLease,
        now: std::time::Instant,
    ) -> Result<(), LocalVaultError> {
        self.check_network_lease(lease)?;
        match self.state.live_mut()? {
            LiveMut::Unlocked { vault, .. } => Ok(vault.pull_ended(now)?),
            LiveMut::Joining(_) => Err(LocalVaultError::Joining),
        }
    }

    ///
    /// # Errors
    /// Returns `Copied` for an obsolete device copy, or `SessionExpired` unless
    /// the lease belongs to the current unlocked lifetime.
    pub fn engine_for(&mut self, lease: &UnlockLease) -> Result<EngineMut<'_>, LocalVaultError> {
        match &self.state {
            State::Copied(_) => Err(LocalVaultError::Copied),
            State::Unlocked { lifetime, .. } if lifetime.grants(&lease.0) => {
                self.state().member().ok_or(LocalVaultError::SessionExpired)
            }
            State::Locked | State::Joining(_) | State::Unlocked { .. } => {
                Err(LocalVaultError::SessionExpired)
            }
        }
    }
}

fn pending_lease<T: std::ops::Deref<Target = PendingJoin>>(
    pending: T,
    lease: &JoinLease,
) -> Result<T, LocalVaultError> {
    if pending.lifetime.grants(&lease.0) {
        Ok(pending)
    } else {
        Err(LocalVaultError::SessionExpired)
    }
}

#[cfg(test)]
mod pending_lease_tests {
    use super::*;

    #[test]
    fn mutable_join_access_checks_the_current_lifetime() {
        let directory = vor_test_fixtures::vault_directory();
        let group = GroupId::from_bytes([85; 32]);
        let key = vor_test_fixtures::test_master_key_arc();
        let clock = vor_test_fixtures::clock();
        let owner = vor_crypto::GroupSession::create(
            vor_test_fixtures::identity(
                group,
                vor_test_fixtures::provider(8051, "lease-owner", &clock),
            ),
            vor_test_fixtures::test_master_key().authority_root(),
        )
        .unwrap();
        let invitation = owner
            .as_committer()
            .expect("the committer")
            .create_invitation(vor_test_fixtures::onion_address(1))
            .unwrap();
        let attempt = JoinAttempt::from_invitation(
            &invitation,
            vor_crypto::pairing::DispatchWindow::IMMEDIATE,
            &key,
            vor_test_fixtures::provider(8052, "lease-recipient", &clock),
        )
        .unwrap();
        let mut local =
            LocalVault::from_join_attempt(&directory.path().join("vault.db"), key.clone(), attempt)
                .unwrap();
        let lease = local.join_lease().unwrap();
        assert!(local.pending_state_for_mut(&lease).is_ok());
        assert!(matches!(
            local.pending_poll_for(&lease).unwrap(),
            PollPlan::Ready(_)
        ));
        local.lock();
        assert!(local.pending_poll_for(&lease).is_err());
        assert!(matches!(
            local.pending_state_for_mut(&lease),
            Err(LocalVaultError::Locked)
        ));
        local
            .state()
            .locked()
            .unwrap()
            .unlock(
                key,
                vor_test_fixtures::provider(8053, "lease-reopen", &clock),
            )
            .unwrap();
        assert!(matches!(
            local.pending_state_for_mut(&lease),
            Err(LocalVaultError::SessionExpired)
        ));
        assert!(local.pending_poll_for(&lease).is_err());
        let current = local.join_lease().unwrap();
        assert!(matches!(
            local.pending_poll_for(&current).unwrap(),
            PollPlan::Ready(_)
        ));
        assert!(local.pending_state_for_mut(&current).is_ok());
    }
}
