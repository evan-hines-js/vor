//! Where homes are kept: Vor's own storage folder on this computer, and the
//! top of each mounted drive, such as a USB stick. Each home is a folder
//! named by 64 random hex characters, in Vor's folder or at the top of a
//! drive, and every home has the same neutral layout ([`crate::layout`]). A
//! home's password is the only way to find it: nothing on disk names a
//! home, says what made it or what it holds, or links a password to a
//! folder, and nothing on this computer remembers a home kept on a drive.
//! An unlock looks only at folders named by exactly 64 lowercase hex
//! characters that hold a header of the exact header size.
//!
//! The only readable metadata is a format version, the password salt, and a
//! finder the password derives: the password finds its home, and the
//! header's key slots unlock it (`vor_keys::header`). The home's random
//! private root and its identifier are sealed in those slots, and the
//! shared vault's identifier, which every member's device shares, is sealed
//! beneath them, so seized devices cannot be matched to one vault. Once a
//! home has security keys, the password finds it and one key or the
//! recovery code unlocks it. Changing the password or the keys rewraps only
//! the header; everything derived from the private root stays as it was,
//! both vaults included ([`crate::home`]).
use crate::{erasure, home::Home, local::LocalVaultError, VaultError};
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Mutex, PoisonError},
};
use vor_crypto::Provider;
use vor_fs::{Drives, Replacement, StorageDir};
use vor_ids::GroupId;
use vor_keys::{
    header::{
        CredentialId, EnrolledKey, FactorChallenge, HeaderEdit, KeySalt, KeySecret, Opening,
        RecoveryCode, Unlocked, VaultHeader, VaultProtection, VAULT_HEADER_BYTES,
    },
    KeyError, MasterKey, Password,
};

use crate::layout::{HEADER, HEADER_REPLACEMENT};
const HEADER_BYTES: u64 = 1 + VAULT_HEADER_BYTES as u64;
/// At most this many key derivations run at once: each takes 64 MiB.
const MAX_DERIVATIONS: usize = 4;

/// Held while this process writes a header, so two of its handles never
/// stage one header over the other. Other processes never write the same
/// header: rewriting one takes the open home, whose lock one process holds.
static HEADER_WRITES: Mutex<()> = Mutex::new(());

mod header;
use header::read_header;
pub use header::Header;

#[derive(Debug, thiserror::Error)]
pub enum LocationError {
    #[error("vault files: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid vault metadata")]
    InvalidMetadata,
    #[error(transparent)]
    Backup(#[from] crate::backup::BackupError),
    #[error("No vault on this computer or its drives opens with this password.")]
    NoVault,
    #[error("This home already holds that shared vault. Nothing was added.")]
    SharedVaultExists,
    #[error(
        "This home already holds {} shared vaults, the most one home keeps. Nothing was added.",
        crate::home::MAX_SHARED_VAULTS
    )]
    TooManySharedVaults,
    #[error("This password already opens a vault on this computer or one of its drives. Choose a different password for each vault.")]
    PasswordInUse,
    #[error("More than one vault on this computer or its drives opens with this password, so Vor will not choose between them. Each vault needs its own password.")]
    PasswordShared,
    #[error("That is not this vault's current password. Nothing was changed.")]
    CurrentPassword,
    #[error("That is not your password. Nothing was approved.")]
    NotYourPassword,
    #[error("This vault approves only with one of its security keys or its recovery code. Nothing was approved.")]
    ApprovalNeedsFactor,
    #[error("That security key or recovery code does not open this vault. Nothing was approved.")]
    NotYourFactor,
    #[error("The disk could not confirm the change was saved. Lock the vault and unlock it to see which password and keys open it now; if the new way does not work, the old one still does.")]
    ChangeUnconfirmed(#[source] std::io::Error),
    #[error(
        "This vault was made by an older test build of Vor and can't be opened. Create a new one."
    )]
    StaleVault,
    #[error("That drive is no longer plugged in. Plug it in and try again.")]
    DriveGone,
    #[error("The portable Vor keeps vaults only on the drive it runs from, so it leaves nothing on this computer.")]
    OnlyOnThisDrive,
    #[error("Checking the password stopped before every vault was tried. Try again.")]
    SearchStopped,
    #[error("Could not unlock this vault. Check your password. If it is correct, the vault may be damaged or incompatible.")]
    Unlock(#[source] LocalVaultError),
    #[error(transparent)]
    Data(#[from] crate::VaultReadError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Local(#[from] LocalVaultError),
    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// Where a new home is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// Vor's own storage folder on this computer.
    ThisComputer,
    /// The top of the mounted drive at this root.
    Drive(PathBuf),
}

/// One job an unlock scan hands to a [`Workers`].
pub type Job = Box<dyn FnOnce() + Send + 'static>;

/// Where an unlock scan runs its key derivations: each job on a blocking
/// thread of its own, beside the caller, which waits for them.
pub trait Workers: Send + Sync {
    fn spawn(&self, job: Job);
}

/// Each job on a new thread of its own, for tests outside the application.
#[cfg(any(test, feature = "test-utils"))]
pub struct Threads;

#[cfg(any(test, feature = "test-utils"))]
impl Workers for Threads {
    fn spawn(&self, job: Job) {
        std::thread::spawn(job);
    }
}

/// Whether opening a home may finish pending erasures and apply retention.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OpenMaintenance {
    Apply,
    Defer,
}

/// Where this device looks for homes, and where it makes them.
pub struct Homes {
    roots: Roots,
    workers: Arc<dyn Workers>,
}

/// Where homes live: on this computer, Vor's own folder and the top of
/// every mounted drive; or, for the portable build, the top of the one
/// drive it runs from and nowhere else, so Vor never reads or creates
/// anything on the computer.
#[derive(Clone)]
pub enum Roots {
    Computer {
        own: PathBuf,
        drives: Arc<dyn Drives>,
    },
    Stick(vor_fs::Drive),
}

/// Which folder a home's directory sits in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Holder {
    /// Vor's own folder, which must be private.
    ThisComputer,
    Drive,
}

impl Homes {
    /// Vor's own storage folder at `root`, and the top of each of `drives`.
    #[must_use]
    pub fn new(root: PathBuf, drives: Arc<dyn Drives>, workers: Arc<dyn Workers>) -> Self {
        Self {
            roots: Roots::Computer { own: root, drives },
            workers,
        }
    }

    /// The top of `stick`, the drive the portable build runs from, alone.
    #[must_use]
    pub fn on_stick(stick: vor_fs::Drive, workers: Arc<dyn Workers>) -> Self {
        Self {
            roots: Roots::Stick(stick),
            workers,
        }
    }

    /// Vor's own folder at `root` and no drives, deriving keys on threads
    /// of their own, for a test.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn for_test(root: PathBuf) -> Self {
        Self::new(
            root,
            Arc::new(vor_fs::TestDrives::default()),
            Arc::new(Threads),
        )
    }

    /// The drives mounted now, where a new vault can also be kept: on a
    /// stick, that stick alone.
    ///
    /// # Errors
    /// Propagates mounted-drive discovery errors.
    pub fn drives(&self) -> Result<Vec<vor_fs::Drive>, LocationError> {
        match &self.roots {
            Roots::Computer { drives, .. } => Ok(drives.mounted()?),
            Roots::Stick(stick) => Ok(vec![stick.clone()]),
        }
    }

    /// A new home at `place`, open, with its private vault and no shared
    /// vault yet.
    ///
    /// # Errors
    /// Rejects an unavailable drive, an unsupported portable destination, or a
    /// password claimed by another home. Propagates erasure, entropy, key, database,
    /// and publication errors. Publication may return `ChangeUnconfirmed`.
    pub fn create(
        &self,
        place: &Place,
        password: &Password,
        provider: &Provider,
    ) -> Result<Home, LocationError> {
        self.initialize(place, password, provider)
    }

    /// Find the one home this password belongs to and unlock it, when the
    /// password alone unlocks it; a home with security keys waits for one
    /// of them or its recovery code. An erasure an earlier run left
    /// unfinished is finished first ([`Self::resume_erasures`]).
    ///
    /// # Errors
    /// Returns `NoVault` when no home matches or `PasswordShared` for multiple
    /// matches. Propagates erasure, discovery, derivation, and home-opening errors.
    pub fn unlock(&self, password: &Password) -> Result<Unlocking, LocationError> {
        self.unlock_with_maintenance(password, OpenMaintenance::Apply)
    }

    /// Open a home with the selected erasure and history policy.
    ///
    /// # Errors
    /// Returns the same discovery and authentication errors as [`Self::unlock`].
    pub fn unlock_with_maintenance(
        &self,
        password: &Password,
        maintenance: OpenMaintenance,
    ) -> Result<Unlocking, LocationError> {
        if maintenance == OpenMaintenance::Apply {
            self.resume_erasures()?;
        }
        let password = password.clone();
        let vaults = self.vaults()?;
        let workers = derivation_workers(vaults.len());
        let mut found = self.matches(vaults, workers, move |keys| keys.open(&password))?;
        let (location, opening) = match (found.pop(), found.is_empty()) {
            (Some(one), true) => one,
            (Some(_), false) => return Err(LocationError::PasswordShared),
            (None, _) => return Err(LocationError::NoVault),
        };
        Ok(match opening {
            Opening::Unlocked(unlocked) => {
                Unlocking::Open(Box::new(location.unlock_with(unlocked, maintenance)?))
            }
            Opening::NeedsFactor(challenge) => Unlocking::NeedsFactor(PendingUnlock {
                maintenance,
                location,
                challenge,
            }),
        })
    }

    /// The home `local` keys, once `password` is its current password: what
    /// [`Self::forget`] erases. The home must be closed before it is
    /// forgotten.
    ///
    /// # Errors
    /// Returns `CurrentPassword` unless the password opens the supplied root and
    /// vault. Propagates discovery, derivation, and ambiguous-password errors.
    pub fn confirm_forget(
        &self,
        local: &HeaderKey,
        password: &Password,
    ) -> Result<Forgetting, LocationError> {
        let (password, HeaderKey { master, vault }) = (password.clone(), local.clone());
        let (location, ()) = self
            .scan(move |keys| keys.edit(&password, master.clone(), vault).map(drop))?
            .ok_or(LocationError::CurrentPassword)?;
        Ok(Forgetting {
            directory: location.directory,
            holder: location.holder,
        })
    }

    /// The salt `local`'s security keys derive their secret with, once
    /// `password` is its current password.
    ///
    /// # Errors
    /// Returns `CurrentPassword` unless the password opens the supplied root and
    /// vault. Propagates discovery, derivation, and ambiguous-password errors.
    pub fn key_salt(
        &self,
        local: &HeaderKey,
        password: &Password,
    ) -> Result<KeySalt, LocationError> {
        let (password, HeaderKey { master, vault }) = (password.clone(), local.clone());
        let (_, salt) = self
            .scan(move |keys| {
                keys.edit(&password, master.clone(), vault)
                    .map(|edit| *edit.protection().key_salt())
            })?
            .ok_or(LocationError::CurrentPassword)?;
        Ok(salt)
    }

    /// Erase the home `forgetting` names from this device, by the one
    /// erasure.
    ///
    /// # Errors
    /// Propagates storage and header-destruction errors. Later background cleanup
    /// failures leave an erasure journal for the next run to resume.
    pub fn forget(&self, forgetting: Forgetting) -> Result<(), LocationError> {
        let Forgetting { directory, holder } = forgetting;
        self.erase(&directory, holder)
    }

    /// Erase the home `forgetting` names as a crash would leave it after
    /// the first `steps` durable steps of the one erasure, for a test of
    /// what finishes it.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Propagates storage and erasure errors other than the requested simulated
    /// interruption, which is treated as success.
    pub fn erase_interrupted_for_test(
        &self,
        forgetting: Forgetting,
        steps: usize,
    ) -> Result<(), LocationError> {
        let Forgetting { directory, holder } = forgetting;
        let folder = holder.storage(&directory)?;
        let mut taken = 0;
        let mut checkpoint = |_| {
            taken += 1;
            if taken > steps {
                Err(std::io::Error::other("interrupted"))
            } else {
                Ok(())
            }
        };
        let interrupted = erasure::destroy(&folder, &mut checkpoint)
            .and_then(|()| erasure::clear(&directory, &mut checkpoint));
        match interrupted {
            Err(error) if taken > steps => drop(error),
            other => other?,
        }
        Ok(())
    }

    /// Finish every erasure an earlier run left unfinished, in Vor's folder
    /// and on every mounted drive, as [`Self::erase`] does. Every host as it starts,
    /// every unlock and every new home runs it first.
    ///
    /// # Errors
    /// Propagates drive discovery, directory scanning, and header-destruction errors.
    pub fn resume_erasures(&self) -> Result<(), LocationError> {
        for (root, holder) in self.roots()? {
            for directory in vault_folders(&root)? {
                if erasure::is_erasing(&directory, HEADER_BYTES) {
                    self.erase(&directory, holder)?;
                }
            }
        }
        Ok(())
    }

    /// The one erasure of a home: its headers destroyed before this
    /// returns, everything else removed on a worker of its own. Every step
    /// repeats safely, so this also finishes an erasure an earlier run
    /// left.
    fn erase(&self, directory: &Path, holder: Holder) -> Result<(), LocationError> {
        if erasure::clearing(directory) {
            return Ok(());
        }
        let writing = HEADER_WRITES.lock().unwrap_or_else(PoisonError::into_inner);
        let folder = holder.storage(directory)?;
        erasure::destroy(&folder, &mut |_| Ok(()))?;
        drop(writing);
        let directory = directory.to_owned();
        self.workers.spawn(Box::new(move || {
            // A failure here leaves the journal, which the next start finishes.
            let _ = erasure::clear_once(&directory, &mut |_| Ok(()));
        }));
        Ok(())
    }

    /// [`Self::unlock`] a home its password alone unlocks, for a test.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Returns the errors from [`Self::unlock`].
    ///
    /// # Panics
    /// Panics if the test home requires a second factor.
    pub fn unlock_password_only(&self, password: &Password) -> Result<Home, LocationError> {
        match self.unlock(password)? {
            Unlocking::Open(opened) => Ok(opened.home),
            Unlocking::NeedsFactor(_) => panic!("this test's home needs a security key"),
        }
    }

    /// Rewrap the home's private root under `new`, with a fresh salt,
    /// keeping every security key and the recovery code. Nothing derived
    /// from the root changes, so an open home keeps working.
    ///
    /// # Errors
    /// Rejects an incorrect current password or a new password claimed by another
    /// home. Propagates scan, sealing, staging, and publication errors, including
    /// `ChangeUnconfirmed` when durability cannot be confirmed.
    pub fn change_password(
        &self,
        local: &HeaderKey,
        current: &Password,
        new: &Password,
        provider: &Provider,
    ) -> Result<VaultProtection, LocationError> {
        self.rewrite(
            local,
            current,
            Some(new),
            provider,
            &mut |_| Ok(()),
            |edit| Ok::<_, LocationError>((edit, ())),
        )
        .map(|((), protection)| protection)
    }

    /// Change how `local` unlocks: `password` must be its current one, and
    /// `change` gets the header to change, holding every folder's lock until
    /// the changed header is written. The old header stands until the new
    /// one is in place.
    ///
    /// # Errors
    /// Rejects an incorrect current password. Propagates scan, callback, sealing,
    /// and publication errors, including `ChangeUnconfirmed` when durability
    /// cannot be confirmed.
    pub fn change_protection<T, E: From<LocationError>>(
        &self,
        local: &HeaderKey,
        password: &Password,
        provider: &Provider,
        change: impl FnOnce(HeaderEdit) -> Result<(HeaderEdit, T), E>,
    ) -> Result<(T, VaultProtection), E> {
        self.rewrite(local, password, None, provider, &mut |_| Ok(()), change)
    }

    /// The one way a header changes after creation. The new header is
    /// staged beside the current one, and a new password is checked against
    /// every other vault before the staged header replaces the current one,
    /// so a password some other vault opens, or is being given, is refused
    /// and the current header stands. `checkpoint` runs after each durable
    /// step of the header replacement; an error there stops the change as a
    /// crash would.
    fn rewrite<T, E: From<LocationError>>(
        &self,
        local: &HeaderKey,
        current: &Password,
        new: Option<&Password>,
        provider: &Provider,
        checkpoint: &mut dyn FnMut(Replacement) -> std::io::Result<()>,
        change: impl FnOnce(HeaderEdit) -> Result<(HeaderEdit, T), E>,
    ) -> Result<(T, VaultProtection), E> {
        let HeaderKey { master, vault } = local.clone();
        let _writing = HEADER_WRITES.lock().unwrap_or_else(PoisonError::into_inner);
        let current = current.clone();
        let (location, edit) = self
            .scan(move |keys| keys.edit(&current, master.clone(), vault))?
            .ok_or(LocationError::CurrentPassword)?;
        let (edit, value) = change(edit)?;
        let protection = edit.protection();
        let keys = edit
            .seal(new, &mut provider.rng())
            .map_err(LocationError::from)?;
        let storage = location.storage()?;
        let staged = storage
            .stage(
                HEADER_REPLACEMENT,
                &header_bytes(&Header::V1 { keys })?,
                &mut *checkpoint,
            )
            .map_err(LocationError::from)?;
        if let Some(new) = new {
            if let Err(error) = self.unclaimed(new, &location.directory) {
                return Err(staged
                    .discard()
                    .err()
                    .map_or(error, LocationError::from)
                    .into());
            }
        }
        staged
            .commit(HEADER, checkpoint)
            .map_err(LocationError::from)?;
        Ok((value, protection))
    }

    /// Succeeds when no header but the one staged in `ours` opens with
    /// `password`: no vault's header, its own included, and no header being
    /// installed in another vault. Otherwise the password is in use, or
    /// shared when two vaults' headers already open with it. Each folder's
    /// staged header is read before its header, so an install that commits
    /// during the read is seen as one or the other. Installs check after
    /// they stage, so of two at once with one password at least one sees the
    /// other, and racing installs may both back out. A home being erased
    /// claims nothing.
    fn unclaimed(&self, password: &Password, ours: &Path) -> Result<(), LocationError> {
        let mut headers = Vec::new();
        let mut committed = Vec::new();
        for (root, _) in self.roots()? {
            for directory in vault_folders(&root)? {
                if erasure::is_erasing(&directory, HEADER_BYTES) {
                    continue;
                }
                for name in [HEADER_REPLACEMENT, HEADER] {
                    if directory == ours && name == HEADER_REPLACEMENT {
                        continue;
                    }
                    match read_header(&directory.join(name)) {
                        Ok(Header::V1 { keys }) => {
                            headers.push(keys);
                            committed.push(name == HEADER);
                        }
                        Err(LocationError::InvalidMetadata) => {}
                        Err(LocationError::Io(error))
                            if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        let workers = derivation_workers(headers.len());
        let password = password.clone();
        let (mut claimed, mut opened_vaults) = (false, 0);
        let derived = self.derive_all(headers, workers, move |keys| keys.open(&password))?;
        for (opened, committed) in derived.into_iter().zip(committed) {
            match opened {
                Ok(_) => {
                    claimed = true;
                    opened_vaults += usize::from(committed);
                }
                Err(KeyError::WrongKeyOrTampered | KeyError::WrongVault) => {}
                Err(error) => return Err(error.into()),
            }
        }
        match (claimed, opened_vaults) {
            (_, 2..) => Err(LocationError::PasswordShared),
            (true, _) => Err(LocationError::PasswordInUse),
            (false, _) => Ok(()),
        }
    }

    /// The store path, key and identifier of the first shared vault of the
    /// home `password` alone unlocks, for a test that alters the store
    /// before the app opens it.
    #[cfg(feature = "test-utils")]
    ///
    /// # Errors
    /// Propagates scan, ambiguous-password, and shared-home metadata errors.
    /// No match or a required second factor produces `None`.
    pub fn find_shared_for_test(
        &self,
        password: &Password,
    ) -> Result<Option<(PathBuf, Arc<MasterKey>, GroupId)>, LocationError> {
        match self.find(password)? {
            Some((location, Opening::Unlocked(unlocked))) => {
                crate::home::shared_for_test(&location.directory, &unlocked.master, unlocked.vault)
            }
            Some((_, Opening::NeedsFactor(_))) | None => Ok(None),
        }
    }

    /// The private vault's key and identifier for an external memory oracle.
    /// This opens the header without opening or locking either database.
    #[cfg(feature = "test-utils")]
    ///
    /// # Errors
    /// Propagates scan and ambiguous-password errors. No match or a required
    /// second factor produces `None`.
    pub fn find_private_key_for_test(
        &self,
        password: &Password,
    ) -> Result<Option<(MasterKey, GroupId)>, LocationError> {
        match self.find(password)? {
            Some((_, Opening::Unlocked(unlocked))) => Ok(Some((unlocked.master, unlocked.vault))),
            Some((_, Opening::NeedsFactor(_))) | None => Ok(None),
        }
    }

    /// A new home at `place`, and its private vault open, for a
    /// test of where homes are kept and how they unlock.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Returns home creation errors from [`Self::create`] and private-vault
    /// opening errors.
    pub fn create_private_for_test(
        &self,
        place: &Place,
        password: &Password,
        provider: Provider,
    ) -> Result<crate::local::LocalVault, LocationError> {
        self.create(place, password, &provider)?
            .open_private(provider)
    }

    /// A new home at `place` whose first shared vault joins through
    /// `invitation`, for a test of a joining vault kept in a home.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Returns home creation errors and errors preparing or persisting the
    /// invitation-based join.
    pub fn join_for_test(
        &self,
        place: &Place,
        password: &Password,
        invitation: &vor_crypto::pairing::Invitation,
        provider: Provider,
    ) -> Result<crate::local::LocalVault, LocationError> {
        self.create(place, password, &provider)?
            .join_shared(
                invitation,
                vor_crypto::pairing::DispatchWindow::IMMEDIATE,
                provider,
                |_| Ok(()),
            )
            .map(|(_, local)| local)
    }

    /// The first shared vault of the home `password` alone unlocks, open,
    /// for a test.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Returns home unlock and shared-vault opening errors, or `NoVault` when
    /// there is no first shared vault.
    ///
    /// # Panics
    /// Panics if the test home requires a second factor.
    pub fn unlock_shared_for_test(
        &self,
        password: &Password,
        provider: Provider,
    ) -> Result<crate::local::LocalVault, LocationError> {
        let home = self.unlock_password_only(password)?;
        let first = *home.shared_slots().first().ok_or(LocationError::NoVault)?;
        home.open_shared(first, provider)?
            .ok_or(LocationError::NoVault)
    }

    /// The private vault of the home `password` alone unlocks, open, for a
    /// test.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Returns home unlock and private-vault opening errors.
    ///
    /// # Panics
    /// Panics if the test home requires a second factor.
    pub fn unlock_private_for_test(
        &self,
        password: &Password,
        provider: Provider,
    ) -> Result<crate::local::LocalVault, LocationError> {
        self.unlock_password_only(password)?.open_private(provider)
    }

    /// The vault `password` finds, and what it does there. Each vault has
    /// its own salt, so this derives one finder per vault, for every vault:
    /// a password that finds two is refused rather than resolved by read
    /// order.
    #[cfg(any(test, feature = "test-utils"))]
    fn find(&self, password: &Password) -> Result<Option<(VaultLocation, Opening)>, LocationError> {
        let password = password.clone();
        self.scan(move |keys| keys.open(&password))
    }

    /// The one vault whose header `open` opens, with what it returned. A
    /// password that does not find a vault, or finds a vault other than the
    /// one asked for, moves on to the next; every vault is tried, and two
    /// that open are refused rather than resolved by read order.
    fn scan<T: Send + 'static>(
        &self,
        open: impl Fn(&VaultHeader) -> Result<T, KeyError> + Send + Sync + 'static,
    ) -> Result<Option<(VaultLocation, T)>, LocationError> {
        let vaults = self.vaults()?;
        let workers = derivation_workers(vaults.len());
        self.scan_with(vaults, workers, open)
    }

    /// [`Self::scan`] over `vaults`, with `workers` derivations at once. The
    /// results are read in the vaults' order, so the answer is the serial
    /// scan's.
    fn scan_with<T: Send + 'static>(
        &self,
        vaults: Vec<VaultLocation>,
        workers: usize,
        open: impl Fn(&VaultHeader) -> Result<T, KeyError> + Send + Sync + 'static,
    ) -> Result<Option<(VaultLocation, T)>, LocationError> {
        let mut found = self.matches(vaults, workers, open)?;
        if found.len() > 1 {
            return Err(LocationError::PasswordShared);
        }
        Ok(found.pop())
    }

    /// Every one of `vaults` whose header `open` opens, with what it
    /// returned, in the vaults' order, after every derivation finished.
    fn matches<T: Send + 'static>(
        &self,
        vaults: Vec<VaultLocation>,
        workers: usize,
        open: impl Fn(&VaultHeader) -> Result<T, KeyError> + Send + Sync + 'static,
    ) -> Result<Vec<(VaultLocation, T)>, LocationError> {
        let headers = vaults
            .iter()
            .map(|location| {
                let Header::V1 { keys } = &*location.header;
                keys.clone()
            })
            .collect();
        let results = self.derive_all(headers, workers, open)?;
        let mut found = Vec::new();
        for (location, opened) in vaults.into_iter().zip(results) {
            match opened {
                Ok(opened) => found.push((location, opened)),
                Err(KeyError::WrongKeyOrTampered | KeyError::WrongVault) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(found)
    }

    /// `open` run on every one of `headers`, with `workers` derivations at
    /// once, its results in the headers' order. Every derivation finishes
    /// before any result is returned.
    fn derive_all<T: Send + 'static>(
        &self,
        headers: Vec<VaultHeader>,
        workers: usize,
        open: impl Fn(&VaultHeader) -> Result<T, KeyError> + Send + Sync + 'static,
    ) -> Result<Vec<Result<T, KeyError>>, LocationError> {
        let count = headers.len();
        let wrapped = Arc::new(headers);
        let results = Arc::new(Mutex::new(
            std::iter::repeat_with(|| None)
                .take(count)
                .collect::<Vec<Option<Result<T, KeyError>>>>(),
        ));
        let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let open = Arc::new(open);
        let (finished, all_finished) = mpsc::channel();
        for _ in 0..workers {
            let (wrapped, results, next, open, finished) = (
                wrapped.clone(),
                results.clone(),
                next.clone(),
                open.clone(),
                finished.clone(),
            );
            self.workers.spawn(Box::new(move || {
                loop {
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(key) = wrapped.get(index) else {
                        break;
                    };
                    let opened = open(key);
                    results.lock().unwrap_or_else(PoisonError::into_inner)[index] = Some(opened);
                }
                let _ = finished.send(());
            }));
        }
        drop(finished);
        // A worker that stopped early drops its sender without sending.
        for _ in 0..workers {
            all_finished
                .recv()
                .map_err(|_| LocationError::SearchStopped)?;
        }
        let results = std::mem::take(&mut *results.lock().unwrap_or_else(PoisonError::into_inner));
        results
            .into_iter()
            .map(|opened| opened.ok_or(LocationError::SearchStopped))
            .collect()
    }

    /// Every folder that holds vaults now: Vor's own folder once it exists,
    /// then the top of each mounted drive.
    fn roots(&self) -> Result<Vec<(PathBuf, Holder)>, LocationError> {
        let mut roots = Vec::new();
        if let Roots::Computer { own, .. } = &self.roots {
            if own.is_dir() {
                roots.push((own.clone(), Holder::ThisComputer));
            }
        }
        for drive in self.drives()? {
            if drive.root().is_dir() {
                roots.push((drive.root().to_owned(), Holder::Drive));
            }
        }
        Ok(roots)
    }

    /// Every complete vault in every folder, in a stable order. Only a
    /// folder named by exactly 64 lowercase hex characters can be a vault,
    /// and only when it holds a header of the exact header size; anything
    /// else at the top of a drive is someone else's, and a vault folder
    /// without such a header is an interrupted creation. A home being
    /// erased is no vault.
    fn vaults(&self) -> Result<Vec<VaultLocation>, LocationError> {
        let mut vaults = Vec::new();
        for (root, holder) in self.roots()? {
            for directory in vault_folders(&root)? {
                if erasure::is_erasing(&directory, HEADER_BYTES) {
                    continue;
                }
                match VaultLocation::open(&directory, holder) {
                    Ok(location) => vaults.push(location),
                    Err(LocationError::InvalidMetadata) => {}
                    Err(LocationError::Io(error))
                        if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(vaults)
    }

    /// Make the folder of a new vault at `place`, named `name`: inside Vor's
    /// own folder, private and kept out of the file search index, or at the
    /// top of a drive, of whichever kind the
    /// drive's file system allows. Creation is exclusive, so it never touches
    /// an existing folder. Returns the folder and the one that holds it.
    fn create_folder(
        &self,
        place: &Place,
        name: &str,
    ) -> Result<(StorageDir, PathBuf), LocationError> {
        match place {
            Place::ThisComputer => {
                let Roots::Computer { own, .. } = &self.roots else {
                    return Err(LocationError::OnlyOnThisDrive);
                };
                let home = Holder::ThisComputer.storage(own)?;
                vor_fs::keep_out_of_search_index(home.path())?;
                Ok((home.create_dir(name)?, own.clone()))
            }
            Place::Drive(root) => {
                let drive = self
                    .drives()?
                    .into_iter()
                    .find(|drive| drive.root() == root)
                    .ok_or(LocationError::DriveGone)?;
                let folder = vor_fs::create_new_storage_dir(&drive.root().join(name))?;
                Ok((folder, drive.root().to_owned()))
            }
        }
    }

    fn initialize(
        &self,
        place: &Place,
        password: &Password,
        provider: &Provider,
    ) -> Result<Home, LocationError> {
        self.install_at(
            place,
            password,
            provider,
            &mut vor_fs::no_checkpoint,
            |directory, holder| {
                let root = Arc::new(MasterKey::generate(&mut provider.rng())?);
                let home = Home::create(directory, holder, root.clone(), provider)?;
                let keys = VaultHeader::create(password, &root, home.id(), &mut provider.rng())?;
                Ok((home, keys))
            },
        )
    }

    /// Restore into an exclusively created directory. `prepare` installs and
    /// flushes attachments and optional membership recovery before the header
    /// makes the home discoverable. Any failure before publication removes it.
    ///
    /// # Errors
    /// Rejects a password that does not unlock the archived root, an unavailable
    /// destination, a password claimed by another home, or unextracted archive
    /// parts. Propagates restoration, preparation, storage, and publication errors,
    /// including `ChangeUnconfirmed`.
    pub fn restore<R: Read + std::io::Seek>(
        &self,
        place: &Place,
        password: &Password,
        restore: crate::backup::Restore<R>,
        provider: &Provider,
        prepare: impl FnOnce(
            &mut Home,
            &mut crate::local::LocalVault,
            &mut crate::backup::Verified<R>,
        ) -> Result<(), LocationError>,
    ) -> Result<Home, LocationError> {
        let crate::backup::Restore {
            mut archive,
            root,
            vault,
        } = restore;
        let keys = archive.header.clone();
        // The password used to claim this home must unlock this exact root,
        // including for headers whose root required a second factor.
        keys.edit(password, root.clone(), vault)?;
        self.install_at(
            place,
            password,
            provider,
            &mut vor_fs::no_checkpoint,
            |directory, holder| {
                let (mut home, mut private) =
                    Home::restore_private(directory, holder, root, vault, provider, &mut archive)?;
                prepare(&mut home, &mut private, &mut archive)?;
                archive.require_extracted()?;
                drop(private);
                Ok((home, keys))
            },
        )
    }

    /// Creation and restore share the same publication and failure boundary.
    fn install_at(
        &self,
        place: &Place,
        password: &Password,
        provider: &Provider,
        checkpoint: vor_fs::Checkpoint<'_>,
        build: impl FnOnce(&StorageDir, Holder) -> Result<(Home, VaultHeader), LocationError>,
    ) -> Result<Home, LocationError> {
        match place {
            Place::Drive(root) => {
                if !self.drives()?.iter().any(|drive| drive.root() == root) {
                    return Err(LocationError::DriveGone);
                }
            }
            Place::ThisComputer => {
                if matches!(self.roots, Roots::Stick(_)) {
                    return Err(LocationError::OnlyOnThisDrive);
                }
            }
        }
        self.resume_erasures()?;
        let _writing = HEADER_WRITES.lock().unwrap_or_else(PoisonError::into_inner);
        let name: [u8; crate::layout::FOLDER_BYTES] =
            provider.random_array().map_err(VaultError::from)?;
        // An interrupted creation without a valid header is not an
        // openable home.
        let (directory, holder) = self.create_folder(place, &crate::layout::folder_name(&name))?;
        let created = build(&directory, Holder::of(place)).and_then(|(home, keys)| {
            let staged = directory.stage(
                HEADER_REPLACEMENT,
                &header_bytes(&Header::V1 { keys })?,
                &mut *checkpoint,
            )?;
            Ok((home, staged))
        });
        let (home, staged) = match created {
            Ok(created) => created,
            Err(error) => {
                return Err(discard_created(&directory, None)
                    .err()
                    .map_or(error, Into::into));
            }
        };
        // One password, one home: opening never has to choose between two.
        if let Err(error) = self.unclaimed(password, directory.path()) {
            drop(home);
            return Err(discard_created(&directory, Some(staged))
                .err()
                .map_or(error, Into::into));
        }
        staged
            .commit(HEADER, checkpoint)
            .map_err(LocationError::from)?;
        vor_fs::sync_directory(&holder)?;
        Ok(home)
    }
}

/// The folders in `root` that can be vaults: those named by exactly 64
/// lowercase hex characters, in name order. A folder that is gone holds
/// none, as a drive removed during the scan does.
fn vault_folders(root: &Path) -> Result<Vec<PathBuf>, LocationError> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut folders = Vec::new();
    for entry in entries {
        let entry = entry?;
        let named = entry
            .file_name()
            .to_str()
            .is_some_and(crate::layout::is_folder_name);
        if named && entry.file_type()?.is_dir() {
            folders.push(entry.path());
        }
    }
    folders.sort();
    Ok(folders)
}

impl Holder {
    /// The folder a home at `place` sits in.
    fn of(place: &Place) -> Self {
        match place {
            Place::ThisComputer => Self::ThisComputer,
            Place::Drive(_) => Self::Drive,
        }
    }

    /// The folder at `path`, created when missing: Vor's own folder must be
    /// private; a drive's is whichever kind its file system allows.
    pub(crate) fn storage(self, path: &Path) -> Result<StorageDir, LocationError> {
        Ok(match self {
            Self::ThisComputer => StorageDir::Private(vor_fs::create_private_dir_all(path)?),
            Self::Drive => vor_fs::create_storage_dir_all(path)?,
        })
    }
}

/// How many key derivations an unlock scan of `candidates` vaults runs at
/// once: half the cores, at most [`MAX_DERIVATIONS`], and no more than the
/// memory this process may pin allows, with half of it kept for everything
/// else. Each derivation pins its password key, and the one that opens pins
/// the master key too.
fn derivation_workers(candidates: usize) -> usize {
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let pinned = match vor_fs::locked_memory_limit() {
        Ok(None) => usize::MAX,
        Ok(Some(limit)) => {
            usize::try_from(limit / 2).unwrap_or(usize::MAX) / (2 * vor_keys::PINNED_KEY_BYTES)
        }
        Err(_) => 1,
    };
    (cores / 2)
        .min(MAX_DERIVATIONS)
        .min(pinned)
        .min(candidates)
        .max(1)
}

/// The current header, checked against the open home's root before exporting it.
pub(crate) fn backup_header(
    directory: &Path,
    password: &Password,
    root: Arc<MasterKey>,
    vault: GroupId,
) -> Result<VaultHeader, LocationError> {
    let Header::V1 { keys } = read_header(&directory.join(HEADER))?;
    keys.edit(password, root, vault)?;
    Ok(keys)
}

/// Whether `presence` proves the person of the home in `directory`, whose
/// private root is `root`, is here now: it opens the home's header as an
/// unlock does, with the password, and with one of its security keys or
/// its recovery code once the home has them, and finds that same root.
pub(crate) fn confirm_presence(
    directory: &Path,
    presence: &crate::approve::Presence,
    root: &MasterKey,
) -> Result<(), LocationError> {
    use crate::approve::Presence;
    let Header::V1 { keys } = read_header(&directory.join(HEADER))?;
    let opening = keys
        .open(presence.password())
        .map_err(|_| LocationError::NotYourPassword)?;
    let unlocked = match (opening, presence) {
        (Opening::Unlocked(unlocked), _) => unlocked,
        (Opening::NeedsFactor(_), Presence::Password(_)) => {
            return Err(LocationError::ApprovalNeedsFactor)
        }
        (
            Opening::NeedsFactor(challenge),
            Presence::Key {
                credential, secret, ..
            },
        ) => challenge
            .with_key(credential, secret)
            .map_err(|_| LocationError::NotYourFactor)?,
        (Opening::NeedsFactor(challenge), Presence::RecoveryCode { code, .. }) => challenge
            .with_recovery_code(code)
            .map_err(|_| LocationError::NotYourFactor)?,
    };
    if unlocked.master.same_key(root) {
        Ok(())
    } else {
        Err(LocationError::NotYourPassword)
    }
}

/// The bytes of `header`, as its file holds them.
fn header_bytes(header: &Header) -> Result<Vec<u8>, LocationError> {
    borsh::to_vec(header).map_err(|_| LocationError::InvalidMetadata)
}

/// Remove the vault being created in `directory`: its staged header first,
/// so it claims its password no longer, then everything else.
fn discard_created(
    directory: &StorageDir,
    staged: Option<vor_fs::Staged<'_>>,
) -> std::io::Result<()> {
    if let Some(staged) = staged {
        staged.discard()?;
    }
    std::fs::remove_dir_all(directory.path())
}

impl From<vor_fs::ReplaceError> for LocationError {
    fn from(error: vor_fs::ReplaceError) -> Self {
        match error {
            vor_fs::ReplaceError::Failed(error) => Self::Io(error),
            vor_fs::ReplaceError::Unconfirmed(error) => Self::ChangeUnconfirmed(error),
        }
    }
}

/// What rewriting an open home's header takes: its private root and
/// identifier, taken from the open home for one change, so nothing waits on
/// the home while a security key waits for a touch.
#[derive(Clone)]
pub struct HeaderKey {
    master: Arc<MasterKey>,
    vault: GroupId,
}

impl HeaderKey {
    pub(crate) fn new(master: Arc<MasterKey>, vault: GroupId) -> Self {
        Self { master, vault }
    }
}

/// A home whose password was confirmed for "Forget this vault on this
/// device", to erase once it is closed.
pub struct Forgetting {
    directory: PathBuf,
    holder: Holder,
}

/// What a password did to the home it found.
pub enum Unlocking {
    Open(Box<Opened>),
    /// The home needs one of its security keys or its recovery code too.
    NeedsFactor(PendingUnlock),
}

/// An unlocked home and how it is protected.
pub struct Opened {
    pub home: Home,
    pub protection: VaultProtection,
}

/// A home the password found, waiting for one of its security keys or its
/// recovery code. It holds the password secret until it drops.
pub struct PendingUnlock {
    maintenance: OpenMaintenance,
    location: VaultLocation,
    challenge: FactorChallenge,
}

impl PendingUnlock {
    /// The same factor challenge used by portable archives and local homes.
    #[must_use]
    pub fn challenge(&self) -> &FactorChallenge {
        &self.challenge
    }

    ///
    /// # Errors
    /// Propagates factor resolution and home-opening errors.
    pub fn resolve(
        &self,
        factor: impl FnOnce(&FactorChallenge) -> Result<Unlocked, KeyError>,
    ) -> Result<Opened, LocationError> {
        self.location
            .unlock_with(factor(&self.challenge)?, self.maintenance)
    }
    /// The keys that unlock the vault with the password.
    #[must_use]
    pub fn keys(&self) -> Vec<EnrolledKey> {
        self.challenge.keys()
    }

    #[must_use]
    pub fn has_recovery_code(&self) -> bool {
        self.challenge.has_recovery_code()
    }

    /// The salt every key of this vault derives its secret with.
    #[must_use]
    pub fn key_salt(&self) -> &KeySalt {
        self.challenge.key_salt()
    }

    /// Unlock with the secret the key holding `credential` derived.
    ///
    /// # Errors
    /// Rejects an unknown credential or incorrect key secret. Propagates
    /// factor-unsealing and home-opening errors.
    pub fn with_key(
        &self,
        credential: &CredentialId,
        secret: &KeySecret,
    ) -> Result<Opened, LocationError> {
        self.resolve(|challenge| challenge.with_key(credential, secret))
    }

    ///
    /// # Errors
    /// Rejects an absent or incorrect recovery code. Propagates factor-unsealing
    /// and home-opening errors.
    pub fn with_recovery_code(&self, code: &RecoveryCode) -> Result<Opened, LocationError> {
        self.resolve(|challenge| challenge.with_recovery_code(code))
    }
}

/// One home's directory inside a folder that holds homes.
struct VaultLocation {
    directory: PathBuf,
    holder: Holder,
    header: Box<Header>,
}
impl VaultLocation {
    /// The vault in `directory`, when it holds a header: a plain file of
    /// exactly the header's size, checked before a byte of it is read.
    fn open(directory: &Path, holder: Holder) -> Result<Self, LocationError> {
        Ok(Self {
            directory: directory.to_owned(),
            holder,
            header: Box::new(read_header(&directory.join(HEADER))?),
        })
    }

    /// The home's directory, checked for its kind: a home in Vor's own
    /// folder must be private.
    fn storage(&self) -> Result<StorageDir, LocationError> {
        self.holder.storage(&self.directory)
    }

    fn unlock_with(
        &self,
        unlocked: Unlocked,
        maintenance: OpenMaintenance,
    ) -> Result<Opened, LocationError> {
        let Unlocked {
            master,
            vault,
            protection,
        } = unlocked;
        Ok(Opened {
            home: Home::open(&self.directory, self.holder, master, vault, maintenance)?,
            protection,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_publication_never_removes_data_after_the_header_is_visible() {
        for stop in Replacement::STEPS {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().join("homes");
            let homes = Homes::for_test(root.clone());
            let provider =
                vor_test_fixtures::provider(9323, "publication", &vor_test_fixtures::clock());
            let password = password("publication password");
            let result = homes.install_at(
                &Place::ThisComputer,
                &password,
                &provider,
                &mut |step| {
                    if step == stop {
                        Err(std::io::Error::other("crash"))
                    } else {
                        Ok(())
                    }
                },
                |directory, holder| {
                    let key = Arc::new(MasterKey::generate(&mut provider.rng())?);
                    let home = Home::create(directory, holder, key.clone(), &provider)?;
                    let header =
                        VaultHeader::create(&password, &key, home.id(), &mut provider.rng())?;
                    Ok((home, header))
                },
            );
            assert!(result.is_err(), "{stop:?}");
            match stop {
                Replacement::Written | Replacement::Synced => {
                    assert!(homes.vaults().unwrap().is_empty());
                    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
                }
                Replacement::Renamed | Replacement::DirectorySynced => {
                    let home = homes.unlock_password_only(&password).unwrap();
                    home.open_private(provider.fresh_storage()).unwrap();
                    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
                }
            }
        }
    }

    fn password(text: &str) -> Password {
        Password::new(text.to_owned()).unwrap()
    }

    /// What a scan answered, comparable across worker counts.
    fn outcome<T>(result: Result<Option<(VaultLocation, T)>, LocationError>) -> String {
        match result {
            Ok(Some((location, _))) => format!("found {}", location.directory.display()),
            Ok(None) => "none".to_owned(),
            Err(error) => format!("refused: {error}"),
        }
    }

    /// Runs each job before `spawn` returns.
    struct Inline;
    impl Workers for Inline {
        fn spawn(&self, job: Job) {
            job();
        }
    }

    /// Runs nothing, so every worker stops before it starts.
    struct Dropping;
    impl Workers for Dropping {
        fn spawn(&self, job: Job) {
            drop(job);
        }
    }

    /// The parallel scan answers as the serial one does: the one vault a
    /// password opens, none, or a refusal when it opens two, after every
    /// derivation finished.
    #[test]
    fn a_parallel_scan_answers_as_the_serial_scan() {
        let root = tempfile::tempdir().unwrap();
        let home = Homes::for_test(root.path().join(".vor"));
        for (index, text) in ["one", "two", "three", "four", "five"].iter().enumerate() {
            home.create(
                &Place::ThisComputer,
                &password(text),
                &vor_test_fixtures::provider(
                    1209,
                    &format!("scan-{index}"),
                    &vor_test_fixtures::clock(),
                ),
            )
            .unwrap();
        }
        let scan = |text: &str, workers| {
            let password = password(text);
            outcome(
                home.scan_with(home.vaults().unwrap(), workers, move |keys| {
                    keys.open(&password)
                }),
            )
        };
        for text in ["one", "four", "missing"] {
            let serial = scan(text, 1);
            for workers in [2, 3, MAX_DERIVATIONS] {
                assert_eq!(scan(text, workers), serial, "{text} with {workers}");
            }
        }
        assert_eq!(scan("missing", 1), "none");
        // A second vault opening with "three" makes it ambiguous.
        let three = home
            .vaults()
            .unwrap()
            .into_iter()
            .find(|location| {
                let Header::V1 { keys } = &*location.header;
                keys.open(&password("three")).is_ok()
            })
            .unwrap();
        let copy = root.path().join(".vor").join("f".repeat(64));
        std::fs::create_dir(&copy).unwrap();
        std::fs::copy(three.directory.join(HEADER), copy.join(HEADER)).unwrap();
        for workers in [1, 2, MAX_DERIVATIONS] {
            assert_eq!(
                scan("three", workers),
                format!("refused: {}", LocationError::PasswordShared),
                "{workers}"
            );
        }
    }

    /// An error other than a wrong key fails the scan wherever it falls,
    /// as it does serially.
    #[test]
    fn a_failed_derivation_fails_the_parallel_scan() {
        let root = tempfile::tempdir().unwrap();
        let home = Homes::for_test(root.path().join(".vor"));
        for (index, text) in ["one", "two", "three"].iter().enumerate() {
            home.create(
                &Place::ThisComputer,
                &password(text),
                &vor_test_fixtures::provider(
                    1209,
                    &format!("fail-{index}"),
                    &vor_test_fixtures::clock(),
                ),
            )
            .unwrap();
        }
        for workers in [1, 3] {
            // The vault "two" opens fails to derive; the others are wrong.
            let two = password("two");
            let result = home.scan_with(home.vaults().unwrap(), workers, move |keys| {
                keys.open(&two).and(Err::<(), _>(KeyError::Entropy))
            });
            assert!(
                matches!(result, Err(LocationError::Key(KeyError::Entropy))),
                "{workers}"
            );
        }
        let stopped = Homes::new(
            root.path().join(".vor"),
            Arc::new(vor_fs::TestDrives::default()),
            Arc::new(Dropping),
        );
        assert!(matches!(
            stopped.scan_with(stopped.vaults().unwrap(), 2, |_| Ok(())),
            Err(LocationError::SearchStopped)
        ));
    }

    fn opens(home: &Homes, text: &str) -> bool {
        home.find(&password(text)).unwrap().is_some()
    }

    /// A vault an older build made opens nothing: unlocking it says so in
    /// plain words, before the store answers any other query.
    #[test]
    fn a_vault_an_older_build_made_is_refused_in_plain_words() {
        let root = tempfile::tempdir().unwrap();
        let home = Homes::for_test(root.path().join(".vor"));
        let provider =
            |label| vor_test_fixtures::provider(1208, label, &vor_test_fixtures::clock());
        let created = home
            .create(
                &Place::ThisComputer,
                &password("old build"),
                &provider("create"),
            )
            .unwrap();
        let group = created.id();
        let path = created.directory().join(crate::layout::PRIVATE_DATABASE);
        drop(created);
        let Some((_, Opening::Unlocked(Unlocked { master, .. }))) =
            home.find(&password("old build")).unwrap()
        else {
            panic!("the password alone unlocks a vault without keys")
        };
        let key = Arc::new(master);
        vor_test_fixtures::faults::raw_store(&path, &key, group)
            .unwrap()
            .pragma_update(None, "user_version", crate::VAULT_STORE_FORMAT.get() + 1)
            .unwrap();
        let refused = home
            .unlock_password_only(&password("old build"))
            .unwrap()
            .open_private(provider("unlock"))
            .map(drop)
            .err();
        assert!(
            matches!(refused, Some(LocationError::StaleVault)),
            "{refused:?}"
        );
        assert_eq!(
            LocationError::StaleVault.to_string(),
            "This vault was made by an older test build of Vor and can't be opened. Create a new one."
        );
    }

    fn provider(label: &str) -> Provider {
        vor_test_fixtures::provider(1207, label, &vor_test_fixtures::clock())
    }

    fn crash_at(crash: Replacement) -> impl FnMut(Replacement) -> std::io::Result<()> {
        move |step| {
            if step == crash {
                Err(std::io::Error::other("injected crash"))
            } else {
                Ok(())
            }
        }
    }

    /// Change `local`'s password from `current` to `new`, stopping as a
    /// crash would at `checkpoint`'s error.
    fn change_at(
        home: &Homes,
        local: &Home,
        current: &str,
        new: &str,
        checkpoint: &mut dyn FnMut(Replacement) -> std::io::Result<()>,
    ) -> Result<(), LocationError> {
        home.rewrite(
            &local.header_key(),
            &password(current),
            Some(&password(new)),
            &provider("rewrap"),
            checkpoint,
            |edit| Ok::<_, LocationError>((edit, ())),
        )
        .map(drop)
    }

    fn new_vault(home: &Homes, text: &str, label: &str) -> Home {
        home.create(&Place::ThisComputer, &password(text), &provider(label))
            .unwrap()
    }

    /// A crash after any step of a password change leaves exactly one of the
    /// two passwords opening the vault, and a later change still works.
    #[test]
    fn a_crash_at_any_step_of_a_password_change_leaves_exactly_one_password() {
        for (index, crash) in Replacement::STEPS.into_iter().enumerate() {
            let root = tempfile::tempdir().unwrap();
            let home = Homes::for_test(root.path().join(".vor"));
            let local = new_vault(&home, "old password", &format!("crash-{index}"));
            let result = change_at(
                &home,
                &local,
                "old password",
                "new password",
                &mut crash_at(crash),
            );
            assert!(result.is_err(), "{crash:?}");
            let renamed = matches!(crash, Replacement::Renamed | Replacement::DirectorySynced);
            assert_eq!(opens(&home, "old password"), !renamed, "{crash:?}");
            assert_eq!(opens(&home, "new password"), renamed, "{crash:?}");
            let (current, next) = if renamed {
                ("new password", "third password")
            } else {
                ("old password", "new password")
            };
            home.change_password(
                &local.header_key(),
                &password(current),
                &password(next),
                &provider("retry"),
            )
            .unwrap();
            assert!(opens(&home, next), "{crash:?}");
            assert!(!opens(&home, current), "{crash:?}");
        }
    }

    /// A crash after any step of adding a security key leaves either the
    /// old header, which the password alone unlocks as before, or the new
    /// one, which holds the key.
    #[test]
    fn a_crash_at_any_step_of_adding_a_key_leaves_the_old_header_or_the_new() {
        use vor_keys::header::{KeyLabel, PendingFactor, Protection, Verification};
        let key = EnrolledKey::new(
            KeyLabel::new("blue").unwrap(),
            CredentialId::new(vec![1; 64]).unwrap(),
            Verification::Presence,
        );
        for (index, crash) in Replacement::STEPS.into_iter().enumerate() {
            let root = tempfile::tempdir().unwrap();
            let home = Homes::for_test(root.path().join(".vor"));
            let local = new_vault(&home, "pw", &format!("key-crash-{index}"));
            let result = home.rewrite(
                &local.header_key(),
                &password("pw"),
                None,
                &provider("add"),
                &mut crash_at(crash),
                |edit| {
                    let edit = edit
                        .add_key(
                            key.clone(),
                            &KeySecret::from_bytes([1; 32]),
                            &mut provider("share").rng(),
                        )
                        .map_err(LocationError::from)?;
                    Ok::<_, LocationError>((edit, ()))
                },
            );
            assert!(result.is_err(), "{crash:?}");
            let renamed = matches!(crash, Replacement::Renamed | Replacement::DirectorySynced);
            let Some((_, Opening::Unlocked(unlocked))) = home.find(&password("pw")).unwrap() else {
                panic!("one key waits, so the password alone unlocks: {crash:?}")
            };
            let pending = if renamed {
                PendingFactor::Key(key.clone())
            } else {
                PendingFactor::Nothing
            };
            assert_eq!(
                unlocked.protection.state(),
                &Protection::Password { pending },
                "{crash:?}"
            );
        }
    }

    /// A header still being installed, as a crash between staging it and
    /// committing it leaves one, claims its password against every other
    /// install, and never opens a vault.
    #[test]
    fn a_header_being_installed_claims_its_password_and_opens_nothing() {
        let root = tempfile::tempdir().unwrap();
        let home = Homes::for_test(root.path().join(".vor"));
        let staged = new_vault(&home, "taken", "staged");
        let folder = staged.directory().to_owned();
        drop(staged);
        std::fs::rename(folder.join(HEADER), folder.join(HEADER_REPLACEMENT)).unwrap();
        assert!(!opens(&home, "taken"));
        assert!(matches!(
            home.create(&Place::ThisComputer, &password("taken"), &provider("again")),
            Err(LocationError::PasswordInUse)
        ));
        let other = new_vault(&home, "other", "other");
        assert!(matches!(
            home.change_password(
                &other.header_key(),
                &password("other"),
                &password("taken"),
                &provider("change"),
            ),
            Err(LocationError::PasswordInUse)
        ));
        assert!(opens(&home, "other"));
        let folders = std::fs::read_dir(root.path().join(".vor")).unwrap().count();
        assert_eq!(folders, 2, "the refused creation left nothing behind");
    }

    /// An erasure stopped as a crash would after any of its steps leaves no
    /// header that opens with the password, staged copy included, no vault an unlock finds, and the next start finishes it.
    #[test]
    fn an_erasure_stopped_after_any_step_opens_nothing_and_finishes_on_the_next_start() {
        for crash in 0.. {
            let root = tempfile::tempdir().unwrap();
            let home = Homes::new(
                root.path().join(".vor"),
                Arc::new(vor_fs::TestDrives::default()),
                Arc::new(Inline),
            );
            let local = new_vault(&home, "pw", &format!("erase-{crash}"));
            let directory = local.directory().to_owned();
            std::fs::copy(directory.join(HEADER), directory.join(HEADER_REPLACEMENT)).unwrap();
            drop(local);
            let mut steps = 0;
            let mut checkpoint = |_| {
                steps += 1;
                if steps > crash {
                    Err(std::io::Error::other("injected crash"))
                } else {
                    Ok(())
                }
            };
            let folder = Holder::ThisComputer.storage(&directory).unwrap();
            let finished = (|| {
                erasure::destroy(&folder, &mut checkpoint)?;
                erasure::clear(&directory, &mut checkpoint)
            })()
            .is_ok();
            assert!(!opens(&home, "pw"), "{crash}");
            assert!(home.find(&password("pw")).unwrap().is_none(), "{crash}");
            for name in [HEADER, HEADER_REPLACEMENT] {
                if let Ok(Header::V1 { keys }) = read_header(&directory.join(name)) {
                    assert!(keys.open(&password("pw")).is_err(), "{crash} {name}");
                }
            }
            home.resume_erasures().unwrap();
            assert!(!directory.exists(), "{crash}");
            assert!(home.vaults().unwrap().is_empty(), "{crash}");
            if finished {
                assert!(crash > 4, "every step ran: {crash}");
                break;
            }
        }
    }

    #[derive(Debug, PartialEq)]
    struct Minutes(u16);
    impl crate::DeviceSetting for Minutes {
        const NAME: crate::SettingName = crate::SettingName::AutoLock;
        type Error = std::array::TryFromSliceError;
        fn encode(&self) -> Vec<u8> {
            self.0.to_le_bytes().to_vec()
        }
        fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
            Ok(Self(u16::from_le_bytes(bytes.try_into()?)))
        }
    }

    /// A crash after any step of writing a home's record leaves the old
    /// record or the new one whole, and no staged copy behind; a later
    /// write still works.
    #[test]
    fn a_crash_at_any_step_of_a_record_write_leaves_the_old_or_the_new_record() {
        for (index, crash) in Replacement::STEPS.into_iter().enumerate() {
            let root = tempfile::tempdir().unwrap();
            let home = Homes::for_test(root.path().join(".vor"));
            let mut local = new_vault(&home, "record password", &format!("record-{index}"));
            local.save_setting(&Minutes(1), &provider("first")).unwrap();
            let result =
                local.save_setting_at(&Minutes(2), &provider("second"), &mut crash_at(crash));
            assert!(result.is_err(), "{crash:?}");
            let directory = local.directory().to_owned();
            drop(local);
            assert!(
                !directory.join(crate::layout::RECORD_REPLACEMENT).exists(),
                "{crash:?}"
            );
            let mut reopened = home
                .unlock_password_only(&password("record password"))
                .unwrap();
            let renamed = matches!(crash, Replacement::Renamed | Replacement::DirectorySynced);
            let kept = if renamed { 2 } else { 1 };
            assert_eq!(
                reopened.setting::<Minutes>().unwrap(),
                Some(Minutes(kept)),
                "{crash:?}"
            );
            reopened
                .save_setting(&Minutes(3), &provider("third"))
                .unwrap();
            drop(reopened);
            let reopened = home
                .unlock_password_only(&password("record password"))
                .unwrap();
            assert_eq!(reopened.setting::<Minutes>().unwrap(), Some(Minutes(3)));
        }
    }

    #[test]
    fn a_change_the_disk_never_confirmed_says_so() {
        let root = tempfile::tempdir().unwrap();
        let home = Homes::for_test(root.path().join(".vor"));
        let local = new_vault(&home, "old password", "unconfirmed");
        let error = change_at(
            &home,
            &local,
            "old password",
            "new password",
            &mut crash_at(Replacement::DirectorySynced),
        )
        .unwrap_err();
        assert!(matches!(error, LocationError::ChangeUnconfirmed(_)));
        let error = change_at(
            &home,
            &local,
            "new password",
            "third password",
            &mut crash_at(Replacement::Synced),
        )
        .unwrap_err();
        assert!(matches!(error, LocationError::Io(_)));
    }
}
