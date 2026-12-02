//! Security keys and the recovery code. The password always finds the
//! vault; once it has two keys, or a key and a recovery code, unlocking
//! also takes one of the keys or the recovery code. Every change here takes
//! the vault's current password.
use crate::refusal::{refuse, Refusal};
use crate::{AppError, Application, Reply, Slot};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use vor_authenticator::{Authenticator, Derive, Derived, Enroll, Enrolled, KeyFault, Pin, Stop};
use vor_keys::header::{
    CredentialId, EnrolledKey, KeyLabel, KeySalt, PendingFactor, Protection, RecoveryCode,
    VaultProtection, Verification,
};
use vor_vault::location::{Opened, PendingUnlock};

/// One security key, as the person sees it.
#[derive(Serialize)]
pub struct KeyReply {
    pub name: String,
    /// The key's credential, hex: what `remove_security_key` names.
    pub id: String,
    /// Whether the key asks for its PIN each time.
    pub pin: bool,
}

impl From<&EnrolledKey> for KeyReply {
    fn from(key: &EnrolledKey) -> Self {
        Self {
            name: key.label().as_str().to_owned(),
            id: vor_ids::hex_id::encode_bytes(key.credential().as_bytes()),
            pin: key.verification() == Verification::Pin,
        }
    }
}

/// What unlocks the open vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unlock {
    /// The password alone.
    Password,
    /// The password and one key, or the password and the recovery code.
    PasswordAndFactor,
}

/// The open vault's protection: what unlocks it, its keys, whether it
/// has a recovery code. Before a second way in, the one key or recovery code added so far is listed, and
/// the password alone still unlocks.
#[derive(Serialize)]
pub struct ProtectionReply {
    pub unlock: Unlock,
    pub keys: Vec<KeyReply>,
    pub recovery_code: bool,
}

/// What unlocks the open home, as its header said when it opened or last
/// changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Protecting {
    state: Protection,
}

impl Protecting {
    /// A new home's: its password alone.
    pub(crate) fn new_home() -> Self {
        Self {
            state: Protection::Password {
                pending: PendingFactor::Nothing,
            },
        }
    }
}

impl Protecting {
    /// Whether the password alone no longer unlocks: then an approval takes
    /// a security key or the recovery code too.
    pub(crate) fn needs_factor(&self) -> bool {
        matches!(self.state, Protection::PasswordAndFactor(_))
    }

    /// The home's keys, those added with their PIN and the others.
    fn credentials(&self) -> (Vec<CredentialId>, Vec<CredentialId>) {
        let keys: Vec<&EnrolledKey> = match &self.state {
            Protection::Password { .. } => Vec::new(),
            Protection::PasswordAndFactor(set) => set.keys().collect(),
        };
        let of = |verification| {
            keys.iter()
                .filter(|key| key.verification() == verification)
                .map(|key| key.credential().clone())
                .collect()
        };
        (of(Verification::Pin), of(Verification::Presence))
    }
}

impl From<&VaultProtection> for Protecting {
    fn from(protection: &VaultProtection) -> Self {
        Self {
            state: protection.state().clone(),
        }
    }
}

impl From<&Protecting> for ProtectionReply {
    fn from(protection: &Protecting) -> Self {
        match &protection.state {
            Protection::Password { pending } => Self {
                unlock: Unlock::Password,
                keys: match pending {
                    PendingFactor::Key(key) => vec![key.into()],
                    PendingFactor::Nothing | PendingFactor::RecoveryCode => Vec::new(),
                },
                recovery_code: matches!(pending, PendingFactor::RecoveryCode),
            },
            Protection::PasswordAndFactor(set) => Self {
                unlock: Unlock::PasswordAndFactor,
                keys: set.keys().map(KeyReply::from).collect(),
                recovery_code: set.has_recovery_code(),
            },
        }
    }
}

/// The vault the password found, waiting for a key or the recovery code.
#[derive(Serialize)]
pub struct FactorReply {
    pub keys: Vec<KeyReply>,
    pub recovery_code: bool,
}

/// Add the security key plugged in now to the open vault, named `name`,
/// checking `pin` at every use when one is given.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddKey {
    #[serde(deserialize_with = "crate::decode_password")]
    password: vor_keys::Password,
    #[serde(deserialize_with = "decode_key_name")]
    name: KeyLabel,
    #[serde(default, deserialize_with = "decode_pin")]
    pin: Option<Pin>,
}

/// A security key's touch a request waits for. The application asks for
/// it while held, and the native host waits for it without holding the
/// application, so a lock never waits for the key; the lock stops it.
pub(crate) struct Touch {
    authenticator: Arc<dyn Authenticator>,
    /// Stopped by the next change of the home.
    touches: Arc<Stop>,
    asked: Asked,
}

/// What a key is asked for.
pub(crate) enum Asked {
    /// A credential for the open vault, whose keys derive with `salt`.
    Enroll { add: AddKey, salt: KeySalt },
    /// The open home's secret, from one of its credentials, to approve
    /// the shown plan `plan` with `password`.
    Approve {
        plan: vor_vault::approve::PlanDigest,
        password: vor_keys::Password,
        with_pin: Vec<CredentialId>,
        without_pin: Vec<CredentialId>,
        salt: KeySalt,
        pin: Option<Pin>,
    },
    /// The found vault's secret, from one of its credentials.
    Unlock {
        with_pin: Vec<CredentialId>,
        without_pin: Vec<CredentialId>,
        salt: KeySalt,
        pin: Option<Pin>,
    },
}

/// What the key answered, for the home that asked.
pub(crate) struct Touched {
    touches: Arc<Stop>,
    answer: Answer,
}

enum Answer {
    Enrolled {
        add: AddKey,
        enrolled: Result<Enrolled, KeyFault>,
    },
    Derived(Result<Derived, KeyFault>),
    Approved {
        plan: vor_vault::approve::PlanDigest,
        password: vor_keys::Password,
        derived: Result<Derived, KeyFault>,
    },
}

impl Touch {
    pub(crate) fn new(
        authenticator: Arc<dyn Authenticator>,
        touches: Arc<Stop>,
        asked: Asked,
    ) -> Self {
        Self {
            authenticator,
            touches,
            asked,
        }
    }

    /// Wait for the key's answer, or for the lock that stops it: the key
    /// attends `touches` from the moment it opens.
    pub(crate) fn wait(self) -> Touched {
        let Self {
            authenticator,
            touches,
            asked,
        } = self;
        let answer = match asked {
            Asked::Enroll { add, salt } => {
                let enrolled = authenticator.enroll(&Enroll {
                    salt: &salt,
                    pin: add.pin.as_ref(),
                    stop: &touches,
                });
                Answer::Enrolled { add, enrolled }
            }
            Asked::Approve {
                plan,
                password,
                with_pin,
                without_pin,
                salt,
                pin,
            } => Answer::Approved {
                plan,
                password,
                derived: derive(
                    &*authenticator,
                    &with_pin,
                    &without_pin,
                    &salt,
                    pin.as_ref(),
                    &touches,
                ),
            },
            Asked::Unlock {
                with_pin,
                without_pin,
                salt,
                pin,
            } => Answer::Derived(derive(
                &*authenticator,
                &with_pin,
                &without_pin,
                &salt,
                pin.as_ref(),
                &touches,
            )),
        };
        Touched { touches, answer }
    }
}

/// The secret of whichever credential the key holds: those added with the
/// PIN when `pin` is given, the others when it is not.
fn derive(
    authenticator: &dyn Authenticator,
    with_pin: &[CredentialId],
    without_pin: &[CredentialId],
    salt: &KeySalt,
    pin: Option<&Pin>,
    stop: &Stop,
) -> Result<Derived, KeyFault> {
    match pin {
        Some(_) if with_pin.is_empty() => Err(KeyFault::NoPinSet),
        None if without_pin.is_empty() => Err(KeyFault::PinRequired),
        Some(_) => authenticator.derive(&Derive {
            credentials: with_pin,
            salt,
            pin,
            stop,
        }),
        None => authenticator
            .derive(&Derive {
                credentials: without_pin,
                salt,
                pin: None,
                stop,
            })
            // A key the vault knows by its PIN is asked for that PIN.
            .map_err(|fault| match fault {
                KeyFault::NotRegistered if !with_pin.is_empty() => KeyFault::PinRequired,
                fault => fault,
            }),
    }
}

/// A vault the password found, waiting for its second factor.
pub(crate) enum PendingOpen {
    Home(PendingUnlock),
    Restore(crate::backups::PendingRestore),
}

impl PendingOpen {
    fn challenge(&self) -> &vor_keys::header::FactorChallenge {
        match self {
            Self::Home(unlock) => unlock.challenge(),
            Self::Restore(pending) => &pending.challenge,
        }
    }
    pub(crate) fn reply(&self) -> FactorReply {
        FactorReply {
            keys: self.challenge().keys().iter().map(KeyReply::from).collect(),
            recovery_code: self.challenge().has_recovery_code(),
        }
    }
}

pub(crate) fn decode_key_name<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<KeyLabel, D::Error> {
    KeyLabel::new(&String::deserialize(decoder)?).map_err(refuse)
}

/// An absent or empty PIN is none.
pub(crate) fn decode_pin<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<Pin>, D::Error> {
    match Option::<String>::deserialize(decoder)? {
        None => Ok(None),
        Some(text) if text.is_empty() => Ok(None),
        Some(text) => Pin::new(text).map(Some).map_err(refuse),
    }
}

pub(crate) fn decode_recovery_code<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<RecoveryCode, D::Error> {
    let text = zeroize::Zeroizing::new(String::deserialize(decoder)?);
    RecoveryCode::parse(&text).map_err(refuse)
}

pub(crate) fn decode_key_id<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<CredentialId, D::Error> {
    vor_ids::hex_id::decode_bounded(
        &String::deserialize(decoder)?,
        vor_keys::header::MAX_CREDENTIAL_BYTES,
    )
    .ok()
    .and_then(|bytes| CredentialId::new(bytes).ok())
    .ok_or_else(|| refuse(Refusal::SecurityKey))
}

impl Application {
    fn pending_open(&self) -> Result<&PendingOpen, AppError> {
        match &self.local {
            Slot::Unlocking(pending) => Ok(pending),
            Slot::Empty | Slot::Locked | Slot::StoreLost | Slot::Open(_) => {
                Err(AppError::NothingToUnlock)
            }
        }
    }

    /// Ask the key plugged in now for the found vault's secret: with its
    /// PIN when its keys were added with one, and a touch.
    pub(crate) fn ask_unlock(&self, pin: Option<Pin>) -> Result<Touch, AppError> {
        let challenge = self.pending_open()?.challenge();
        let credentials = |verification| -> Vec<CredentialId> {
            challenge
                .keys()
                .iter()
                .filter(|key| key.verification() == verification)
                .map(|key| key.credential().clone())
                .collect()
        };
        Ok(self.touch(Asked::Unlock {
            with_pin: credentials(Verification::Pin),
            without_pin: credentials(Verification::Presence),
            salt: *challenge.key_salt(),
            pin,
        }))
    }

    pub(crate) fn unlock_with_code(&mut self, code: &RecoveryCode) -> Result<(), AppError> {
        self.finish_factor(|challenge| challenge.with_recovery_code(code))
    }

    fn finish_factor(
        &mut self,
        factor: impl FnOnce(
            &vor_keys::header::FactorChallenge,
        ) -> Result<vor_keys::header::Unlocked, vor_keys::KeyError>,
    ) -> Result<(), AppError> {
        match self.pending_open()? {
            PendingOpen::Home(unlock) => {
                let opened = unlock.resolve(factor)?;
                self.finish_open(opened)
            }
            PendingOpen::Restore(pending) => {
                let unlocked =
                    factor(&pending.challenge).map_err(vor_vault::location::LocationError::from)?;
                // A wrong factor keeps the challenge available; successful
                // authentication consumes it before any installation begins.
                let Slot::Unlocking(pending) = self.hold(Slot::Locked) else {
                    unreachable!()
                };
                let PendingOpen::Restore(pending) = *pending else {
                    unreachable!()
                };
                self.finish_restore(pending.input, unlocked)
            }
        }
    }

    /// Install a home the password, or the password and a factor, opened.
    pub(crate) fn finish_open(&mut self, opened: Opened) -> Result<(), AppError> {
        let Opened { home, protection } = opened;
        self.install(home, (&protection).into())
    }

    /// Ask the key plugged in now for the open home's secret, to approve
    /// the shown plan `plan` with `password`: with its PIN when its keys
    /// were added with one, and a touch.
    pub(crate) fn ask_approval(
        &self,
        plan: vor_vault::approve::PlanDigest,
        password: vor_keys::Password,
        pin: Option<Pin>,
    ) -> Result<Touch, AppError> {
        self.shown_plan(plan)?;
        let open = self.local.home()?;
        let (with_pin, without_pin) = open.protection.credentials();
        let salt = self.vaults().key_salt(&open.home.header_key(), &password)?;
        Ok(self.touch(Asked::Approve {
            plan,
            password,
            with_pin,
            without_pin,
            salt,
            pin,
        }))
    }

    /// Add the key plugged in now, once `password` is the open vault's
    /// current password: it makes a credential for this vault and derives
    /// its secret, asking for two touches, and for its PIN when one is given.
    pub(crate) fn ask_enroll(&self, add: AddKey) -> Result<Touch, AppError> {
        let key = self.local.home()?.home.header_key();
        let salt = self.vaults().key_salt(&key, &add.password)?;
        Ok(self.touch(Asked::Enroll { add, salt }))
    }

    /// Finish what a key's touch answered, on the home that asked for it.
    pub(crate) fn finish_touch(&mut self, touched: Touched) -> Result<(), AppError> {
        let Touched { touches, answer } = touched;
        if touches.stopped() {
            return Err(KeyFault::Stopped.into());
        }
        match answer {
            Answer::Enrolled { add, enrolled } => {
                let AddKey { password, name, .. } = add;
                let enrolled = enrolled?;
                let provider = self.provider.fresh_storage();
                self.change_protection(&password, |edit| {
                    let key = EnrolledKey::new(name, enrolled.credential, enrolled.verification);
                    let edit = edit
                        .add_key(key, &enrolled.secret, &mut provider.rng())
                        .map_err(vor_vault::location::LocationError::from)?;
                    Ok((edit, ()))
                })
            }
            Answer::Derived(derived) => {
                let derived = derived?;
                self.finish_factor(|challenge| {
                    challenge.with_key(&derived.credential, &derived.secret)
                })
            }
            Answer::Approved {
                plan,
                password,
                derived,
            } => {
                let derived = derived?;
                self.approve_with(
                    plan,
                    &vor_vault::approve::Presence::Key {
                        password,
                        credential: derived.credential,
                        secret: derived.secret,
                    },
                )
                .map(drop)
            }
        }
    }

    pub(crate) fn remove_key(
        &mut self,
        password: &vor_keys::Password,
        key: &CredentialId,
    ) -> Result<(), AppError> {
        self.change_protection(password, |edit| {
            let edit = edit
                .remove_key(key)
                .map_err(vor_vault::location::LocationError::from)?;
            Ok((edit, ()))
        })
    }

    /// A new recovery code, replacing any earlier one, shown once.
    pub(crate) fn recovery_code(
        &mut self,
        password: &vor_keys::Password,
    ) -> Result<Option<Reply>, AppError> {
        let provider = self.provider.fresh_storage();
        let code = self.change_protection(password, |edit| {
            Ok(edit
                .new_recovery_code(&mut provider.rng())
                .map_err(vor_vault::location::LocationError::from)?)
        })?;
        Ok(Some(Reply::RecoveryCode {
            recovery_code: code.display(),
        }))
    }

    /// Forget the open home on this device: once `password` is its current
    /// password, the home closes and the one erasure removes it.
    pub(crate) fn forget_home(&mut self, password: &vor_keys::Password) -> Result<(), AppError> {
        let key = self.local.home()?.home.header_key();
        let vaults = self.vaults();
        let forgetting = vaults.confirm_forget(&key, password)?;
        self.lock();
        self.hold(Slot::Empty);
        vaults.forget(forgetting)?;
        Ok(())
    }

    /// Forget one adoption, after fresh confirmation of this home's password.
    /// Session drop cancels and drains file work before the storage key goes.
    #[cfg(feature = "networked")]
    pub(crate) fn forget_shared(
        &mut self,
        shared: crate::SharedRef,
        password: &vor_keys::Password,
    ) -> Result<(), AppError> {
        let group = self
            .local
            .home()?
            .home
            .shared_group(shared.0)
            .ok_or(AppError::NoSharedVault)?;
        let key = self.local.home()?.home.header_key();
        let _confirmed = self.vaults().confirm_forget(&key, password)?;
        let runtime = self.runtime.clone();
        // Refusal (including being the committer), offline transport, or an
        // absent owner must never prevent the explicitly chosen local erase.
        let _ = self.local.shared_mut(shared)?.request_departure(&runtime);
        let provider = self.provider.fresh_storage();
        if let Err(error) = crate::bundles::forget_shared_settings(
            &mut self.local.home_mut()?.home,
            group,
            &provider,
        ) {
            self.lock();
            return Err(error);
        }
        let open = self.local.home_mut()?;
        open.shown = None;
        open.bundles.forget_shared(shared, group);
        drop(open.shared.remove(&shared));
        let forgotten = open.home.forget_shared_local(shared.0, &provider);
        // On an uncertain publication, close the home. Reopening reconciles
        // its authenticated record and finishes any orphan-file cleanup.
        match forgotten {
            Ok(true) => Ok(()),
            Ok(false) => Err(AppError::NoSharedVault),
            Err(error) => {
                self.lock();
                Err(error.into())
            }
        }
    }

    /// The one way the open vault's protection changes. The vault's own
    /// lock is released first, so its work goes on while a key waits for a
    /// touch.
    fn change_protection<T>(
        &mut self,
        password: &vor_keys::Password,
        change: impl FnOnce(
            vor_keys::header::HeaderEdit,
        ) -> Result<(vor_keys::header::HeaderEdit, T), AppError>,
    ) -> Result<T, AppError> {
        let key = self.local.home()?.home.header_key();
        let (value, protection) =
            self.vaults()
                .change_protection(&key, password, &self.provider, change)?;
        self.set_protection(&protection);
        Ok(value)
    }
}
