//! The security-key port: what Vor asks of a FIDO2 key, and the plain
//! states a key can answer with.
//!
//! A key adds a vault by making a non-resident credential, then derives the
//! credential's FIDO2 hmac-secret for the vault's [`KeySalt`]; unlocking
//! derives it again. A credential added with the key's PIN derives only with
//! that PIN. Nothing is stored on the key, and nothing a key returns names
//! the vault or this device.
//!
//! Adapters: [`software::SoftwareKeys`] (feature `software`), in memory, for
//! tests, the simulator and the UAT backend; and [`usb::UsbKeys`] (feature
//! `usb`), real keys over USB HID.
use serde::Serialize;
use vor_keys::header::{CredentialId, KeySalt, KeySecret, Verification};
use zeroize::Zeroizing;

#[cfg(feature = "software")]
pub mod software;
#[cfg(feature = "usb")]
pub mod usb;

/// A security key's PIN: at least 4 characters and at most 63 bytes, wiped on drop.
#[derive(Clone)]
pub struct Pin(Zeroizing<String>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("A security key's PIN is 4 to 63 characters.")]
pub struct InvalidPin;

impl Pin {
    /// Validate a PIN and retain it in wiped storage.
    ///
    /// # Errors
    /// Returns [`InvalidPin`] for fewer than four characters or more than
    /// 63 UTF-8 bytes.
    pub fn new(text: String) -> Result<Self, InvalidPin> {
        let text = Zeroizing::new(text);
        if text.chars().count() < 4 || text.len() > 63 {
            return Err(InvalidPin);
        }
        Ok(Self(text))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pin([REDACTED])")
    }
}

/// Add a vault to the key plugged in now. With a PIN, the key checks it
/// now and at every later use. Once `stop` stops, the request ends.
pub struct Enroll<'a> {
    pub salt: &'a KeySalt,
    pub pin: Option<&'a Pin>,
    pub stop: &'a Stop,
}

/// A credential the key made, what it checks at each use, and its secret
/// for the vault's salt.
pub struct Enrolled {
    pub credential: CredentialId,
    pub verification: Verification,
    pub secret: KeySecret,
}

/// Derive the secret of whichever of `credentials` the plugged-in key
/// holds. Every credential in one request has the same verification: the
/// PIN is given exactly when they were added with it.
pub struct Derive<'a> {
    pub credentials: &'a [CredentialId],
    pub salt: &'a KeySalt,
    pub pin: Option<&'a Pin>,
    pub stop: &'a Stop,
}

/// The credential the key used, and its secret.
pub struct Derived {
    pub credential: CredentialId,
    pub secret: KeySecret,
}

/// What a key said instead of a secret, each one plain to the person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KeyFault {
    #[error("No security key is plugged in. Plug it in and try again.")]
    NoKey,
    #[error("More than one security key is plugged in. Leave only one plugged in and try again.")]
    SeveralKeys,
    #[error("This security key needs its PIN.")]
    PinRequired,
    #[error("That PIN is wrong.")]
    PinWrong { retries: Option<u8> },
    #[error("This security key's PIN is blocked after too many wrong tries. Reset the key with its maker's tool; that removes it from every vault.")]
    PinBlocked,
    #[error("This security key has no PIN. Leave the PIN empty.")]
    NoPinSet,
    #[error("This security key was not added to this vault.")]
    NotRegistered,
    #[error("The security key was not touched in time. Try again and touch it when it blinks.")]
    NotTouched,
    #[error("This security key cannot derive secrets (FIDO2 hmac-secret), so Vor cannot use it.")]
    Unsupported,
    #[error("This copy of Vor cannot use security keys.")]
    Unavailable,
    #[error(
        "The security key did not answer as expected. Unplug it, plug it back in, and try again."
    )]
    Device,
    #[error("The vault locked while the security key waited for a touch. Nothing changed.")]
    Stopped,
}

/// A FIDO2 security key, through whichever adapter this build uses. Each
/// call blocks until the key answers: it waits for a touch. The adapter
/// attends each request's [`Stop`] from the moment it opens the key, so a
/// stop ends the request wherever it is.
pub trait Authenticator: Send + Sync {
    /// Create a credential on the connected key.
    ///
    /// # Errors
    /// Returns a [`KeyFault`] for unavailable hardware or support, PIN or
    /// touch failures, unexpected device responses, or cancellation.
    fn enroll(&self, request: &Enroll<'_>) -> Result<Enrolled, KeyFault>;
    /// Derive the vault secret using an enrolled credential.
    ///
    /// # Errors
    /// Returns the same hardware, PIN, touch, and cancellation faults as
    /// [`Self::enroll`], or [`KeyFault::NotRegistered`] if the key holds none
    /// of the requested credentials.
    fn derive(&self, request: &Derive<'_>) -> Result<Derived, KeyFault>;
}

/// The authenticator of a build without security-key support: every call
/// says so.
pub struct Unavailable;

impl Authenticator for Unavailable {
    fn enroll(&self, _: &Enroll<'_>) -> Result<Enrolled, KeyFault> {
        Err(KeyFault::Unavailable)
    }

    fn derive(&self, _: &Derive<'_>) -> Result<Derived, KeyFault> {
        Err(KeyFault::Unavailable)
    }
}

/// Ends every request for a touch made under it. Once stopped, a request
/// it attends answers [`KeyFault::Stopped`] whatever the key said, and a
/// request that opens its key after the stop answers it at once, before
/// any touch is asked for.
#[derive(Default)]
pub struct Stop(std::sync::Mutex<Stopping>);

#[derive(Default)]
struct Stopping {
    stopped: bool,
    /// How many requests were attended, which names the next.
    attended: u64,
    /// The cancel of each request attended now, by the request's number.
    attending: Vec<(u64, Box<dyn FnOnce() + Send>)>,
}

impl Stop {
    fn state(&self) -> std::sync::MutexGuard<'_, Stopping> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Stop every request attended now, through its cancel, and every one
    /// attended later.
    pub fn stop(&self) {
        let attending = {
            let mut state = self.state();
            state.stopped = true;
            std::mem::take(&mut state.attending)
        };
        for (_, cancel) in attending {
            cancel();
        }
    }

    #[must_use]
    pub fn stopped(&self) -> bool {
        self.state().stopped
    }

    /// Attend a request whose key is open now: `cancel` ends its wait at
    /// the key once this stops. Checked and kept under the same lock the
    /// stop takes, so a stop either came first, and the request answers
    /// [`KeyFault::Stopped`] without asking for a touch, or it reaches
    /// `cancel`.
    ///
    /// # Errors
    /// Returns [`KeyFault::Stopped`] if this stop has already fired.
    pub fn attend(
        &self,
        cancel: impl FnOnce() + Send + 'static,
    ) -> Result<Attending<'_>, KeyFault> {
        let mut state = self.state();
        if state.stopped {
            return Err(KeyFault::Stopped);
        }
        state.attended += 1;
        let number = state.attended;
        state.attending.push((number, Box::new(cancel)));
        Ok(Attending { stop: self, number })
    }
}

/// One request a [`Stop`] attends, until it drops.
pub struct Attending<'a> {
    stop: &'a Stop,
    number: u64,
}

impl Attending<'_> {
    /// Go on to the request's next step at the key, unless it stopped.
    ///
    /// # Errors
    /// Returns [`KeyFault::Stopped`] if the request has been stopped.
    pub fn next(&self) -> Result<(), KeyFault> {
        if self.stop.stopped() {
            Err(KeyFault::Stopped)
        } else {
            Ok(())
        }
    }

    /// What the request answers once the key did: [`KeyFault::Stopped`]
    /// once stopped, whatever the key said.
    ///
    /// # Errors
    /// Returns [`KeyFault::Stopped`] if stopped, otherwise propagates the
    /// supplied answer's fault.
    pub fn answer<T>(self, answer: Result<T, KeyFault>) -> Result<T, KeyFault> {
        self.next()?;
        answer
    }
}

impl Drop for Attending<'_> {
    fn drop(&mut self) {
        let number = self.number;
        self.stop
            .state()
            .attending
            .retain(|(attended, _)| *attended != number);
    }
}

/// The relying-party identifier every Vor credential is made under. It
/// names Vor, never a vault: the credential is not stored on the key.
pub const RELYING_PARTY: &str = "vor.vault";

#[cfg(test)]
mod tests {
    use super::{KeyFault, Stop};
    use std::sync::{mpsc, Arc};

    /// A request at the key ends when its Stop stops, through its cancel,
    /// and answers Stopped whatever the key said.
    #[test]
    fn a_stop_ends_the_request_at_the_key_through_its_cancel() {
        let stop = Arc::new(Stop::default());
        let (cancel, canceled) = mpsc::channel::<()>();
        let (at_key, reached) = mpsc::channel::<()>();
        let waiting = std::thread::spawn({
            let stop = stop.clone();
            move || {
                let attending =
                    stop.attend(move || cancel.send(()).expect("the request listens"))?;
                at_key.send(()).expect("the test listens");
                canceled.recv().expect("canceled");
                attending.answer(Ok::<_, KeyFault>("touched"))
            }
        });
        reached.recv().expect("the request reached the key");
        stop.stop();
        assert_eq!(waiting.join().expect("request"), Err(KeyFault::Stopped));
        assert!(stop.stopped());
    }

    /// A stop that came before the key opened: attending answers Stopped
    /// at once and the cancel never runs, so no touch is asked for.
    #[test]
    fn a_stop_before_the_key_opens_starts_no_request() {
        let stop = Stop::default();
        stop.stop();
        assert!(matches!(
            stop.attend(|| panic!("nothing waits at the key to cancel")),
            Err(KeyFault::Stopped)
        ));
    }

    #[test]
    fn a_request_under_a_running_stop_answers_as_the_key_did() {
        let stop = Stop::default();
        let attending = stop.attend(|| ()).expect("attended");
        assert_eq!(attending.next(), Ok(()));
        assert_eq!(attending.answer(Ok::<_, KeyFault>(7)), Ok(7));
        let attending = stop.attend(|| ()).expect("attended");
        assert_eq!(
            attending.answer(Err::<(), _>(KeyFault::NotTouched)),
            Err(KeyFault::NotTouched)
        );
        assert!(stop.state().attending.is_empty(), "each request let go");
    }
}
