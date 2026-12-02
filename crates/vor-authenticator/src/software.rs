//! Security keys held in memory, keeping the FIDO2 hmac-secret contract: a
//! key recognizes only credentials it made, derives one secret per
//! credential and salt, and a credential made with the PIN derives only
//! with it. At most one key is plugged in at a time.
use crate::{Authenticator, Derive, Derived, Enroll, Enrolled, KeyFault, Pin};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::sync::{Mutex, PoisonError};
use vor_keys::header::{CredentialId, KeySecret, Verification};
use zeroize::Zeroizing;

/// Wrong PINs a key allows before it blocks, as FIDO2 keys do.
const PIN_RETRIES: u8 = 8;
const NONCE_BYTES: usize = 16;
const TAG_BYTES: usize = 16;

/// One security key: its secret seed, wiped on drop, and its PIN, if it
/// has one.
pub struct SoftwareKey {
    seed: Zeroizing<[u8; 32]>,
    pin: Option<Pin>,
    retries: u8,
}

impl SoftwareKey {
    #[must_use]
    pub fn new(seed: [u8; 32], pin: Option<Pin>) -> Self {
        Self {
            seed: Zeroizing::new(seed),
            pin,
            retries: PIN_RETRIES,
        }
    }

    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.seed.as_slice())
            .expect("HMAC takes a key of any length");
        for part in parts {
            mac.update(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    /// A credential id: a nonce, the verification it was made with, and a
    /// tag only this key computes, so it recognizes its own credentials
    /// without storing them.
    fn credential(&self, counter: u64, verification: Verification) -> CredentialId {
        let nonce = self.mac(&[b"nonce", &counter.to_be_bytes()]);
        let mut id = nonce[..NONCE_BYTES].to_vec();
        id.push(flag(verification));
        let tag = self.mac(&[b"tag", &id]);
        id.extend_from_slice(&tag[..TAG_BYTES]);
        CredentialId::new(id).expect("a software credential is 33 bytes")
    }

    /// The verification `credential` was made with, when this key made it.
    fn recognizes(&self, credential: &CredentialId) -> Option<Verification> {
        let bytes = credential.as_bytes();
        if bytes.len() != NONCE_BYTES + 1 + TAG_BYTES {
            return None;
        }
        let (body, tag) = bytes.split_at(NONCE_BYTES + 1);
        if self.mac(&[b"tag", body])[..TAG_BYTES] != *tag {
            return None;
        }
        match body[NONCE_BYTES] {
            0 => Some(Verification::Presence),
            1 => Some(Verification::Pin),
            _ => None,
        }
    }

    fn secret(&self, credential: &CredentialId, salt: &[u8; 32], verified: bool) -> KeySecret {
        let random =
            Zeroizing::new(self.mac(&[b"random", credential.as_bytes(), &[u8::from(verified)]]));
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(random.as_slice())
            .expect("HMAC takes a key of any length");
        mac.update(salt);
        KeySecret::from_bytes(mac.finalize().into_bytes().into())
    }

    /// Check `pin` as a FIDO2 key does: retries count down and reset on a
    /// right PIN.
    fn check_pin(&mut self, pin: Option<&Pin>) -> Result<Verification, KeyFault> {
        let Some(pin) = pin else {
            return Ok(Verification::Presence);
        };
        let Some(expected) = &self.pin else {
            return Err(KeyFault::NoPinSet);
        };
        if self.retries == 0 {
            return Err(KeyFault::PinBlocked);
        }
        if expected.as_str() != pin.as_str() {
            self.retries -= 1;
            return Err(if self.retries == 0 {
                KeyFault::PinBlocked
            } else {
                KeyFault::PinWrong {
                    retries: Some(self.retries),
                }
            });
        }
        self.retries = PIN_RETRIES;
        Ok(Verification::Pin)
    }
}

fn flag(verification: Verification) -> u8 {
    match verification {
        Verification::Presence => 0,
        Verification::Pin => 1,
    }
}

#[derive(Default)]
struct Slot {
    plugged: Option<SoftwareKey>,
    refuse_touch: bool,
    made: u64,
}

/// The one USB port the software keys plug into.
#[derive(Default)]
pub struct SoftwareKeys(Mutex<Slot>);

impl SoftwareKeys {
    /// Plug `key` in, in place of any key plugged in now.
    pub fn plug(&self, key: SoftwareKey) {
        self.slot().plugged = Some(key);
    }

    pub fn unplug(&self) {
        self.slot().plugged = None;
    }

    /// The next touch the key asks for is not given.
    pub fn refuse_next_touch(&self) {
        self.slot().refuse_touch = true;
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Slot {
    fn touch(&mut self) -> Result<(), KeyFault> {
        if std::mem::take(&mut self.refuse_touch) {
            return Err(KeyFault::NotTouched);
        }
        Ok(())
    }
}

impl Authenticator for SoftwareKeys {
    fn enroll(&self, request: &Enroll<'_>) -> Result<Enrolled, KeyFault> {
        let mut slot = self.slot();
        let Slot { plugged, made, .. } = &mut *slot;
        let key = plugged.as_mut().ok_or(KeyFault::NoKey)?;
        // A software key answers at once: nothing waits at it to cancel.
        let attending = request.stop.attend(|| ())?;
        let verification = key.check_pin(request.pin)?;
        let credential = key.credential(*made, verification);
        *made += 1;
        let secret = key.secret(
            &credential,
            request.salt.as_bytes(),
            verification == Verification::Pin,
        );
        slot.touch()?;
        attending.answer(Ok(Enrolled {
            credential,
            verification,
            secret,
        }))
    }

    fn derive(&self, request: &Derive<'_>) -> Result<Derived, KeyFault> {
        let mut slot = self.slot();
        let key = slot.plugged.as_mut().ok_or(KeyFault::NoKey)?;
        let attending = request.stop.attend(|| ())?;
        let (credential, made_with) = request
            .credentials
            .iter()
            .find_map(|credential| Some((credential.clone(), key.recognizes(credential)?)))
            .ok_or(KeyFault::NotRegistered)?;
        if made_with == Verification::Pin && request.pin.is_none() {
            return Err(KeyFault::PinRequired);
        }
        let verification = key.check_pin(request.pin)?;
        let secret = key.secret(
            &credential,
            request.salt.as_bytes(),
            verification == Verification::Pin,
        );
        slot.touch()?;
        attending.answer(Ok(Derived { credential, secret }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A software key's seed lives in wiped memory, so unplugging or
    /// replacing the key leaves no copy of it.
    #[test]
    fn a_software_key_holds_its_seed_in_wiped_memory() {
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let key = SoftwareKey::new([7; 32], None);
        wiped_on_drop(&key.seed);
    }
}
