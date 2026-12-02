//! Real FIDO2 security keys over USB HID, through `ctap-hid-fido2`.
//!
//! Adding a vault makes a non-resident ES256 credential with the
//! hmac-secret extension under [`RELYING_PARTY`], then asks the key for the
//! credential's hmac-secret output for the vault's salt: two touches. A
//! credential made with the PIN is also made with credProtect
//! "user verification required", so the key itself refuses it without the
//! PIN. Vor checks no attestation and no assertion signature: the
//! hmac-secret output is the only thing it uses, and a key that returns a
//! wrong one unlocks nothing. Exactly one key may be plugged in.
use crate::{
    Attending, Authenticator, Derive, Derived, Enroll, Enrolled, KeyFault, Pin, Stop, RELYING_PARTY,
};
use ctap_hid_fido2::fidokey::credential_management::credential_management_params::CredentialProtectionPolicy;
use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::Assertion;
use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::Extension as AssertionExtension;
use ctap_hid_fido2::fidokey::make_credential::make_credential_params::Extension as CredentialExtension;
use ctap_hid_fido2::fidokey::{GetAssertionArgsBuilder, MakeCredentialArgsBuilder};
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::{FidoKeyHid, FidoKeyHidFactory, LibCfg};
use std::{sync::Arc, time::Duration};
use vor_keys::header::{CredentialId, KeySalt, KeySecret, Verification};
use zeroize::Zeroize;

/// The challenge of every request. Vor verifies no signature over it.
const CHALLENGE: [u8; 32] = [0; 32];
/// The user every credential is made for: the same for every vault, since
/// a non-resident credential stores nothing on the key.
const USER: &[u8] = b"vor";

/// The security keys plugged into this computer's USB ports.
pub struct UsbKeys;

/// How often a stopped request's key is told again to cancel, until the
/// request has answered: a cancel the key received before the request
/// reached it is followed by one it receives while the request waits.
const CANCEL_AGAIN: Duration = Duration::from_millis(100);

impl UsbKeys {
    /// Open the one key plugged in.
    fn open() -> Result<Arc<FidoKeyHid>, KeyFault> {
        let config = LibCfg {
            enable_keep_alive_msg: false,
            keep_alive_msg: String::new(),
            ..LibCfg::init()
        };
        FidoKeyHidFactory::create(&config)
            .map(Arc::new)
            .map_err(|error| {
                let message = error.to_string();
                if message.contains("not found") {
                    KeyFault::NoKey
                } else if message.contains("Multiple") {
                    KeyFault::SeveralKeys
                } else {
                    KeyFault::Device
                }
            })
    }

    /// Open the key and attend `stop` for the request on it: once `stop`
    /// stops, `CTAPHID_CANCEL` (which the library sends as
    /// `cancel_selection`) goes to the key, again every [`CANCEL_AGAIN`],
    /// for as long as the request holds the key.
    fn attended(stop: &Stop) -> Result<(Arc<FidoKeyHid>, Attending<'_>), KeyFault> {
        let key = Self::open()?;
        let held = Arc::downgrade(&key);
        let attending = stop.attend(move || {
            std::thread::spawn(move || {
                while let Some(key) = held.upgrade() {
                    let _ = key.cancel_selection();
                    drop(key);
                    std::thread::sleep(CANCEL_AGAIN);
                }
            });
        })?;
        Ok((key, attending))
    }

    /// Make a credential on `device` and derive its secret: two touches,
    /// the second only while `attending` goes on.
    fn enrolled(
        device: &FidoKeyHid,
        request: &Enroll<'_>,
        attending: &Attending<'_>,
    ) -> Result<Enrolled, KeyFault> {
        let mut extensions = vec![CredentialExtension::HmacSecret(Some(true))];
        if request.pin.is_some() {
            extensions.push(CredentialExtension::CredProtect(Some(
                CredentialProtectionPolicy::UserVerificationRequired,
            )));
        }
        let builder = MakeCredentialArgsBuilder::new(RELYING_PARTY, &CHALLENGE)
            .user_entity(&PublicKeyCredentialUserEntity::new(
                Some(USER),
                Some("vor"),
                Some("Vor"),
            ))
            .extensions(&extensions);
        let builder = match request.pin {
            Some(pin) => builder.pin(pin.as_str()),
            None => builder.without_pin_and_uv(),
        };
        let attestation = device
            .make_credential_with_args(&builder.build())
            .map_err(|error| fault(device, &error))?;
        if !attestation
            .extensions
            .iter()
            .any(|extension| matches!(extension, CredentialExtension::HmacSecret(Some(true))))
        {
            return Err(KeyFault::Unsupported);
        }
        let credential = CredentialId::new(attestation.credential_descriptor.id)
            .map_err(|_| KeyFault::Unsupported)?;
        attending.next()?;
        let derived = Self::secret(
            device,
            std::slice::from_ref(&credential),
            request.salt,
            request.pin,
        )?;
        Ok(Enrolled {
            credential,
            verification: if request.pin.is_some() {
                Verification::Pin
            } else {
                Verification::Presence
            },
            secret: derived.secret,
        })
    }

    fn secret(
        device: &FidoKeyHid,
        credentials: &[CredentialId],
        salt: &KeySalt,
        pin: Option<&Pin>,
    ) -> Result<Derived, KeyFault> {
        let mut builder = GetAssertionArgsBuilder::new(RELYING_PARTY, &CHALLENGE)
            .extensions(&[AssertionExtension::HmacSecret(Some(*salt.as_bytes()))]);
        for credential in credentials {
            builder = builder.add_credential_id(credential.as_bytes());
        }
        builder = match pin {
            Some(pin) => builder.pin(pin.as_str()),
            None => builder.without_pin_and_uv(),
        };
        let mut assertions = device
            .get_assertion_with_args(&builder.build())
            .map_err(|error| fault(device, &error))?;
        let derived = first_derived(&assertions, credentials);
        wipe_outputs(&mut assertions);
        derived
    }
}

/// The first assertion's hmac-secret output, for one of `credentials`.
fn first_derived(
    assertions: &[Assertion],
    credentials: &[CredentialId],
) -> Result<Derived, KeyFault> {
    let assertion = assertions.first().ok_or(KeyFault::Device)?;
    let output = assertion
        .extensions
        .iter()
        .find_map(|extension| match extension {
            AssertionExtension::HmacSecret(Some(output)) => Some(output),
            _ => None,
        })
        .ok_or(KeyFault::Unsupported)?;
    let credential =
        used_credential(&assertion.credential_id, credentials).ok_or(KeyFault::Device)?;
    Ok(Derived {
        credential,
        secret: KeySecret::from_bytes(*output),
    })
}

/// The credential an assertion was made with: the one it lists, when that
/// is one of `requested`, or the only one requested when it lists none, as
/// CTAP2 lets a key answer a one-entry allow list.
fn used_credential(listed: &[u8], requested: &[CredentialId]) -> Option<CredentialId> {
    match (listed, requested) {
        ([], [only]) => Some(only.clone()),
        _ => CredentialId::new(listed.to_vec())
            .ok()
            .filter(|used| requested.contains(used)),
    }
}

/// Wipe every hmac-secret output the key returned before the assertions drop.
fn wipe_outputs(assertions: &mut [Assertion]) {
    for extension in assertions
        .iter_mut()
        .flat_map(|assertion| assertion.extensions.iter_mut())
    {
        match extension {
            AssertionExtension::HmacSecret(Some(output)) => output.zeroize(),
            AssertionExtension::HmacSecret2(Some((first, second))) => {
                first.zeroize();
                second.zeroize();
            }
            _ => {}
        }
    }
}

impl Authenticator for UsbKeys {
    fn enroll(&self, request: &Enroll<'_>) -> Result<Enrolled, KeyFault> {
        let (key, attending) = Self::attended(request.stop)?;
        let enrolled = Self::enrolled(&key, request, &attending);
        attending.answer(enrolled)
    }

    fn derive(&self, request: &Derive<'_>) -> Result<Derived, KeyFault> {
        let (key, attending) = Self::attended(request.stop)?;
        let derived = Self::secret(&key, request.credentials, request.salt, request.pin);
        attending.answer(derived)
    }
}

/// The plain fault for a CTAP error: the library reports a status code as
/// the first `0x..` byte of its message.
fn fault(device: &FidoKeyHid, error: &anyhow::Error) -> KeyFault {
    let message = error.to_string();
    let status = message
        .find("0x")
        .and_then(|at| message.get(at + 2..at + 4))
        .and_then(|hex| u8::from_str_radix(hex, 16).ok());
    match status {
        Some(0x2E | 0x22) => KeyFault::NotRegistered,
        Some(0x2F | 0x3A | 0x27 | 0x2D) => KeyFault::NotTouched,
        Some(0x31 | 0x33) => KeyFault::PinWrong {
            retries: device
                .get_pin_retries()
                .ok()
                .and_then(|retries| u8::try_from(retries).ok()),
        },
        Some(0x32 | 0x34) => KeyFault::PinBlocked,
        Some(0x35) => KeyFault::NoPinSet,
        Some(0x36) => KeyFault::PinRequired,
        Some(0x16 | 0x2B) => KeyFault::Unsupported,
        _ => KeyFault::Device,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential(byte: u8) -> CredentialId {
        CredentialId::new(vec![byte; 16]).unwrap()
    }

    fn answer(credential_id: Vec<u8>) -> Assertion {
        Assertion {
            credential_id,
            extensions: vec![AssertionExtension::HmacSecret(Some([7; 32]))],
            ..Assertion::default()
        }
    }

    fn derived(assertion: Assertion, requested: &[CredentialId]) -> Result<Derived, KeyFault> {
        first_derived(&[assertion], requested)
    }

    #[test]
    fn a_key_that_omits_the_credential_of_a_one_entry_list_used_that_one() {
        let only = credential(1);
        let derived = derived(answer(Vec::new()), std::slice::from_ref(&only)).unwrap();
        assert_eq!(derived.credential, only);
        assert_eq!(derived.secret, KeySecret::from_bytes([7; 32]));
    }

    #[test]
    fn a_key_that_omits_the_credential_of_a_longer_list_is_refused() {
        let requested = [credential(1), credential(2)];
        assert_eq!(
            derived(answer(Vec::new()), &requested).err(),
            Some(KeyFault::Device)
        );
    }

    #[test]
    fn a_listed_credential_must_be_one_requested() {
        let requested = [credential(1), credential(2)];
        let used = derived(answer(vec![2; 16]), &requested).unwrap();
        assert_eq!(used.credential, credential(2));
        assert_eq!(
            derived(answer(vec![3; 16]), &requested).err(),
            Some(KeyFault::Device)
        );
        assert_eq!(
            derived(answer(vec![3; 16]), &requested[..1]).err(),
            Some(KeyFault::Device)
        );
    }

    #[test]
    fn every_hmac_secret_output_is_wiped_before_the_assertions_drop() {
        let assertion = |extensions| Assertion {
            extensions,
            ..Assertion::default()
        };
        let mut assertions = vec![
            assertion(vec![AssertionExtension::HmacSecret(Some([1; 32]))]),
            assertion(vec![
                AssertionExtension::HmacSecret2(Some(([2; 32], [3; 32]))),
                AssertionExtension::HmacSecret(Some([4; 32])),
            ]),
        ];
        wipe_outputs(&mut assertions);
        for extension in assertions
            .iter()
            .flat_map(|assertion| &assertion.extensions)
        {
            match extension {
                AssertionExtension::HmacSecret(Some(output)) => assert_eq!(*output, [0; 32]),
                AssertionExtension::HmacSecret2(Some((first, second))) => {
                    assert_eq!((*first, *second), ([0; 32], [0; 32]));
                }
                _ => panic!("unexpected extension"),
            }
        }
    }
}
