//! The software authenticator keeps the FIDO2 hmac-secret contract the
//! USB adapter relies on: a credential derives one secret per salt, a PIN
//! credential only with its PIN, and nothing for a key that is not plugged
//! in or does not hold the credential.
use vor_authenticator::{
    software::{SoftwareKey, SoftwareKeys},
    Authenticator, Derive, Enroll, KeyFault, Pin, Stop,
};
use vor_keys::header::{KeySalt, Verification};

fn salt(byte: u8) -> KeySalt {
    KeySalt::for_test([byte; 32])
}

fn pin(text: &str) -> Pin {
    Pin::new(text.to_owned()).unwrap()
}

fn secret_bytes(secret: &vor_keys::header::KeySecret) -> String {
    format!("{secret:?}")
}

#[test]
fn a_credential_derives_one_secret_per_salt() {
    let keys = SoftwareKeys::default();
    keys.plug(SoftwareKey::new([1; 32], None));
    let enrolled = keys
        .enroll(&Enroll {
            stop: &Stop::default(),
            salt: &salt(1),
            pin: None,
        })
        .unwrap();
    assert_eq!(enrolled.verification, Verification::Presence);
    let derive = |salt: &KeySalt| {
        keys.derive(&Derive {
            stop: &Stop::default(),
            credentials: std::slice::from_ref(&enrolled.credential),
            salt,
            pin: None,
        })
        .unwrap()
    };
    let again = derive(&salt(1));
    assert_eq!(again.credential, enrolled.credential);
    assert_eq!(again.secret, enrolled.secret);
    assert_ne!(derive(&salt(2)).secret, enrolled.secret);
    assert_eq!(secret_bytes(&again.secret), "KeySecret([REDACTED])");
}

#[test]
fn a_key_that_is_not_plugged_in_or_does_not_hold_the_credential_derives_nothing() {
    let keys = SoftwareKeys::default();
    assert_eq!(
        keys.enroll(&Enroll {
            stop: &Stop::default(),
            salt: &salt(1),
            pin: None
        })
        .err(),
        Some(KeyFault::NoKey)
    );
    keys.plug(SoftwareKey::new([1; 32], None));
    let enrolled = keys
        .enroll(&Enroll {
            stop: &Stop::default(),
            salt: &salt(1),
            pin: None,
        })
        .unwrap();
    keys.plug(SoftwareKey::new([2; 32], None));
    let request = Derive {
        stop: &Stop::default(),
        credentials: std::slice::from_ref(&enrolled.credential),
        salt: &salt(1),
        pin: None,
    };
    assert_eq!(keys.derive(&request).err(), Some(KeyFault::NotRegistered));
    keys.unplug();
    assert_eq!(keys.derive(&request).err(), Some(KeyFault::NoKey));
    keys.plug(SoftwareKey::new([1; 32], None));
    keys.refuse_next_touch();
    assert_eq!(keys.derive(&request).err(), Some(KeyFault::NotTouched));
    assert!(keys.derive(&request).is_ok());
}

/// A key with a PIN enrolls with it, and then derives only with it; wrong
/// PINs count down to a blocked key.
#[test]
fn a_pin_credential_derives_only_with_its_pin() {
    let keys = SoftwareKeys::default();
    keys.plug(SoftwareKey::new([3; 32], Some(pin("2468"))));
    assert_eq!(
        keys.enroll(&Enroll {
            stop: &Stop::default(),
            salt: &salt(1),
            pin: Some(&pin("1111"))
        })
        .err(),
        Some(KeyFault::PinWrong { retries: Some(7) })
    );
    let enrolled = keys
        .enroll(&Enroll {
            stop: &Stop::default(),
            salt: &salt(1),
            pin: Some(&pin("2468")),
        })
        .unwrap();
    assert_eq!(enrolled.verification, Verification::Pin);
    let credentials = std::slice::from_ref(&enrolled.credential);
    assert_eq!(
        keys.derive(&Derive {
            stop: &Stop::default(),
            credentials,
            salt: &salt(1),
            pin: None
        })
        .err(),
        Some(KeyFault::PinRequired)
    );
    let derived = keys
        .derive(&Derive {
            stop: &Stop::default(),
            credentials,
            salt: &salt(1),
            pin: Some(&pin("2468")),
        })
        .unwrap();
    assert_eq!(derived.secret, enrolled.secret);
    for retries in (0..8).rev() {
        let fault = keys
            .derive(&Derive {
                stop: &Stop::default(),
                credentials,
                salt: &salt(1),
                pin: Some(&pin("0000")),
            })
            .err();
        let expected = if retries == 0 {
            KeyFault::PinBlocked
        } else {
            KeyFault::PinWrong {
                retries: Some(retries),
            }
        };
        assert_eq!(fault, Some(expected));
    }
    assert_eq!(
        keys.derive(&Derive {
            stop: &Stop::default(),
            credentials,
            salt: &salt(1),
            pin: Some(&pin("2468"))
        })
        .err(),
        Some(KeyFault::PinBlocked)
    );
}

#[test]
fn a_key_without_a_pin_refuses_one() {
    let keys = SoftwareKeys::default();
    keys.plug(SoftwareKey::new([4; 32], None));
    assert_eq!(
        keys.enroll(&Enroll {
            stop: &Stop::default(),
            salt: &salt(1),
            pin: Some(&pin("1234"))
        })
        .err(),
        Some(KeyFault::NoPinSet)
    );
}

#[test]
fn a_pin_is_four_to_sixty_three_bytes() {
    assert!(Pin::new("123".to_owned()).is_err());
    assert!(Pin::new("x".repeat(64)).is_err());
    assert!(Pin::new("1234".to_owned()).is_ok());
    assert_eq!(format!("{:?}", pin("1234")), "Pin([REDACTED])");
}

/// A request whose Stop stopped before the key opened answers Stopped and
/// never asks for a touch: the touch the key would refuse is still waiting
/// for the next request.
#[test]
fn a_request_stopped_before_the_key_opens_asks_for_no_touch() {
    let keys = SoftwareKeys::default();
    keys.plug(SoftwareKey::new([1; 32], None));
    keys.refuse_next_touch();
    let stopped = Stop::default();
    stopped.stop();
    assert_eq!(
        keys.enroll(&Enroll {
            salt: &salt(1),
            pin: None,
            stop: &stopped,
        })
        .err(),
        Some(KeyFault::Stopped)
    );
    assert_eq!(
        keys.enroll(&Enroll {
            salt: &salt(1),
            pin: None,
            stop: &Stop::default(),
        })
        .err(),
        Some(KeyFault::NotTouched),
        "the refused touch was never asked for"
    );
}
