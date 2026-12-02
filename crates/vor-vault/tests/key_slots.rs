//! A vault with security keys: its password finds it among every vault on
//! this computer and its drives, and one key or the recovery code unlocks
//! it. A password that finds two vaults is still refused at the finder.
use vor_keys::header::{
    CredentialId, EnrolledKey, KeyLabel, KeySecret, PendingFactor, Protection, RecoveryCode,
    Verification,
};
use vor_keys::KeyError;
use vor_test_fixtures::password as pw;
use vor_vault::{
    home::Home,
    location::{Homes, LocationError, Place, Unlocking},
};

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(1501, label, &vor_test_fixtures::clock())
}

fn key(byte: u8) -> EnrolledKey {
    EnrolledKey::new(
        KeyLabel::new(&format!("key {byte}")).unwrap(),
        CredentialId::new(vec![byte; 48]).unwrap(),
        Verification::Presence,
    )
}

fn secret(byte: u8) -> KeySecret {
    KeySecret::from_bytes([byte; 32])
}

/// Add the keys `bytes` to `local`, one change each.
fn add_keys(home: &Homes, local: &Home, bytes: &[u8]) -> Protection {
    let mut protection = None;
    for byte in bytes {
        let ((), changed) = home
            .change_protection(&local.header_key(), &pw("pw"), &provider("add"), |edit| {
                let edit = edit
                    .add_key(key(*byte), &secret(*byte), &mut provider("share").rng())
                    .map_err(LocationError::from)?;
                Ok::<_, LocationError>((edit, ()))
            })
            .unwrap();
        protection = Some(changed.state().clone());
    }
    protection.unwrap()
}

/// The keys and whether a recovery code unlocks, once a vault has a second
/// way in.
fn keyed(protection: &Protection) -> Option<(Vec<EnrolledKey>, bool)> {
    match protection {
        Protection::PasswordAndFactor(set) => {
            Some((set.keys().cloned().collect(), set.has_recovery_code()))
        }
        Protection::Password { .. } => None,
    }
}

fn needs_factor(home: &Homes, password: &str) -> vor_vault::location::PendingUnlock {
    match home.unlock(&pw(password)).unwrap() {
        Unlocking::NeedsFactor(pending) => pending,
        Unlocking::Open(_) => panic!("the password alone should not unlock"),
    }
}

#[test]
fn a_keyed_vault_unlocks_with_its_password_and_one_key() {
    let root = tempfile::tempdir().unwrap();
    let home = Homes::for_test(root.path().join(".vor"));
    let local = home
        .create(&Place::ThisComputer, &pw("pw"), &provider("create"))
        .unwrap();
    let group = local.open_private(provider("group")).unwrap().group_id();
    assert_eq!(
        add_keys(&home, &local, &[1]),
        Protection::Password {
            pending: PendingFactor::Key(key(1))
        }
    );
    assert_eq!(
        keyed(&add_keys(&home, &local, &[2])),
        Some((vec![key(1), key(2)], false))
    );
    drop(local);
    let pending = needs_factor(&home, "pw");
    assert_eq!(pending.keys(), vec![key(1), key(2)]);
    assert!(matches!(
        pending.with_key(&CredentialId::new(vec![1; 48]).unwrap(), &secret(2),),
        Err(LocationError::Key(KeyError::WrongFactor))
    ));
    let opened = pending
        .with_key(&CredentialId::new(vec![2; 48]).unwrap(), &secret(2))
        .unwrap();
    assert_eq!(
        opened
            .home
            .open_private(provider("opened"))
            .unwrap()
            .group_id(),
        group
    );
    assert_eq!(
        keyed(opened.protection.state()),
        Some((vec![key(1), key(2)], false))
    );
    assert!(matches!(
        home.unlock(&pw("other")),
        Err(LocationError::NoVault)
    ));
}

/// The recovery code, created on the open vault and shown once, unlocks it
/// with the password after every key is gone; a password change keeps it.
#[test]
fn a_recovery_code_unlocks_with_the_password_after_a_password_change() {
    let root = tempfile::tempdir().unwrap();
    let home = Homes::for_test(root.path().join(".vor"));
    let local = home
        .create(&Place::ThisComputer, &pw("pw"), &provider("create"))
        .unwrap();
    add_keys(&home, &local, &[1]);
    let (code, protection) = home
        .change_protection(&local.header_key(), &pw("pw"), &provider("code"), |edit| {
            edit.new_recovery_code(&mut provider("code").rng())
                .map_err(LocationError::from)
        })
        .unwrap();
    assert_eq!(keyed(protection.state()), Some((vec![key(1)], true)));
    home.change_password(
        &local.header_key(),
        &pw("pw"),
        &pw("new"),
        &provider("change"),
    )
    .unwrap();
    drop(local);
    assert!(matches!(
        home.unlock(&pw("pw")),
        Err(LocationError::NoVault)
    ));
    let pending = needs_factor(&home, "new");
    assert!(pending.has_recovery_code());
    assert!(matches!(
        pending.with_recovery_code(&RecoveryCode::parse(&"0".repeat(50)).unwrap()),
        Err(LocationError::Key(KeyError::WrongFactor))
    ));
    let typed = RecoveryCode::parse(&code.display()).unwrap();
    pending.with_recovery_code(&typed).unwrap();
}

/// Two vaults one password finds are refused before any key is asked for,
/// whatever slots either holds.
#[test]
fn a_password_finding_two_keyed_vaults_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let vor = root.path().join(".vor");
    let home = Homes::for_test(vor.clone());
    let local = home
        .create(&Place::ThisComputer, &pw("pw"), &provider("create"))
        .unwrap();
    add_keys(&home, &local, &[1, 2]);
    drop(local);
    let original = std::fs::read_dir(&vor)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.is_dir())
        .unwrap();
    let copy = vor.join("f".repeat(64));
    std::fs::create_dir(&copy).unwrap();
    std::fs::copy(original.join("0"), copy.join("0")).unwrap();
    assert!(matches!(
        home.unlock(&pw("pw")),
        Err(LocationError::PasswordShared)
    ));
}

/// Changing keys takes the vault's current password.
#[test]
fn changing_keys_takes_the_current_password() {
    let root = tempfile::tempdir().unwrap();
    let home = Homes::for_test(root.path().join(".vor"));
    let local = home
        .create(&Place::ThisComputer, &pw("pw"), &provider("create"))
        .unwrap();
    let refused =
        home.change_protection(&local.header_key(), &pw("wrong"), &provider("x"), |edit| {
            Ok::<_, LocationError>((edit, ()))
        });
    assert!(matches!(refused, Err(LocationError::CurrentPassword)));
}
