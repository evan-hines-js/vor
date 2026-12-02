//! A vault header: the password finds the vault, and its key slots unlock
//! it. Before a second way in exists the password alone unlocks; once there
//! are two keys, or a key and a recovery code, unlocking takes the password
//! and one key or the recovery code.
use rand::SeedableRng;
use std::sync::Arc;
use vor_ids::GroupId;
use vor_keys::header::{
    CredentialId, EnrolledKey, FactorChallenge, HeaderEdit, KeyLabel, KeySecret, Opening,
    PendingFactor, Protection, RecoveryCode, Unlocked, VaultHeader, Verification,
    MAX_CREDENTIAL_BYTES, MAX_KEYS, MAX_LABEL_BYTES, VAULT_HEADER_BYTES,
};
use vor_keys::{KeyError, MasterKey, Password};

fn rng(seed: u64) -> rand_chacha::ChaCha20Rng {
    rand_chacha::ChaCha20Rng::seed_from_u64(seed)
}

fn password(text: &str) -> Password {
    Password::new(text.to_owned()).unwrap()
}

const VAULT: GroupId = GroupId::from_bytes([7; 32]);

fn credential(byte: u8) -> CredentialId {
    CredentialId::new(vec![byte; 64]).unwrap()
}

fn key(label: &str, byte: u8) -> EnrolledKey {
    EnrolledKey::new(
        KeyLabel::new(label).unwrap(),
        credential(byte),
        Verification::Presence,
    )
}

fn secret(byte: u8) -> KeySecret {
    KeySecret::from_bytes([byte; 32])
}

fn opened(opening: Opening) -> Unlocked {
    match opening {
        Opening::Unlocked(unlocked) => unlocked,
        Opening::NeedsFactor(_) => panic!("the password alone should unlock"),
    }
}

fn challenge(opening: Opening) -> FactorChallenge {
    match opening {
        Opening::NeedsFactor(challenge) => challenge,
        Opening::Unlocked(_) => panic!("the password alone should not unlock"),
    }
}

fn same_master(a: &MasterKey, b: &MasterKey) -> bool {
    *a.store_key(VAULT) == *b.store_key(VAULT)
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

fn edit(header: &VaultHeader, master: &Arc<MasterKey>) -> HeaderEdit {
    header.edit(&password("pw"), master.clone(), VAULT).unwrap()
}

/// A header protected by two keys, with its master key.
fn two_keys(seed: u64) -> (Arc<MasterKey>, VaultHeader) {
    let master = Arc::new(MasterKey::generate(&mut rng(seed)).unwrap());
    let header = VaultHeader::create(&password("pw"), &master, VAULT, &mut rng(seed + 1)).unwrap();
    let header = edit(&header, &master)
        .add_key(key("blue", 1), &secret(1), &mut rng(seed + 2))
        .unwrap()
        .add_key(key("green", 2), &secret(2), &mut rng(seed + 3))
        .unwrap()
        .seal(None, &mut rng(seed + 4))
        .unwrap();
    (master, header)
}

#[test]
fn a_password_is_never_empty() {
    assert!(Password::new(String::new()).is_err());
    assert_eq!(format!("{:?}", password("secret")), "Password([REDACTED])");
}

#[test]
fn generated_master_keys_are_independent_of_each_other() {
    let a = MasterKey::generate(&mut rng(1)).unwrap();
    let b = MasterKey::generate(&mut rng(2)).unwrap();
    assert!(!same_master(&a, &b));
}

/// Before any key, the password alone unlocks; any other password, or any
/// changed byte, finds nothing.
#[test]
fn the_password_alone_unlocks_a_header_without_keys() {
    let master = MasterKey::generate(&mut rng(3)).unwrap();
    let header = VaultHeader::create(&password("pw"), &master, VAULT, &mut rng(4)).unwrap();
    let bytes = borsh::to_vec(&header).unwrap();
    assert_eq!(bytes.len(), VAULT_HEADER_BYTES);
    let unlocked = opened(header.open(&password("pw")).unwrap());
    assert_eq!(unlocked.vault, VAULT);
    assert!(same_master(&unlocked.master, &master));
    assert_eq!(
        unlocked.protection.state(),
        &Protection::Password {
            pending: PendingFactor::Nothing
        }
    );
    assert!(matches!(
        header.open(&password("other")),
        Err(KeyError::WrongKeyOrTampered)
    ));
    // The salt, the finder, the table's nonce, its body and its tag.
    for index in [0, 15, 16, 47, 48, 60, 200, VAULT_HEADER_BYTES - 1] {
        let mut tampered = bytes.clone();
        tampered[index] ^= 1;
        let tampered: VaultHeader = borsh::from_slice(&tampered).unwrap();
        assert!(
            matches!(
                tampered.open(&password("pw")),
                Err(KeyError::WrongKeyOrTampered)
            ),
            "byte {index}"
        );
    }
}

/// One key is not yet a second way in, so the password alone still unlocks
/// and the key waits for a partner.
#[test]
fn one_key_waits_for_a_second_way_in() {
    let master = Arc::new(MasterKey::generate(&mut rng(5)).unwrap());
    let header = VaultHeader::create(&password("pw"), &master, VAULT, &mut rng(6)).unwrap();
    let header = edit(&header, &master)
        .add_key(key("blue", 1), &secret(1), &mut rng(7))
        .unwrap()
        .seal(None, &mut rng(8))
        .unwrap();
    let unlocked = opened(header.open(&password("pw")).unwrap());
    assert_eq!(
        unlocked.protection.state(),
        &Protection::Password {
            pending: PendingFactor::Key(key("blue", 1))
        }
    );
}

/// Two keys: the password finds the vault and either key unlocks it. A
/// wrong secret or an unknown key unlocks nothing.
#[test]
fn two_keys_each_unlock_with_the_password() {
    let (master, header) = two_keys(10);
    assert_eq!(borsh::to_vec(&header).unwrap().len(), VAULT_HEADER_BYTES);
    let challenge = challenge(header.open(&password("pw")).unwrap());
    assert_eq!(challenge.keys(), vec![key("blue", 1), key("green", 2)]);
    assert!(!challenge.has_recovery_code());
    for byte in [1, 2] {
        let unlocked = challenge
            .with_key(&credential(byte), &secret(byte))
            .unwrap();
        assert_eq!(unlocked.vault, VAULT);
        assert!(same_master(&unlocked.master, &master));
        assert_eq!(
            keyed(unlocked.protection.state()),
            Some((vec![key("blue", 1), key("green", 2)], false))
        );
    }
    assert!(matches!(
        challenge.with_key(&credential(1), &secret(2)),
        Err(KeyError::WrongFactor)
    ));
    assert!(matches!(
        challenge.with_key(&credential(9), &secret(9)),
        Err(KeyError::NoSuchKey)
    ));
    assert!(matches!(
        challenge.with_recovery_code(&RecoveryCode::generate(&mut rng(11)).unwrap()),
        Err(KeyError::NoRecoveryCode)
    ));
    assert!(matches!(
        header.open(&password("other")),
        Err(KeyError::WrongKeyOrTampered)
    ));
}

/// A key and a recovery code: the password with either unlocks. The
/// recovery code stands in for the key, never for the password.
#[test]
fn a_recovery_code_stands_in_for_a_lost_key() {
    let master = Arc::new(MasterKey::generate(&mut rng(20)).unwrap());
    let header = VaultHeader::create(&password("pw"), &master, VAULT, &mut rng(21)).unwrap();
    let (edited, code) = edit(&header, &master)
        .add_key(key("blue", 1), &secret(1), &mut rng(22))
        .unwrap()
        .new_recovery_code(&mut rng(23))
        .unwrap();
    let header = edited.seal(None, &mut rng(24)).unwrap();
    let challenge = challenge(header.open(&password("pw")).unwrap());
    assert!(challenge.has_recovery_code());
    let typed = code.display().to_lowercase().replace('-', " ");
    let unlocked = challenge
        .with_recovery_code(&RecoveryCode::parse(&typed).unwrap())
        .unwrap();
    assert!(same_master(&unlocked.master, &master));
    assert!(matches!(
        challenge.with_recovery_code(&RecoveryCode::generate(&mut rng(25)).unwrap()),
        Err(KeyError::WrongFactor)
    ));
    assert!(header.open(&password("other")).is_err());
}

#[test]
fn a_recovery_code_is_ten_groups_of_five() {
    let code = RecoveryCode::generate(&mut rng(30)).unwrap();
    let shown = code.display();
    let groups: Vec<&str> = shown.split('-').collect();
    assert_eq!(groups.len(), 10);
    assert!(groups.iter().all(|group| group.len() == 5));
    assert_eq!(*RecoveryCode::parse(&shown).unwrap().display(), *shown);
    // Easily confused letters read as the digits they look like.
    let confusable = shown.replace('0', "O").replace('1', "I");
    assert_eq!(*RecoveryCode::parse(&confusable).unwrap().display(), *shown);
    assert!(RecoveryCode::parse("ABCDE").is_err());
    assert!(RecoveryCode::parse(&format!("{}-ABCDE", *shown)).is_err());
    assert!(RecoveryCode::parse(&shown.replacen(char::is_alphanumeric, "U", 1)).is_err());
    assert_eq!(format!("{code:?}"), "RecoveryCode([REDACTED])");
}

/// Removing a key never leaves a vault one lost key from lost: it is refused
/// while it would leave a single key without a recovery code.
#[test]
fn removing_a_key_keeps_a_second_way_in() {
    let (master, header) = two_keys(40);
    assert!(matches!(
        edit(&header, &master).remove_key(&credential(1)),
        Err(KeyError::LastBackup)
    ));
    let (edited, _code) = edit(&header, &master)
        .new_recovery_code(&mut rng(41))
        .unwrap();
    let header = edited
        .remove_key(&credential(1))
        .unwrap()
        .seal(None, &mut rng(42))
        .unwrap();
    let challenge = challenge(header.open(&password("pw")).unwrap());
    assert_eq!(challenge.keys(), vec![key("green", 2)]);
    assert!(matches!(
        challenge.with_key(&credential(1), &secret(1)),
        Err(KeyError::NoSuchKey)
    ));
    assert!(matches!(
        edit(&header, &master).remove_key(&credential(2)),
        Err(KeyError::LastBackup)
    ));
    assert!(matches!(
        edit(&header, &master).remove_key(&credential(9)),
        Err(KeyError::NoSuchKey)
    ));
}

/// The single waiting key can be taken back, leaving the password alone.
#[test]
fn the_waiting_key_can_be_removed() {
    let master = Arc::new(MasterKey::generate(&mut rng(45)).unwrap());
    let header = VaultHeader::create(&password("pw"), &master, VAULT, &mut rng(46)).unwrap();
    let header = edit(&header, &master)
        .add_key(key("blue", 1), &secret(1), &mut rng(47))
        .unwrap()
        .remove_key(&credential(1))
        .unwrap()
        .seal(None, &mut rng(48))
        .unwrap();
    let unlocked = opened(header.open(&password("pw")).unwrap());
    assert_eq!(
        unlocked.protection.state(),
        &Protection::Password {
            pending: PendingFactor::Nothing
        }
    );
}

/// A new password rewraps every slot without touching a key: the old
/// password finds nothing, and the new one with a key or the recovery code
/// unlocks the same master key.
#[test]
fn a_new_password_keeps_every_key_and_the_recovery_code() {
    let (master, header) = two_keys(50);
    let (edited, code) = edit(&header, &master)
        .new_recovery_code(&mut rng(51))
        .unwrap();
    let header = edited.seal(Some(&password("new")), &mut rng(52)).unwrap();
    assert!(matches!(
        header.open(&password("pw")),
        Err(KeyError::WrongKeyOrTampered)
    ));
    let challenge = challenge(header.open(&password("new")).unwrap());
    let by_key = challenge.with_key(&credential(2), &secret(2)).unwrap();
    assert!(same_master(&by_key.master, &master));
    let by_code = challenge.with_recovery_code(&code).unwrap();
    assert!(same_master(&by_code.master, &master));
}

/// Editing takes the vault's password and its own master key.
#[test]
fn editing_takes_this_vaults_password_and_master_key() {
    let (master, header) = two_keys(60);
    let other = Arc::new(MasterKey::generate(&mut rng(61)).unwrap());
    assert!(matches!(
        header.edit(&password("other"), master.clone(), VAULT),
        Err(KeyError::WrongKeyOrTampered)
    ));
    assert!(matches!(
        header.edit(&password("pw"), other.clone(), VAULT),
        Err(KeyError::WrongVault)
    ));
    assert!(matches!(
        header.edit(
            &password("pw"),
            master.clone(),
            GroupId::from_bytes([8; 32])
        ),
        Err(KeyError::WrongVault)
    ));
    let plain = VaultHeader::create(&password("pw"), &master, VAULT, &mut rng(62)).unwrap();
    assert!(matches!(
        plain.edit(&password("pw"), other, VAULT),
        Err(KeyError::WrongVault)
    ));
}

/// The most a header holds still fits its fixed size, and a key past the
/// limit or a key added twice is refused.
#[test]
fn a_full_header_fits_and_refuses_more() {
    let master = Arc::new(MasterKey::generate(&mut rng(70)).unwrap());
    let long = |byte: u8| {
        EnrolledKey::new(
            KeyLabel::new(&"x".repeat(MAX_LABEL_BYTES)).unwrap(),
            CredentialId::new(vec![byte; MAX_CREDENTIAL_BYTES]).unwrap(),
            Verification::Pin,
        )
    };
    let header = VaultHeader::create(&password("pw"), &master, VAULT, &mut rng(71)).unwrap();
    let mut edited = edit(&header, &master);
    for byte in 0..u8::try_from(MAX_KEYS).unwrap() {
        edited = edited
            .add_key(long(byte), &secret(byte), &mut rng(72 + u64::from(byte)))
            .unwrap();
    }
    let (edited, _code) = edited.new_recovery_code(&mut rng(80)).unwrap();
    let full = edited.seal(None, &mut rng(81)).unwrap();
    assert_eq!(borsh::to_vec(&full).unwrap().len(), VAULT_HEADER_BYTES);
    assert_eq!(
        challenge(full.open(&password("pw")).unwrap()).keys().len(),
        MAX_KEYS
    );
    assert!(matches!(
        edit(&full, &master).add_key(long(200), &secret(200), &mut rng(82)),
        Err(KeyError::TooManyKeys)
    ));
}

#[test]
fn a_key_is_added_once() {
    let (master, header) = two_keys(90);
    assert!(matches!(
        edit(&header, &master).add_key(key("again", 1), &secret(1), &mut rng(91)),
        Err(KeyError::KeyAlreadyAdded)
    ));
    let master = Arc::new(MasterKey::generate(&mut rng(92)).unwrap());
    let header = VaultHeader::create(&password("pw"), &master, VAULT, &mut rng(93)).unwrap();
    assert!(matches!(
        edit(&header, &master)
            .add_key(key("blue", 1), &secret(1), &mut rng(94))
            .unwrap()
            .add_key(key("again", 1), &secret(1), &mut rng(95)),
        Err(KeyError::KeyAlreadyAdded)
    ));
}

#[test]
fn key_names_and_credentials_are_bounded() {
    assert!(KeyLabel::new("").is_err());
    assert!(KeyLabel::new("   ").is_err());
    assert!(KeyLabel::new(&"x".repeat(MAX_LABEL_BYTES + 1)).is_err());
    assert!(KeyLabel::new("tab\there").is_err());
    assert_eq!(KeyLabel::new(" blue ").unwrap().as_str(), "blue");
    assert!(CredentialId::new(Vec::new()).is_err());
    assert!(CredentialId::new(vec![0; MAX_CREDENTIAL_BYTES + 1]).is_err());
    assert_eq!(format!("{:?}", secret(1)), "KeySecret([REDACTED])");
}
