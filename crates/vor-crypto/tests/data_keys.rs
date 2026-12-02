//! The vault's data keys: the authority wraps every generation up to the
//! current one to each reader as it approves the change of who reads, a
//! removal of a reader starts the next generation under the chain its
//! approval names, and the mailbox is never given one. Every device checks
//! a version's generation against its epoch from signed metadata alone.
use std::collections::BTreeSet;
use vor_core::{keys::Generation, vault::MemberAccess};
use vor_crypto::{
    approvals::AuthoritySigner,
    device::DeviceSecrets,
    keys::{GrantEntropy, KeyGrant},
    pairing::{DispatchWindow, JoinAttempt},
    AuthorRefusal, CryptoError, GroupSession,
};
use vor_ids::{DeviceKey, GroupId};
use zeroize::Zeroizing;

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(3120, label, &vor_test_fixtures::clock())
}

fn group(byte: u8) -> GroupId {
    GroupId::from_bytes([byte; 32])
}

fn owner(byte: u8) -> GroupSession {
    GroupSession::create(
        vor_test_fixtures::identity(group(byte), provider(&format!("owner-{byte}"))),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap()
}

/// The authority's add of a device drawing from `label` at `access`.
fn add(
    owner: &mut GroupSession,
    label: &str,
    access: MemberAccess,
) -> Result<DeviceKey, CryptoError> {
    let invitation = owner
        .as_committer()?
        .create_invitation(vor_test_fixtures::onion_address(1))?;
    let attempt = JoinAttempt::from_invitation(
        &invitation,
        DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        provider(label),
    )?;
    let verified = owner.verify_access_request(attempt.request(), &invitation)?;
    owner
        .as_committer_mut()?
        .add_access_request(&verified, &vor_test_fixtures::admission(&verified, access))?;
    Ok(attempt.device_id())
}

fn entropy(byte: u8) -> GrantEntropy {
    GrantEntropy {
        ephemeral: Zeroizing::new([byte; 32]),
        encapsulation: Zeroizing::new([byte.wrapping_add(1); 32]),
    }
}

fn authority(owner: &GroupSession) -> AuthoritySigner {
    AuthoritySigner::derive(
        vor_test_fixtures::test_master_key().authority_root(),
        owner.group_id(),
    )
}

fn grant_to(owner: &GroupSession, reader: DeviceKey, byte: u8) -> KeyGrant {
    let (_, keys) = owner
        .readers()
        .into_iter()
        .find(|(device, _)| *device == reader)
        .expect("a reader");
    KeyGrant::issue(
        &authority(owner),
        &authority(owner).first_keyring(),
        (reader, &keys),
        &entropy(byte),
    )
    .unwrap()
}

fn secrets(owner: &GroupSession, device: DeviceKey) -> DeviceSecrets {
    DeviceSecrets::derive(
        vor_test_fixtures::test_master_key(),
        owner.group_id(),
        device,
    )
}

#[test]
fn a_grant_opens_only_for_the_reader_it_is_wrapped_to() {
    let mut owner = owner(41);
    let reader = add(&mut owner, "reader", MemberAccess::ReadOnly).unwrap();
    let other = add(&mut owner, "other", MemberAccess::ReadWrite).unwrap();
    let grant = grant_to(&owner, reader, 1);
    let keyring = grant.open(reader, &secrets(&owner, reader)).unwrap();
    assert_eq!(keyring.latest(), Generation::FIRST);
    assert_eq!(keyring.chain(), owner.data_chain());
    assert_eq!(grant.chain(), owner.data_chain());
    assert!(grant.open(other, &secrets(&owner, other)).is_err());
    assert!(grant.open(reader, &secrets(&owner, other)).is_err());
}

#[test]
fn a_grant_decodes_only_as_its_vaults_authority_signed_it() {
    let mut owner = owner(42);
    let reader = add(&mut owner, "reader", MemberAccess::ReadOnly).unwrap();
    let grant = grant_to(&owner, reader, 2);
    let bytes = grant.encode();
    let decoded = KeyGrant::decode(&bytes).unwrap();
    assert_eq!(decoded, grant);
    assert_eq!(decoded.group(), owner.group_id());
    assert_eq!(decoded.authority(), owner.authority());
    assert_eq!(decoded.id(), grant.id());
    for at in [
        1,
        40,
        100,
        bytes.len() / 2,
        bytes.len() - 65,
        bytes.len() - 1,
    ] {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert!(KeyGrant::decode(&changed).is_err(), "byte {at}");
    }
    for len in [0, 1, bytes.len() - 1] {
        assert!(KeyGrant::decode(&bytes[..len]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(KeyGrant::decode(&trailing).is_err());
}

#[test]
fn removing_a_reader_starts_a_generation_and_the_mailbox_is_never_owed_one() {
    let mut owner = owner(44);
    let reader = add(&mut owner, "reader", MemberAccess::ReadWrite).unwrap();
    let mailbox = add(&mut owner, "mailbox", MemberAccess::Mailbox).unwrap();
    assert_eq!(owner.mailbox(), Some(mailbox));
    let readers: BTreeSet<_> = owner.readers().into_iter().map(|(d, _)| d).collect();
    assert!(readers.contains(&reader) && !readers.contains(&mailbox));
    assert_eq!(owner.data_generation(), Generation::FIRST);
    vor_test_fixtures::remove_member(&mut owner, mailbox).unwrap();
    assert_eq!(
        owner.data_generation(),
        Generation::FIRST,
        "the mailbox held no key"
    );
    assert!(
        owner.remaining_after(mailbox).is_err(),
        "no longer a member"
    );
    let owner_device = owner.device_id().unwrap();
    let owed = owner.remaining_after(reader).unwrap().unwrap();
    assert_eq!(
        owed.readers.keys().copied().collect::<Vec<_>>(),
        [owner_device],
        "the removal's grants go to every reader it leaves"
    );
    let approval = vor_test_fixtures::removal(&owner, reader);
    vor_test_fixtures::remove_member(&mut owner, reader).unwrap();
    assert_eq!(owner.data_generation(), Generation::new(1));
    assert_eq!(owner.data_chain(), approval.next().unwrap().chain);
}

/// The approval of a reader's removal names the readers it leaves: once
/// another reader is admitted, the commit carrying it would leave that
/// reader without the next generation's key, and no member accepts it.
#[test]
fn a_removal_goes_stale_when_an_admission_lands_first() {
    let mut owner = owner(47);
    let reader = add(&mut owner, "reader", MemberAccess::ReadWrite).unwrap();
    let stale = vor_test_fixtures::removal(&owner, reader);
    add(&mut owner, "later", MemberAccess::ReadOnly).unwrap();
    let epoch = owner.epoch();
    assert!(owner
        .as_committer_mut()
        .unwrap()
        .remove_member(&stale)
        .is_err());
    assert_eq!(owner.epoch(), epoch);
    vor_test_fixtures::remove_member(&mut owner, reader).unwrap();
    assert_eq!(owner.data_generation(), Generation::new(1));
}

#[test]
fn a_vault_has_at_most_one_mailbox() {
    let mut owner = owner(45);
    add(&mut owner, "mailbox", MemberAccess::Mailbox).unwrap();
    assert!(add(&mut owner, "second", MemberAccess::Mailbox).is_err());
}

#[test]
fn a_version_is_sealed_under_its_epochs_generation() {
    let mut owner = owner(46);
    let reader = add(&mut owner, "reader", MemberAccess::ReadWrite).unwrap();
    let owner_device = owner.device_id().unwrap();
    let before = {
        let signer = owner.entry_signer().unwrap();
        let draft = vor_test_fixtures::clock::next(
            &signer,
            &vor_test_fixtures::clock::path("before"),
            [],
            None,
        )
        .unwrap();
        vor_test_fixtures::clock::seal(
            draft,
            vor_core::vault::EntryContent::Tombstone,
            vor_core::UnixSeconds::EPOCH,
        )
        .unwrap()
    };
    vor_test_fixtures::remove_member(&mut owner, reader).unwrap();
    let sealed_under = |generation: u32| {
        let signer = owner
            .entry_signer_under(Generation::new(generation))
            .unwrap();
        let draft = vor_test_fixtures::clock::next(
            &signer,
            &vor_test_fixtures::clock::path("after"),
            [],
            None,
        )
        .unwrap();
        vor_test_fixtures::clock::seal(
            draft,
            vor_core::vault::EntryContent::Tombstone,
            vor_core::UnixSeconds::EPOCH,
        )
        .unwrap()
    };
    assert!(owner
        .authorize_author(before.sealed(), owner_device)
        .is_ok());
    assert!(owner
        .authorize_author(sealed_under(1).sealed(), owner_device)
        .is_ok());
    assert_eq!(
        owner.authorize_author(sealed_under(0).sealed(), owner_device),
        Err(AuthorRefusal::Generation),
        "written after the removal under the removed reader's generation"
    );
    assert_eq!(
        owner.authorize_author(sealed_under(2).sealed(), owner_device),
        Err(AuthorRefusal::Generation)
    );
}
