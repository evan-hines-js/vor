//! Every device's transport keys travel in its MLS credential: each member
//! reads the same keys for every device from the tree, equal to what that
//! device derives from its master key.
use vor_core::vault::MemberAccess;
use vor_crypto::{
    device::DeviceSecrets,
    pairing::{DispatchWindow, JoinAttempt},
    GroupSession, Identity,
};
use vor_ids::{DeviceKey, GroupId};

fn master(byte: u8) -> vor_keys::MasterKey {
    vor_keys::MasterKey::for_test(&[byte; 8], &[byte; 16]).unwrap()
}

/// Admit a device whose keys `master` derives to `owner`'s group.
fn admit(
    owner: &mut GroupSession,
    master: &vor_keys::MasterKey,
    label: &str,
) -> vor_test_fixtures::Admitted {
    vor_test_fixtures::admit_keyed(
        owner,
        MemberAccess::ReadWrite,
        master,
        vor_test_fixtures::provider(3121, label, &vor_test_fixtures::clock()),
    )
}

#[test]
fn every_member_reads_every_devices_transport_keys_from_the_tree() {
    let group = GroupId::from_bytes([61; 32]);
    let keys = [master(1), master(2), master(3)];
    let mut owner = GroupSession::create(
        Identity::for_vault(
            &keys[0],
            group,
            vor_test_fixtures::provider(3121, "owner", &vor_test_fixtures::clock()),
        )
        .unwrap(),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let mut sessions: Vec<GroupSession> = Vec::new();
    for (index, key) in [(1, &keys[1]), (2, &keys[2])] {
        let added = admit(&mut owner, key, &format!("joiner-{index}"));
        for session in &mut sessions {
            vor_test_fixtures::apply_commit(session, &added.commit).unwrap();
        }
        sessions.push(added.session);
    }
    sessions.insert(0, owner);
    let devices: Vec<DeviceKey> = sessions.iter().map(|s| s.device_id().unwrap()).collect();
    for (device, key) in devices.iter().zip(&keys) {
        let expected = DeviceSecrets::derive(key, group, *device).public();
        for session in &sessions {
            assert_eq!(session.transport_keys(*device), Some(&expected));
        }
    }
    // Keys differ across devices, and across vaults for one master key.
    let noise: std::collections::BTreeSet<_> = devices
        .iter()
        .map(|device| sessions[0].transport_keys(*device).unwrap().noise())
        .collect();
    assert_eq!(noise.len(), 3);
    let elsewhere =
        DeviceSecrets::derive(&keys[0], GroupId::from_bytes([62; 32]), devices[0]).public();
    let here = sessions[0].transport_keys(devices[0]).unwrap();
    assert_ne!(elsewhere.noise(), here.noise());
    assert_ne!(elsewhere.onion(), here.onion());
    assert_ne!(elsewhere.discovery(), here.discovery());
    // The owner's credential, and so its keys, survive its forced self-updates
    // and removals, and every later joiner reads them from the tree.
    let removed = sessions[1].device_id().unwrap();
    let mut owner = sessions.remove(0);
    vor_test_fixtures::remove_member(&mut owner, removed).unwrap();
    let late = admit(&mut owner, &keys[1], "late").session;
    let expected = DeviceSecrets::derive(&keys[0], group, devices[0]).public();
    assert_eq!(owner.transport_keys(devices[0]), Some(&expected));
    assert_eq!(late.transport_keys(devices[0]), Some(&expected));
    assert_eq!(late.transport_keys(devices[1]), None);
}

#[test]
fn a_joiner_cannot_enter_a_vault_its_keys_were_not_derived_for() {
    let owner = GroupSession::create(
        Identity::for_vault(
            &master(1),
            GroupId::from_bytes([63; 32]),
            vor_test_fixtures::provider(3122, "owner", &vor_test_fixtures::clock()),
        )
        .unwrap(),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let mut owner = owner;
    let invitation = owner
        .as_committer()
        .unwrap()
        .create_invitation(vor_test_fixtures::onion_address(1))
        .unwrap();
    let attempt = JoinAttempt::from_invitation(
        &invitation,
        DispatchWindow::IMMEDIATE,
        &master(2),
        vor_test_fixtures::provider(3122, "joiner", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let verified = owner
        .verify_access_request(attempt.request(), &invitation)
        .unwrap();
    let added = owner
        .as_committer_mut()
        .unwrap()
        .add_access_request(
            &verified,
            &vor_test_fixtures::admission(&verified, MemberAccess::ReadWrite),
        )
        .unwrap();
    // The Welcome reaches a device whose keys were derived for another vault.
    let stranger = Identity::for_vault(
        &master(2),
        GroupId::from_bytes([64; 32]),
        vor_test_fixtures::provider(3122, "stranger", &vor_test_fixtures::clock()),
    )
    .unwrap();
    assert!(GroupSession::join(added.welcome(), stranger).is_err());
}

/// The credential decoder refuses an onion key with a small-order component,
/// by the same point rule as onion addresses, instead of failing later when
/// the key is blinded into an address.
#[test]
fn mixed_order_onion_keys_are_refused_at_decoding() {
    use curve25519_dalek::{constants::EIGHT_TORSION, traits::IsIdentity};
    use vor_crypto::onion::OnionKey;
    let real = ed25519_dalek::SigningKey::from_bytes(&[5; 32]).verifying_key();
    assert!(OnionKey::try_from(real.to_bytes()).is_ok());
    for torsion in EIGHT_TORSION
        .iter()
        .filter(|torsion| !torsion.is_identity())
    {
        let mixed = (real.to_edwards() + torsion).compress().to_bytes();
        assert!(OnionKey::try_from(mixed).is_err(), "{mixed:02x?}");
    }
}
