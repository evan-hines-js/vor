//! Every member computes every member's address in the generation a
//! removal starts; a removal moves every address, and a removed member can
//! follow none of them. A joiner receives the current generation from the
//! owner and computes exactly the addresses everyone else keeps.
use std::collections::BTreeSet;
use vor_core::vault::MemberAccess;
use vor_crypto::{addresses::AddressGeneration, device::DeviceSecrets, CryptoError, GroupSession};
use vor_ids::OnionAddress;
use vor_ids::{DeviceKey, GroupId};
use vor_test_fixtures::{identity, test_master_key};

const GROUP: GroupId = GroupId::from_bytes([66; 32]);

fn addresses(viewer: &GroupSession, devices: &[DeviceKey]) -> Vec<OnionAddress> {
    devices
        .iter()
        .map(|device| contact(viewer, *device).unwrap().unwrap().address())
        .collect()
}

/// How `viewer` dials `device` in the generation its current epoch starts.
fn contact(
    viewer: &GroupSession,
    device: DeviceKey,
) -> Result<Option<vor_crypto::device::Contact>, vor_crypto::CryptoError> {
    viewer.contact_in(device, &viewer.start_address_generation()?)
}

fn own_address(session: &GroupSession) -> OnionAddress {
    let secrets = DeviceSecrets::derive(test_master_key(), GROUP, session.device_id().unwrap());
    session
        .own_service_in(&secrets, &session.start_address_generation().unwrap())
        .unwrap()
        .address()
}

#[test]
fn members_agree_on_addresses_and_a_removed_member_cannot_follow() {
    let mut owner = GroupSession::create(
        identity(
            GROUP,
            vor_test_fixtures::provider(3111, "device-0", &vor_test_fixtures::clock()),
        ),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let mut a = vor_test_fixtures::admit(
        &mut owner,
        MemberAccess::ReadWrite,
        vor_test_fixtures::provider(3111, "device-1", &vor_test_fixtures::clock()),
    )
    .session;
    let added = vor_test_fixtures::admit(
        &mut owner,
        MemberAccess::ReadWrite,
        vor_test_fixtures::provider(3111, "device-2", &vor_test_fixtures::clock()),
    );
    vor_test_fixtures::apply_commit(&mut a, &added.commit).unwrap();
    let mut b = added.session;
    let devices: Vec<DeviceKey> = [&owner, &a, &b]
        .iter()
        .map(|session| session.device_id().unwrap())
        .collect();
    let before = addresses(&owner, &devices);
    for session in [&a, &b] {
        assert_eq!(addresses(session, &devices), before);
    }
    for (session, address) in [&owner, &a, &b].iter().zip(&before) {
        assert_eq!(own_address(session), *address);
    }
    assert_eq!(before.iter().collect::<BTreeSet<_>>().len(), 3);

    let removal = vor_test_fixtures::remove_member(&mut owner, b.device_id().unwrap()).unwrap();
    vor_test_fixtures::apply_commit(&mut a, &removal).unwrap();
    let after = addresses(&owner, &devices[..2]);
    assert_eq!(addresses(&a, &devices[..2]), after);
    assert!(contact(&owner, devices[2]).unwrap().is_none());
    for address in &after {
        assert!(!before.contains(address), "an address survived a removal");
    }
    // The removed member still holds the old epoch and computes only its
    // addresses, and it never applies its removal.
    assert_eq!(addresses(&b, &devices), before);
    assert!(vor_test_fixtures::apply_commit(&mut b, &removal).is_err());
    assert_eq!(addresses(&b, &devices), before);

    // The add keeps the generation the removal started: the owner carries it
    // to the joiner, which computes exactly the addresses the others keep,
    // and the others compute the joiner's own.
    let kept = owner.start_address_generation().unwrap();
    let kept_by_a = a.start_address_generation().unwrap();
    let added = vor_test_fixtures::admit(
        &mut owner,
        MemberAccess::ReadWrite,
        vor_test_fixtures::provider(3111, "device-3", &vor_test_fixtures::clock()),
    );
    vor_test_fixtures::apply_commit(&mut a, &added.commit).unwrap();
    let newcomer = added.session;
    let joiner = newcomer.device_id().unwrap();
    let carried = newcomer
        .open_carried_generation(&owner.carry_generation(&kept, joiner).unwrap())
        .unwrap();
    assert_eq!(carried.id(), kept.id());
    assert_eq!(in_generation(&owner, &kept, &devices[..2]), after);
    assert_eq!(in_generation(&a, &kept_by_a, &devices[..2]), after);
    assert_eq!(in_generation(&newcomer, &carried, &devices[..2]), after);
    let hosted = newcomer
        .own_service_in(
            &DeviceSecrets::derive(test_master_key(), GROUP, joiner),
            &carried,
        )
        .unwrap()
        .address();
    assert_eq!(in_generation(&owner, &kept, &[joiner]), [hosted]);
    assert_eq!(in_generation(&a, &kept_by_a, &[joiner]), [hosted]);
    // The removed member held the vault's first generation, which the two
    // adds kept; the joiner never held it.
    assert_eq!(
        owner.departed_from_generation(vor_core::EpochId::FIRST),
        [devices[2]].into_iter().collect::<BTreeSet<_>>()
    );
    assert!(owner.departed_from_generation(kept.epoch()).is_empty());
}

/// The addresses `viewer` computes for `devices` in `generation`.
fn in_generation(
    viewer: &GroupSession,
    generation: &AddressGeneration,
    devices: &[DeviceKey],
) -> Vec<OnionAddress> {
    devices
        .iter()
        .map(|device| {
            viewer
                .contact_in(*device, generation)
                .unwrap()
                .unwrap()
                .address()
        })
        .collect()
}

/// A carry opens only for the device it names, at the epoch that added it,
/// and holds the generation it sealed; the owner carries only to a member.
#[test]
fn a_carry_opens_for_its_joiner_at_its_join_epoch_alone() {
    let mut owner = GroupSession::create(
        identity(
            GROUP,
            vor_test_fixtures::provider(3112, "device-0", &vor_test_fixtures::clock()),
        ),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let mut a = vor_test_fixtures::admit(
        &mut owner,
        MemberAccess::ReadWrite,
        vor_test_fixtures::provider(3112, "device-1", &vor_test_fixtures::clock()),
    )
    .session;
    let held = owner.start_address_generation().unwrap();
    let added = vor_test_fixtures::admit(
        &mut owner,
        MemberAccess::ReadWrite,
        vor_test_fixtures::provider(3112, "device-2", &vor_test_fixtures::clock()),
    );
    vor_test_fixtures::apply_commit(&mut a, &added.commit).unwrap();
    let mut newcomer = added.session;
    let joiner = newcomer.device_id().unwrap();
    let carried = owner.carry_generation(&held, joiner).unwrap();
    let opened = newcomer.open_carried_generation(&carried).unwrap();
    assert_eq!(opened.id(), held.id());
    assert_eq!(*opened.secret().to_bytes(), *held.secret().to_bytes());
    // Another member of the join epoch is not the device the carry names.
    assert!(matches!(
        a.open_carried_generation(&carried),
        Err(CryptoError::InvalidCarriedGeneration)
    ));
    assert!(matches!(
        owner.carry_generation(&held, vor_test_fixtures::clock::fixture_device(9)),
        Err(CryptoError::InvalidCarriedGeneration)
    ));
    // A later epoch's exporter is another key.
    let refresh = owner
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[])
        .unwrap();
    vor_test_fixtures::apply_commit(&mut newcomer, refresh.commit()).unwrap();
    assert!(matches!(
        newcomer.open_carried_generation(&carried),
        Err(CryptoError::InvalidCarriedGeneration)
    ));
}

/// What a device hosts at each epoch is its long-term key blinded for that
/// epoch: exactly the address the other members compute from its public key
/// and the epoch secret, and never the long-term key itself.
#[test]
fn a_hosted_key_is_the_address_members_compute_and_never_the_long_term_key() {
    let mut owner = GroupSession::create(
        identity(
            GROUP,
            vor_test_fixtures::provider(3111, "device-4", &vor_test_fixtures::clock()),
        ),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let mut a = vor_test_fixtures::admit(
        &mut owner,
        MemberAccess::ReadWrite,
        vor_test_fixtures::provider(3111, "device-5", &vor_test_fixtures::clock()),
    )
    .session;
    for round in 0..4 {
        for (host, viewer) in [(&owner, &a), (&a, &owner)] {
            let device = host.device_id().unwrap();
            let long_term = DeviceSecrets::derive(test_master_key(), GROUP, device)
                .public()
                .onion();
            let hosted = own_address(host);
            assert_eq!(hosted, contact(viewer, device).unwrap().unwrap().address());
            assert_ne!(hosted.key(), long_term.as_bytes());
        }
        let added = vor_test_fixtures::admit(
            &mut owner,
            MemberAccess::ReadWrite,
            vor_test_fixtures::provider(
                3111,
                &format!("joiner-{round}"),
                &vor_test_fixtures::clock(),
            ),
        );
        vor_test_fixtures::apply_commit(&mut a, &added.commit).unwrap();
    }
}
