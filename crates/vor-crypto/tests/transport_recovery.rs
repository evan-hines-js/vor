use vor_crypto::device::DeviceSecrets;
use vor_ids::GroupId;
use vor_keys::{MasterKey, TransportSeeds};
use vor_test_fixtures::{create_n_member_group, test_master_key};

#[test]
fn restored_transport_secrets_must_match_the_saved_mls_identity() {
    let members = create_n_member_group(
        GroupId::from_bytes([81; 32]),
        2,
        421,
        &vor_test_fixtures::clock(),
    );
    let session = &members[1];
    let device = session.device_id().unwrap();
    let original = DeviceSecrets::derive(test_master_key(), session.group_id(), device);
    assert_eq!(
        DeviceSecrets::derive_for(test_master_key(), session)
            .unwrap()
            .public(),
        original.public()
    );
    let backup_key = MasterKey::for_test(b"backup recovery", b"private").unwrap();
    let mut rng = rand::rngs::SysRng;
    let envelope = original.seal_recovery(&backup_key, &mut rng).unwrap();
    let restored = DeviceSecrets::restore(&backup_key, &envelope, session).unwrap();
    assert_eq!(restored.public(), original.public());
    assert!(DeviceSecrets::restore(&backup_key, &envelope, &members[0]).is_err());

    // A validly sealed envelope with the right IDs is insufficient: its
    // public keys must be the ones authenticated by the MLS credential.
    let unrelated = MasterKey::for_test(b"unrelated transport", b"shared").unwrap();
    assert!(DeviceSecrets::derive_for(&unrelated, session).is_err());
    let substituted = TransportSeeds::derive(&unrelated, session.group_id(), device)
        .seal(&backup_key, &mut rng)
        .unwrap();
    assert!(DeviceSecrets::restore(&backup_key, &substituted, session).is_err());

    // A restored identity can be re-sealed under a fresh local storage key.
    let local = MasterKey::for_test(b"restored local storage", b"shared").unwrap();
    let resealed = restored.seal_recovery(&local, &mut rng).unwrap();
    assert_eq!(
        DeviceSecrets::restore(&local, &resealed, session)
            .unwrap()
            .public(),
        original.public()
    );
}
