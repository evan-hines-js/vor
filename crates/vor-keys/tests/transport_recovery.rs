use vor_ids::{DeviceKey, GroupId};
use vor_keys::{MasterKey, Sealed, TransportSeeds};

fn device(seed: u8) -> DeviceKey {
    DeviceKey::from_bytes(
        &ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
    .unwrap()
}

#[test]
fn transport_recovery_preserves_identity_without_the_source_storage_key() {
    let source = MasterKey::for_test(b"source storage", b"transport").unwrap();
    let backup = MasterKey::for_test(b"private backup", b"transport").unwrap();
    let group = GroupId::from_bytes([61; 32]);
    let member = device(7);
    let original = TransportSeeds::derive(&source, group, member);
    let mut rng = rand::rngs::SysRng;
    let sealed = original.seal(&backup, &mut rng).unwrap();
    let restored = TransportSeeds::open(&backup, group, member, &sealed).unwrap();
    assert_eq!(restored.group(), group);
    assert_eq!(restored.device(), member);
    assert_eq!(**restored.noise(), *source.noise_seed(group, member));
    assert_eq!(**restored.kem(), *source.kem_seed(group, member));
    assert_eq!(
        **restored.onion(),
        *source.onion_identity_seed(group, member)
    );
    assert_eq!(
        **restored.discovery(),
        *source.onion_discovery_seed(group, member)
    );
    assert_ne!(**restored.noise(), *backup.noise_seed(group, member));
    assert_eq!(format!("{restored:?}"), "TransportSeeds([REDACTED])");
    assert!(TransportSeeds::open(&source, group, member, &sealed).is_err());
    assert!(TransportSeeds::open(&backup, GroupId::from_bytes([62; 32]), member, &sealed).is_err());
    assert!(TransportSeeds::open(&backup, group, device(8), &sealed).is_err());
    for length in [28, 187, 189, 1_000_000] {
        assert!(TransportSeeds::open(
            &backup,
            group,
            member,
            &Sealed::new(vec![0; length]).unwrap()
        )
        .is_err());
    }
    let mut changed = sealed.into_vec();
    changed[20] ^= 1;
    assert!(TransportSeeds::open(&backup, group, member, &Sealed::new(changed).unwrap()).is_err());
}
