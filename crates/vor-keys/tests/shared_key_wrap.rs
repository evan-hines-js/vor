use vor_ids::GroupId;
use vor_keys::MasterKey;

#[test]
fn wrapped_shared_key_is_independent_and_bound_to_its_home_and_root() {
    let root = MasterKey::for_test(b"private root", b"backup").unwrap();
    let shared = MasterKey::for_test(b"independent shared key", b"backup").unwrap();
    let home = GroupId::from_bytes([31; 32]);
    let mut rng = rand::rngs::SysRng;
    let wrapped = root.wrap_shared_key(home, &shared, &mut rng).unwrap();
    let opened = root.open_shared_key(home, &wrapped).unwrap();
    assert_eq!(opened.bytes_for_test(), shared.bytes_for_test());
    assert_ne!(root.bytes_for_test(), shared.bytes_for_test());
    assert!(root
        .open_shared_key(GroupId::from_bytes([32; 32]), &wrapped)
        .is_err());
    let other = MasterKey::for_test(b"other private root", b"backup").unwrap();
    assert!(other.open_shared_key(home, &wrapped).is_err());
    let mut changed = wrapped.into_vec();
    changed[20] ^= 1;
    assert!(root
        .open_shared_key(home, &vor_keys::Sealed::new(changed).unwrap())
        .is_err());
}
