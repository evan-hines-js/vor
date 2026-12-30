use vor_ids::sign::{DeriveDomain, HashDomain, SignDomain, Statement};

#[test]
fn registry_purposes_are_unique_across_cryptographic_uses() {
    let mut tags = std::collections::BTreeSet::new();
    for tag in SignDomain::ALL
        .iter()
        .map(|d| d.tag())
        .chain(DeriveDomain::ALL.iter().map(|d| d.tag()))
        .chain(HashDomain::ALL.iter().map(|d| d.tag()))
    {
        assert!(tags.insert(tag), "duplicate domain {tag}");
        assert!(tag.starts_with("vor.") && tag.rsplit_once(".v").is_some());
    }
    assert_ne!(
        Statement::new(SignDomain::AccessGrant, &[b"body"])
            .as_bytes()
            .len(),
        0
    );
}

#[test]
fn entry_hash_and_entry_seal_use_registered_framed_preimages() {
    use sha2::{Digest, Sha256};
    use vor_core::vault::EntryKey;
    let group = vor_ids::GroupId::from_bytes([21; 32]);
    let writer = vor_test_fixtures::clock_signer(group, 1);
    let path = vor_core::vault::EntryPath::new("entry".into()).unwrap();
    let clock = vor_test_fixtures::clock::next(&writer, &path, [], None).unwrap();
    let entry = vor_test_fixtures::clock::seal(
        clock,
        vor_core::vault::EntryContent::Tombstone,
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let encoded = entry.sealed().encode();
    let digest: [u8; 32] = Sha256::digest(HashDomain::EntryRevision.frame(&[&encoded])).into();
    assert_eq!(entry.revision().as_bytes(), &digest);
    let master = vor_test_fixtures::test_master_key();
    let key = EntryKey::derive(master, group).unwrap();
    let expected = master
        .entry_seal_key(group)
        .unwrap()
        .seal(entry.revision().as_bytes(), &encoded)
        .unwrap();
    assert_eq!(key.seal(entry.sealed()), expected);
}
