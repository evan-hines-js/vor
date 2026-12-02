//! Exercise the production MLS wrapper, including persistence, under
//! controlled entropy and time.
use vor_crypto::GroupSession;
use vor_ids::GroupId;
use vor_keys::MasterKey;

fn world(seed: u64) -> Vec<Vec<u8>> {
    let clock = vor_test_fixtures::clock();
    let provider =
        |device: u8| vor_test_fixtures::provider(seed, &format!("device-{device}"), &clock);
    let mut owner = GroupSession::create(
        vor_test_fixtures::identity(GroupId::from_bytes([42; 32]), provider(0)),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let access = vor_core::vault::MemberAccess::ReadWrite;
    let reader = vor_test_fixtures::admit(&mut owner, access, provider(1));
    let reader_commit = reader.commit.clone();
    let removed = vor_test_fixtures::admit(&mut owner, access, provider(2));
    let mut reader_session = reader.session;
    vor_test_fixtures::apply_commit(&mut reader_session, &removed.commit).unwrap();
    let (mut reader, removed_session) = (reader_session, removed.session);
    let key = MasterKey::for_test(b"simulation only", &[7; 16]).unwrap();
    let snapshot = owner.save_sealed(&key).unwrap();
    // Restore storage without resetting the device's advancing entropy stream.
    owner = GroupSession::load(&key, &snapshot, owner.provider().fresh_storage()).unwrap();
    let removal =
        vor_test_fixtures::remove_member(&mut owner, removed_session.device_id().unwrap()).unwrap();
    vor_test_fixtures::apply_commit(&mut reader, &removal).unwrap();
    assert_eq!(owner.epoch(), reader.epoch());
    assert_eq!(owner.epoch_authenticator(), reader.epoch_authenticator());
    assert_ne!(
        owner.epoch_authenticator(),
        removed_session.epoch_authenticator()
    );
    vec![
        reader_commit,
        removed.commit,
        snapshot.as_bytes().to_vec(),
        removal,
        reader.save_sealed(&key).unwrap().as_bytes().to_vec(),
    ]
}

#[test]
fn mls_membership_and_restart_replay_exactly() {
    for seed in [1, 17, 255] {
        assert_eq!(world(seed), world(seed), "seed {seed} diverged");
    }
    assert_ne!(world(1), world(2));
}

#[test]
fn staged_storage_does_not_rewind_or_duplicate_entropy() {
    let clock = vor_test_fixtures::clock();
    let make = || vor_test_fixtures::provider(9, "staged", &clock);
    let actual = make();
    let expected = make();
    assert_eq!(
        actual.random_array::<32>().unwrap(),
        expected.random_array::<32>().unwrap()
    );
    let discarded_stage = actual.fresh_storage();
    assert_eq!(
        discarded_stage.random_array::<32>().unwrap(),
        expected.random_array::<32>().unwrap()
    );
    drop(discarded_stage);
    assert_eq!(
        actual.random_array::<32>().unwrap(),
        expected.random_array::<32>().unwrap()
    );
}
