use vor_core::vault::EntryValue;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_test_fixtures::link::{End, Ends, Link};
use vor_test_fixtures::RevealAllForTest;
use vor_test_fixtures::{group, sync, test_master_key_arc, vault_group};
use vor_vault::{
    connection::{Payload, PeerFrame},
    Vault,
};

/// `source` sends its first data payload's final frame to `target` twice
/// inside one connection. The target applies it once. A repeated final fragment is
/// refused by the receiver; for a whole frame the extra acknowledgement
/// matches nothing the source sent, so the source ends the connection.
fn duplicate_first_data(source: &mut Vault, target: &mut Vault) {
    let mut link = Link::open(source, target).unwrap();
    let mut ends = Ends {
        a: source,
        b: target,
    };
    let frame = link
        .intercept(&mut ends, End::A, |frame| {
            matches!(
                frame,
                PeerFrame::Data(_)
                    | PeerFrame::Fragment(vor_vault::connection::frame::Fragment::Last(_))
            )
        })
        .unwrap()
        .expect("the source sends data");
    link.inject(&mut ends, End::A, vor_test_fixtures::link::copy(&frame))
        .unwrap();
    assert!(
        link.inject(&mut ends, End::A, frame).is_err() || link.run(&mut ends).is_err(),
        "a duplicate ended no sweep"
    );
}

/// The vault at `path` opened again, drawing from stream `label`.
fn reopen(
    path: &std::path::Path,
    id: vor_ids::GroupId,
    key: &std::sync::Arc<vor_keys::MasterKey>,
    label: &str,
) -> Vault {
    Vault::open(
        path,
        id,
        key.clone(),
        vor_test_fixtures::provider(3302, label, &vor_test_fixtures::clock()),
    )
    .unwrap()
}

/// A member behind the owner takes nothing but commits, even an entry the
/// owner wrote at its new epoch itself, and a forged commit is refused.
fn a_lagging_member_takes_only_authentic_commits(a: &mut Vault, b: &mut Vault) {
    let current = a.access().unwrap().reveal_all_for_test().unwrap()[0].clone();
    {
        let mut link = Link::open(&mut *a, &mut *b).unwrap();
        assert!(link
            .inject(
                &mut Ends {
                    a: &mut *a,
                    b: &mut *b,
                },
                End::A,
                PeerFrame::Data(Payload::Entry(Box::new(current.into_sealed()))),
            )
            .is_err());
    }
    // A forged commit is refused, a duplicated one applies once.
    {
        let mut link = Link::open(&mut *a, &mut *b).unwrap();
        let mut ends = Ends {
            a: &mut *a,
            b: &mut *b,
        };
        let forged = link
            .intercept(&mut ends, End::A, |frame| {
                matches!(
                    frame,
                    PeerFrame::Data(Payload::MembershipCommit(_))
                        | PeerFrame::Fragment(vor_vault::connection::frame::Fragment::Last(_))
                )
            })
            .unwrap()
            .expect("the owner sends its commit");
        // A commit whose owner's approval no longer signs it does not
        // decode, so it never reaches the vault.
        let mut encoded = forged.encode().unwrap().to_vec();
        let signature_end = encoded.len() - 1;
        encoded[signature_end] ^= 1;
        assert!(link.inject_bytes(&mut ends, End::A, encoded).is_err());
    }
}

/// The owner's receipt reaches `b` after one delivery failed in `b`'s
/// store and `b` restarted, and a duplicate changes nothing. Returns `b`
/// reopened.
fn receipt_survives_a_failed_delivery(
    a: &mut Vault,
    mut b: Vault,
    b_path: &std::path::Path,
    id: vor_ids::GroupId,
    key: &std::sync::Arc<vor_keys::MasterKey>,
) -> Vault {
    let fault = raw_store(b_path, key, id).unwrap();
    FaultPoint::RequestReceipt.arm(&fault).unwrap();
    assert!(vor_test_fixtures::sweep(a, &mut b).is_err());
    assert_eq!(pending(&b), 1);
    drop(b);
    let mut b = reopen(b_path, id, key, "b-restart");
    FaultPoint::RequestReceipt.disarm(&fault).unwrap();
    duplicate_first_data(a, &mut b);
    assert_eq!(pending(&b), 0);
    b
}
/// The owner approves `request` while its commit's archive fails, restarts,
/// and approves it again: the removal applies once, and a third approval
/// changes nothing.
fn approve_through_a_failed_commit(
    mut a: Vault,
    a_path: &std::path::Path,
    id: vor_ids::GroupId,
    key: &std::sync::Arc<vor_keys::MasterKey>,
    request: vor_crypto::membership::RemovalId,
) -> Vault {
    let sabotage = raw_store(a_path, key, id).unwrap();
    FaultPoint::CommitArchive.arm(&sabotage).unwrap();
    let before = a.epoch().get();
    assert!(
        vor_test_fixtures::approve_in(&mut a, &[vor_vault::approve::Ask::Removal(request)])
            .is_err()
    );
    assert_eq!(a.epoch().get(), before);
    drop(a);
    let mut a = reopen(a_path, id, key, "a-restart");
    assert_eq!(a.epoch().get(), before);
    assert_eq!(pending(&a), 1);
    FaultPoint::CommitArchive.disarm(&sabotage).unwrap();
    vor_test_fixtures::approve_in(&mut a, &[vor_vault::approve::Ask::Removal(request)]).unwrap();
    assert_eq!(a.epoch().get(), before + 1);
    // Approving it again finds the applied removal and changes nothing.
    vor_test_fixtures::approve_in(&mut a, &[vor_vault::approve::Ask::Removal(request)]).unwrap();
    assert_eq!(a.epoch().get(), before + 1);
    assert_eq!(pending(&a), 0);
    a
}

#[test]
fn offline_edits_membership_failure_restart_and_reconnect_preserve_conflicts() {
    let directory = vor_test_fixtures::vault_directory();
    let key = test_master_key_arc();
    let id = group(41);
    let mut vaults =
        vault_group(directory.path(), id, 3, 3302, &vor_test_fixtures::clock()).into_iter();
    // Where `vault_group` keeps the owner's and the first member's vaults.
    let a_path = directory.path().join("0.db");
    let b_path = directory.path().join("1.db");
    let mut a = vaults.next().unwrap();
    let mut b = vaults.next().unwrap();
    let mut removed = vaults.next().unwrap();
    let first = a
        .write(
            &vor_test_fixtures::clock::path("password"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"original".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    duplicate_first_data(&mut a, &mut b);
    sync(&mut a, &mut b).unwrap();
    assert_eq!(b.access().unwrap().reveal_all_for_test().unwrap().len(), 1);
    a.write(
        &vor_test_fixtures::clock::path("password"),
        vor_core::vault::EntryContent::Value(EntryValue::new(b"laptop-a".to_vec()).unwrap()),
        &[first].into(),
    )
    .unwrap();
    b.write(
        &vor_test_fixtures::clock::path("password"),
        vor_core::vault::EntryContent::Value(EntryValue::new(b"laptop-b".to_vec()).unwrap()),
        &[first].into(),
    )
    .unwrap();

    let request = b.request_removal(removed.device_id().unwrap()).unwrap();
    drop(b);
    let mut b = reopen(&b_path, id, &key, "b-restart");
    assert_eq!(pending(&b), 1);
    assert!(vor_test_fixtures::approve_as_member(
        &mut b,
        &[vor_vault::approve::Ask::Removal(request)]
    )
    .is_err());
    sync(&mut b, &mut a).unwrap();
    let before = a.epoch().get();
    let mut a = approve_through_a_failed_commit(a, &a_path, id, &key, request);

    a_lagging_member_takes_only_authentic_commits(&mut a, &mut b);
    assert_eq!(b.epoch().get(), before);
    duplicate_first_data(&mut a, &mut b);
    assert_eq!(b.epoch(), a.epoch());
    // Approval survived a lost response. Receipt delivery must survive its own
    // storage failure and duplicates, independently of membership catch-up.
    let mut b = receipt_survives_a_failed_delivery(&mut a, b, &b_path, id, &key);
    sync(&mut a, &mut b).unwrap();
    assert_eq!(a.access().unwrap().reveal_all_for_test().unwrap().len(), 2);
    assert_eq!(b.access().unwrap().reveal_all_for_test().unwrap().len(), 2);
    // The owner admits the removed device to no exchange.
    assert!(vor_test_fixtures::sweep(&mut removed, &mut a).is_err());
    let expected = a
        .access()
        .unwrap()
        .reveal_all_for_test()
        .unwrap()
        .iter()
        .map(vor_core::vault::EntryVersion::revision)
        .collect();
    a.write(
        &vor_test_fixtures::clock::path("password"),
        vor_core::vault::EntryContent::Value(EntryValue::new(b"chosen".to_vec()).unwrap()),
        &expected,
    )
    .unwrap();
    sync(&mut a, &mut b).unwrap();
    drop(a);
    drop(b);
    for (index, path) in [&a_path, &b_path].into_iter().enumerate() {
        let vault = Vault::open(
            path,
            id,
            key.clone(),
            vor_test_fixtures::provider(
                3302,
                &format!("reopen-{index}"),
                &vor_test_fixtures::clock(),
            ),
        )
        .unwrap();
        assert_eq!(pending(&vault), 0);
        let entries = vault.access().unwrap().reveal_all_for_test().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].content().value().map(EntryValue::as_bytes),
            Some(b"chosen".as_slice())
        );
    }
}

/// How many membership requests `vault` holds pending.
fn pending(vault: &Vault) -> usize {
    vault.access().unwrap().pending_membership().unwrap().len()
}

#[test]
fn recovery_envelopes_are_bounded_before_any_restore() {
    use vor_vault::recovery::{MemberRecovery, MAX_RECOVERY_BYTES};
    assert!(MemberRecovery::from_bytes(Vec::new()).is_err());
    assert!(matches!(
        MemberRecovery::from_bytes(vec![0; MAX_RECOVERY_BYTES + 1]),
        Err(vor_vault::VaultError::Invalid)
    ));
}

/// A restored backup has no shared data until normal authorized synchronization.
#[test]
fn member_restore_uses_a_fresh_storage_key_and_stays_revocable() {
    let directory = vor_test_fixtures::vault_directory();
    let id = group(42);
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(3303, label, &clock);
    let mut vaults = vault_group(directory.path(), id, 2, 3303, &clock).into_iter();
    let mut owner = vaults.next().unwrap();
    let member = vaults.next().unwrap();
    let device = member.device_id().unwrap();
    let backup_key = vor_keys::MasterKey::generate(&mut provider("backup-key").rng()).unwrap();
    let checkpoint = member.recovery_checkpoint(&backup_key).unwrap();
    let mut tampered = checkpoint.as_bytes().to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(vor_vault::recovery::MemberRecovery::from_bytes(tampered)
        .unwrap()
        .restore(&backup_key, provider("tampered"))
        .is_err());
    assert!(matches!(
        owner.recovery_checkpoint(&backup_key),
        Err(vor_vault::VaultError::OwnerRecoveryUnsupported)
    ));
    drop(member);
    owner
        .write(
            &vor_test_fixtures::clock::path("shared"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"from owner".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let fresh = std::sync::Arc::new(
        vor_keys::MasterKey::generate(&mut provider("fresh-key").rng()).unwrap(),
    );
    assert!(checkpoint
        .restore(&fresh, provider("wrong-backup-key"))
        .is_err());
    let path = directory.path().join("restored.db");
    let recovered = checkpoint
        .restore(&backup_key, provider("restored"))
        .unwrap();
    let restored = Vault::restore_member(&path, fresh.clone(), recovered).unwrap();
    assert_eq!(restored.device_id().unwrap(), device);
    // The restored device reads nothing until its key grant syncs in.
    assert!(!restored.access().unwrap().reads_now());
    drop(restored);
    let mut restored = Vault::open(&path, id, fresh.clone(), provider("reopened")).unwrap();
    sync(&mut owner, &mut restored).unwrap();
    assert_eq!(
        restored
            .access()
            .unwrap()
            .reveal_all_for_test()
            .unwrap()
            .len(),
        1
    );
    let removal = owner.request_removal(device).unwrap();
    vor_test_fixtures::approve_in(&mut owner, &[vor_vault::approve::Ask::Removal(removal)])
        .unwrap();
    // Restore the old checkpoint again: never deliver the removal to this client.
    let stale = checkpoint
        .restore(&backup_key, provider("hostile-restore"))
        .unwrap();
    let mut stale =
        Vault::restore_member(&directory.path().join("stale.db"), fresh, stale).unwrap();
    assert!(sync(&mut stale, &mut owner).is_err());
    // The removed device is never granted a key, so it reads nothing.
    assert!(!stale.access().unwrap().reads_now());
}

#[test]
fn a_vault_snapshot_reopens_with_its_history_and_member_identity() {
    let root = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(3304, label, &clock);
    let key = test_master_key_arc();
    let id = group(43);
    let mut vault = Vault::create(
        &root.path().join("source.db"),
        key.clone(),
        vor_test_fixtures::identity(id, provider("source")),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let device = vault.device_id().unwrap();
    let revision = vault
        .write(
            &vor_test_fixtures::clock::path("private"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"snapshot".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let current = vault
        .write(
            &vor_test_fixtures::clock::path("private"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"new version".to_vec()).unwrap()),
            &[revision].into(),
        )
        .unwrap();
    let staging = vor_fs::create_new_storage_dir(&root.path().join("staging")).unwrap();
    vault
        .snapshot_storage(&staging, vor_fs::FileName::new("private.db").unwrap())
        .unwrap();
    let saved = Vault::open(
        &staging.path().join("private.db"),
        id,
        key,
        provider("saved"),
    )
    .unwrap();
    assert_eq!(saved.device_id().unwrap(), device);
    assert_eq!(saved.epoch(), vault.epoch());
    assert!(saved.access().unwrap().reveal(revision).is_ok());
    assert!(saved.access().unwrap().reveal(current).is_ok());
}
