//! Backup recovery uses saved MLS protocol state, never a new membership grant.
use vor_crypto::{GroupSession, SealedState};
use vor_ids::GroupId;
use vor_test_fixtures::{admit, apply_commit, create_n_member_group, provider, test_master_key};

fn restore(saved: &SealedState, seed: u64, label: &str) -> GroupSession {
    GroupSession::load(
        test_master_key(),
        saved,
        provider(seed, label, &vor_test_fixtures::clock()),
    )
    .unwrap()
}

#[test]
fn disconnected_backup_follows_retained_commits_but_removed_backup_cannot_ratchet() {
    for seed in [1, 17, 301, 8195] {
        let mut members = create_n_member_group(
            GroupId::from_bytes([71; 32]),
            3,
            seed,
            &vor_test_fixtures::clock(),
        );
        let saved = members[1].save_sealed(test_master_key()).unwrap();
        let device = members[1].device_id().unwrap();
        drop(members.remove(1));
        // The backup stays offline through additions. Each admitted member
        // advances the group, but does not revoke the absent member's keys.
        let mut retained = Vec::new();
        for index in 0..3 {
            let added = admit(
                &mut members[0],
                vor_core::vault::MemberAccess::ReadWrite,
                provider(
                    seed,
                    &format!("backup-add-{index}"),
                    &vor_test_fixtures::clock(),
                ),
            );
            for member in &mut members[1..] {
                apply_commit(member, &added.commit).unwrap();
            }
            retained.push(added.commit);
            members.push(added.session);
        }
        let mut recovered = restore(&saved, seed, "disconnected backup");
        for commit in retained {
            apply_commit(&mut recovered, &commit).unwrap();
        }
        assert_eq!(
            recovered.epoch_authenticator(),
            members[0].epoch_authenticator()
        );
        for _ in 0..3 {
            let commit = members[0]
                .as_committer_mut()
                .unwrap()
                .commit_refreshes(&[])
                .unwrap();
            apply_commit(&mut recovered, commit.commit()).unwrap();
            for member in &mut members[1..] {
                apply_commit(member, commit.commit()).unwrap();
            }
            assert_eq!(
                recovered.epoch_authenticator(),
                members[0].epoch_authenticator()
            );
        }
        // Keep an unmodified copy: this adversary ignores the removal instead
        // of running the normal client's discard/lock behavior.
        let before_removal = recovered.save_sealed(test_master_key()).unwrap();
        let mut ignoring_removal = restore(&before_removal, seed, "ignores removal");
        let removal = vor_test_fixtures::remove_member(&mut members[0], device).unwrap();
        for member in &mut members[1..] {
            apply_commit(member, &removal).unwrap();
        }
        let _ = apply_commit(&mut recovered, &removal);
        assert_ne!(
            ignoring_removal.epoch_authenticator(),
            members[0].epoch_authenticator()
        );
        let later = members[0]
            .as_committer_mut()
            .unwrap()
            .commit_refreshes(&[])
            .unwrap();
        for member in &mut members[1..] {
            apply_commit(member, later.commit()).unwrap();
        }
        assert!(apply_commit(&mut ignoring_removal, later.commit()).is_err());
        assert!(apply_commit(&mut recovered, later.commit()).is_err());
        assert_eq!(
            members[1].epoch_authenticator(),
            members[0].epoch_authenticator()
        );
    }
}

#[test]
fn backup_predating_its_own_leaf_refresh_cannot_bypass_forward_secrecy() {
    let mut members = create_n_member_group(
        GroupId::from_bytes([72; 32]),
        2,
        92,
        &vor_test_fixtures::clock(),
    );
    let saved = members[1].save_sealed(test_master_key()).unwrap();
    let device = members[1].device_id().unwrap();
    let refresh = members[1].propose_refresh().unwrap();
    let commit = members[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[(device, refresh)])
        .unwrap();
    apply_commit(&mut members[1], commit.commit()).unwrap();
    let mut restored = restore(&saved, 92, "obsolete leaf");
    assert!(apply_commit(&mut restored, commit.commit()).is_err());
    assert_ne!(
        restored.epoch_authenticator(),
        members[0].epoch_authenticator()
    );
}

#[test]
fn complete_member_checkpoint_preserves_catch_up_but_cannot_bypass_removal() {
    use vor_crypto::{device::DeviceSecrets, recovery::MemberCheckpoint};
    use vor_keys::MasterKey;
    let clock = vor_test_fixtures::clock();
    let mut members = create_n_member_group(GroupId::from_bytes([73; 32]), 3, 119, &clock);
    let keys = DeviceSecrets::derive_for(test_master_key(), &members[1]).unwrap();
    let device = members[1].device_id().unwrap();
    let generation = members[1].start_address_generation().unwrap();
    let owner = members[0].device_id().unwrap();
    let address = members[1]
        .contact_in(owner, &generation)
        .unwrap()
        .unwrap()
        .address();
    let refresh = members[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[])
        .unwrap();
    for member in &mut members[1..] {
        apply_commit(member, refresh.commit()).unwrap();
    }
    let wrong_generation = members[1].start_address_generation().unwrap();
    assert_ne!(
        members[1]
            .contact_in(owner, &wrong_generation)
            .unwrap()
            .unwrap()
            .address(),
        address
    );
    let backup_key = MasterKey::for_test(b"private backup key", b"member checkpoint").unwrap();
    let checkpoint =
        MemberCheckpoint::capture(&members[1], &keys, &generation, &backup_key).unwrap();
    assert!(MemberCheckpoint::capture(&members[0], &keys, &generation, &backup_key).is_err());
    assert!(checkpoint
        .restore(test_master_key(), provider(119, "wrong key", &clock))
        .is_err());
    let mut changed = checkpoint.as_bytes().to_vec();
    changed[20] ^= 1;
    assert!(MemberCheckpoint::from_bytes(changed)
        .unwrap()
        .restore(&backup_key, provider(119, "tampered", &clock))
        .is_err());
    let checkpoint = MemberCheckpoint::from_bytes(checkpoint.as_bytes().to_vec()).unwrap();
    let (mut recovered, restored_keys, restored_generation) = checkpoint
        .restore(&backup_key, provider(119, "recovered", &clock))
        .unwrap()
        .into_parts();
    assert_eq!(keys.public(), restored_keys.public());
    assert_eq!(
        recovered
            .contact_in(owner, &restored_generation)
            .unwrap()
            .unwrap()
            .address(),
        address
    );
    drop(members.remove(1));
    let added = admit(
        &mut members[0],
        vor_core::vault::MemberAccess::ReadWrite,
        provider(119, "new arrival", &clock),
    );
    apply_commit(&mut members[1], &added.commit).unwrap();
    apply_commit(&mut recovered, &added.commit).unwrap();
    assert_eq!(
        recovered.epoch_authenticator(),
        members[0].epoch_authenticator()
    );
    let removal = vor_test_fixtures::remove_member(&mut members[0], device).unwrap();
    apply_commit(&mut members[1], &removal).unwrap();
    // The restored adversary keeps every key and deliberately ignores removal.
    let later = members[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[])
        .unwrap();
    apply_commit(&mut members[1], later.commit()).unwrap();
    assert!(apply_commit(&mut recovered, later.commit()).is_err());
    assert_ne!(
        recovered.epoch_authenticator(),
        members[0].epoch_authenticator()
    );
}
