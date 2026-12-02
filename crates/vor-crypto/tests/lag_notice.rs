//! The committer's lag notice: every member keeps one only when the
//! vault's current committer signed it at the member's own epoch, naming
//! current devices other than the committer, once each, below the vault's
//! latest removal.
use vor_crypto::lag::{SignedLagNotice, Unseen};
use vor_crypto::GroupSession;
use vor_ids::GroupId;

const GROUP: GroupId = GroupId::from_bytes([0xE7; 32]);

/// Four sessions, the owner committing the removal of the fourth, which the
/// third has not applied.
fn removed() -> (Vec<GroupSession>, vor_ids::DeviceKey) {
    let mut sessions =
        vor_test_fixtures::create_n_member_group(GROUP, 4, 7201, &vor_test_fixtures::clock());
    let removed = sessions[3].device_id().unwrap();
    let commit = vor_test_fixtures::remove_member(&mut sessions[0], removed).unwrap();
    vor_test_fixtures::apply_commit(&mut sessions[1], &commit).unwrap();
    (sessions, removed)
}

fn notice(
    session: &GroupSession,
    sequence: u64,
    behind: &[(vor_ids::DeviceKey, vor_core::EpochId)],
) -> SignedLagNotice {
    session
        .as_committer()
        .unwrap()
        .lag_notice(sequence, behind.iter().copied())
        .unwrap()
}

#[test]
fn a_member_keeps_only_its_committers_notice_at_its_epoch() {
    let (sessions, removed) = removed();
    let lagging = sessions[2].device_id().unwrap();
    let floor = sessions[2].epoch();
    let honest = notice(&sessions[0], 0, &[(lagging, floor)]);
    let checked = sessions[1].verify_lag_notice(&honest).unwrap();
    assert_eq!(checked.behind(), [(lagging, floor)]);
    assert_eq!(
        sessions[1].unseen_removals(floor),
        Some(Unseen::Removals([removed].into()))
    );
    assert_eq!(sessions[1].unseen_removals(sessions[1].epoch()), None);
    // The lagging device, at an earlier epoch, keeps none.
    assert!(sessions[2].verify_lag_notice(&honest).is_err());
    let committer = sessions[0].device_id().unwrap();
    let refused = [
        // Naming the committer itself.
        notice(&sessions[0], 1, &[(committer, floor)]),
        // Naming the removed device.
        notice(&sessions[0], 1, &[(removed, floor)]),
        // A device that applied the removal.
        notice(&sessions[0], 1, &[(lagging, sessions[0].epoch())]),
    ];
    for signed in &refused {
        assert!(sessions[1].verify_lag_notice(signed).is_err());
    }
    let bytes = honest.encode();
    let mut changed = bytes.clone();
    let at = changed.len() - 1;
    changed[at] ^= 1;
    let changed = SignedLagNotice::decode(&changed).unwrap();
    assert!(sessions[1].verify_lag_notice(&changed).is_err());
    assert_eq!(SignedLagNotice::decode(&bytes).unwrap(), honest);
    // Another vault's committer signs nothing this vault keeps.
    let other = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0xE8; 32]),
        1,
        7202,
        &vor_test_fixtures::clock(),
    );
    assert!(sessions[1]
        .verify_lag_notice(&notice(&other[0], 0, &[]))
        .is_err());
}
