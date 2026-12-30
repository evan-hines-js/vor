//! MLS key refresh: a member proposes an update of its own leaf, the
//! membership authority commits every queued refresh together with its own
//! fresh path, and every member follows. A copy of a member's key material
//! taken before its refresh follows nothing after the commit that includes it.
use vor_crypto::{
    membership::{KeyRefresh, RefreshRefusal},
    CryptoError, GroupSession,
};
use vor_ids::{DeviceKey, GroupId};

fn device(session: &GroupSession) -> DeviceKey {
    session.device_id().expect("device")
}

fn capture(session: &GroupSession) -> vor_crypto::SealedState {
    session
        .save_sealed(vor_test_fixtures::test_master_key())
        .expect("seal session")
}

/// The session sealed in `sealed`, restored as a new process `label` would.
fn restore(sealed: &vor_crypto::SealedState, label: &str) -> GroupSession {
    GroupSession::load(
        vor_test_fixtures::test_master_key(),
        sealed,
        vor_test_fixtures::provider(5101, label, &vor_test_fixtures::clock()),
    )
    .expect("load session")
}

fn roundtrip(refresh: &KeyRefresh) -> KeyRefresh {
    borsh::from_slice(&borsh::to_vec(refresh).expect("encode")).expect("decode")
}

#[test]
fn every_member_follows_a_batched_refresh_commit() {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0x51; 32]),
        4,
        5111,
        &vor_test_fixtures::clock(),
    );
    let (owner, members) = sessions.split_first_mut().expect("owner");
    let epoch = owner.epoch();
    let refreshes: Vec<(DeviceKey, KeyRefresh)> = members[..2]
        .iter_mut()
        .map(|member| {
            let refresh = member.propose_refresh().expect("propose");
            assert_eq!(refresh.epoch(), epoch);
            (device(member), roundtrip(&refresh))
        })
        .collect();
    let batch = owner
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&refreshes)
        .expect("commit");
    assert_eq!(batch.decisions(), &[Ok(()), Ok(())]);
    assert_eq!(owner.epoch(), epoch.next().expect("next epoch"));
    for member in members.iter_mut() {
        vor_test_fixtures::apply_commit(member, batch.commit()).expect("follow");
        assert_eq!(member.epoch(), owner.epoch());
        assert_eq!(member.epoch_authenticator(), owner.epoch_authenticator());
    }
}

#[test]
fn the_owner_refreshes_its_own_leaf_with_no_member_refresh() {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0x52; 32]),
        2,
        5112,
        &vor_test_fixtures::clock(),
    );
    let owner_copy = restore(&capture(&sessions[0]), "owner-copy");
    let batch = sessions[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[])
        .expect("commit");
    assert_eq!(batch.decisions().len(), 0);
    vor_test_fixtures::apply_commit(&mut sessions[1], batch.commit()).expect("follow");
    assert_eq!(sessions[1].epoch(), sessions[0].epoch());
    // The owner's earlier leaf key no longer opens the new path.
    let mut owner_copy = owner_copy;
    assert!(vor_test_fixtures::apply_commit(&mut owner_copy, batch.commit()).is_err());
}

#[test]
fn key_material_captured_before_a_refresh_follows_nothing_after_its_commit() {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0x53; 32]),
        3,
        5113,
        &vor_test_fixtures::clock(),
    );
    let captured_member = capture(&sessions[1]);
    let captured_other = capture(&sessions[2]);
    let refresh = sessions[1].propose_refresh().expect("propose");
    // A copy taken after the proposal holds the new leaf key.
    let captured_after = capture(&sessions[1]);
    let member = device(&sessions[1]);
    let batch = sessions[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[(member, refresh)])
        .expect("commit");
    for session in &mut sessions[1..] {
        vor_test_fixtures::apply_commit(session, batch.commit()).expect("follow");
    }
    let mut before = restore(&captured_member, "before");
    assert!(vor_test_fixtures::apply_commit(&mut before, batch.commit()).is_err());
    assert_ne!(
        before.epoch_authenticator(),
        sessions[2].epoch_authenticator()
    );

    // Without its own refresh, a captured member keeps following.
    let mut other = restore(&captured_other, "other");
    vor_test_fixtures::apply_commit(&mut other, batch.commit()).expect("unrefreshed copy follows");
    assert_eq!(
        other.epoch_authenticator(),
        sessions[2].epoch_authenticator()
    );
    let mut after = restore(&captured_after, "after");
    vor_test_fixtures::apply_commit(&mut after, batch.commit())
        .expect("post-proposal copy follows");

    // The next refresh of that member shuts out the later copy too.
    let again = sessions[1].propose_refresh().expect("propose again");
    let batch = sessions[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[(member, again)])
        .expect("commit again");
    for session in &mut sessions[1..] {
        vor_test_fixtures::apply_commit(session, batch.commit()).expect("follow again");
    }
    assert!(vor_test_fixtures::apply_commit(&mut after, batch.commit()).is_err());
}

#[test]
fn a_refresh_survives_a_restart_of_the_proposing_member() {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0x54; 32]),
        2,
        5114,
        &vor_test_fixtures::clock(),
    );
    let refresh = sessions[1].propose_refresh().expect("propose");
    let mut restarted = restore(&capture(&sessions[1]), "restarted");
    let member = device(&restarted);
    let batch = sessions[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[(member, refresh)])
        .expect("commit");
    vor_test_fixtures::apply_commit(&mut restarted, batch.commit()).expect("follow");
    assert_eq!(
        restarted.epoch_authenticator(),
        sessions[0].epoch_authenticator()
    );
}

#[test]
fn the_owner_refuses_a_stale_refresh_and_one_for_another_leaf() {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0x55; 32]),
        3,
        5115,
        &vor_test_fixtures::clock(),
    );
    let stale = sessions[1].propose_refresh().expect("propose");
    let moved = sessions[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[])
        .expect("owner refresh");
    for session in &mut sessions[1..] {
        vor_test_fixtures::apply_commit(session, moved.commit()).expect("follow");
    }
    let fresh = sessions[1].propose_refresh().expect("propose");
    let others = sessions[2].propose_refresh().expect("propose");
    let member = device(&sessions[1]);
    let owner = device(&sessions[0]);
    let batch = sessions[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[
            (member, stale),
            // Another member's proposal relayed as this member's own.
            (member, others),
            (owner, fresh.clone()),
            (member, fresh.clone()),
            (member, fresh),
        ])
        .expect("commit");
    assert_eq!(
        batch.decisions(),
        &[
            Err(RefreshRefusal::Stale),
            Err(RefreshRefusal::Invalid),
            Err(RefreshRefusal::Invalid),
            Ok(()),
            Err(RefreshRefusal::Invalid),
        ]
    );
    let (owner, members) = sessions.split_first_mut().expect("owner");
    for session in members {
        vor_test_fixtures::apply_commit(session, batch.commit()).expect("follow");
        assert_eq!(session.epoch_authenticator(), owner.epoch_authenticator());
    }
}

#[test]
fn only_members_propose_and_only_the_authority_commits() {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0x56; 32]),
        2,
        5116,
        &vor_test_fixtures::clock(),
    );
    assert!(matches!(
        sessions[0].propose_refresh(),
        Err(CryptoError::NotCommitter)
    ));
    let _refresh = sessions[1].propose_refresh().expect("propose");
    assert!(matches!(
        sessions[1].as_committer_mut(),
        Err(CryptoError::NotCommitter)
    ));
}

#[test]
fn a_refresh_decodes_only_from_a_proposal() {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0x57; 32]),
        2,
        5117,
        &vor_test_fixtures::clock(),
    );
    let refresh = sessions[1].propose_refresh().expect("propose");
    let mut encoded = borsh::to_vec(&refresh).expect("encode");
    assert!(encoded.len() <= vor_crypto::membership::MAX_REFRESH_BYTES + 4);
    encoded.push(0);
    assert!(borsh::from_slice::<KeyRefresh>(&encoded).is_err());
    let commit = sessions[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[])
        .expect("commit");
    let not_a_proposal = borsh::to_vec(&commit.commit().to_vec()).expect("encode");
    assert!(borsh::from_slice::<KeyRefresh>(&not_a_proposal).is_err());
    let empty = borsh::to_vec(&Vec::<u8>::new()).expect("encode");
    assert!(borsh::from_slice::<KeyRefresh>(&empty).is_err());
}

/// A member that relays another member's proposal as its own is refused
/// before the owner processes anything, so the genuine refresh, offered
/// after the relay, still commits and every member follows.
#[test]
fn a_relayed_proposal_is_refused_and_the_genuine_refresh_still_commits() {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0x58; 32]),
        3,
        5118,
        &vor_test_fixtures::clock(),
    );
    let genuine = sessions[2].propose_refresh().expect("propose");
    let (relayer, owner_of) = (device(&sessions[1]), device(&sessions[2]));
    let batch = sessions[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[(relayer, genuine.clone()), (owner_of, genuine)])
        .expect("commit");
    assert_eq!(batch.decisions(), &[Err(RefreshRefusal::Invalid), Ok(())]);
    let (owner, members) = sessions.split_first_mut().expect("owner");
    for session in members {
        vor_test_fixtures::apply_commit(session, batch.commit()).expect("follow");
        assert_eq!(session.epoch_authenticator(), owner.epoch_authenticator());
    }
}
