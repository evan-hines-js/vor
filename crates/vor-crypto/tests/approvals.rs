//! The committer orders commits and the authority key approves each action
//! in them. Every member checks a received commit by one policy: an action
//! without an approval of exactly that action is refused everywhere, an
//! approval for another vault, request, device or level approves nothing,
//! and a replayed approval changes nothing. A member the authority names
//! the committer takes over from a lost one.
use vor_core::vault::{AccessLevel, MemberAccess};
use vor_core::EpochId;
use vor_crypto::approvals::{Action, Admission, Approval, ApprovalRequest, AuthoritySigner};
use vor_crypto::pairing::{DispatchWindow, JoinAttempt, VerifiedAccessRequest};
use vor_crypto::{CryptoError, Forgery, GroupSession, MembershipCommit, VersionLimit};
use vor_ids::GroupId;
use vor_test_fixtures::{apply_commit, removal};

const GROUP: GroupId = GroupId::from_bytes([0xD1; 32]);

fn vault(seed: u64) -> Vec<GroupSession> {
    vor_test_fixtures::create_n_member_group(GROUP, 3, seed, &vor_test_fixtures::clock())
}

/// Every session's epoch, to show a refused commit changed none of them.
fn epochs(sessions: &[GroupSession]) -> Vec<vor_core::EpochId> {
    sessions.iter().map(GroupSession::epoch).collect()
}

/// `commit` is refused by every member in `members`, each keeping its epoch.
fn refused_by_all(commit: &[u8], members: &mut [GroupSession], expected: fn(&CryptoError) -> bool) {
    let before = epochs(members);
    for member in members.iter_mut() {
        let refused = apply_commit(member, commit).expect_err("a member refuses the commit");
        assert!(expected(&refused), "{refused:?}");
    }
    assert_eq!(epochs(members), before);
}

fn invalid_approval(error: &CryptoError) -> bool {
    matches!(error, CryptoError::InvalidApproval)
}

/// A verified request from a joiner drawing from `label`, to `owner`'s
/// vault, with its join attempt.
fn request(owner: &GroupSession, seed: u64, label: &str) -> (VerifiedAccessRequest, JoinAttempt) {
    let invitation = owner
        .as_committer()
        .unwrap()
        .create_invitation(vor_test_fixtures::onion_address(1))
        .unwrap();
    let attempt = JoinAttempt::from_invitation(
        &invitation,
        DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(seed, label, &vor_test_fixtures::clock()),
    )
    .unwrap();
    let verified = owner
        .verify_access_request(attempt.request(), &invitation)
        .unwrap();
    (verified, attempt)
}

#[test]
fn an_action_without_its_approval_is_refused_by_every_member() {
    let mut sessions = vault(9101);
    let target = sessions[2].device_id().unwrap();
    let other = sessions[1].device_id().unwrap();
    let foreign = GroupId::from_bytes([0xD2; 32]);
    let stranger = vor_keys::MasterKey::for_test(b"another home", b"root").unwrap();
    let forged_key = AuthoritySigner::derive(stranger.authority_root(), GROUP);
    let stay = sessions[0].removal_of(target).unwrap();
    let Action::Remove { admitted, .. } = stay else {
        panic!("a removal");
    };
    assert_ne!(admitted, EpochId::FIRST);
    let unapproved: Vec<Vec<Approval>> = vec![
        Vec::new(),
        vec![removal(&sessions[0], other)],
        vec![vor_test_fixtures::approve(foreign, stay)],
        vec![forged_key
            .approve(&ApprovalRequest::new(GROUP, stay), None)
            .unwrap()],
        // The removal of a stay the target did not begin then.
        vec![vor_test_fixtures::approve(
            GROUP,
            Action::Remove {
                device: target,
                admitted: EpochId::FIRST,
            },
        )],
        vec![removal(&sessions[0], target), removal(&sessions[0], target)],
    ];
    for approvals in unapproved {
        let commit = sessions[0]
            .forged_commit(Forgery::Remove(target), &approvals)
            .unwrap();
        refused_by_all(&commit, &mut sessions[1..2], invalid_approval);
    }
    let epoch = sessions[0].epoch();
    for approval in [
        vor_test_fixtures::approve(foreign, stay),
        removal(&sessions[0], sessions[0].device_id().unwrap()),
    ] {
        assert!(sessions[0]
            .as_committer_mut()
            .unwrap()
            .remove_member(&approval)
            .is_err());
    }
    assert_eq!(sessions[0].epoch(), epoch);
    let approved = sessions[0]
        .forged_commit(Forgery::Remove(target), &[removal(&sessions[0], target)])
        .unwrap();
    apply_commit(&mut sessions[1], &approved).unwrap();
    assert!(!sessions[1].contains_device(target));
}

/// A reader's removal starts a generation under the chain its approval
/// names: a commit carrying an approval of that removal without the next
/// generation, or naming another chain or other readers than the commit
/// makes, approves nothing, and every member refuses it.
#[test]
fn a_commit_whose_generation_differs_from_its_approval_is_refused() {
    let mut sessions = vault(9103);
    let target = sessions[2].device_id().unwrap();
    let stay = sessions[0].removal_of(target).unwrap();
    let honest = removal(&sessions[0], target);
    let mut other_readers = honest.next().unwrap();
    other_readers.readers =
        vor_crypto::approvals::ReaderSet::of(std::collections::BTreeMap::default());
    let without = vor_test_fixtures::approve(GROUP, stay);
    let with_other_readers = vor_test_fixtures::authority(GROUP)
        .approve(&ApprovalRequest::new(GROUP, stay), Some(other_readers))
        .unwrap();
    for approval in [without, with_other_readers] {
        let commit = sessions[0]
            .forged_commit(Forgery::Remove(target), &[approval])
            .unwrap();
        refused_by_all(&commit, &mut sessions[1..2], invalid_approval);
    }
}

/// An approval that approves something else adds nothing: a commit that
/// carries one action's approval beside an unapproved second action is
/// refused, so a committer cannot ride a change in on another's approval.
#[test]
fn an_approval_covers_only_its_own_action() {
    let mut sessions = vault(9102);
    let target = sessions[2].device_id().unwrap();
    let change = vor_crypto::approvals::SettingsChange::VersionLimit(VersionLimit::AtMost(
        std::num::NonZeroU16::MIN,
    ));
    let settings = vor_test_fixtures::settings(&sessions[0], change);
    let commit = sessions[0]
        .forged_commit(
            Forgery::Remove(target),
            &[settings, removal(&sessions[0], target)],
        )
        .unwrap();
    // The other member refuses the extra approval; the device the commit
    // removes never applies its own removal.
    refused_by_all(&commit, &mut sessions[1..2], invalid_approval);
    refused_by_all(&commit, &mut sessions[2..], |error| {
        matches!(error, CryptoError::RemovesThisDevice)
    });
    let commit = sessions[0]
        .forged_commit(Forgery::Settings(change), &[removal(&sessions[0], target)])
        .unwrap();
    refused_by_all(&commit, &mut sessions[1..], invalid_approval);
}

#[test]
fn an_admission_approval_admits_only_its_request_at_its_level() {
    let mut sessions = vault(9103);
    let (first, attempt) = request(&sessions[0], 9103, "first");
    let (second, _) = request(&sessions[0], 9103, "second");
    let reader = vor_test_fixtures::admission(&first, MemberAccess::ReadOnly);
    let epoch = sessions[0].epoch();
    for (verified, approval) in [
        (&second, &reader),
        (
            &first,
            &vor_test_fixtures::approve(
                GroupId::from_bytes([0xD3; 32]),
                Action::Admit(Admission::of(&first, MemberAccess::ReadOnly)),
            ),
        ),
    ] {
        assert!(matches!(
            sessions[0]
                .as_committer_mut()
                .unwrap()
                .add_access_request(verified, approval),
            Err(CryptoError::InvalidApproval)
        ));
    }
    assert_eq!(sessions[0].epoch(), epoch);
    // A modified committer writes a higher level than the authority approved.
    let raised = sessions[0]
        .forged_commit(
            Forgery::Admit {
                request: &first,
                access: MemberAccess::ReadWrite,
                grant: &reader,
            },
            std::slice::from_ref(&reader),
        )
        .unwrap();
    refused_by_all(&raised, &mut sessions[1..], invalid_approval);
    // The approved level is the one every member records.
    let added = sessions[0]
        .as_committer_mut()
        .unwrap()
        .add_access_request(&first, &reader)
        .unwrap();
    for member in &mut sessions[1..] {
        apply_commit(member, added.commit()).unwrap();
        assert_eq!(
            member.member_level(attempt.device_id()).unwrap(),
            AccessLevel::Member(MemberAccess::ReadOnly)
        );
    }
}

#[test]
fn a_replayed_approval_changes_nothing() {
    let mut sessions = vault(9104);
    let limit = |most| {
        vor_crypto::approvals::SettingsChange::VersionLimit(VersionLimit::AtMost(
            std::num::NonZeroU16::new(most).unwrap(),
        ))
    };
    let first = vor_test_fixtures::settings(&sessions[0], limit(5));
    let commit = sessions[0]
        .as_committer_mut()
        .unwrap()
        .change_settings(&first)
        .unwrap();
    for member in &mut sessions[1..] {
        apply_commit(member, &commit).unwrap();
    }
    let second = vor_test_fixtures::settings(&sessions[0], limit(9));
    let commit = sessions[0]
        .as_committer_mut()
        .unwrap()
        .change_settings(&second)
        .unwrap();
    for member in &mut sessions[1..] {
        apply_commit(member, &commit).unwrap();
    }
    // The first approval replaces settings a later change replaced: the
    // committer refuses it, and so does every member a modified one sends
    // it to.
    let epoch = sessions[0].epoch();
    assert!(matches!(
        sessions[0]
            .as_committer_mut()
            .unwrap()
            .change_settings(&first),
        Err(CryptoError::InvalidApproval)
    ));
    assert_eq!(sessions[0].epoch(), epoch);
    let replay = sessions[0]
        .forged_commit(Forgery::Settings(limit(5)), std::slice::from_ref(&first))
        .unwrap();
    refused_by_all(&replay, &mut sessions[1..], invalid_approval);
    for session in &sessions {
        assert_eq!(
            session.version_limit(),
            VersionLimit::AtMost(std::num::NonZeroU16::new(9).unwrap())
        );
    }

    // A removal's approval ends the stay it names, once.
    let target = sessions[2].device_id().unwrap();
    let approval = removal(&sessions[0], target);
    let commit = sessions[0]
        .as_committer_mut()
        .unwrap()
        .remove_member(&approval)
        .unwrap();
    apply_commit(&mut sessions[1], &commit).unwrap();
    let epoch = sessions[0].epoch();
    assert!(sessions[0]
        .as_committer_mut()
        .unwrap()
        .remove_member(&approval)
        .is_err());
    assert_eq!(sessions[0].epoch(), epoch);
    assert!(sessions[0]
        .forged_commit(Forgery::Remove(target), &[approval])
        .is_err());
}

#[test]
fn an_admission_approval_admits_its_device_once() {
    let mut sessions = vault(9105);
    let (verified, attempt) = request(&sessions[0], 9105, "joiner");
    let approval = vor_test_fixtures::admission(&verified, MemberAccess::ReadWrite);
    sessions[0]
        .as_committer_mut()
        .unwrap()
        .add_access_request(&verified, &approval)
        .unwrap();
    let epoch = sessions[0].epoch();
    assert!(sessions[0]
        .as_committer_mut()
        .unwrap()
        .add_access_request(&verified, &approval)
        .is_err());
    let removed = vor_test_fixtures::remove_member(&mut sessions[0], attempt.device_id()).unwrap();
    assert_ne!(sessions[0].epoch(), epoch);
    let after_removal = sessions[0].epoch();
    assert!(sessions[0]
        .as_committer_mut()
        .unwrap()
        .add_access_request(&verified, &approval)
        .is_err());
    assert_eq!(sessions[0].epoch(), after_removal);
    assert!(!removed.is_empty());
}

/// The commit admitting `verified` at read-write under its own approval,
/// applied by every member after the committer.
fn admit_all(sessions: &mut [GroupSession], verified: &VerifiedAccessRequest) {
    let approval = vor_test_fixtures::admission(verified, MemberAccess::ReadWrite);
    let added = sessions[0]
        .as_committer_mut()
        .unwrap()
        .add_access_request(verified, &approval)
        .unwrap();
    for member in &mut sessions[1..] {
        apply_commit(member, added.commit()).unwrap();
    }
}

/// The commit removing the device `approval` names, applied by every
/// member after the committer.
fn remove_all(sessions: &mut [GroupSession], approval: &Approval) {
    let removed = sessions[0]
        .as_committer_mut()
        .unwrap()
        .remove_member(approval)
        .unwrap();
    for member in &mut sessions[1..] {
        apply_commit(member, &removed).unwrap();
    }
}

/// An admission approval admits its device for one stay. Once the device
/// is removed, a committer replaying the approval with a fresh request from
/// the same device is refused by every member: those that saw the removal,
/// and one that joined after it and holds no record of the device at all.
#[test]
fn a_removed_device_never_returns_on_its_old_admission_approval() {
    let mut sessions = vault(9109);
    let (verified, attempt) = request(&sessions[0], 9109, "returning");
    let device = attempt.device_id();
    let approval = vor_test_fixtures::admission(&verified, MemberAccess::ReadWrite);
    admit_all(&mut sessions, &verified);
    let ends = removal(&sessions[0], device);
    remove_all(&mut sessions, &ends);
    let later = vor_test_fixtures::admit_session(
        &mut sessions,
        MemberAccess::ReadWrite,
        vor_test_fixtures::provider(9109, "later", &vor_test_fixtures::clock()),
    );
    sessions.push(later);
    assert!(sessions
        .iter()
        .all(|session| !session.contains_device(device)));
    let (again, _) = request(&sessions[0], 9109, "returning");
    assert_eq!(again.device(), device);
    let replay = sessions[0]
        .forged_commit(
            Forgery::Admit {
                request: &again,
                access: MemberAccess::ReadWrite,
                grant: &approval,
            },
            std::slice::from_ref(&approval),
        )
        .unwrap();
    refused_by_all(&replay, &mut sessions[1..], invalid_approval);
    assert!(sessions
        .iter()
        .all(|session| !session.contains_device(device)));
}

/// A removal approval ends the stay it names. A device the authority
/// admits again after its removal begins a new stay, which the earlier
/// approval does not end, on the committer or on any member.
#[test]
fn a_removal_approval_ends_only_the_stay_it_names() {
    let mut sessions = vault(9110);
    let (first, attempt) = request(&sessions[0], 9110, "returning");
    let device = attempt.device_id();
    admit_all(&mut sessions, &first);
    let ends = removal(&sessions[0], device);
    remove_all(&mut sessions, &ends);
    let (again, _) = request(&sessions[0], 9110, "returning");
    admit_all(&mut sessions, &again);
    assert!(sessions
        .iter()
        .all(|session| session.contains_device(device)));
    let epoch = sessions[0].epoch();
    assert!(matches!(
        sessions[0].as_committer_mut().unwrap().remove_member(&ends),
        Err(CryptoError::InvalidApproval)
    ));
    assert_eq!(sessions[0].epoch(), epoch);
    let replay = sessions[0]
        .forged_commit(Forgery::Remove(device), std::slice::from_ref(&ends))
        .unwrap();
    refused_by_all(&replay, &mut sessions[1..], invalid_approval);
    assert!(sessions
        .iter()
        .all(|session| session.contains_device(device)));
}

#[test]
fn a_named_committer_replaces_a_lost_one_and_membership_resumes() {
    let mut sessions = vault(9106);
    let lost = sessions[0].device_id().unwrap();
    let next = sessions[1].device_id().unwrap();
    let named = vor_test_fixtures::committer(&sessions[1], next);
    // Only the named device may frame the commit carrying the approval.
    assert!(matches!(
        sessions[2].as_named_committer_mut(&named),
        Err(CryptoError::NotCommitter)
    ));
    let commit = sessions[1]
        .as_named_committer_mut(&named)
        .unwrap()
        .name_committer(&named)
        .unwrap();
    apply_commit(&mut sessions[2], &commit).unwrap();
    assert_eq!(sessions[1].committer(), next);
    assert_eq!(sessions[2].committer(), next);
    assert!(sessions[1].as_committer().is_ok());
    // The new committer removes the lost device, and the remaining member
    // follows it.
    let removed = vor_test_fixtures::remove_member(&mut sessions[1], lost).unwrap();
    apply_commit(&mut sessions[2], &removed).unwrap();
    assert!(!sessions[2].contains_device(lost));
    // The approval that named it names nobody again: the committer it
    // replaced was named at an earlier epoch.
    assert!(sessions[2].as_named_committer_mut(&named).is_err());
    let replay = sessions[1]
        .forged_commit(Forgery::Committer(next), std::slice::from_ref(&named))
        .unwrap();
    let decoded = MembershipCommit::decode(&replay).unwrap();
    assert!(matches!(
        decoded.apply(&mut sessions[2]),
        Err(CryptoError::InvalidApproval)
    ));
}

/// The lost committer that applies its replacement's commit holds no
/// committer operation from then on.
#[test]
fn a_replaced_committer_that_follows_holds_no_committer_operation() {
    let mut sessions = vault(9107);
    let next = sessions[2].device_id().unwrap();
    let named = vor_test_fixtures::committer(&sessions[2], next);
    let commit = sessions[2]
        .as_named_committer_mut(&named)
        .unwrap()
        .name_committer(&named)
        .unwrap();
    for member in &mut sessions[..2] {
        apply_commit(member, &commit).unwrap();
    }
    assert!(matches!(
        sessions[0].as_committer_mut(),
        Err(CryptoError::NotCommitter)
    ));
    let target = sessions[1].device_id().unwrap();
    let stale = sessions[0]
        .forged_commit(Forgery::Remove(target), &[removal(&sessions[0], target)])
        .unwrap();
    refused_by_all(&stale, &mut sessions[1..2], |error| {
        matches!(error, CryptoError::NotCommitter)
    });
}

#[test]
fn approvals_and_their_requests_round_trip_and_refuse_tampering() {
    let sessions = vault(9108);
    let request = ApprovalRequest::new(
        GROUP,
        Action::Committer {
            device: sessions[1].device_id().unwrap(),
            replaces: sessions[0].roster().committer_since(),
        },
    );
    assert_eq!(ApprovalRequest::decode(&request.encode()).unwrap(), request);
    let approval = vor_test_fixtures::authority(GROUP)
        .approve(&request, None)
        .unwrap();
    let decoded = Approval::decode(&approval.encode()).unwrap();
    assert_eq!(decoded, approval);
    decoded.verify(GROUP, sessions[0].authority()).unwrap();
    let mut tampered = approval.encode();
    let last = tampered.len() - 2;
    tampered[last] ^= 1;
    assert!(Approval::decode(&tampered)
        .and_then(|approval| approval.verify(GROUP, sessions[0].authority()))
        .is_err());
    assert!(ApprovalRequest::decode(&[0; vor_crypto::approvals::MAX_APPROVAL_BYTES + 1]).is_err());
    assert_eq!(
        vor_test_fixtures::authority(GROUP).public(),
        sessions[2].authority()
    );
}

/// A retention period is a settings change like any other: it travels as
/// its encoding, only whole days from 1 to the maximum decode, every
/// member refuses a commit setting it without the authority's approval,
/// and an approved one reaches every member.
#[test]
fn a_retention_change_round_trips_and_only_the_authority_approves_it() {
    use vor_crypto::approvals::SettingsChange;
    use vor_crypto::{Retention, RetentionDays, MAX_RETENTION_DAYS};
    assert!(RetentionDays::new(0).is_none());
    assert!(RetentionDays::new(MAX_RETENTION_DAYS + 1).is_none());
    let days = RetentionDays::new(30).unwrap();
    assert_eq!(days.get(), 30);
    let change = SettingsChange::Retention(Retention::Days(days));
    let mut sessions = vault(9109);
    let request = ApprovalRequest::new(
        GROUP,
        Action::Settings {
            change,
            replaces: sessions[0].roster().settings_since(),
        },
    );
    let encoded = request.encode();
    assert_eq!(ApprovalRequest::decode(&encoded).unwrap(), request);
    let at = encoded
        .windows(2)
        .rposition(|window| window == 30u16.to_le_bytes())
        .unwrap();
    for forged in [0, MAX_RETENTION_DAYS + 1, u16::MAX] {
        let mut invalid = encoded.clone();
        invalid[at..at + 2].copy_from_slice(&forged.to_le_bytes());
        assert!(ApprovalRequest::decode(&invalid).is_err(), "{forged} days");
    }
    let mut unknown = encoded.clone();
    unknown[at - 1] = 2;
    assert!(ApprovalRequest::decode(&unknown).is_err(), "an unknown tag");

    let unapproved = sessions[0]
        .forged_commit(Forgery::Settings(change), &[])
        .unwrap();
    refused_by_all(&unapproved, &mut sessions[1..], invalid_approval);
    let approval = vor_test_fixtures::settings(&sessions[0], change);
    let commit = sessions[0]
        .as_committer_mut()
        .unwrap()
        .change_settings(&approval)
        .unwrap();
    for member in &mut sessions[1..] {
        apply_commit(member, &commit).unwrap();
    }
    for session in &sessions {
        assert_eq!(session.retention(), Retention::Days(days));
        assert_eq!(session.version_limit(), VersionLimit::Unlimited);
    }
}

/// A removed authority can follow exactly the same policy changes without
/// retaining MLS secrets. Replayed transitions cannot advance its checkpoint.
#[test]
fn policy_evidence_follows_the_same_approved_transition_as_mls() {
    let mut sessions = vault(9112);
    let before = sessions[0].roster().clone();
    let change = vor_crypto::approvals::SettingsChange::VersionLimit(VersionLimit::AtMost(
        std::num::NonZeroU16::MIN,
    ));
    let approval = vor_test_fixtures::settings(&sessions[0], change);
    let encoded = sessions[0]
        .as_committer_mut()
        .unwrap()
        .change_settings(&approval)
        .unwrap();
    let commit = MembershipCommit::decode(&encoded).unwrap();
    let advanced = commit.advance_roster(&before).unwrap();
    assert!(advanced == *sessions[0].roster());
    for member in &mut sessions[1..] {
        apply_commit(member, &encoded).unwrap();
        assert!(advanced == *member.roster());
    }
    assert!(commit.advance_roster(&advanced).is_err());
    let unapproved = sessions[0]
        .forged_commit(
            Forgery::Settings(vor_crypto::approvals::SettingsChange::VersionLimit(
                VersionLimit::Unlimited,
            )),
            &[],
        )
        .unwrap();
    assert!(MembershipCommit::decode(&unapproved)
        .unwrap()
        .advance_roster(&advanced)
        .is_err());
}
