//! One lifecycle for each invitation the owner keeps: open, then bound to
//! the one request that redeemed it, then ended by admission, departure, the
//! owner's cancellation, or the bound lifetime. A bound invitation keeps
//! answering its own joiner past the open lifetime, and every ending but
//! admission frees its slot.
//!
//! A request stays bound and unadmitted here because its admission's commit
//! fails while the owner's `CommitArchive` fault point is armed.
use std::{sync::Arc, time::Duration};
use vor_core::vault::MemberAccess;
use vor_crypto::connection::ConnectionError;
use vor_crypto::pairing::{
    AccessRequestState, JoinAttempt, SignedAccessRequest, INVITATION_LIFETIME_SECONDS,
};
use vor_ids::GroupId;
use vor_sim::Clock;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_vault::{
    connection::PeerError,
    pairing::{AccessPoll, MAX_OPEN_INVITATIONS},
    plan::Served,
    Vault,
};

const BOUND_LIFETIME: Duration = vor_vault::pairing::BOUND_INVITATION_LIFETIME;
const GROUP: GroupId = GroupId::from_bytes([37; 32]);

struct World {
    _dir: vor_test_fixtures::TemporaryStorageDir,
    owner: Vault,
    fault: rusqlite::Connection,
    clock: Arc<Clock>,
}

fn world(seed: u64) -> World {
    let dir = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let path = dir.path().join("owner.db");
    let owner = vor_test_fixtures::owner_vault(
        &path,
        GROUP,
        vor_test_fixtures::provider(seed, "owner", &clock),
    );
    let fault = raw_store(&path, vor_test_fixtures::test_master_key(), GROUP).unwrap();
    World {
        _dir: dir,
        owner,
        fault,
        clock,
    }
}

impl World {
    /// Every admission fails from now on, until [`Self::admit_again`].
    fn hold_admissions(&self) {
        FaultPoint::CommitArchive.arm(&self.fault).unwrap();
    }

    fn admit_again(&self) {
        FaultPoint::CommitArchive.disarm(&self.fault).unwrap();
    }

    /// `attempt`'s request, recorded and bound to its invitation, with its
    /// admission failing.
    fn bind(&mut self, attempt: &JoinAttempt, request: &SignedAccessRequest) {
        self.hold_admissions();
        assert!(vor_test_fixtures::approve_and_poll(&mut self.owner, attempt, request).is_err());
        assert!(self.queued(request));
    }

    /// A joiner whose request is bound to its invitation and not admitted.
    fn bound_joiner(&mut self, seed: u64) -> JoinAttempt {
        let attempt = vor_test_fixtures::invited_attempt(
            &mut self.owner,
            &vor_test_fixtures::policy(MemberAccess::ReadOnly),
            vor_test_fixtures::provider(seed, "joiner", &self.clock),
        );
        self.bind(&attempt, attempt.request());
        attempt
    }

    /// Every slot held by a bound joiner.
    fn fill_with_bound_joiners(&mut self, seed: u64) -> Vec<JoinAttempt> {
        let joiners: Vec<_> = (0..MAX_OPEN_INVITATIONS)
            .map(|index| self.bound_joiner(seed + index))
            .collect();
        assert!(matches!(
            self.owner
                .create_invitation(&vor_test_fixtures::policy(MemberAccess::ReadWrite)),
            Err(vor_vault::VaultError::TooManyInvitations)
        ));
        joiners
    }

    /// Whether the owner holds `request` approved and not yet admitted.
    fn queued(&self, request: &SignedAccessRequest) -> bool {
        self.owner
            .access()
            .unwrap()
            .access_requests()
            .unwrap()
            .iter()
            .any(|state| {
                matches!(state, AccessRequestState::ApprovedQueued(_))
                    && state.request().id() == request.id()
            })
    }

    fn served_invitations(&self) -> Vec<vor_crypto::pairing::InvitationId> {
        vor_test_fixtures::served(&self.owner)
            .into_iter()
            .filter_map(|(_, _, served)| match served {
                Served::Invitation(id) => Some(id),
                Served::Generation(_) => None,
            })
            .collect()
    }
}

fn ended(poll: &Result<AccessPoll, PeerError>) -> bool {
    matches!(poll, Ok(AccessPoll::Ended))
}

fn refused(poll: &Result<AccessPoll, PeerError>) -> bool {
    matches!(
        poll,
        Err(PeerError::Authentication(ConnectionError::Unauthorized))
    )
}

/// A first message to the address of an invitation the owner no longer
/// keeps: the owner has no pre-shared key for it, so it cannot even read
/// the message and answers nothing, as for any undecryptable one.
fn unread(poll: &Result<AccessPoll, PeerError>) -> bool {
    matches!(poll, Err(PeerError::Protocol))
}

/// The owner cancels a bound request that has not been admitted: the
/// request is refused, the joiner hears only that its invitation ended, and
/// the slot frees.
#[test]
fn the_owner_cancels_a_bound_request_and_frees_its_slot() {
    let mut world = world(3721);
    let joiners = world.fill_with_bound_joiners(3730);
    let cancelled = &joiners[3];
    world
        .owner
        .access_mut()
        .unwrap()
        .cancel_invitation(cancelled.request().invitation().id())
        .unwrap();
    world.admit_again();
    assert!(ended(&vor_test_fixtures::approve_and_poll(
        &mut world.owner,
        cancelled,
        cancelled.request()
    )));
    world
        .owner
        .create_invitation(&vor_test_fixtures::policy(MemberAccess::ReadWrite))
        .expect("a cancelled request keeps holding its invitation slot");
    assert!(world
        .owner
        .access()
        .unwrap()
        .access_requests()
        .unwrap()
        .iter()
        .all(|state| state.request().id() != cancelled.request().id()));
    assert_eq!(world.owner.epoch().get(), 0);
    // The other joiners stay bound.
    assert!(world.queued(joiners[4].request()));
}

/// A bound request that is never admitted frees its slot at the bound
/// lifetime.
#[test]
fn bound_requests_end_at_the_bound_lifetime() {
    let mut world = world(3741);
    let joiners = world.fill_with_bound_joiners(3750);
    assert!(world
        .clock
        .advance(BOUND_LIFETIME.checked_sub(Duration::from_secs(1)).unwrap()));
    assert!(world
        .served_invitations()
        .contains(&joiners[0].request().invitation().id()));
    assert!(world.queued(joiners[0].request()));
    assert!(world.clock.advance(Duration::from_secs(1)));
    world
        .owner
        .create_invitation(&vor_test_fixtures::policy(MemberAccess::ReadWrite))
        .expect("a bound request outlived the bound lifetime");
    world.admit_again();
    assert!(unread(&vor_test_fixtures::approve_and_poll(
        &mut world.owner,
        &joiners[0],
        joiners[0].request()
    )));
    assert_eq!(world.owner.epoch().get(), 0);
}

/// A bound request is admitted after the open invitation lifetime: its
/// bound invitation is still hosted and answered, and the joiner collects
/// its grant.
#[test]
fn a_bound_request_is_admitted_past_the_open_lifetime() {
    let mut world = world(3761);
    let joiner = world.bound_joiner(3762);
    let unused = world
        .owner
        .create_invitation(&vor_test_fixtures::policy(MemberAccess::ReadOnly))
        .unwrap();
    assert!(world
        .clock
        .advance(Duration::from_secs(INVITATION_LIFETIME_SECONDS + 3600)));
    world
        .owner
        .access_mut()
        .unwrap()
        .expire_invitations()
        .unwrap();
    assert_eq!(
        world.served_invitations(),
        [joiner.request().invitation().id()],
        "only the bound invitation outlives the open lifetime"
    );
    assert_ne!(unused.id(), joiner.request().invitation().id());
    world.admit_again();
    let AccessPoll::Granted(grant) =
        vor_test_fixtures::approve_and_poll(&mut world.owner, &joiner, joiner.request())
            .expect("the bound invitation stopped answering its own joiner")
    else {
        panic!("a bound request is admitted")
    };
    let (session, _) = joiner.accept(&grant).unwrap();
    assert_eq!(
        session.member_level(session.device_id().unwrap()).unwrap(),
        vor_core::vault::AccessLevel::Member(MemberAccess::ReadOnly)
    );
}

/// A bound invitation answers only the request that redeemed it.
#[test]
fn a_bound_invitation_answers_only_its_own_request() {
    let mut world = world(3771);
    let invitation = world
        .owner
        .create_invitation(&vor_test_fixtures::policy(MemberAccess::ReadOnly))
        .unwrap();
    let attempt = |seed| {
        JoinAttempt::from_invitation(
            &invitation,
            vor_crypto::pairing::DispatchWindow::IMMEDIATE,
            vor_test_fixtures::test_master_key(),
            vor_test_fixtures::provider(seed, "holder", &world.clock),
        )
        .unwrap()
    };
    let first = attempt(3772);
    let second = attempt(3773);
    world.bind(&first, first.request());
    world.admit_again();
    assert!(
        vor_test_fixtures::approve_and_poll(&mut world.owner, &second, second.request()).is_err()
    );
    assert!(!world.queued(second.request()));
    assert!(matches!(
        vor_test_fixtures::approve_and_poll(&mut world.owner, &first, first.request()).unwrap(),
        AccessPoll::Granted(_)
    ));
}

/// An admitted member's invitation ends only through that member: the
/// owner cannot cancel it.
#[test]
fn admitted_requests_are_not_cancelled() {
    let mut world = world(3781);
    let joiner = world.bound_joiner(3782);
    let invitation = joiner.request().invitation().id();
    world.admit_again();
    let AccessPoll::Granted(_) =
        vor_test_fixtures::approve_and_poll(&mut world.owner, &joiner, joiner.request()).unwrap()
    else {
        panic!("a bound request is admitted")
    };
    assert!(matches!(
        world
            .owner
            .access_mut()
            .and_then(|grant| grant.cancel_invitation(invitation)),
        Err(vor_vault::VaultError::InvitationAdmitted)
    ));
    assert!(world.served_invitations().contains(&invitation));
}

/// A joiner whose bound invitation the owner cancelled hears exactly that,
/// on the invitation's own service, until the joiner's own clock would tell
/// it: one bound lifetime past the signed expiry. Then the address goes. The
/// cancelled invitation holds no slot.
#[test]
fn a_joiner_hears_that_its_cancelled_invitation_ended() {
    let mut world = world(3801);
    let joiners = world.fill_with_bound_joiners(3810);
    let cancelled = &joiners[0];
    let invitation = cancelled.request().invitation().id();
    world
        .owner
        .access_mut()
        .unwrap()
        .cancel_invitation(invitation)
        .unwrap();
    world.admit_again();
    assert!(ended(&vor_test_fixtures::approve_and_poll(
        &mut world.owner,
        cancelled,
        cancelled.request()
    )));
    assert!(world.served_invitations().contains(&invitation));
    world
        .owner
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .expect("an ended invitation keeps holding its slot");
    let signed_expiry = Duration::from_secs(INVITATION_LIFETIME_SECONDS);
    assert!(world.clock.advance(
        (signed_expiry + BOUND_LIFETIME)
            .checked_sub(Duration::from_secs(1))
            .unwrap()
    ));
    world
        .owner
        .access_mut()
        .unwrap()
        .expire_invitations()
        .unwrap();
    assert!(ended(&vor_test_fixtures::approve_and_poll(
        &mut world.owner,
        cancelled,
        cancelled.request()
    )));
    assert!(world.clock.advance(Duration::from_secs(1)));
    world
        .owner
        .access_mut()
        .unwrap()
        .expire_invitations()
        .unwrap();
    assert!(!world.served_invitations().contains(&invitation));
    assert!(unread(&vor_test_fixtures::approve_and_poll(
        &mut world.owner,
        cancelled,
        cancelled.request()
    )));
}

/// An invitation that ends because its time ran out leaves no marker: its
/// joiner tells that from the signed expiry on its own clock.
#[test]
fn an_invitation_that_lapses_leaves_no_marker() {
    let mut world = world(3861);
    let lapsed = world.bound_joiner(3862);
    let invitation = lapsed.request().invitation().id();
    assert!(world.clock.advance(BOUND_LIFETIME));
    world
        .owner
        .access_mut()
        .unwrap()
        .expire_invitations()
        .unwrap();
    assert!(!world.served_invitations().contains(&invitation));
    world.admit_again();
    assert!(unread(&vor_test_fixtures::approve_and_poll(
        &mut world.owner,
        &lapsed,
        lapsed.request()
    )));
}

/// The ended marker answers only the request that held the invitation: any
/// other request naming it is refused like a stranger.
#[test]
fn an_ended_invitation_answers_only_its_own_request() {
    let mut world = world(3821);
    let invitation = world
        .owner
        .create_invitation(&vor_test_fixtures::policy(MemberAccess::ReadOnly))
        .unwrap();
    let attempt = |seed| {
        JoinAttempt::from_invitation(
            &invitation,
            vor_crypto::pairing::DispatchWindow::IMMEDIATE,
            vor_test_fixtures::test_master_key(),
            vor_test_fixtures::provider(seed, "holder", &world.clock),
        )
        .unwrap()
    };
    let first = attempt(3822);
    let second = attempt(3823);
    world.bind(&first, first.request());
    world
        .owner
        .access_mut()
        .unwrap()
        .cancel_invitation(invitation.id())
        .unwrap();
    world.admit_again();
    assert!(refused(&vor_test_fixtures::approve_and_poll(
        &mut world.owner,
        &second,
        second.request()
    )));
    assert!(ended(&vor_test_fixtures::approve_and_poll(
        &mut world.owner,
        &first,
        first.request()
    )));
}

/// An unused invitation that is cancelled leaves no marker: nobody held it.
#[test]
fn a_cancelled_unused_invitation_leaves_no_marker() {
    let mut world = world(3831);
    let invitation = world
        .owner
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    world
        .owner
        .access_mut()
        .unwrap()
        .cancel_invitation(invitation.id())
        .unwrap();
    assert!(!world.served_invitations().contains(&invitation.id()));
    assert!(matches!(
        world
            .owner
            .access_mut()
            .and_then(|grant| grant.cancel_invitation(invitation.id())),
        Err(vor_vault::VaultError::InvitationEnded)
    ));
}

/// At most `MAX_OPEN_INVITATIONS` ended markers exist, however many requests
/// end; once that many are kept, a further ending leaves its joiner to its
/// own clock, and every marker kept stays.
#[test]
fn ended_markers_are_bounded() {
    let mut world = world(3841);
    let joiners: Vec<_> = (0..2 * MAX_OPEN_INVITATIONS)
        .map(|index| {
            let joiner = world.bound_joiner(3850 + index);
            world
                .owner
                .access_mut()
                .unwrap()
                .cancel_invitation(joiner.request().invitation().id())
                .unwrap();
            joiner
        })
        .collect();
    assert_eq!(
        u64::try_from(world.served_invitations().len()).unwrap(),
        MAX_OPEN_INVITATIONS
    );
    let (kept, unmarked) = joiners.split_at(usize::try_from(MAX_OPEN_INVITATIONS).unwrap());
    for joiner in kept {
        assert!(ended(&vor_test_fixtures::approve_and_poll(
            &mut world.owner,
            joiner,
            joiner.request()
        )));
    }
    for joiner in unmarked {
        assert!(unread(&vor_test_fixtures::approve_and_poll(
            &mut world.owner,
            joiner,
            joiner.request()
        )));
    }
}

/// New invitations never take the place of a marker its joiner still
/// needs: with every slot taken again, the cancelled joiner still hears that
/// its invitation ended.
#[test]
fn a_new_invitation_never_evicts_a_marker_still_needed() {
    let mut world = world(3881);
    let first = world.bound_joiner(3882);
    let cancelled = first.request().invitation().id();
    world
        .owner
        .access_mut()
        .unwrap()
        .cancel_invitation(cancelled)
        .unwrap();
    assert!(world.clock.advance(Duration::from_secs(1)));
    for index in 0..MAX_OPEN_INVITATIONS {
        world.bound_joiner(3890 + index);
    }
    assert!(matches!(
        world.owner.create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite
        )),
        Err(vor_vault::VaultError::TooManyInvitations)
    ));
    assert!(world.served_invitations().contains(&cancelled));
    assert_eq!(
        u64::try_from(world.served_invitations().len()).unwrap(),
        MAX_OPEN_INVITATIONS + 1
    );
    assert!(ended(&vor_test_fixtures::approve_and_poll(
        &mut world.owner,
        &first,
        first.request()
    )));
}
