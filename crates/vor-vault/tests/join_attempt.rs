use std::sync::Arc;
use vor_crypto::{
    pairing::{JoinAttempt, SignedAccessGrant},
    GroupSession,
};
use vor_ids::GroupId;
use vor_sim::Clock;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_vault::{local::LocalVault, pairing::AccessPoll, Vault};

/// A join attempt from an invitation signed directly by an MLS owner
/// session, below the vault layer.
fn session_attempt(owner: &GroupSession, provider: vor_crypto::Provider) -> JoinAttempt {
    let invitation = owner
        .as_committer()
        .expect("membership authority")
        .create_invitation(vor_test_fixtures::onion_address(250))
        .unwrap();
    JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        provider,
    )
    .unwrap()
}

/// Whether `owner` holds `request` approved and bound to its invitation,
/// not yet admitted.
fn queued(owner: &Vault, request: vor_crypto::pairing::AccessRequestId) -> bool {
    owner
        .access()
        .unwrap()
        .access_requests()
        .unwrap()
        .iter()
        .any(|state| {
            matches!(
                state,
                vor_crypto::pairing::AccessRequestState::ApprovedQueued(_)
            ) && state.request().id() == request
        })
}

/// `grant` admits only `attempt`: never changed, never another joining
/// device, and never the same identity invited by another owner of `group`.
fn grant_admits_only_its_own_attempt(
    owner: &mut Vault,
    attempt: &JoinAttempt,
    grant: &SignedAccessGrant,
    group: GroupId,
) {
    let mut tampered = grant.encode();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(attempt
        .accept(&SignedAccessGrant::decode(&tampered).unwrap())
        .is_err());
    let foreign = vor_test_fixtures::invitation_attempt(
        owner,
        vor_test_fixtures::provider(1404, "join-attempt", &vor_test_fixtures::clock()),
    );
    assert!(foreign.accept(grant).is_err());
    // The same joining identity, invited by a different owner of the same group id.
    let impostor = GroupSession::create(
        vor_test_fixtures::identity(
            group,
            vor_test_fixtures::provider(1408, "join-attempt", &vor_test_fixtures::clock()),
        ),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let wrong_authority = session_attempt(
        &impostor,
        vor_test_fixtures::provider(1402, "join-attempt", &vor_test_fixtures::clock()),
    );
    assert_eq!(wrong_authority.device_id(), attempt.device_id());
    assert!(wrong_authority.accept(grant).is_err());
}

#[test]
fn restart_and_failed_install_retain_the_exact_request_and_joining_identity() {
    let dir = vor_test_fixtures::vault_directory();
    let group = GroupId::from_bytes([61; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = Vault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::identity(
            group,
            vor_test_fixtures::provider(1401, "join-attempt", &vor_test_fixtures::clock()),
        ),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let attempt = vor_test_fixtures::invitation_attempt(
        &mut owner,
        vor_test_fixtures::provider(1402, "join-attempt", &vor_test_fixtures::clock()),
    );
    let request = attempt.request().clone();
    let checkpoint = attempt.save_sealed(&key).unwrap();
    drop(attempt);
    let attempt = JoinAttempt::load(
        &key,
        &checkpoint,
        vor_test_fixtures::provider(1403, "join-attempt", &vor_test_fixtures::clock()),
    )
    .unwrap();
    assert_eq!(attempt.request().encode(), request.encode());
    let id = request.id();
    assert!(
        owner
            .access()
            .and_then(|grant| grant.access_grant(id))
            .is_err(),
        "an unrecorded request has no grant"
    );
    let AccessPoll::Granted(grant) =
        vor_test_fixtures::approve_and_poll(&mut owner, &attempt, &request).unwrap()
    else {
        panic!("a invitation admits")
    };
    assert_eq!(
        owner.access().unwrap().access_grant(id).unwrap().encode(),
        grant.encode()
    );
    grant_admits_only_its_own_attempt(&mut owner, &attempt, &grant, group);
    let (joined, _) = attempt.accept(&grant).unwrap();
    assert_eq!(joined.device_id().unwrap(), attempt.device_id());
    assert_eq!(joined.group_id(), group);
    let joined_id = joined.device_id().unwrap();
    let reload = |label: &str| {
        JoinAttempt::load(
            &key,
            &checkpoint,
            vor_test_fixtures::provider(1406, label, &vor_test_fixtures::clock()),
        )
        .unwrap()
    };
    let occupied = dir.path().join("occupied.db");
    std::fs::write(&occupied, b"existing file").unwrap();
    assert!(LocalVault::from_join_attempt(&occupied, key.clone(), reload("occupied")).is_err());
    // Joining must consume a staged identity, never the durable retry material.
    drop(attempt);
    let retry = reload("retry");
    let (joined, _) = retry
        .accept(&SignedAccessGrant::decode(&grant.encode()).unwrap())
        .unwrap();
    assert_eq!(joined.device_id().unwrap(), joined_id);
    let path = dir.path().join("joined.db");
    let mut local = LocalVault::from_join_attempt(&path, key.clone(), retry).unwrap();
    let lease = local.join_lease().unwrap();
    local
        .install_access_for(&lease, &SignedAccessGrant::decode(&grant.encode()).unwrap())
        .unwrap();
    drop(local);
    let reopened = Vault::open(
        &path,
        group,
        key,
        vor_test_fixtures::provider(1407, "join-attempt", &vor_test_fixtures::clock()),
    )
    .unwrap();
    assert_eq!(reopened.device_id().unwrap(), joined_id);
    assert_eq!(reopened.epoch(), owner.epoch());
    vor_test_fixtures::remove(&mut owner, joined_id);
    assert!(
        owner
            .access()
            .and_then(|grant| grant.access_grant(id))
            .is_err(),
        "removed recipients cannot fetch approval again"
    );
    let mut trailing = grant.encode();
    trailing.push(0);
    assert!(SignedAccessGrant::decode(&trailing).is_err());
}

/// A granted request's invitation keeps redelivering the same grant to its
/// joiner until the bound lifetime; an unused invitation answers no one
/// past its open lifetime, and a bound request its owner never admitted ends
/// at the bound lifetime.
#[test]
fn a_grant_is_redelivered_until_the_bound_lifetime() {
    use vor_crypto::pairing::SignedAccessRequest;
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let clock = vor_test_fixtures::clock();
    let make = |label: &str| vor_test_fixtures::provider(1901, label, &clock);
    let group = GroupId::from_bytes([91; 32]);
    let path = dir.path().join("owner.db");
    let mut owner = Vault::create(
        &path,
        key.clone(),
        vor_test_fixtures::identity(group, make("owner")),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let attempt = vor_test_fixtures::invitation_attempt(&mut owner, make("reader"));
    let request = attempt.request().clone();
    let AccessPoll::Granted(original) =
        vor_test_fixtures::approve_and_poll(&mut owner, &attempt, &request).unwrap()
    else {
        panic!("a invitation admits")
    };
    let pending = vor_test_fixtures::invited_attempt(
        &mut owner,
        &vor_test_fixtures::policy(vor_core::vault::MemberAccess::ReadOnly),
        make("pending"),
    );
    // The owner binds the pending request's invitation, and every admission
    // of it fails.
    let fault = raw_store(&path, &key, group).unwrap();
    FaultPoint::CommitArchive.arm(&fault).unwrap();
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &pending, pending.request()).is_err());
    assert!(queued(&owner, pending.request().id()));
    let late = vor_test_fixtures::invitation_attempt(&mut owner, make("late"));
    let bound = vor_vault::pairing::BOUND_INVITATION_LIFETIME;
    assert!(clock.advance(
        bound
            .checked_sub(std::time::Duration::from_secs(3600))
            .unwrap()
    ));
    drop(owner);
    let mut owner = Vault::open(&path, group, key.clone(), make("restarted")).unwrap();
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &late, late.request()).is_err());
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &pending, pending.request()).is_err());
    assert!(queued(&owner, pending.request().id()));
    let AccessPoll::Granted(grant) =
        vor_test_fixtures::approve_and_poll(&mut owner, &attempt, &request).unwrap()
    else {
        panic!("lost grant")
    };
    assert_eq!(original.encode(), grant.encode());
    assert_eq!(
        attempt.accept(&grant).unwrap().0.device_id().unwrap(),
        attempt.device_id()
    );
    let mut altered = request.encode();
    *altered.last_mut().unwrap() ^= 1;
    assert!(vor_test_fixtures::approve_and_poll(
        &mut owner,
        &attempt,
        &SignedAccessRequest::decode(&altered).unwrap()
    )
    .is_err());
    assert!(clock.advance(std::time::Duration::from_secs(3600)));
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &attempt, &request).is_err());
    FaultPoint::CommitArchive.disarm(&fault).unwrap();
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &pending, pending.request()).is_err());
}

#[test]
fn scan_windows_are_bounded_by_invitation_expiry_and_replay_by_seed() {
    use vor_crypto::pairing::DispatchWindow;
    let now = vor_test_fixtures::BASE_TIME;
    let clock = Arc::new(Clock::new(vor_core::UnixSeconds::new(now).unwrap()));
    let make = |seed| vor_test_fixtures::provider(seed, "scan-window", &clock);
    let owner = GroupSession::create(
        vor_test_fixtures::identity(GroupId::from_bytes([7; 32]), make(3000)),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let invite = owner
        .as_committer()
        .expect("membership authority")
        .create_invitation(vor_test_fixtures::onion_address(8))
        .unwrap();
    assert!(DispatchWindow::within_seconds(86_401).is_err());
    for seconds in [0, 1, 30, 86_400] {
        for seed in 0..8 {
            let window = DispatchWindow::within_seconds(seconds).unwrap();
            let first = JoinAttempt::from_invitation(
                &invite,
                window,
                vor_test_fixtures::test_master_key(),
                make(seed),
            )
            .unwrap();
            let replay = JoinAttempt::from_invitation(
                &invite,
                window,
                vor_test_fixtures::test_master_key(),
                make(seed),
            )
            .unwrap();
            assert_eq!(first.dispatch_at(), replay.dispatch_at());
            assert_eq!(first.request().encode(), replay.request().encode());
            assert!(first.dispatch_at().as_secs() >= now);
            assert!(first.dispatch_at().as_secs() < now + u64::from(seconds.max(1)));
        }
    }
    clock.advance(std::time::Duration::from_secs(86_390));
    assert!(JoinAttempt::from_invitation(
        &invite,
        DispatchWindow::within_seconds(30).unwrap(),
        vor_test_fixtures::test_master_key(),
        make(99)
    )
    .is_err());
    clock.advance(std::time::Duration::from_secs(10));
    assert!(JoinAttempt::from_invitation(
        &invite,
        DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        make(99)
    )
    .is_err());
}

/// A joining device hears that its invitation ended on its own: once its own
/// clock passes the invitation's signed expiry, with no owner online. A
/// device whose hello the owner answered may have its request held there,
/// so it waits one bound lifetime longer, as long as the owner answers a
/// bound request.
#[test]
fn a_joining_device_sees_its_invitation_end_by_its_own_clock() {
    use std::time::Duration;
    use vor_crypto::pairing::INVITATION_LIFETIME_SECONDS;
    use vor_vault::local::PollPlan;
    let dir = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let make = |label: &str| vor_test_fixtures::provider(1951, label, &clock);
    let group = GroupId::from_bytes([95; 32]);
    let mut owner =
        vor_test_fixtures::owner_vault(&dir.path().join("owner.db"), group, make("owner"));
    let joining = |owner: &mut Vault, name: &str, access| {
        let attempt = vor_test_fixtures::invited_attempt(
            owner,
            &vor_test_fixtures::policy(access),
            make(name),
        );
        LocalVault::from_join_attempt(
            &dir.path().join(format!("{name}.db")),
            vor_test_fixtures::test_master_key_arc(),
            attempt,
        )
        .unwrap()
    };
    let plan = |local: &LocalVault| {
        local
            .pending_poll_for(&local.join_lease().unwrap())
            .unwrap()
    };
    let ready = |local: &LocalVault| matches!(plan(local), PollPlan::Ready(_));
    let ended = |local: &LocalVault| matches!(plan(local), PollPlan::Ended);
    let unanswered = joining(
        &mut owner,
        "unanswered",
        vor_core::vault::MemberAccess::ReadWrite,
    );
    let mut answered = joining(
        &mut owner,
        "answered",
        vor_core::vault::MemberAccess::ReadOnly,
    );
    let lease = answered.join_lease().unwrap();
    // The owner answers the hello and binds the request, and its admission
    // fails.
    let fault = raw_store(
        dir.path().join("owner.db"),
        vor_test_fixtures::test_master_key(),
        group,
    )
    .unwrap();
    FaultPoint::CommitArchive.arm(&fault).unwrap();
    assert!(vor_test_fixtures::approve_local(&mut owner, &mut answered, &lease).is_err());
    drop(owner);

    let second = Duration::from_secs(1);
    assert!(clock.advance(
        Duration::from_secs(INVITATION_LIFETIME_SECONDS)
            .checked_sub(second)
            .unwrap()
    ));
    assert!(ready(&unanswered));
    assert!(clock.advance(second));
    assert!(ended(&unanswered), "the signed expiry passed");
    assert!(
        ready(&answered),
        "a request the owner may hold outlives the open expiry"
    );
    assert!(clock.advance(
        vor_vault::pairing::BOUND_INVITATION_LIFETIME
            .checked_sub(second)
            .unwrap()
    ));
    assert!(ready(&answered));
    assert!(clock.advance(second));
    assert!(
        ended(&answered),
        "one bound lifetime after the expiry passed"
    );
}
