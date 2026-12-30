//! One-use capability admission through the real MLS/storage path.
use vor_crypto::noise;
use vor_crypto::pairing::{Invitation, JoinAttempt};
use vor_ids::GroupId;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_vault::{pairing::AccessPoll, plan::Served, Vault};

#[test]
fn expired_unused_invitations_release_capacity_after_restart() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("owner.db");
    let group = GroupId::from_bytes([81; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let clock = vor_test_fixtures::clock();
    let make_provider = || vor_test_fixtures::provider(2025, "expiring-invites", &clock);
    let mut owner = Vault::create(
        &path,
        key.clone(),
        vor_test_fixtures::identity(group, make_provider()),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let mut first = None;
    for _ in 1..vor_vault::pairing::MAX_OPEN_INVITATIONS {
        let invitation = owner
            .create_invitation(&vor_test_fixtures::policy(
                vor_core::vault::MemberAccess::ReadWrite,
            ))
            .unwrap();
        if first.is_none() {
            first = Some(invitation);
        }
    }
    assert!(clock.advance(std::time::Duration::from_secs(1)));
    let live = owner
        .create_invitation(&vor_test_fixtures::invitation_policy())
        .unwrap();
    let live = JoinAttempt::from_invitation(
        &live,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(2027, "invites", &clock),
    )
    .unwrap();
    let stale = JoinAttempt::from_invitation(
        &first.unwrap(),
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(2026, "invites", &vor_test_fixtures::clock()),
    )
    .unwrap();
    assert!(owner
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite
        ))
        .is_err());
    assert!(clock.advance(std::time::Duration::from_secs(24 * 3600 - 1)));
    drop(owner);
    let mut owner = Vault::open(&path, group, key, make_provider()).unwrap();
    owner
        .create_invitation(&vor_test_fixtures::invitation_policy())
        .expect("expired unused invitations permanently exhausted capacity");
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &stale, stale.request()).is_err());
    assert!(no_requests(&owner));
    vor_test_fixtures::approve_and_poll(&mut owner, &live, live.request())
        .expect("cleanup removed an unexpired invitation");
}
#[test]
fn invitation_decoder_rejects_tampering_before_creating_a_join_request() {
    let dir = vor_test_fixtures::vault_directory();
    let mut owner = vor_test_fixtures::owner_vault(
        &dir.path().join("owner.db"),
        GroupId::from_bytes([74; 32]),
        vor_test_fixtures::provider(2010, "invites", &vor_test_fixtures::clock()),
    );
    let invitation = owner
        .create_invitation(&vor_test_fixtures::invitation_policy())
        .unwrap();
    let encoded = invitation.encode().unwrap();
    let original = encoded.as_bytes();
    assert!(Invitation::decode(&encoded).is_ok());
    for index in 0..original.len() {
        let mut changed = original.to_vec();
        changed[index] = if changed[index] == b'0' { b'1' } else { b'0' };
        assert!(
            Invitation::decode(std::str::from_utf8(&changed).unwrap()).is_err(),
            "accepted changed invitation at byte {index}"
        );
    }
}
/// `attempt`'s request with its invitation proof stripped, altered, or
/// grafted from another request is refused.
fn proof_cannot_be_stripped_altered_or_grafted(owner: &mut Vault, attempt: &JoinAttempt) {
    let encoded = attempt.request().encode();
    let package_len = u32::from_le_bytes(encoded[64..68].try_into().unwrap()) as usize;
    let proof = 68 + package_len..68 + package_len + 64;
    let mut stripped = encoded.clone();
    stripped.drain(proof.clone());
    assert!(vor_crypto::pairing::SignedAccessRequest::decode(&stripped).is_err());
    for byte in [proof.start, proof.end - 1] {
        let mut altered = encoded.clone();
        altered[byte] ^= 1;
        let altered = vor_crypto::pairing::SignedAccessRequest::decode(&altered).unwrap();
        assert!(vor_test_fixtures::approve_and_poll(owner, attempt, &altered).is_err());
    }
    let other = vor_test_fixtures::invitation_attempt(
        owner,
        vor_test_fixtures::provider(2007, "invites", &vor_test_fixtures::clock()),
    );
    let mut grafted = encoded.clone();
    grafted.splice(
        proof.clone(),
        other.request().encode()[proof.clone()].iter().copied(),
    );
    let grafted = vor_crypto::pairing::SignedAccessRequest::decode(&grafted).unwrap();
    assert!(vor_test_fixtures::approve_and_poll(owner, attempt, &grafted).is_err());
}
/// A joining device's attempt at `invitation`, every draw seeded by `seed`.
fn attempt_at(invitation: &Invitation, seed: u64) -> Result<JoinAttempt, vor_crypto::CryptoError> {
    JoinAttempt::from_invitation(
        invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(seed, "invites", &vor_test_fixtures::clock()),
    )
}

#[test]
fn one_use_invite_survives_crashes_but_cannot_admit_a_second_device() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("owner.db");
    let group = GroupId::from_bytes([72; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = Vault::create(
        &path,
        key.clone(),
        vor_test_fixtures::identity(
            group,
            vor_test_fixtures::provider(2001, "invites", &vor_test_fixtures::clock()),
        ),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let invitation = owner
        .create_invitation(&vor_test_fixtures::invitation_policy())
        .unwrap();
    let text = invitation.encode().unwrap();
    assert!(!format!("{invitation:?}").contains(text.as_str()));
    let invitation = Invitation::decode(&text).unwrap();
    let attempt = attempt_at(&invitation, 2002).unwrap();
    let competitor = attempt_at(&invitation, 2003).unwrap();
    // Every request carries its invitation proof. An intermediary cannot strip,
    // alter, or graft one, and no failed attempt reserves the request id.
    proof_cannot_be_stripped_altered_or_grafted(&mut owner, &attempt);
    assert!(no_requests(&owner));
    let checkpoint = attempt.save_sealed(&key).unwrap();
    let fault = raw_store(&path, &key, group).unwrap();
    // Recording the request is durable before the owner approves. A failed
    // approval keeps it waiting without membership keys.
    FaultPoint::RequestInsert.arm(&fault).unwrap();
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &attempt, attempt.request()).is_err());
    assert!(!no_requests(&owner));
    let queued = owner.access().unwrap().pending_membership().unwrap();
    assert!(queued.is_empty());
    assert_eq!(owner.epoch().get(), 0);
    FaultPoint::RequestInsert.disarm(&fault).unwrap();
    // Once queued, a failed MLS commit must keep the ticket reserved for this request.
    FaultPoint::CommitArchive.arm(&fault).unwrap();
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &attempt, attempt.request()).is_err());
    assert_eq!(owner.epoch().get(), 0);
    assert!(
        vor_test_fixtures::approve_and_poll(&mut owner, &competitor, competitor.request()).is_err()
    );
    drop(owner);
    drop(attempt);
    FaultPoint::CommitArchive.disarm(&fault).unwrap();
    let mut owner = Vault::open(
        &path,
        group,
        key.clone(),
        vor_test_fixtures::provider(2004, "invites", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let attempt = JoinAttempt::load(
        &key,
        &checkpoint,
        vor_test_fixtures::provider(2005, "invites", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let AccessPoll::Granted(grant) =
        vor_test_fixtures::approve_and_poll(&mut owner, &attempt, attempt.request()).unwrap()
    else {
        panic!("expected approval")
    };
    assert_eq!(attempt.accept(&grant).unwrap().0.epoch().get(), 1);
    let AccessPoll::Granted(retried) =
        vor_test_fixtures::approve_and_poll(&mut owner, &attempt, attempt.request()).unwrap()
    else {
        panic!("expected retry")
    };
    assert_eq!(grant.encode(), retried.encode());
    assert_eq!(owner.epoch().get(), 1);
    assert!(
        vor_test_fixtures::approve_and_poll(&mut owner, &competitor, competitor.request()).is_err()
    );
    let revoked = owner
        .create_invitation(&vor_test_fixtures::invitation_policy())
        .unwrap();
    owner
        .access_mut()
        .unwrap()
        .cancel_invitation(revoked.id())
        .unwrap();
    let denied = attempt_at(&revoked, 2006).unwrap();
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &denied, denied.request()).is_err());
    assert!(Invitation::decode(&(text.to_string() + "00")).is_err());
}

#[test]
fn invitation_expiry_and_forged_mac_cannot_queue_approval() {
    let dir = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let clock = vor_test_fixtures::clock();
    let make = |label: &str| vor_test_fixtures::provider(2100, label, &clock);
    let group = GroupId::from_bytes([74; 32]);
    let mut owner = Vault::create(
        &dir.path().join("owner.db"),
        key,
        vor_test_fixtures::identity(group, make("owner")),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let invitation = owner
        .create_invitation(&vor_test_fixtures::invitation_policy())
        .unwrap();
    let attempt = JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        make("joiner"),
    )
    .unwrap();
    let mut forged = attempt.request().encode();
    // The MAC precedes the 64-byte device signature. Mutating it leaves the
    // device signature valid, so rejection specifically exercises the capability.
    let index = forged.len() - 65;
    forged[index] ^= 1;
    let forged = vor_crypto::pairing::SignedAccessRequest::decode(&forged).unwrap();
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &attempt, &forged).is_err());
    assert!(no_requests(&owner));
    assert!(clock.advance(std::time::Duration::from_hours(24)));
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &attempt, attempt.request()).is_err());
    assert!(no_requests(&owner));
    assert_eq!(owner.epoch().get(), 0);
}

#[test]
fn redemption_is_atomic_and_binds_one_request() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("owner.db");
    let group = GroupId::from_bytes([76; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = Vault::create(
        &path,
        key.clone(),
        vor_test_fixtures::identity(
            group,
            vor_test_fixtures::provider(2201, "invites", &vor_test_fixtures::clock()),
        ),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let invitation = owner
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadOnly,
        ))
        .unwrap();
    let attempt = attempt_at(&invitation, 2202).unwrap();
    let competitor = attempt_at(&invitation, 2203).unwrap();
    let fault = raw_store(&path, &key, group).unwrap();
    FaultPoint::InvitationUpdate.arm(&fault).unwrap();
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &attempt, attempt.request()).is_err());
    assert!(no_requests(&owner));
    assert_eq!(owner.epoch().get(), 0);
    FaultPoint::InvitationUpdate.disarm(&fault).unwrap();
    drop(owner);
    let mut owner = Vault::open(
        &path,
        group,
        key.clone(),
        vor_test_fixtures::provider(2204, "invites", &vor_test_fixtures::clock()),
    )
    .unwrap();
    assert!(matches!(
        vor_test_fixtures::approve_and_poll(&mut owner, &attempt, attempt.request()).unwrap(),
        AccessPoll::Granted(_)
    ));
    assert_eq!(owner.epoch().get(), 1);
    assert!(
        vor_test_fixtures::approve_and_poll(&mut owner, &competitor, competitor.request()).is_err()
    );
    assert_eq!(owner.access().unwrap().access_requests().unwrap().len(), 1);
    assert!(owner
        .access()
        .and_then(|grant| grant.access_grant(competitor.request().id()))
        .is_err());
    assert_eq!(owner.epoch().get(), 1);
}

#[test]
fn unsolicited_network_requests_cannot_reserve_admission_after_restart() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("owner.db");
    let group = GroupId::from_bytes([81; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = Vault::create(
        &path,
        key.clone(),
        vor_test_fixtures::identity(
            group,
            vor_test_fixtures::provider(2300, "invites", &vor_test_fixtures::clock()),
        ),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    // A request bound to another vault's invitation is unsolicited here.
    let mut stranger_vault = Vault::create(
        &dir.path().join("stranger.db"),
        key.clone(),
        vor_test_fixtures::identity(
            group,
            vor_test_fixtures::provider(2304, "invites", &vor_test_fixtures::clock()),
        ),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let stranger = vor_test_fixtures::invitation_attempt(
        &mut stranger_vault,
        vor_test_fixtures::provider(2301, "invites", &vor_test_fixtures::clock()),
    );
    assert!(
        vor_test_fixtures::approve_and_poll(&mut owner, &stranger, stranger.request()).is_err(),
        "unsolicited network admission was persisted"
    );
    assert!(no_requests(&owner));
    drop(owner);
    let mut owner = Vault::open(
        &path,
        group,
        key,
        vor_test_fixtures::provider(2302, "invites", &vor_test_fixtures::clock()),
    )
    .unwrap();
    assert!(no_requests(&owner));
    let invitation = owner
        .create_invitation(&vor_test_fixtures::invitation_policy())
        .unwrap();
    let attempt = attempt_at(&invitation, 2303).unwrap();
    assert!(matches!(
        vor_test_fixtures::approve_and_poll(&mut owner, &attempt, attempt.request()).unwrap(),
        AccessPoll::Granted(_)
    ));
}

fn hosted_invitations(
    owner: &Vault,
) -> Vec<(vor_crypto::pairing::InvitationId, vor_ids::OnionAddress)> {
    owner
        .access()
        .unwrap()
        .service_plan()
        .unwrap()
        .services()
        .into_iter()
        .filter_map(|service| match service.service() {
            vor_vault::plan::PlannedService::Invitation(id) => {
                Some((id, service.secret().address()))
            }
            vor_vault::plan::PlannedService::Current(_)
            | vor_vault::plan::PlannedService::Earlier(_) => None,
        })
        .collect()
}

/// `pending`'s join hello gets no reply on the owner's epoch address and an
/// answer on its own invitation's.
fn join_hello_answers_only_at_its_invitation(owner: &mut Vault, pending: &JoinAttempt) {
    let first = noise::initiate(
        &noise::NoiseKey::from_secret(&[5; 32]),
        pending.coordinator().noise(),
        pending.coordinator().responder(),
        &pending.hello(),
        [6; 32],
    )
    .unwrap()
    .0;
    assert!(owner
        .respond(
            &first,
            Served::Generation(owner.access().unwrap().address_generation().unwrap()),
            vor_test_fixtures::unpaced_moment()
        )
        .is_err());
    let id = pending.request().invitation().id();
    assert!(owner
        .respond(
            &first,
            Served::Invitation(id),
            vor_test_fixtures::unpaced_moment()
        )
        .is_ok());
}

/// The address `vault` hosts in its current generation.
fn current_address(vault: &Vault) -> vor_ids::OnionAddress {
    vault
        .access()
        .unwrap()
        .service_plan()
        .unwrap()
        .current()
        .address()
}

/// An invitation has its own address, hosted exactly while the invitation
/// is answerable; a join hello is answered only on that address, and a member
/// hello only on an epoch address.

#[test]
fn an_invitation_is_served_at_its_own_address_only_while_answerable() {
    let dir = vor_test_fixtures::vault_directory();
    let group = GroupId::from_bytes([84; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(2031, label, &clock);
    let mut owner = Vault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::identity(group, provider("owner")),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let free = &vor_test_fixtures::invitation_policy();
    let current = current_address(&owner);

    // Hosted from creation, at an address naming nothing else; gone on revoke.
    let revoked = owner.create_invitation(free).unwrap();
    assert_eq!(
        hosted_invitations(&owner),
        vec![(revoked.id(), revoked.committer().address())]
    );
    assert_ne!(revoked.committer().address(), current);
    owner
        .access_mut()
        .unwrap()
        .cancel_invitation(revoked.id())
        .unwrap();
    assert_eq!(hosted_invitations(&owner).len(), 0);

    // Gone once it expires unused.
    let expiring = owner.create_invitation(free).unwrap();
    assert!(clock.advance(std::time::Duration::from_secs(
        vor_crypto::pairing::INVITATION_LIFETIME_SECONDS
    )));
    assert_eq!(hosted_invitations(&owner).len(), 0);
    owner.access_mut().unwrap().expire_invitations().unwrap();
    drop(expiring);

    // Used, it stays hosted until its device meets the owner as a member at
    // the owner's current address.
    let attempt = vor_test_fixtures::invitation_attempt(&mut owner, provider("joiner"));
    let invitation = hosted_invitations(&owner)[0];
    let mut joined =
        vor_test_fixtures::installed(&mut owner, attempt, &dir.path().join("joined.db"));
    assert_eq!(hosted_invitations(&owner), vec![invitation]);
    let mut joined = joined.state().member().unwrap();
    let other_attempt = vor_test_fixtures::invitation_attempt(&mut owner, provider("other"));
    let other_invitation = other_attempt.request().invitation().id();
    let mut other =
        vor_test_fixtures::installed(&mut owner, other_attempt, &dir.path().join("other.db"));
    let mut other = other.state().member().unwrap();
    let owner_device = owner.device_id().unwrap();
    // A member hello from any device but the one it admitted gets no reply
    // on the invitation's address.
    let contact = first_contact(&other, owner_device);
    let (first, _) = other.initiate(contact).unwrap();
    assert!(owner
        .respond(
            &first,
            Served::Invitation(invitation.0),
            vor_test_fixtures::unpaced_moment()
        )
        .is_err());
    // Its own device's is answered there: its first syncs, while the
    // owner's new address is still publishing. That does not end the
    // invitation. It dials the invitation's address under the invitation's
    // pre-shared key.
    let contact = joined
        .access()
        .unwrap()
        .dial_candidates(owner_device)
        .unwrap()
        .into_iter()
        .find(|contact| contact.address() == invitation.1)
        .unwrap();
    let (first, _) = joined.initiate(contact).unwrap();
    assert!(owner
        .respond(
            &first,
            Served::Invitation(invitation.0),
            vor_test_fixtures::unpaced_moment()
        )
        .is_ok());
    assert!(hosted_invitations(&owner).contains(&invitation));
    // Once that address answers, both devices meet the owner there.
    vor_test_fixtures::sync(&mut joined, &mut owner).unwrap();
    vor_test_fixtures::connect(&mut joined, &mut owner).unwrap();
    vor_test_fixtures::connect(&mut other, &mut owner).unwrap();
    assert!(!hosted_invitations(&owner).contains(&invitation));
    assert!(!hosted_invitations(&owner)
        .iter()
        .any(|(id, _)| *id == other_invitation));
    assert_eq!(hosted_invitations(&owner).len(), 0);

    // Used by a device removed before it met the owner: gone with the removal.
    let departing = vor_test_fixtures::invitation_attempt(&mut owner, provider("departing"));
    let departed = vor_test_fixtures::admit_attempt(&mut owner, &departing)
        .device_id()
        .unwrap();
    assert_eq!(hosted_invitations(&owner).len(), 1);
    vor_test_fixtures::remove(&mut owner, departed);
    assert_eq!(hosted_invitations(&owner).len(), 0);

    // A join hello on an epoch address gets no reply.
    let pending = vor_test_fixtures::invitation_attempt(&mut owner, provider("pending"));
    join_hello_answers_only_at_its_invitation(&mut owner, &pending);

    // At most `MAX_OPEN_INVITATIONS` invitations at once.
    let capacity = usize::try_from(vor_vault::pairing::MAX_OPEN_INVITATIONS)
        .expect("invitation limit fits usize");
    while hosted_invitations(&owner).len() < capacity {
        owner.create_invitation(free).unwrap();
    }
    assert!(matches!(
        owner.create_invitation(free),
        Err(vor_vault::VaultError::TooManyInvitations)
    ));
}

/// Thirty-two open invitations publish, each at its own address; the
/// thirty-third is refused with a plain reason.
#[test]
fn thirty_two_open_invitations_publish_and_the_next_is_refused_plainly() {
    let dir = vor_test_fixtures::vault_directory();
    let mut owner = vor_test_fixtures::owner_vault(
        &dir.path().join("owner.db"),
        GroupId::from_bytes([87; 32]),
        vor_test_fixtures::provider(2041, "owner", &vor_test_fixtures::clock()),
    );
    let free = &vor_test_fixtures::invitation_policy();
    for _ in 0..32 {
        owner.create_invitation(free).unwrap();
    }
    assert_eq!(hosted_invitations(&owner).len(), 32);
    let refused = owner.create_invitation(free).unwrap_err();
    assert!(matches!(refused, vor_vault::VaultError::TooManyInvitations));
    assert_eq!(
        refused.to_string(),
        "This vault already has 32 open invitations. Cancel one, or wait until one is used or ends."
    );
    assert_eq!(hosted_invitations(&owner).len(), 32);
}

/// A used invitation stops being answerable at its bound lifetime, even while its
/// device has not met the owner as a member, and once that device has.
#[test]
fn a_used_invitation_ends_at_its_bound_lifetime_or_its_device_admission() {
    let dir = vor_test_fixtures::vault_directory();
    let group = GroupId::from_bytes([85; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(2032, label, &clock);
    let mut owner = Vault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::identity(group, provider("owner")),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let attempts = std::cell::Cell::new(0u8);
    let join_answer = |owner: &mut Vault, attempt: &JoinAttempt| {
        attempts.set(attempts.get() + 1);
        let first = noise::initiate(
            &noise::NoiseKey::from_secret(&[5; 32]),
            attempt.coordinator().noise(),
            attempt.coordinator().responder(),
            &attempt.hello(),
            [attempts.get(); 32],
        )
        .unwrap()
        .0;
        owner
            .respond(
                &first,
                Served::Invitation(attempt.request().invitation().id()),
                vor_test_fixtures::unpaced_moment(),
            )
            .is_ok()
    };

    // Admitted and met as a member: never answered again.
    let met = vor_test_fixtures::invitation_attempt(&mut owner, provider("met"));
    let checkpoint = met.save_sealed(&key).unwrap();
    let mut joined = vor_test_fixtures::installed(&mut owner, met, &dir.path().join("met.db"));
    vor_test_fixtures::connect(&mut joined.state().member().unwrap(), &mut owner).unwrap();
    assert_eq!(hosted_invitations(&owner).len(), 0);
    let met = JoinAttempt::load(&key, &checkpoint, provider("met again")).unwrap();
    assert!(!join_answer(&mut owner, &met));

    // Used, its device not yet met: answered past the open lifetime, until
    // the bound lifetime ends.
    let used = vor_test_fixtures::invitation_attempt(&mut owner, provider("used"));
    vor_test_fixtures::approve_and_poll(&mut owner, &used, used.request()).unwrap();
    assert_eq!(hosted_invitations(&owner).len(), 1);
    assert!(join_answer(&mut owner, &used));
    assert!(clock.advance(std::time::Duration::from_secs(
        vor_crypto::pairing::INVITATION_LIFETIME_SECONDS
    )));
    assert_eq!(hosted_invitations(&owner).len(), 1);
    assert!(join_answer(&mut owner, &used));
    assert!(clock.advance(
        vor_vault::pairing::BOUND_INVITATION_LIFETIME
            .checked_sub(std::time::Duration::from_secs(
                vor_crypto::pairing::INVITATION_LIFETIME_SECONDS
            ))
            .expect("a bound invitation outlives an open one")
    ));
    assert_eq!(hosted_invitations(&owner).len(), 0);
    assert!(!join_answer(&mut owner, &used));
}

/// Expiring invitations reports how long until the next one ends, on the
/// vault's own clock, so a scheduler needs no second reading of the time.
#[test]
fn expiring_invitations_reports_the_time_until_the_next_expiry() {
    let dir = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let mut owner = Vault::create(
        &dir.path().join("owner.db"),
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::identity(
            GroupId::from_bytes([85; 32]),
            vor_test_fixtures::provider(2032, "owner", &clock),
        ),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let lifetime = std::time::Duration::from_secs(vor_crypto::pairing::INVITATION_LIFETIME_SECONDS);
    let seconds = std::time::Duration::from_secs;
    let early = lifetime.checked_sub(seconds(100)).unwrap();
    assert_eq!(
        owner.access_mut().unwrap().expire_invitations().unwrap(),
        None
    );
    let free = &vor_test_fixtures::invitation_policy();
    owner.create_invitation(free).unwrap();
    assert_eq!(
        owner.access_mut().unwrap().expire_invitations().unwrap(),
        Some(lifetime)
    );
    assert!(clock.advance(seconds(100)));
    owner.create_invitation(free).unwrap();
    assert_eq!(
        owner.access_mut().unwrap().expire_invitations().unwrap(),
        Some(early)
    );
    assert!(clock.advance(early));
    assert_eq!(
        owner.access_mut().unwrap().expire_invitations().unwrap(),
        Some(seconds(100))
    );
    assert!(clock.advance(seconds(100)));
    assert_eq!(
        owner.access_mut().unwrap().expire_invitations().unwrap(),
        None
    );
}

/// Invitations claimed by joiners the owner never admits end at their bound
/// lifetime, with their access requests, so they hold no capacity after.
#[test]
fn claimed_unadmitted_invitations_end_with_their_requests_when_they_lapse() {
    let dir = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(2033, label, &clock);
    let path = dir.path().join("owner.db");
    let group = GroupId::from_bytes([86; 32]);
    let mut owner = Vault::create(
        &path,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::identity(group, provider("owner")),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    // Every admission's commit fails, so each claimed request stays bound.
    let fault = raw_store(&path, vor_test_fixtures::test_master_key(), group).unwrap();
    FaultPoint::CommitArchive.arm(&fault).unwrap();
    let access = vor_core::vault::MemberAccess::ReadOnly;
    let claim = |owner: &mut Vault, label: String| {
        let attempt = vor_test_fixtures::invited_attempt(
            owner,
            &vor_test_fixtures::policy(access),
            provider(&label),
        );
        assert!(vor_test_fixtures::approve_and_poll(owner, &attempt, attempt.request()).is_err());
    };
    for joiner in 0..vor_vault::pairing::MAX_OPEN_INVITATIONS {
        claim(&mut owner, format!("j{joiner}"));
    }
    assert!(
        owner
            .create_invitation(&vor_test_fixtures::policy(access))
            .is_err(),
        "every slot is claimed"
    );
    assert_eq!(
        owner.access().unwrap().access_requests().unwrap().len(),
        usize::try_from(vor_vault::pairing::MAX_OPEN_INVITATIONS).unwrap()
    );
    assert!(clock.advance(vor_vault::pairing::BOUND_INVITATION_LIFETIME));
    owner.access_mut().unwrap().expire_invitations().unwrap();
    assert!(
        owner
            .access()
            .unwrap()
            .access_requests()
            .unwrap()
            .is_empty(),
        "lapsed unadmitted requests ended"
    );
    assert_eq!(owner.epoch().get(), 0);
    for joiner in 0..vor_vault::pairing::MAX_OPEN_INVITATIONS {
        claim(&mut owner, format!("n{joiner}"));
    }
}

/// Whether the owner holds no access request.
fn no_requests(owner: &Vault) -> bool {
    owner
        .access()
        .unwrap()
        .access_requests()
        .unwrap()
        .is_empty()
}

/// The first address `vault` would dial to reach `device`.
fn first_contact(vault: &Vault, device: vor_ids::DeviceKey) -> vor_crypto::device::Contact {
    vault.access().unwrap().dial_candidates(device).unwrap()[0].clone()
}
