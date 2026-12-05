//! Responder and initiator admission: the roster binds each Noise key to its
//! device, and the two epochs decide what a meeting may carry.
use std::{path::PathBuf, sync::Arc};
use vor_crypto::connection::{Behind, ConnectionError, Meeting};
use vor_crypto::{device::Contact, noise};
use vor_ids::GroupId;
use vor_test_fixtures::{connect, test_master_key_arc};
use vor_vault::{
    connection::{PeerError, Responded},
    plan::Served,
    Vault,
};

/// The Noise key `viewer`'s roster holds for `target`.
fn contact_of(viewer: &Vault, target: &Vault) -> Contact {
    viewer
        .access()
        .unwrap()
        .dial_candidates(target.device_id().unwrap())
        .unwrap()[0]
        .clone()
}

/// `caller`'s first Noise message to `responder`, through the production
/// initiation.
fn first_message(caller: &Vault, responder: &Vault) -> Vec<u8> {
    let contact = caller
        .access()
        .unwrap()
        .dial_candidates(responder.device_id().unwrap())
        .unwrap()[0]
        .clone();
    caller.initiate(contact).unwrap().0
}

/// The responder's single admission check for one member first message,
/// arriving on its current epoch service. Returns the meeting it admitted.
fn answer(first: &[u8], responder: &mut Vault) -> Result<Meeting, PeerError> {
    match responder.respond(
        first,
        Served::Generation(responder.access().unwrap().address_generation().unwrap()),
        vor_test_fixtures::unpaced_moment(),
    )? {
        Responded::Member { connection, .. } => Ok(connection.peer().meeting()),
        Responded::Join { .. } => panic!("expected a member"),
    }
}

/// As [`answer`] for a join first message on the invitation's service.
fn answer_join(
    first: &[u8],
    responder: &mut Vault,
    invitation: vor_crypto::pairing::InvitationId,
) -> Result<(), PeerError> {
    match responder.respond(
        first,
        Served::Invitation(invitation),
        vor_test_fixtures::unpaced_moment(),
    )? {
        Responded::Join { .. } => Ok(()),
        Responded::Member { .. } => panic!("expected a joiner"),
    }
}

struct Group {
    directory: vor_test_fixtures::TemporaryStorageDir,
    id: GroupId,
    owner: Vault,
    members: Vec<Vault>,
    clock: Arc<vor_sim::Clock>,
}

impl Group {
    /// The stored session of the member at `index` (0 is the owner), as a
    /// modified client holding that store would load it.
    fn session(&self, index: usize) -> vor_crypto::GroupSession {
        // Where `vault_group` keeps device `index`.
        let path: PathBuf = self.directory.path().join(format!("{index}.db"));
        vor_test_fixtures::faults::stored_session(
            &path,
            &test_master_key_arc(),
            self.id,
            vor_test_fixtures::provider(0, &format!("loaded-{index}"), &self.clock),
        )
        .unwrap()
    }
}

fn vaults(seed: u8, size: usize) -> Group {
    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let group = GroupId::from_bytes([seed; 32]);
    let mut vaults =
        vor_test_fixtures::vault_group(directory.path(), group, size, u64::from(seed), &clock)
            .into_iter();
    let owner = vaults.next().unwrap();
    let members = vaults.collect();
    Group {
        directory,
        id: group,
        owner,
        members,
        clock,
    }
}

fn remove(owner: &mut Vault, device: vor_ids::DeviceKey) {
    vor_test_fixtures::remove(owner, device);
}

fn refused<T>(arrived: &Result<T, PeerError>) -> bool {
    matches!(
        arrived,
        Err(PeerError::Authentication(ConnectionError::Unauthorized))
    )
}

#[test]
fn admission_binds_the_noise_key_to_the_roster_and_types_the_meeting() {
    let group = vaults(71, 4);
    let peer_hello = group
        .session(1)
        .member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
        .unwrap();
    let Group {
        directory: _directory,
        mut owner,
        mut members,
        ..
    } = group;
    let mut peer = members.remove(0);
    let mut lagging = members.remove(0);
    let removed = members.remove(0);
    // Equal epochs and histories meet as peers.
    assert_eq!(
        answer(&first_message(&peer, &owner), &mut owner).unwrap(),
        Meeting::Peers
    );
    // A static key the roster does not name for the claimed device.
    let owner_contact = contact_of(&peer, &owner);
    let forged = noise::initiate(
        &noise::NoiseKey::from_secret(&[3; 32]),
        owner_contact.noise(),
        owner_contact.responder(),
        &peer_hello,
        [4; 32],
    )
    .unwrap()
    .0;
    assert!(refused(&answer(&forged, &mut owner)));

    remove(&mut owner, removed.device_id().unwrap());
    // The owner meets a member behind it to bring it across, both ways.
    assert_eq!(
        answer(&first_message(&lagging, &owner), &mut owner).unwrap(),
        Meeting::CatchUp(Behind::Peer)
    );
    let (lagging_view, owner_view) = connect(&mut lagging, &mut owner).unwrap();
    assert_eq!(
        lagging_view.peer().meeting(),
        Meeting::CatchUp(Behind::Local)
    );
    assert_eq!(owner_view.peer().meeting(), Meeting::CatchUp(Behind::Peer));
    // The removed device is outside the owner's roster: no reply at all.
    assert!(refused(&answer(
        &first_message(&removed, &owner),
        &mut owner
    )));
    // Until it hears of the removal, a lagging member still meets the
    // removed device: that is offline revocation.
    assert_eq!(
        answer(&first_message(&removed, &lagging), &mut lagging).unwrap(),
        Meeting::Peers
    );
    // A member that applied the removal serves no member behind it; a
    // member behind takes commits from any current member ahead, each
    // commit checked against its committer and approvals.
    vor_test_fixtures::sync(&mut owner, &mut peer).unwrap();
    assert!(refused(&answer(&first_message(&lagging, &peer), &mut peer)));
    assert_eq!(
        answer(&first_message(&peer, &lagging), &mut lagging).unwrap(),
        Meeting::CatchUp(Behind::Local)
    );
    assert!(refused(&answer(&first_message(&removed, &peer), &mut peer)));
    assert_eq!(
        answer(&first_message(&peer, &owner), &mut owner).unwrap(),
        Meeting::Peers
    );
}

const HOURS: std::time::Duration = std::time::Duration::from_hours(6);

/// A first message is answered whatever the two clocks read: only the
/// responder can read it, and only its sender can finish the handshake.
#[test]
fn a_member_whose_clock_is_hours_off_is_answered() {
    let Group {
        directory: _directory,
        mut owner,
        mut members,
        clock,
        ..
    } = vaults(74, 2);
    let caller = members.remove(0);
    assert!(clock.advance(HOURS));
    let ahead = first_message(&caller, &owner);
    assert!(clock.rewind(HOURS));
    assert_eq!(answer(&ahead, &mut owner).unwrap(), Meeting::Peers);
    let behind = first_message(&caller, &owner);
    assert!(clock.advance(HOURS));
    assert_eq!(answer(&behind, &mut owner).unwrap(), Meeting::Peers);
}

/// A dialer completes the handshake with a responder whose clock is hours
/// ahead of its own.
#[test]
fn a_dialer_completes_with_a_responder_hours_ahead() {
    let Group {
        directory: _directory,
        mut owner,
        mut members,
        clock,
        ..
    } = vaults(86, 2);
    let mut caller = members.pop().unwrap();
    let contact = caller
        .access()
        .unwrap()
        .dial_candidates(owner.device_id().unwrap())
        .unwrap()[0]
        .clone();
    assert!(clock.advance(HOURS));
    let (first, dialing) = caller.initiate(contact).unwrap();
    let Responded::Member { reply, .. } = owner
        .respond(
            &first,
            Served::Generation(owner.access().unwrap().address_generation().unwrap()),
            vor_test_fixtures::unpaced_moment(),
        )
        .unwrap()
    else {
        panic!("expected a member");
    };
    let reply = reply.release().unwrap();
    assert!(clock.rewind(HOURS));
    let connection = dialing.complete(&mut caller, &reply).unwrap();
    assert_eq!(connection.peer().meeting(), Meeting::Peers);
}

#[test]
fn a_removed_device_cannot_connect_to_the_owner() {
    let Group {
        directory: _directory,
        mut owner,
        mut members,
        ..
    } = vaults(72, 3);
    let mut removed = members.remove(0);
    remove(&mut owner, removed.device_id().unwrap());
    assert!(
        connect(&mut removed, &mut owner).is_err(),
        "the owner admitted a device it removed"
    );
}

/// A first message carrying a join hello for `attempt`'s invitation, from a
/// throwaway Noise key that only the attacker knows.
fn throwaway_join(
    attempt: &vor_crypto::pairing::JoinAttempt,
    owner: &Contact,
    index: u32,
) -> Vec<u8> {
    let mut secret = [7u8; 32];
    secret[..4].copy_from_slice(&index.to_le_bytes());
    let mut seed = [9u8; 32];
    seed[..4].copy_from_slice(&index.to_le_bytes());
    noise::initiate(
        &noise::NoiseKey::from_secret(&secret),
        owner.noise(),
        owner.responder(),
        &attempt.hello(),
        seed,
    )
    .unwrap()
    .0
}

#[test]
fn a_removed_device_flood_never_refuses_a_current_member() {
    let Group {
        directory: _directory,
        mut owner,
        mut members,
        ..
    } = vaults(81, 3);
    let removed = members.pop().unwrap();
    let honest = members.pop().unwrap();
    remove(&mut owner, removed.device_id().unwrap());

    for _ in 0..4096 {
        let result = answer(&first_message(&removed, &owner), &mut owner);
        assert!(refused(&result), "{result:?}");
    }
    answer(&first_message(&honest, &owner), &mut owner).unwrap();
}

#[test]
fn a_used_invitation_copy_is_answered_until_its_device_joins() {
    let Group {
        directory,
        mut owner,
        mut members,
        clock,
        ..
    } = vaults(83, 2);
    let honest = members.pop().unwrap();
    let provider = vor_test_fixtures::provider(83, "joiner", &clock);
    let attempt = vor_test_fixtures::invitation_attempt(&mut owner, provider);
    let invitation = attempt.request().invitation().id();
    let grant = vor_test_fixtures::approved_grant(&mut owner, &attempt);
    let key = test_master_key_arc();
    let copy = vor_crypto::pairing::JoinAttempt::load(
        &key,
        &attempt.save_sealed(&key).unwrap(),
        vor_test_fixtures::provider(83, "joiner copy", &clock),
    )
    .unwrap();

    // Until the joined device shows up as a member it may still be polling for
    // its grant, so its invitation is answered.
    answer_join(
        &throwaway_join(&attempt, attempt.coordinator(), 0),
        &mut owner,
        invitation,
    )
    .unwrap();
    answer(&first_message(&honest, &owner), &mut owner).unwrap();

    // Once the joined device connects as a member at the owner's current
    // address, which the owner hosts from the admission on, its invitation
    // is finished: the owner no longer keeps its pre-shared key, so it
    // cannot read a copy's first message at all.
    let mut joined = vor_test_fixtures::install(&directory.path().join("joined.db"), copy, &grant);
    let mut joined = joined.state().member().unwrap();
    connect(&mut joined, &mut owner).unwrap();
    let refused = answer_join(
        &throwaway_join(&attempt, attempt.coordinator(), 1),
        &mut owner,
        invitation,
    );
    assert!(matches!(refused, Err(PeerError::Protocol)), "{refused:?}");
}
