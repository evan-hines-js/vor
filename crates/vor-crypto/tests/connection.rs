//! Member admission over Noise IK: the Noise static key a handshake proves is
//! bound to the MLS device through the roster, and the two epochs fix what
//! the meeting may carry.
use vor_crypto::{
    connection::{AuthenticatedPeer, Behind, ConnectionError, Hello, Meeting, MemberHello},
    device::DeviceSecrets,
    noise::{self, NoiseKey},
    GroupSession, Identity,
};
use vor_ids::GroupId;

const GROUP: GroupId = GroupId::from_bytes([17; 32]);

fn identity_in(group: GroupId, seed: u8) -> Identity {
    vor_test_fixtures::identity(
        group,
        vor_test_fixtures::provider(u64::from(seed), "connection", &vor_test_fixtures::clock()),
    )
}

fn members() -> Vec<GroupSession> {
    vor_test_fixtures::create_n_member_group(GROUP, 3, 17, &vor_test_fixtures::clock())
}

/// The device's own Noise key, as its master key derives it.
fn secrets(session: &GroupSession) -> DeviceSecrets {
    DeviceSecrets::derive(
        vor_test_fixtures::test_master_key(),
        session.group_id(),
        session.device_id().unwrap(),
    )
}

fn key(session: &GroupSession) -> NoiseKey {
    secrets(session).noise().clone()
}

fn member(bytes: &[u8]) -> MemberHello {
    match Hello::decode(bytes).unwrap() {
        Hello::Member(hello) => hello,
        Hello::Join(_) => panic!("expected a member hello"),
    }
}

fn hello(session: &GroupSession) -> MemberHello {
    member(
        &session
            .member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
            .unwrap(),
    )
}

/// One full Noise IK handshake from `a` to `b`, with admission on both sides
/// exactly as the gossip adapter performs it. Returns a's view of b and b's
/// view of a.
fn connect(
    a: &GroupSession,
    b: &GroupSession,
    seed: u8,
) -> Result<(AuthenticatedPeer, AuthenticatedPeer), ConnectionError> {
    let (a_key, b_secrets) = (key(a), secrets(b));
    let b_key = b_secrets.noise();
    let (first, initiation) = noise::initiate(
        &a_key,
        b_key.public(),
        noise::Responder::Member(b_secrets.public().kem()),
        &a.member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
            .unwrap(),
        [seed; 32],
    )
    .unwrap();
    let (payload, arrival) = noise::accept(
        b_key,
        noise::Answering::Member(b_secrets.kem()),
        &first,
        [seed ^ 0xff; 32],
    )
    .unwrap();
    let b_admission = b.admit(&member(&payload), arrival.remote(), None)?;
    let (reply, b_channel) = arrival
        .respond(
            &b.member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
                .unwrap(),
        )
        .unwrap();
    let (payload, a_channel) = initiation.complete(&reply).unwrap();
    let a_admission = a.admit(
        &member(&payload),
        b_key.public(),
        Some(b.device_id().unwrap()),
    )?;
    assert_eq!(a_channel.binding(), b_channel.binding());
    Ok((
        a_admission.bind(a_channel.binding()),
        b_admission.bind(b_channel.binding()),
    ))
}

#[test]
fn authenticates_both_sides_with_replayable_provider_entropy() {
    let run = || {
        let sessions = members();
        let (a_peer, b_peer) = connect(&sessions[0], &sessions[1], 3).unwrap();
        assert_eq!(a_peer.device(), sessions[1].device_id().unwrap());
        assert_eq!(b_peer.device(), sessions[0].device_id().unwrap());
        assert_eq!(a_peer.meeting(), Meeting::Peers);
        sessions[0].authorize_connection(&a_peer).unwrap();
        sessions[1].authorize_connection(&b_peer).unwrap();
        (
            sessions[0]
                .member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
                .unwrap(),
            sessions[1]
                .member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
                .unwrap(),
        )
    };
    assert_eq!(run(), run());
}

#[test]
fn admission_binds_the_roster_noise_key_and_rejects_reflection_and_outsiders() {
    let sessions = members();
    assert!(matches!(
        sessions[0].admit(&hello(&sessions[0]), key(&sessions[0]).public(), None),
        Err(ConnectionError::Unauthorized)
    ));
    let other = hello(&sessions[2]);
    assert!(matches!(
        sessions[0].admit(
            &other,
            key(&sessions[2]).public(),
            Some(sessions[1].device_id().unwrap())
        ),
        Err(ConnectionError::Unauthorized)
    ));
    // Another member's Noise key under this device's claim.
    assert!(matches!(
        sessions[0].admit(&other, key(&sessions[1]).public(), None),
        Err(ConnectionError::Unauthorized),
    ));
    let foreign = GroupSession::create(
        identity_in(GroupId::from_bytes([18; 32]), 1),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    assert!(matches!(
        sessions[0].admit(&hello(&foreign), key(&foreign).public(), None),
        Err(ConnectionError::Unauthorized)
    ));
    let outsider = GroupSession::create(
        identity_in(GROUP, 9),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    assert!(matches!(
        sessions[0].admit(&hello(&outsider), key(&outsider).public(), None),
        Err(ConnectionError::Unauthorized)
    ));
}

#[test]
fn hello_decoding_rejects_tampered_devices_and_unknown_shapes() {
    let sessions = members();
    let text = String::from_utf8(
        sessions[1]
            .member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
            .unwrap(),
    )
    .unwrap();
    assert!(text.contains("\"type\":\"vor.member.v2\""));
    let tampered = text.replacen("\"device\":\"", "\"device\":\"zz", 1);
    assert!(Hello::decode(tampered.as_bytes()).is_err());
    assert!(Hello::decode(
        br#"{"type":"vor.member.v1","route":"00","epoch":0,"chain":"00","time":0}"#
    )
    .is_err());
    assert!(Hello::decode(br#"{"type":"vor.join.v1","extra":1}"#).is_err());
    assert!(Hello::decode(b"not json").is_err());
    let join = format!(
        r#"{{"type":"vor.join.v1","invitation":"{}"}}"#,
        "ab".repeat(32)
    );
    assert!(matches!(Hello::decode(join.as_bytes()), Ok(Hello::Join(_))));
    // A hello carries no timestamp.
    let stamped = join.replacen('}', r#","time":1}"#, 1);
    assert!(Hello::decode(stamped.as_bytes()).is_err());
    assert!(!text.contains("\"time\""));
    assert!(Hello::decode(br#"{"type":"vor.join.v1","invitation":"ab"}"#).is_err());
    // Hex in a hello has one spelling: lowercase, as every hello writes it.
    let shouted = format!(
        r#"{{"type":"vor.join.v1","invitation":"{}"}}"#,
        "AB".repeat(32)
    );
    assert!(Hello::decode(shouted.as_bytes()).is_err());
    let device = text
        .split("\"device\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    let shouted = text.replacen(device, &device.to_ascii_uppercase(), 1);
    assert_ne!(shouted, text);
    assert!(Hello::decode(shouted.as_bytes()).is_err());
}

/// A hello's split claim decodes where the hello does: bytes that are no
/// pair of attestations refuse the whole hello, and a hello without one
/// carries none.
#[test]
fn a_hello_with_an_undecodable_split_is_refused_at_decoding() {
    let sessions = members();
    let text = String::from_utf8(
        sessions[1]
            .member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
            .unwrap(),
    )
    .unwrap();
    assert!(hello(&sessions[1]).evidence().split().is_none());
    let junk = text.replacen('}', r#","split":"00ff"}"#, 1);
    assert!(matches!(
        Hello::decode(junk.as_bytes()),
        Err(ConnectionError::Unauthorized)
    ));
    let oversized = text.replacen('}', &format!(r#","split":"{}"}}"#, "00".repeat(513)), 1);
    assert!(matches!(
        Hello::decode(oversized.as_bytes()),
        Err(ConnectionError::Unauthorized)
    ));
}

/// The meeting table: equal epochs meet as peers; only the authority meets a
/// member at another epoch, in the direction of the member behind it.
#[test]
fn epochs_decide_the_meeting_and_a_removed_device_gets_nothing() {
    let mut sessions = members();
    let removed = sessions.remove(2);
    let removal =
        vor_test_fixtures::remove_member(&mut sessions[0], removed.device_id().unwrap()).unwrap();
    let (owner_view, member_view) = connect(&sessions[0], &sessions[1], 4).unwrap();
    assert_eq!(owner_view.meeting(), Meeting::CatchUp(Behind::Peer));
    assert_eq!(member_view.meeting(), Meeting::CatchUp(Behind::Local));
    sessions[0].authorize_connection(&owner_view).unwrap();
    sessions[1].authorize_connection(&member_view).unwrap();
    // Until it hears of the removal, a member at the old epoch still meets
    // the removed device: that is offline revocation.
    let (lagging_view, _) = connect(&sessions[1], &removed, 5).unwrap();
    assert_eq!(lagging_view.meeting(), Meeting::Peers);
    assert!(matches!(
        sessions[0].admit(&hello(&removed), key(&removed).public(), None),
        Err(ConnectionError::Unauthorized)
    ));
    vor_test_fixtures::apply_commit(&mut sessions[1], &removal).unwrap();
    let (owner_view, _) = connect(&sessions[0], &sessions[1], 6).unwrap();
    assert_eq!(owner_view.meeting(), Meeting::Peers);
    assert!(matches!(
        sessions[1].admit(&hello(&removed), key(&removed).public(), None),
        Err(ConnectionError::Unauthorized)
    ));
}

/// A member behind meets any current member ahead of it, so a committer the
/// authority named in place of another reaches it; only the committer ahead
/// serves the member behind, and another member ahead refuses the meeting.
#[test]
fn only_the_committer_ahead_serves_a_member_behind() {
    let mut sessions = members();
    let refresh = sessions[0]
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[])
        .unwrap();
    vor_test_fixtures::apply_commit(&mut sessions[1], refresh.commit()).unwrap();
    let behind = sessions[2]
        .admit(&hello(&sessions[1]), key(&sessions[1]).public(), None)
        .unwrap();
    assert_eq!(behind.meeting(), Meeting::CatchUp(Behind::Local));
    assert!(matches!(
        sessions[1].admit(&hello(&sessions[2]), key(&sessions[2]).public(), None),
        Err(ConnectionError::Unauthorized)
    ));
    let served = sessions[0]
        .admit(&hello(&sessions[2]), key(&sessions[2]).public(), None)
        .unwrap();
    assert_eq!(served.meeting(), Meeting::CatchUp(Behind::Peer));
}

#[test]
fn a_local_commit_ends_peers_and_a_removal_ends_catch_up() {
    let mut sessions = members();
    let (peer, _) = connect(&sessions[0], &sessions[1], 5).unwrap();
    let inflight = sessions[0]
        .admit(&hello(&sessions[1]), key(&sessions[1]).public(), None)
        .unwrap();
    vor_test_fixtures::admit(
        &mut sessions[0],
        vor_core::vault::MemberAccess::ReadWrite,
        vor_test_fixtures::provider(20, "connection", &vor_test_fixtures::clock()),
    );
    assert!(matches!(
        sessions[0].authorize_connection(&peer),
        Err(ConnectionError::StateChanged)
    ));
    let (catch_up, _) = connect(&sessions[0], &sessions[1], 6).unwrap();
    assert_eq!(catch_up.meeting(), Meeting::CatchUp(Behind::Peer));
    let device = sessions[1].device_id().unwrap();
    vor_test_fixtures::remove_member(&mut sessions[0], device).unwrap();
    assert!(matches!(
        sessions[0].authorize_connection(&catch_up),
        Err(ConnectionError::Unauthorized)
    ));
    assert!(sessions[0]
        .authorize_connection(&inflight.bind([1; 32]))
        .is_err());
    assert!(matches!(
        sessions[2].authorize_connection(&peer),
        Err(ConnectionError::Unauthorized)
    ));
}

#[test]
fn acknowledgements_bind_the_exact_digest_connection_and_signer() {
    use sha2::{Digest, Sha256};
    use vor_crypto::connection::{ExchangeOutcome, TransferTranscript};
    use vor_ids::sign::Message;
    let digest = TransferTranscript::new().finish(ExchangeOutcome::Finished);
    let other_digest = TransferTranscript::new().finish(ExchangeOutcome::Retry);
    let sessions = members();
    let (a_peer, b_peer) = connect(&sessions[0], &sessions[1], 7).unwrap();
    let ack = sessions[1]
        .acknowledge_connection(&b_peer, &digest)
        .unwrap();
    let encoded = borsh::to_vec(&ack).unwrap();
    let mut preimage = Vec::new();
    for field in [
        b"vor.connection.ack.v3".as_slice(),
        &encoded[..32],
        &encoded[32..64],
        &encoded[64..65],
        &encoded[65..97],
    ] {
        preimage.extend_from_slice(&(field.len() as u64).to_be_bytes());
        preimage.extend_from_slice(field);
    }
    assert_eq!(ack.statement().as_bytes(), preimage);
    let vector = format!(
        "{} {}",
        hex::encode(Sha256::digest(preimage)),
        hex::encode(ack.signature().as_bytes())
    );
    // This binding includes the MLS transcript, including the roles v9
    // governance (with the epoch of the latest removal) and its default
    // indefinite onion-retention setting, and the one ciphersuite and
    // credential each leaf declares.
    assert_eq!(vector, include_str!("vectors/acknowledgement.txt").trim());
    let evidence = sessions[0]
        .verify_connection_acknowledgement(&a_peer, &digest, &ack)
        .unwrap();
    evidence.require_peer(&a_peer).unwrap();
    assert!(sessions[0]
        .verify_connection_acknowledgement(&a_peer, &other_digest, &ack)
        .is_err());
    let own_ack = sessions[0]
        .acknowledge_connection(&a_peer, &digest)
        .unwrap();
    assert!(sessions[0]
        .verify_connection_acknowledgement(&a_peer, &digest, &own_ack)
        .is_err());
    let (fresh, _) = connect(&sessions[0], &sessions[1], 8).unwrap();
    assert!(evidence.require_peer(&fresh).is_err());
    assert!(sessions[0]
        .verify_connection_acknowledgement(&fresh, &digest, &ack)
        .is_err());
}

#[test]
fn signed_same_epoch_forks_are_rejected() {
    let mut sessions = members();
    // Two competing commits by separate copies of the same authority.
    let key = vor_test_fixtures::test_master_key();
    let mut branch = GroupSession::load(
        key,
        &sessions[0].save_sealed(key).unwrap(),
        vor_test_fixtures::provider(8191, "fork", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let device = sessions[2].device_id().unwrap();
    let owner_commit = vor_test_fixtures::remove_member(&mut sessions[0], device).unwrap();
    let branch_commit = branch
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&[])
        .unwrap()
        .commit()
        .to_vec();
    vor_test_fixtures::apply_commit(&mut sessions[1], &branch_commit).unwrap();
    assert_ne!(owner_commit, branch_commit);
    assert_eq!(sessions[0].epoch(), sessions[1].epoch());
    assert!(matches!(
        connect(&sessions[0], &sessions[1], 9),
        Err(ConnectionError::Fork)
    ));
}

#[test]
fn a_progress_signature_cannot_authorize_completion_even_with_the_expected_digest() {
    use vor_crypto::connection::{
        ExchangeOutcome, SignedConnectionAcknowledgement, TransferTranscript,
    };
    use vor_ids::sign::Message;
    let sessions = members();
    let (a_peer, b_peer) = connect(&sessions[0], &sessions[1], 19).unwrap();
    let mut transcript = TransferTranscript::new();
    let progress = transcript.append(b"durable state");
    let completion = transcript.finish(ExchangeOutcome::Finished);
    let progress_ack = sessions[1]
        .acknowledge_connection(&b_peer, &progress)
        .unwrap();
    assert!(sessions[0]
        .verify_connection_acknowledgement(&a_peer, &completion, &progress_ack)
        .is_err());
    let completed = sessions[1]
        .acknowledge_connection(&b_peer, &completion)
        .unwrap();
    let mut bytes = borsh::to_vec(&completed).unwrap();
    assert_eq!(bytes[64], 1, "completion purpose");
    bytes[64] = 0;
    let wrong_purpose: SignedConnectionAcknowledgement = borsh::from_slice(&bytes).unwrap();
    let signature = vor_core::version::WriteSigner::sign(
        &sessions[1].entry_signer().unwrap(),
        &wrong_purpose.statement(),
    )
    .unwrap();
    let end = bytes.len();
    bytes[end - 64..].copy_from_slice(signature.as_bytes());
    let wrong_purpose = borsh::from_slice(&bytes).unwrap();
    assert!(sessions[0]
        .verify_connection_acknowledgement(&a_peer, &completion, &wrong_purpose)
        .is_err());
}
