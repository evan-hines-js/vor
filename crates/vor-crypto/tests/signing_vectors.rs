// These seeded identities include Provider's initial 32-byte entropy draw
// for its independent peer-selection stream (introduced in 1a3b16b7).
// Access grants include the MLS permissions-v6 transcript and its default
// indefinite onion-retention setting; the request and writer grant do not.
// Message framing below is checked independently before the known answers.
use std::fmt::Write as _;
use vor_ids::{
    sign,
    sign::{SignDomain, Statement},
};

#[test]
fn every_domain_has_a_seeded_identity_known_answer() {
    let clock = vor_test_fixtures::clock();
    let identity = vor_test_fixtures::identity(
        vor_ids::GroupId::from_bytes([42; 32]),
        vor_test_fixtures::provider(12012, "signing-registry", &clock),
    );
    let mut actual = String::new();
    for domain in SignDomain::ALL {
        let parts: &[&[u8]] = &[b"Vor registry", &[0, 1, 255], b""];
        let statement = Statement::new(*domain, parts);
        assert_eq!(statement.as_bytes(), expected_preimage(domain.tag(), parts));
        let signature = sign::sign(&identity, &statement).unwrap();
        writeln!(
            actual,
            "{} {}",
            domain.tag(),
            hex::encode(signature.as_bytes())
        )
        .unwrap();
    }
    assert_eq!(actual, include_str!("vectors/signing.txt"));
}

fn expected_preimage(tag: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for field in std::iter::once(tag.as_bytes()).chain(parts.iter().copied()) {
        bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes
}

fn vector(message: &impl sign::Message, tag: &str, parts: &[&[u8]]) -> String {
    use sha2::{Digest, Sha256};
    let expected = expected_preimage(tag, parts);
    assert_eq!(
        message.statement().as_bytes(),
        expected,
        "{tag} field order"
    );
    format!(
        "{tag} {} {}\n",
        hex::encode(Sha256::digest(expected)),
        hex::encode(message.signature().as_bytes())
    )
}

#[test]
fn real_message_preimages_and_signatures() {
    use vor_core::vault::MemberAccess;
    use vor_crypto::{
        membership::MembershipTransition,
        pairing::{DispatchWindow, JoinAttempt},
        GroupSession,
    };
    use vor_ids::GroupId;
    let clock = vor_test_fixtures::clock();
    let provider = |seed| vor_test_fixtures::provider(seed, "real-signing-vectors", &clock);
    let master = vor_test_fixtures::test_master_key();
    let mut owner = GroupSession::create(
        vor_test_fixtures::identity(GroupId::from_bytes([73; 32]), provider(12051)),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let invitation = owner
        .as_committer()
        .unwrap()
        .create_invitation(vor_test_fixtures::onion_address(1))
        .unwrap();
    let attempt = JoinAttempt::from_invitation(
        &invitation,
        DispatchWindow::IMMEDIATE,
        master,
        provider(12052),
    )
    .unwrap();
    let request = attempt.request();
    let bytes = request.encode();
    let package_len = u32::from_le_bytes(bytes[64..68].try_into().unwrap()) as usize;
    let mut actual = vector(
        request,
        "vor.access_request.v2",
        &[
            &bytes[..32],
            &bytes[32..64],
            &bytes[68..68 + package_len],
            &bytes[68 + package_len..bytes.len() - 64],
        ],
    );
    let verified = owner.verify_access_request(request, &invitation).unwrap();
    let added = owner
        .as_committer_mut()
        .unwrap()
        .add_access_request(
            &verified,
            &vor_test_fixtures::admission(&verified, MemberAccess::ReadWrite),
        )
        .unwrap();
    let carry = owner
        .carry_generation(
            &owner.start_address_generation().unwrap(),
            verified.device(),
        )
        .unwrap();
    let transition = MembershipTransition::added(
        vor_crypto::MembershipCommit::decode(added.commit()).unwrap(),
        added.welcome().clone(),
        carry,
    )
    .unwrap();
    let grant = owner
        .as_committer()
        .unwrap()
        .sign_access_grant(request, &transition)
        .unwrap();
    let bytes = grant.encode();
    assert_eq!(u64::from_le_bytes(bytes[96..104].try_into().unwrap()), 1);
    let carry = bytes.len() - 64 - vor_crypto::addresses::CARRIED_GENERATION_BYTES;
    actual += &vector(
        &grant,
        "vor.access_grant.v2",
        &[
            &bytes[..32],
            &bytes[32..64],
            &bytes[64..96],
            &bytes[96..104],
            &bytes[108..carry],
            &bytes[carry..bytes.len() - 64],
        ],
    );
    actual += &writer_grant_vector(&owner);
    assert_eq!(actual, include_str!("vectors/real-signing.txt"));
}

/// The vector of `owner`'s own writer grant.
fn writer_grant_vector(owner: &vor_crypto::GroupSession) -> String {
    let signer = owner.entry_signer().unwrap();
    let writer = vor_core::version::WriteSigner::context(&signer)
        .grant()
        .clone();
    let statement = vor_core::version::WriterGrant::statement(
        writer.group(),
        writer.authority(),
        writer.writer(),
    );
    let writer_grant = sign::SignedStatement::new(statement, writer.signature());
    vector(
        &writer_grant,
        "vor.entry.writer_grant.v2",
        &[
            writer.group().as_bytes(),
            writer.authority().as_bytes(),
            writer.writer().as_bytes(),
        ],
    )
}
