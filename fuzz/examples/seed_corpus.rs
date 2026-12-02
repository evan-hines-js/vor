//! Write the seed corpus: real encodings produced by the same deterministic
//! fixtures the targets use. Run from `fuzz/`:
//! `cargo +nightly run --example seed_corpus -- corpus`. Equal commits write
//! equal files; names are content digests.
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use vor_core::vault::{EntryValue, EntryVersion, MemberAccess};
use vor_crypto::connection::ExchangeOutcome;
use vor_crypto::{
    connection::SignedConnectionAcknowledgement,
    membership::{
        MembershipAction, MembershipReceipt, MembershipRequest, MembershipTransition,
        RejectionReason, Removal,
    },
    MembershipCommit,
};
use vor_fuzz::{address, join_parts, World, GROUP};
use vor_vault::connection::{Payload, PeerFrame};
use vor_vault::pairing::AccessPoll;

struct Corpus(PathBuf);
impl Corpus {
    fn put(&self, target: &str, bytes: impl AsRef<[u8]>) {
        let bytes = bytes.as_ref();
        if target == "bundle" {
            assert!(
                bytes.len() <= vor_fuzz::MAX_BUNDLE_FUZZ_BYTES,
                "a bundle seed must reach the decoder instead of the fuzz input guard"
            );
        }
        let directory = self.0.join(target);
        std::fs::create_dir_all(&directory).expect("corpus directory");
        let name = hex::encode(&Sha256::digest(bytes)[..20]);
        std::fs::write(directory.join(name), bytes).expect("write seed");
    }
}

fn entries() -> Vec<EntryVersion> {
    let name = "Work/Email";
    let first = vor_test_fixtures::clock_signer(GROUP, 0);
    let second = vor_test_fixtures::clock_signer(GROUP, 1);
    let value = |text: &str| Some(EntryValue::new(text.as_bytes().to_vec()).expect("value"));
    let v0 = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(&first, &vor_test_fixtures::clock::path(name), [], None)
            .expect("clock"),
        vor_test_fixtures::clock::content(value("\"hunter2\"")),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .expect("version");
    let v1 = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(&second, &vor_test_fixtures::clock::path(name), [&v0], None)
            .expect("clock"),
        vor_test_fixtures::clock::content(value("{\"type\":\"note\"}")),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .expect("version");
    let concurrent = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            &first,
            &vor_test_fixtures::clock::path(name),
            [],
            Some(v0.clock().sequence()),
        )
        .expect("clock"),
        vor_core::vault::EntryContent::Tombstone,
        vor_core::time::UnixSeconds::EPOCH,
    )
    .expect("tombstone");
    let mut versions = vec![v0, v1, concurrent];
    let authority = vor_test_fixtures::clock::authority_signer(GROUP);
    let current = [&versions[1], &versions[2]];
    let draft = vor_test_fixtures::clock::next(
        &authority,
        &vor_test_fixtures::clock::path(name),
        current,
        None,
    )
    .expect("clock");
    let resolved = vor_test_fixtures::clock::seal(
        draft,
        vor_test_fixtures::clock::content(value("\"merged\"")),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .expect("resolution");
    versions.push(resolved);
    versions
}

fn main() {
    let root = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "corpus".into()));
    let corpus = Corpus(root);
    let world = World::build();
    prune_seeds(&corpus, &world);
    let request = world.attempt.request().clone();

    // Prune asks reach the successful decoder and its largest allowed list.
    // Both endings are represented; the signatures come from the committer.
    for count in [1, vor_crypto::prune_ask::MAX_PRUNE_ASK_VERSIONS] {
        let due = (0..count).map(|index| {
            let mut revision = [0; 32];
            revision[..8]
                .copy_from_slice(&u64::try_from(index).expect("revision index").to_le_bytes());
            let ending = if index % 2 == 0 {
                vor_core::vault::Ending::Replaced
            } else {
                vor_core::vault::Ending::Closed
            };
            (vor_core::vault::RevisionId::from_bytes(revision), ending)
        });
        let signed = world
            .owner
            .as_committer()
            .expect("committer")
            .ask_prunes(vor_core::vault::EntryId::from_bytes([7; 32]), due)
            .expect("prune ask");
        let encoded = signed.encode();
        assert_eq!(
            vor_crypto::prune_ask::SignedPruneAsk::decode(&encoded).expect("decode"),
            signed
        );
        if count == vor_crypto::prune_ask::MAX_PRUNE_ASK_VERSIONS {
            assert_eq!(encoded.len(), vor_crypto::prune_ask::MAX_PRUNE_ASK_BYTES);
        }
        corpus.put("prune_ask", &encoded);
        let mut oversized = encoded;
        oversized.push(0);
        corpus.put("prune_ask", oversized);
    }

    corpus.put(
        "entry_value",
        br#"{"username":"ada","notes":"tea at four"}"#,
    );
    corpus.put("desk_request", br#"{"kind":"status"}"#);

    // Handshake payloads.
    let hello = world
        .member
        .member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
        .expect("member hello");
    corpus.put("hello", &hello);
    corpus.put("hello", world.attempt.hello());
    corpus.put("noise_handshake", []);

    // A commit the member has not applied: the owner adds a third device.
    let mut ahead = World::build();
    let commit = vor_test_fixtures::admit(
        &mut ahead.owner,
        MemberAccess::ReadWrite,
        vor_fuzz::provider("third"),
    )
    .commit;
    corpus.put("membership_commit", &commit);
    let mut batch =
        vor_crypto::policy_batch::PolicyBatch::new(world.owner.group_id(), world.owner.epoch());
    assert!(batch
        .push(&MembershipCommit::decode(&commit).expect("policy commit"))
        .expect("policy batch"));
    let mut checkpoint = world.owner.policy_checkpoint();
    batch
        .apply(&mut checkpoint)
        .expect("authenticated policy batch");
    assert_eq!(checkpoint.roster().epoch(), ahead.owner.epoch());
    corpus.put("prune_history", batch.encode());

    // Real grants: the owner admits the joiner's request at each access
    // level that carries a writer grant.
    let grant_at = |access| {
        let mut granting = World::build();
        let verified = granting
            .owner
            .verify_access_request(&request, &granting.invitation)
            .expect("verified request");
        let added = granting
            .owner
            .as_committer_mut()
            .expect("membership authority")
            .add_access_request(&verified, &vor_test_fixtures::admission(&verified, access))
            .expect("admit joiner");
        // The Welcome on its own, as the grant carries it.
        corpus.put("welcome", added.welcome().as_bytes());
        let commit = MembershipCommit::decode(added.commit()).expect("commit");
        let carry = granting
            .owner
            .carry_generation(
                &granting
                    .owner
                    .start_address_generation()
                    .expect("generation"),
                verified.device(),
            )
            .expect("carry");
        let receipt = MembershipReceipt::admitted(
            &request,
            commit.clone(),
            added.welcome().clone(),
            carry.clone(),
        )
        .expect("receipt");
        let transition = MembershipTransition::added(commit, added.welcome().clone(), carry)
            .expect("transition");
        let grant = granting
            .owner
            .as_committer()
            .expect("membership authority")
            .sign_access_grant(&request, &transition)
            .expect("grant");
        (receipt, grant)
    };
    let (admitted, _) = grant_at(MemberAccess::ReadWrite);
    for access in [MemberAccess::ReadWrite, MemberAccess::Contributor] {
        let (_, grant) = grant_at(access);
        corpus.put("access_grant", grant.encode());
        corpus.put(
            "access_grant",
            borsh::to_vec(&AccessPoll::Granted(Box::new(grant))).expect("poll"),
        );
    }
    for poll in [
        AccessPoll::AwaitingVerification,
        AccessPoll::Full,
        AccessPoll::Ended,
    ] {
        corpus.put("access_grant", borsh::to_vec(&poll).expect("poll"));
    }

    // Membership records.
    let owner_device = world.owner.device_id().expect("owner");
    let member_device = world.member.device_id().expect("member");
    let requests = [
        MembershipRequest::new(owner_device, MembershipAction::Add(request.clone())),
        MembershipRequest::new(owner_device, MembershipAction::Remove(member_device)),
    ];
    let receipts = [
        admitted,
        Removal::new(owner_device, member_device)
            .rejected(vor_core::EpochId::new(1), RejectionReason::TargetNotMember),
    ];
    for request in &requests {
        corpus.put(
            "membership_records",
            borsh::to_vec(request).expect("request"),
        );
    }
    for receipt in &receipts {
        corpus.put(
            "membership_records",
            borsh::to_vec(receipt).expect("receipt"),
        );
    }

    // Access requests.
    corpus.put("access_request", request.encode());

    // Invitations.
    corpus.put(
        "invitation",
        world.invitation.encode().expect("invitation").as_bytes(),
    );
    corpus.put(
        "invitation",
        borsh::to_vec(request.invitation()).expect("proof"),
    );

    // Entry versions.
    let versions = entries();
    for version in &versions {
        corpus.put("entry_version", version.sealed().encode());
    }

    // Key grants: the first generation, and two generations after a removal.
    let root = vor_test_fixtures::test_master_key().authority_root();
    let reader = vor_fuzz::identity("reader").device();
    let transport = vor_crypto::device::DeviceSecrets::derive(
        vor_test_fixtures::test_master_key(),
        GROUP,
        reader,
    )
    .public();
    let authority = vor_crypto::approvals::AuthoritySigner::derive(root, GROUP);
    let first = authority.first_keyring();
    let removed = vor_fuzz::identity("removed").device();
    let after_removal = authority
        .extend(
            authority.first_keyring(),
            (removed, vor_core::EpochId::new(1)),
        )
        .expect("second generation");
    for (keyring, byte) in [(&first, 1u8), (&after_removal, 2u8)] {
        let grant = vor_crypto::keys::KeyGrant::issue(
            &authority,
            keyring,
            (reader, &transport),
            &vor_crypto::keys::GrantEntropy {
                ephemeral: zeroize::Zeroizing::new([byte; 32]),
                encapsulation: zeroize::Zeroizing::new([byte; 32]),
            },
        )
        .expect("grant");
        corpus.put("key_grant", grant.encode());
    }

    // Peer frames.
    let acknowledgement_bytes = borsh::to_vec(&(
        [7u8; 32],
        vor_test_fixtures::clock::fixture_device(7),
        1u8, // completion purpose
        [7u8; 32],
        vor_ids::Signature::from_bytes([7; 64]),
    ))
    .expect("acknowledgement body and signature");
    let acknowledgement = || {
        borsh::from_slice::<SignedConnectionAcknowledgement>(&acknowledgement_bytes)
            .expect("acknowledgement shape")
    };
    let mut availability = vec![1];
    availability.extend_from_slice(&acknowledgement_bytes);
    let mut frames: Vec<PeerFrame> = versions
        .iter()
        .map(|version| PeerFrame::Data(Payload::Entry(Box::new(version.sealed().clone()))))
        .collect();
    frames.extend(
        requests
            .iter()
            .cloned()
            .map(|request| PeerFrame::Data(Payload::MembershipRequest(request))),
    );
    frames.extend(
        receipts
            .iter()
            .cloned()
            .map(|receipt| PeerFrame::Data(Payload::MembershipReceipt(receipt))),
    );
    frames.extend([
        PeerFrame::Data(Payload::MembershipCommit(
            MembershipCommit::decode(&commit).expect("commit"),
        )),
        PeerFrame::EntryQuery(vor_core::prune::InventoryId::Version(
            versions[0].revision(),
        )),
        PeerFrame::End {
            outcome: ExchangeOutcome::Finished,
            digest: [2; 32],
        },
        PeerFrame::Acknowledgement(acknowledgement()),
        PeerFrame::Progress(acknowledgement()),
        PeerFrame::EntryAvailability(borsh::from_slice(&availability).expect("availability")),
        PeerFrame::AccessRequest(request.clone()),
        PeerFrame::AccessReply(AccessPoll::Full),
        PeerFrame::AccessReply(AccessPoll::Ended),
    ]);
    for frame in &frames {
        corpus.put("peer_frame", &*frame.encode().expect("frame"));
    }
    corpus.put("framing", []);

    // Addresses.
    corpus.put("addresses", address(1).key());
    corpus.put("addresses", address(1).to_string());
    for access in [
        MemberAccess::ReadOnly,
        MemberAccess::Contributor,
        MemberAccess::ReadWrite,
    ] {
        corpus.put("addresses", borsh::to_vec(&access).expect("access"));
    }

    // File layer.
    let credential = vor_fuzz::download_credential();
    corpus.put("descriptor", vor_fuzz::shared_file_value());
    corpus.put("descriptor", br#"{"type":"note","text":"hello"}"#);
    corpus.put("descriptor", b"\"just a password\"");
    let first = vor_files::record::RecordIndex::new(0).expect("first record");
    let mut absent = vec![1];
    absent.extend_from_slice(&credential.request(vor_fuzz::download_tagged(), first));
    corpus.put("download_request", &absent);
    let mut refused = vec![0];
    refused.extend_from_slice(&credential.request(
        vor_fuzz::download_tagged(),
        vor_files::record::RecordIndex::new(3).expect("a record index"),
    ));
    corpus.put("download_request", &refused);
    let server = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([6; 32]));
    let mut admitted = vec![1];
    admitted.extend_from_slice(server.as_bytes());
    admitted.extend_from_slice(&[0; vor_crypto::kem::CIPHERTEXT_BYTES]);
    corpus.put("download_answer", &admitted);
    let mut wrapped = admitted.clone();
    wrapped.extend_from_slice(&[0; vor_files::record::WIRE_RECORD_BYTES]);
    corpus.put("download_answer", &wrapped);
    corpus.put("download_answer", [2]);
    let mut low_order = vec![1];
    low_order.extend_from_slice(&[0; 32 + vor_crypto::kem::CIPHERTEXT_BYTES]);
    corpus.put("download_answer", &low_order);
    let holder = vor_fuzz::identity("holder").device();
    let holdings = |files: &[[u8; 32]]| {
        serde_json::to_vec(&serde_json::json!({
            "type": "vor-holdings",
            "device": hex::encode(holder.as_bytes()),
            "files": files.iter().map(hex::encode).collect::<Vec<_>>(),
            "sig": hex::encode([0; 64]),
        }))
        .expect("holdings JSON")
    };
    corpus.put("holdings", holdings(&[]));
    corpus.put("holdings", holdings(&[[1; 32], [2; 32]]));
    corpus.put("holdings", holdings(&[[2; 32], [1; 32]]));
    corpus.put("record_open", []);

    bridge_seeds(&corpus);
    keepass_seeds(&corpus);
    backup_seeds(&corpus);
    bundle_seeds(&corpus);

    // The local command transport.
    let invitation = world.invitation.encode().expect("invitation");
    let lines = [
        r#"{"kind":"list"}"#.to_owned(),
        r#"{"kind":"open","password":"correct horse"}"#.to_owned(),
        r#"{"kind":"create","password":"correct horse"}"#.to_owned(),
        r#"{"kind":"create_shared"}"#.to_owned(),
        r#"{"kind":"set_value","vault":"private","key":"Work/Email","value":"secret","expected":[]}"#.to_owned(),
        r#"{"kind":"set_value","vault":{"shared":0},"key":"Work/Email","value":"secret","expected":[]}"#.to_owned(),
        format!(r#"{{"kind":"reveal","vault":{{"shared":1}},"revision":"{}","field":"notes"}}"#, hex::encode([1; 32])),
        format!(
            r#"{{"kind":"resolve","vault":"private","key":"Work/Email","selected":"{}","expected":["{}"]}}"#,
            hex::encode([1; 32]),
            hex::encode([1; 32])
        ),
        format!(
            r#"{{"kind":"copy_entry","from":"private","to":{{"shared":0}},"revision":"{}","key":"Work/Email","expected":[]}}"#,
            hex::encode([1; 32])
        ),
        r#"{"kind":"set_file","vault":"private","key":"Report","source":"/tmp/r","expected":[]}"#.to_owned(),
        serde_json::json!({"kind": "join", "invitation": &*invitation}).to_string(),
        r#"{"kind":"share","shared":0}"#.to_owned(),
        r#"{"kind":"share","shared":0,"access":"contributor"}"#.to_owned(),
        r#"{"kind":"share","shared":7,"access":"read_only"}"#.to_owned(),
        r#"{"kind":"share","shared":8,"access":"read_only"}"#.to_owned(),
        r#"{"kind":"go_online","shared":0}"#.to_owned(),
        r#"{"kind":"sync","shared":"private"}"#.to_owned(),
        r#"{"kind":"search","query":"Work"}"#.to_owned(),
        r#"{"kind":"list","since":[{"vault":"private","generation":{"vault":1,"files":null}},{"vault":{"shared":0},"generation":{"vault":2,"files":3}}]}"#.to_owned(),
        r#"{"kind":"set_bridges","shared":0,"bridges":"","programs":""}"#.to_owned(),
        r#"{"kind":"set_onion_retention","shared":0,"retention":{"kind":"indefinite"}}"#.to_owned(),
        r#"{"kind":"set_onion_retention","shared":0,"retention":{"kind":"days","days":1}}"#.to_owned(),
        r#"{"kind":"set_onion_retention","shared":0,"retention":{"kind":"days","days":65535}}"#.to_owned(),
        r#"{"kind":"set_onion_retention","shared":0,"retention":{"kind":"days","days":0}}"#.to_owned(),
        r#"{"kind":"set_onion_retention","shared":0,"retention":{"kind":"days","days":65536}}"#.to_owned(),
        r#"{"kind":"set_onion_retention","shared":0,"retention":{"kind":"indefinite","days":1}}"#.to_owned(),

        r#"{"kind":"lock"}"#.to_owned(),
    ];
    let mut session = String::new();
    for line in &lines {
        corpus.put("stdio_request", format!("{line}\n"));
        session.push_str(line);
        session.push('\n');
    }
    corpus.put("stdio_request", session);
}

/// Both archive modes start from an authentic, complete inventory. Mutations
/// can then reach every validation stage, not just fail authentication.
fn backup_seeds(corpus: &Corpus) {
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use vor_keys::{header::VaultHeader, MasterKey, Password, SealPurpose, Sealed};
    use vor_vault::backup::{Part, Writer};

    let mut rng = ChaCha20Rng::seed_from_u64(731);
    let key = MasterKey::generate(&mut rng).unwrap();
    let vault = vor_test_fixtures::group(17);
    let password = Password::new("backup-test".to_owned()).unwrap();
    let header = VaultHeader::create(&password, &key, vault, &mut rng).unwrap();
    let archive = Writer::new(Vec::new(), &header, vault)
        .unwrap()
        .append(Part::PrivateDatabase, &mut b"encrypted database".as_slice())
        .unwrap()
        .append(Part::Membership, &mut b"sealed credentials".as_slice())
        .unwrap()
        .finish(&key, &mut rng)
        .unwrap();
    let mut raw = vec![0];
    raw.extend_from_slice(&archive);
    corpus.put("backup", raw);
    let end = archive.len() - 8;
    let length = u64::from_le_bytes(archive[end..].try_into().unwrap()) as usize;
    let start = end - length;
    let manifest = key
        .unseal(
            SealPurpose::PrivateBackup,
            &Sealed::new(archive[start..end].to_vec()).unwrap(),
        )
        .unwrap();
    let mut authenticated = vec![1];
    authenticated.extend_from_slice(&(start as u32).to_le_bytes());
    authenticated.extend_from_slice(&archive[..start]);
    authenticated.extend_from_slice(&manifest);
    corpus.put("backup", authenticated);
}

/// Bridge settings as a person pastes them: plain, obfs4 and snowflake
/// lines with their programs, and the malformed shapes the parser refuses.
fn bridge_seeds(corpus: &Corpus) {
    const PLAIN: &str = "Bridge 192.0.2.66:443 316E643333645F6D79216558614D3931657A5F5F";
    const OBFS4: &str = "obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";
    const SNOWFLAKE: &str = "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://snowflake-broker.example/ fronts=cdn.example ice=stun:stun.example:3478 utls-imitate=hellorandomizedalpn";
    const PROGRAMS: &str =
        "obfs4 /opt/tor/lyrebird\nsnowflake /Applications/Tor Browser.app/snowflake-client";
    let all = format!("{OBFS4}\n\n  {SNOWFLAKE}\n{PLAIN}");
    let many = vec![PLAIN; 33].join("\n");
    let long = format!("{PLAIN}\n{}", "x".repeat(2049));
    for (bridges, programs) in [
        ("", ""),
        (" \n\n", "\n"),
        (PLAIN, ""),
        (OBFS4, "obfs4 /opt/tor/lyrebird"),
        (
            SNOWFLAKE,
            "snowflake /Applications/Tor Browser.app/snowflake-client",
        ),
        (all.as_str(), PROGRAMS),
        (OBFS4, "obfs4,webtunnel /opt/tor/lyrebird"),
        ("not a bridge", ""),
        ("obfs4 192.0.2.55:38114 nothex", PROGRAMS),
        (OBFS4, ""),
        (OBFS4, "obfs4 lyrebird"),
        (OBFS4, "/opt/tor/lyrebird"),
        (OBFS4, "obfs4 /opt/tor/lyrebird\nobfs4 /opt/tor/other"),
        ("", "obfs4 /opt/tor/lyrebird"),
        (many.as_str(), ""),
        (long.as_str(), ""),
    ] {
        corpus.put("bridges", join_parts(&[bridges, programs]));
    }
}

/// The `KeePass` databases `scripts/keepass-fixtures.py` writes for the
/// import tests.
fn keepass_seeds(corpus: &Corpus) {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/vor-app/tests/fixtures/keepass");
    for name in ["vault.kdbx", "keyfile.kdbx", "deep.kdbx"] {
        corpus.put(
            "keepass",
            std::fs::read(fixtures.join(name)).expect("KeePass fixture"),
        );
    }
}

/// Bundles fuzz home 0 receives: another home's pairing offer and its answer
/// sealed to home 0, an entry copy home 0 sealed to itself whose files
/// stream as records (an empty one, one inside a record, one over several
/// records), the same copy cut short in the middle of a record, and the QR
/// frames of the answer, one per line.
fn bundle_seeds(corpus: &Corpus) {
    use std::io::Read as _;
    use vor_bundle::Courier as _;
    type Bytes = Vec<u8>;
    fn open(bytes: &Bytes) -> Result<Box<dyn std::io::Read + Send>, vor_bundle::BundleError> {
        Ok(Box::new(std::io::Cursor::new(bytes.clone())))
    }
    fn read(sealed: vor_bundle::Sealed) -> Vec<u8> {
        let mut bytes = Vec::new();
        sealed
            .into_stream()
            .read_to_end(&mut bytes)
            .expect("bundle bytes");
        bytes
    }
    let provider = vor_test_fixtures::provider(9, "bundle seeds", &vor_test_fixtures::clock());
    let (home, other) = (vor_fuzz::bundle_home(0), vor_fuzz::bundle_home(1));
    let offer = vor_bundle::offer::<Bytes>(&other, &provider).expect("offer");
    corpus.put(
        "bundle",
        read(offer.stream(open, &provider).expect("offer")),
    );
    let answer = vor_bundle::sign::<Bytes>(
        &other,
        home.public(),
        vor_bundle::Body::PairingAccept,
        &provider,
    )
    .expect("answer");
    corpus.put(
        "bundle",
        read(answer.stream(open, &provider).expect("answer")),
    );
    let world = World::build();
    let removal = vor_test_fixtures::removal(
        &world.owner,
        world.member.device_id().expect("member device"),
    );
    corpus.put("approvals", removal.encode());
    let approval = vor_bundle::sign::<Bytes>(
        &other,
        home.public(),
        vor_bundle::Body::SignedPlan {
            records: Box::new(
                vor_crypto::approved::ApprovedRecords::new(
                    world.owner.group_id(),
                    world.owner.authority(),
                    vec![vor_crypto::approved::SignedApproval {
                        approval: removal,
                        grants: Vec::new(),
                    }],
                    Vec::new(),
                )
                .expect("approved records"),
            ),
            observed: world.owner.epoch(),
        },
        &provider,
    )
    .expect("approval");
    corpus.put(
        "bundle",
        read(approval.stream(open, &provider).expect("approval")),
    );
    let files: [(&str, Vec<u8>); 3] = [
        ("empty.txt", Vec::new()),
        ("notes.txt", b"opaque bytes".to_vec()),
        (
            "report.bin",
            (0..2 * vor_files::record::CHUNK_BYTES + 9)
                .map(|at| (at % 251) as u8)
                .collect(),
        ),
    ];
    let attachments = files
        .into_iter()
        .enumerate()
        .map(|(index, (name, bytes))| {
            vor_bundle::Attachment::new(
                zeroize::Zeroizing::new(format!("file {index}")),
                name.to_owned(),
                vor_files::record::FileSize::new(bytes.len() as u64).expect("size"),
                Sha256::digest(&bytes).into(),
                bytes,
            )
            .expect("attachment")
        })
        .collect();
    let copy = vor_bundle::EntryCopy::new(
        vor_core::vault::EntryPath::new("Work/Email".into()).expect("key"),
        zeroize::Zeroizing::new(r#"{"password":"hunter2"}"#.to_owned()),
        attachments,
    )
    .expect("copy");
    let copied = vor_bundle::sign(
        &home,
        home.public(),
        vor_bundle::Body::EntryCopy(copy),
        &provider,
    )
    .expect("copy bundle");
    let copied = read(copied.stream(open, &provider).expect("copy bundle"));
    corpus.put(
        "bundle",
        &copied[..copied.len() - vor_files::record::RECORD_BYTES / 2],
    );
    corpus.put("bundle", copied);
    let frames = vor_bundle::QrSequence
        .pack(answer.stream(open, &provider).expect("answer"))
        .expect("frames");
    corpus.put("bundle", frames.join("\n"));
}

fn prune_seeds(corpus: &Corpus, world: &World) {
    use vor_crypto::{policy_batch::PolicyBatch, prune_relay::PruneRelay};
    let member = &world.owner;
    let writer = member.entry_signer().expect("writer");
    let draft =
        vor_test_fixtures::clock::next(&writer, &vor_test_fixtures::clock::path("Bank"), [], None)
            .expect("draft");
    let version = vor_test_fixtures::clock::seal(
        draft,
        vor_core::vault::EntryContent::Tombstone,
        vor_core::time::UnixSeconds::EPOCH,
    )
    .expect("version")
    .into_sealed();
    let request = member
        .as_committer()
        .expect("committer")
        .ask_prunes(
            version.entry(),
            [(version.revision(), vor_core::vault::Ending::Replaced)],
        )
        .expect("request");
    let versions = vec![version];
    let relay = member
        .attest_prune_history(&request, &versions, &[])
        .expect("relay");
    let policy = member.policy_checkpoint();
    PruneRelay::decode(&relay.encode())
        .expect("decoded relay")
        .verify(&policy, request.clone(), versions.clone(), vec![])
        .expect("verified relay");
    corpus.put("prune_history", relay.encode());
    let batch = PolicyBatch::new(member.group_id(), member.epoch());
    corpus.put("prune_history", batch.encode());
    let payload = vor_bundle::PruneRequest::new(batch, request, relay, versions, vec![])
        .expect("carried history")
        .encode()
        .expect("encoded history");
    assert!(payload.len() <= vor_fuzz::MAX_BUNDLE_FUZZ_BYTES);
    vor_bundle::PruneRequest::decode(&payload)
        .expect("decoded history")
        .verify(&policy)
        .expect("authorized history");
    corpus.put("prune_history", payload);
}
