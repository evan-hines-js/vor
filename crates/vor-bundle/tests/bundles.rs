//! Bundles between homes: what `receive` accepts and what it refuses, and
//! how an entry copy's attachments stream record by record.
use sha2::Digest;
use std::io::Read;
use vor_bundle::{
    offer, receive, sign, Attachment, AttachmentStream, Body, BundleError, BundleId, BundleStream,
    Courier, EntryCopy, HomeKeys, InMemory, Opened, PairingCode, Pairings, QrSequence, Received,
    Signed,
};
use vor_files::record::{FileSize, CHUNK_BYTES, RECORD_BYTES};
use zeroize::Zeroizing;

/// Where a test bundle's attachments are read from: their bytes.
type Bytes = std::sync::Arc<[u8]>;

fn home(label: u8) -> HomeKeys {
    let mut kem = [label; 64];
    kem[0] ^= 0x5a;
    HomeKeys::from_seeds(&vor_keys::BundleSeeds {
        signing: Zeroizing::new([label; 32]),
        agreement: Zeroizing::new([label.wrapping_add(100); 32]),
        kem: Zeroizing::new(kem),
    })
}

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(4242, label, &vor_test_fixtures::clock())
}

fn copy(value: &str, files: &[(&str, &[u8])]) -> Body<Bytes> {
    Body::EntryCopy(
        EntryCopy::new(
            vor_core::vault::EntryPath::new("Work/GitHub".into()).unwrap(),
            Zeroizing::new(value.to_owned()),
            files
                .iter()
                .enumerate()
                .map(|(index, (name, bytes))| {
                    Attachment::new(
                        Zeroizing::new(format!("file {index}")),
                        (*name).to_owned(),
                        FileSize::new(bytes.len() as u64).unwrap(),
                        sha2::Sha256::digest(bytes).into(),
                        Bytes::from(*bytes),
                    )
                    .unwrap()
                })
                .collect(),
        )
        .unwrap(),
    )
}

/// A source reading `bytes`, the way a vault's storage opens a file.
fn reader(bytes: &Bytes) -> Box<dyn Read + Send> {
    Box::new(std::io::Cursor::new(bytes.clone()))
}

/// One stream of `signed`, read whole.
fn bytes_of(signed: &Signed<Bytes>, label: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    signed
        .stream(
            |bytes| Ok::<_, BundleError>(reader(bytes)),
            &provider(label),
        )
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes.len() as u64, signed.wire_bytes());
    bytes
}

/// `body` signed by `from` for `to`, and one stream of it, read whole.
fn sealed(from: &HomeKeys, to: &HomeKeys, body: Body<Bytes>, label: &str) -> (BundleId, Vec<u8>) {
    let signed = sign(from, to.public(), body, &provider(label)).unwrap();
    (signed.id(), bytes_of(&signed, label))
}

fn arriving(bytes: &[u8]) -> BundleStream {
    BundleStream::new(Box::new(std::io::Cursor::new(bytes.to_vec())))
}

fn opened(keys: &HomeKeys, pairings: &Pairings, bytes: &[u8]) -> Result<Opened, BundleError> {
    match receive(keys, pairings, arriving(bytes))? {
        Received::Sealed(opened) => Ok(opened),
        Received::Offer(_) => panic!("a sealed bundle opened as an offer"),
    }
}

/// Each attachment of `opened`, read in order to its end.
fn files(opened: Opened) -> Result<Vec<Vec<u8>>, std::io::Error> {
    let Body::EntryCopy(entry) = opened.into_body() else {
        panic!("an entry copy opened as another body");
    };
    let (_, _, attachments) = entry.into_parts();
    attachments
        .into_iter()
        .map(|attachment| {
            let (_, _, _, mut stream): (_, _, _, AttachmentStream) = attachment.into_parts();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).map(|_| bytes)
        })
        .collect()
}

/// `receiver` paired with `sender`, codes compared.
fn paired(sender: &HomeKeys, receiver: &HomeKeys) -> Pairings {
    let mut pairings = Pairings::default();
    let key = sender.public().clone();
    let id = key.id();
    pairings
        .compare(
            receiver.public(),
            key,
            PairingCode::derive(sender.public(), receiver.public()),
        )
        .unwrap();
    pairings
        .confirm(&id, vor_bundle::ComputerName::new("laptop".into()).unwrap())
        .unwrap();
    pairings
}

/// A file of `records` whole records and a few bytes more, each record
/// its own pattern.
fn file(records: usize) -> Vec<u8> {
    (0..records * CHUNK_BYTES + 100)
        .map(|at| {
            (at / CHUNK_BYTES).to_le_bytes()[0]
                ^ u8::try_from(at % 251).expect("remainder fits one byte")
        })
        .collect()
}

#[test]
fn an_entry_copy_opens_on_the_paired_home_it_was_sealed_to() {
    let (a, b) = (home(1), home(2));
    let body = copy(r#"{"password":"hunter2"}"#, &[("report.txt", b"quarterly")]);
    let (id, wire) = sealed(&a, &b, body, "seal");
    let opened = opened(&b, &paired(&a, &b), &wire).unwrap();
    assert_eq!(opened.id(), id);
    assert_eq!(opened.from(), a.public());
    let Body::EntryCopy(entry) = opened.body() else {
        panic!("an entry copy opened as another body");
    };
    assert_eq!(entry.name().as_str(), "Work/GitHub");
    assert_eq!(entry.value(), r#"{"password":"hunter2"}"#);
    let [attachment] = entry.attachments() else {
        panic!("one attachment");
    };
    assert_eq!(
        (
            attachment.field(),
            attachment.name(),
            attachment.size().get()
        ),
        ("file 0", "report.txt", 9)
    );
    assert_eq!(files(opened).unwrap(), vec![b"quarterly".to_vec()]);
}

/// A copy on one computer passes in memory through the same seal and
/// receive, its files streaming from one side to the other record by
/// record, in order.
#[test]
fn a_home_copies_to_itself_through_the_same_seal() {
    let a = home(1);
    let (first, second) = (file(3), file(1));
    let body = copy(
        "{}",
        &[
            ("one.bin", first.as_slice()),
            ("empty", b""),
            ("two.bin", second.as_slice()),
        ],
    );
    let signed = sign(&a, a.public(), body, &provider("self")).unwrap();
    let sealed = signed
        .stream(
            |bytes| Ok::<_, BundleError>(reader(bytes)),
            &provider("self"),
        )
        .unwrap();
    let carried = InMemory.unpack(InMemory.pack(sealed).unwrap()).unwrap();
    let Received::Sealed(opened) = receive(&a, &Pairings::default(), carried).unwrap() else {
        panic!("a sealed bundle opened as an offer");
    };
    assert_eq!(opened.id(), signed.id());
    assert_eq!(files(opened).unwrap(), vec![first, Vec::new(), second]);
}

/// A bundle's attachments are read in the order it lists them.
#[test]
fn attachments_are_read_in_order() {
    let a = home(1);
    let body = copy(
        "{}",
        &[
            ("one.bin", file(1).as_slice()),
            ("two.bin", file(1).as_slice()),
        ],
    );
    let (_, wire) = sealed(&a, &a, body, "order");
    let Body::EntryCopy(entry) = opened(&a, &Pairings::default(), &wire).unwrap().into_body()
    else {
        panic!("an entry copy");
    };
    let (_, _, mut attachments) = entry.into_parts();
    let (_, _, _, mut second) = attachments.pop().unwrap().into_parts();
    assert!(second.read(&mut [0; 16]).is_err());
}

/// The same signed bundle carried twice is sealed afresh each time: the
/// bytes differ, the id stays, and the home applies it once by that id.
#[test]
fn each_stream_of_a_bundle_is_sealed_afresh_under_one_id() {
    let (a, b) = (home(1), home(2));
    let signed = sign(
        &a,
        b.public(),
        copy("{}", &[("x.bin", b"x")]),
        &provider("twice"),
    )
    .unwrap();
    let (once, again) = (bytes_of(&signed, "once"), bytes_of(&signed, "again"));
    assert_ne!(once, again);
    let pairings = paired(&a, &b);
    for wire in [&once, &again] {
        assert_eq!(opened(&b, &pairings, wire).unwrap().id(), signed.id());
    }
}

#[test]
fn an_entry_copy_from_an_unpaired_or_uncompared_home_is_refused() {
    let (a, b) = (home(1), home(2));
    let (_, wire) = sealed(&a, &b, copy("{}", &[]), "unpaired");
    assert!(matches!(
        opened(&b, &Pairings::default(), &wire),
        Err(BundleError::UnknownSender)
    ));
    let mut comparing = Pairings::default();
    comparing
        .compare(
            b.public(),
            a.public().clone(),
            PairingCode::derive(a.public(), b.public()),
        )
        .unwrap();
    assert!(matches!(
        opened(&b, &comparing, &wire),
        Err(BundleError::UnknownSender)
    ));
    assert!(opened(&b, &paired(&a, &b), &wire).is_ok());
}

#[test]
fn a_bundle_sealed_to_another_home_does_not_open() {
    let (a, b, c) = (home(1), home(2), home(3));
    let (_, wire) = sealed(&a, &c, copy("{}", &[]), "misaddressed");
    assert!(matches!(
        opened(&b, &paired(&a, &b), &wire),
        Err(BundleError::NotForThisHome)
    ));
}

/// Whether `wire` is refused: by `receive`, or as its files are read.
fn refused(keys: &HomeKeys, pairings: &Pairings, wire: &[u8]) -> bool {
    match opened(keys, pairings, wire) {
        Ok(opened) => files(opened).is_err(),
        Err(_) => true,
    }
}

/// A sealed bundle's whole length is its bucket: a pairing answer and
/// entry copies whose values differ in length all show the floor, and one
/// with an attachment shows the bucket of its bytes, and each still opens.
#[test]
fn sealed_bundles_are_bucketed() {
    let (a, b) = (home(1), home(2));
    let pairings = paired(&a, &b);
    let floor = usize::try_from(vor_bundle::FLOOR_BUNDLE_BYTES.get()).unwrap();
    let short = sealed(&a, &b, copy("{}", &[]), "short").1;
    let long = sealed(&a, &b, copy(&"x".repeat(1500), &[]), "long").1;
    let answer = sealed(&a, &b, Body::PairingAccept, "answer").1;
    for bytes in [&short, &long, &answer] {
        assert_eq!(bytes.len(), floor);
    }
    assert!(opened(&b, &pairings, &long).is_ok());
    assert!(opened(&b, &pairings, &answer).is_ok());

    let with_file = sealed(&a, &b, copy("{}", &[("x.bin", &[7; 300])]), "file").1;
    let length = with_file.len() as u64;
    assert_eq!(
        vor_keys::padding::bucket(length, vor_bundle::FLOOR_BUNDLE_BYTES).get(),
        length
    );
    assert_eq!(
        files(opened(&b, &pairings, &with_file).unwrap()).unwrap(),
        vec![vec![7; 300]]
    );
}

#[test]
fn every_changed_byte_is_refused() {
    let (a, b) = (home(1), home(2));
    let pairings = paired(&a, &b);
    let (_, bytes) = sealed(&a, &b, copy("{}", &[("x.bin", &[7; 300])]), "tamper");
    for at in (0..bytes.len()).step_by(37).chain([bytes.len() - 1]) {
        let mut changed = bytes.clone();
        changed[at] ^= 0x01;
        assert!(
            refused(&b, &pairings, &changed),
            "a change at byte {at} was accepted"
        );
    }
    for cut in [1, 17, RECORD_BYTES - 1, RECORD_BYTES, bytes.len() - 1] {
        assert!(
            refused(&b, &pairings, &bytes[..bytes.len() - cut]),
            "a bundle cut {cut} bytes short was accepted"
        );
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(
        refused(&b, &pairings, &longer),
        "a byte after the last record"
    );
}

/// The records of an attachment, lost, repeated, moved, cut short or taken
/// from another stream of the same bundle, never read back as the file:
/// the read fails before the file's last bytes are handed on.
#[test]
fn a_record_lost_repeated_moved_cut_or_spliced_is_refused() {
    let (a, b) = (home(1), home(2));
    let pairings = paired(&a, &b);
    let original = file(3);
    let signed = sign(
        &a,
        b.public(),
        copy("{}", &[("big.bin", original.as_slice())]),
        &provider("records"),
    )
    .unwrap();
    let (wire, other) = (bytes_of(&signed, "records"), bytes_of(&signed, "spliced"));
    // The head is its form, keys and encapsulation, the envelope's length,
    // then the envelope; the file's 16 padded records follow, then the
    // bundle's filler.
    let length_at = 6 + 32 + vor_crypto::kem::CIPHERTEXT_BYTES;
    let envelope = u32::from_be_bytes(wire[length_at..length_at + 4].try_into().unwrap());
    let start = length_at + 4 + envelope as usize;
    let records = 16;
    let record = |bytes: &[u8], index: usize| {
        bytes[start + index * RECORD_BYTES..start + (index + 1) * RECORD_BYTES].to_vec()
    };
    let (head, filler) = (
        wire[..start].to_vec(),
        wire[start + records * RECORD_BYTES..].to_vec(),
    );
    let laid_from = |order: &[usize], sources: &dyn Fn(usize) -> Vec<u8>| {
        let mut bytes = head.clone();
        for index in order {
            bytes.extend_from_slice(&sources(*index));
        }
        bytes.extend_from_slice(&filler);
        bytes
    };
    let laid = |order: &[usize]| laid_from(order, &|index| record(&wire, index));
    let all: Vec<usize> = (0..records).collect();
    let without =
        |gone: usize| -> Vec<usize> { all.iter().copied().filter(|i| *i != gone).collect() };
    let mut repeated = all.clone();
    repeated.insert(2, 1);
    let mut repeated_last = all.clone();
    repeated_last.push(records - 1);
    let mut moved = all.clone();
    moved.swap(1, 2);
    let mut faults = vec![
        ("lost", laid(&without(2))),
        ("lost last", laid(&without(records - 1))),
        ("repeated", laid(&repeated)),
        ("repeated last", laid(&repeated_last)),
        ("moved", laid(&moved)),
        (
            "cut mid-record",
            wire[..start + 2 * RECORD_BYTES + 100].to_vec(),
        ),
    ];
    faults.push((
        "spliced",
        laid_from(&all, &|index| {
            if index == 1 {
                record(&other, 1)
            } else {
                record(&wire, index)
            }
        }),
    ));
    for (fault, bytes) in faults {
        let read = opened(&b, &pairings, &bytes).map(files);
        assert!(
            !matches!(read, Ok(Ok(ref files)) if files == &vec![original.clone()]),
            "a {fault} record read back as the file"
        );
        assert!(
            refused(&b, &pairings, &bytes),
            "a {fault} record was accepted"
        );
    }
    assert_eq!(
        files(opened(&b, &pairings, &laid(&all)).unwrap()).unwrap(),
        vec![original]
    );
}

#[test]
fn a_pairing_offer_carries_its_key_and_refuses_changes_and_its_own_home() {
    let (a, b) = (home(1), home(2));
    let signed = offer::<Bytes>(&a, &provider("offer")).unwrap();
    let wire = bytes_of(&signed, "offer");
    let Received::Offer(offered) = receive(&b, &Pairings::default(), arriving(&wire)).unwrap()
    else {
        panic!("an offer opened as a sealed bundle");
    };
    assert_eq!((offered.id(), offered.from()), (signed.id(), a.public()));
    assert!(matches!(
        receive(&a, &Pairings::default(), arriving(&wire)),
        Err(BundleError::OwnBundle)
    ));
    for at in [7, 40, wire.len() - 2] {
        let mut changed = wire.clone();
        changed[at] ^= 0x20;
        assert!(
            receive(&b, &Pairings::default(), arriving(&changed)).is_err(),
            "a change at byte {at} was accepted"
        );
    }
}

#[test]
fn both_screens_of_a_pairing_show_one_code() {
    let (a, b) = (home(1), home(2));
    let offered = bytes_of(
        &offer::<Bytes>(&a, &provider("pair offer")).unwrap(),
        "pair offer",
    );
    let Received::Offer(offer) = receive(&b, &Pairings::default(), arriving(&offered)).unwrap()
    else {
        panic!("an offer");
    };
    let on_b = PairingCode::derive(offer.from(), b.public());
    let accept = sign::<Bytes>(&b, offer.from(), Body::PairingAccept, &provider("accept")).unwrap();
    let accepted = bytes_of(&accept, "accept");
    let accept = opened(&a, &Pairings::default(), &accepted).unwrap();
    let on_a = PairingCode::derive(a.public(), accept.from());
    assert_eq!(on_a, on_b);
    assert_eq!(on_a.to_string().len(), 29);
    let stranger = home(9);
    assert_ne!(PairingCode::derive(stranger.public(), b.public()), on_b);
}

#[test]
fn pairings_keep_their_bound_and_read_back_as_kept() {
    let own = home(1);
    let mut pairings = Pairings::default();
    for label in 2..=u8::try_from(vor_bundle::MAX_PAIRINGS + 1).unwrap() {
        let other = home(label);
        pairings
            .compare(
                own.public(),
                other.public().clone(),
                PairingCode::derive(own.public(), other.public()),
            )
            .unwrap();
    }
    let extra = home(50);
    assert_eq!(
        pairings.compare(
            own.public(),
            extra.public().clone(),
            PairingCode::derive(own.public(), extra.public())
        ),
        Err(vor_bundle::PairingError::Full)
    );
    assert_eq!(
        pairings.compare(
            own.public(),
            own.public().clone(),
            PairingCode::derive(own.public(), own.public())
        ),
        Err(vor_bundle::PairingError::OwnKey)
    );
    let first = home(2).public().id();
    pairings
        .confirm(
            &first,
            vor_bundle::ComputerName::new("server".into()).unwrap(),
        )
        .unwrap();
    assert_eq!(Pairings::decode(&pairings.encode()).unwrap(), pairings);
    assert!(Pairings::decode(&[1, 2, 3]).is_err());
}

#[test]
fn a_small_bundle_crosses_as_qr_frames_in_any_order() {
    let (a, b) = (home(1), home(2));
    let accept = sign::<Bytes>(&a, b.public(), Body::PairingAccept, &provider("qr")).unwrap();
    let mut frames = QrSequence
        .pack(
            accept
                .stream(|bytes| Ok::<_, BundleError>(reader(bytes)), &provider("qr"))
                .unwrap(),
        )
        .unwrap();
    assert!(frames.len() > 1);
    frames.reverse();
    frames.push(frames[0].clone());
    let crossed = QrSequence.unpack(frames.clone()).unwrap();
    let Received::Sealed(opened) = receive(&b, &Pairings::default(), crossed).unwrap() else {
        panic!("an accept");
    };
    assert_eq!(opened.id(), accept.id());
    frames.remove(1);
    frames.pop();
    assert!(QrSequence.unpack(frames).is_err(), "a missing frame");
    let mut mixed = QrSequence
        .pack(
            accept
                .stream(
                    |bytes| Ok::<_, BundleError>(reader(bytes)),
                    &provider("qr 1"),
                )
                .unwrap(),
        )
        .unwrap();
    mixed[0] = QrSequence
        .pack(
            accept
                .stream(
                    |bytes| Ok::<_, BundleError>(reader(bytes)),
                    &provider("qr 2"),
                )
                .unwrap(),
        )
        .unwrap()
        .remove(0);
    assert!(QrSequence.unpack(mixed).is_err(), "frames of two streams");
    let big = sign(
        &a,
        b.public(),
        copy("{}", &[("big.bin", vec![1; 30 * 1024].as_slice())]),
        &provider("big"),
    )
    .unwrap();
    assert!(matches!(
        QrSequence.pack(
            big.stream(
                |bytes| Ok::<_, BundleError>(reader(bytes)),
                &provider("big")
            )
            .unwrap()
        ),
        Err(BundleError::TooLargeForQr)
    ));
}

/// An approval crosses from the computer keeping a vault's authority key
/// to a paired computer as the record it signed, and nothing else: an
/// unpaired or uncompared sender is refused, and on one computer an
/// approval never crosses, since the authority approves in process there.
#[test]
fn an_approval_crosses_only_between_paired_computers() {
    let (a, b) = (home(1), home(2));
    let group = vor_ids::GroupId::from_bytes([44; 32]);
    let approval = vor_test_fixtures::approve(
        group,
        vor_crypto::approvals::Action::Remove {
            device: vor_test_fixtures::clock::fixture_device(5),
            admitted: vor_core::EpochId::FIRST,
        },
    );
    let (id, wire) = sealed(&a, &b, plan_body(&approval, Vec::new()), "approval");
    let opened = opened(&b, &paired(&a, &b), &wire).unwrap();
    assert_eq!(opened.id(), id);
    let Body::SignedPlan {
        records: carried,
        observed,
    } = opened.into_body()
    else {
        panic!("an approval opened as another body");
    };
    assert_eq!(observed, vor_core::EpochId::new(17));
    assert_eq!(carried.approvals()[0].approval, approval);
    assert_eq!(carried.approvals()[0].grants.len(), 0);
    assert!(matches!(
        opened_or(&b, &Pairings::default(), &wire),
        Err(BundleError::UnknownSender)
    ));
    let (_, own) = sealed(&a, &a, plan_body(&approval, Vec::new()), "own approval");
    assert!(matches!(
        opened_or(&a, &paired(&b, &a), &own),
        Err(BundleError::OwnBundle)
    ));
}

/// A removal from a full vault fits a drive bundle even when QR is too small.
#[test]
fn a_full_vaults_removal_grants_cross_by_drive() {
    use vor_crypto::{
        approvals::{Action, ApprovalRequest, AuthoritySigner, NextGeneration, ReaderSet},
        device::DeviceSecrets,
        keys::{GrantEntropy, KeyGrant},
    };
    let (a, b) = (home(1), home(2));
    let group = vor_ids::GroupId::from_bytes([45; 32]);
    let authority =
        AuthoritySigner::derive(vor_test_fixtures::test_master_key().authority_root(), group);
    let removed = vor_test_fixtures::clock::fixture_device(0);
    let admitted = vor_core::EpochId::FIRST;
    let keys = authority
        .extend(authority.first_keyring(), (removed, admitted))
        .unwrap();
    let readers: Vec<_> = (1..vor_crypto::MAX_MEMBERS)
        .map(|index| {
            let device = vor_test_fixtures::clock::fixture_device(u8::try_from(index).unwrap());
            let secrets =
                DeviceSecrets::derive(vor_test_fixtures::test_master_key(), group, device);
            (device, secrets.public())
        })
        .collect();
    let approval = authority
        .approve(
            &ApprovalRequest::new(
                group,
                Action::Remove {
                    device: removed,
                    admitted,
                },
            ),
            Some(NextGeneration {
                chain: keys.chain(),
                readers: ReaderSet::of(
                    readers
                        .iter()
                        .map(|(device, keys)| (*device, keys))
                        .collect(),
                ),
            }),
        )
        .unwrap();
    let grants: Vec<_> = readers
        .iter()
        .enumerate()
        .map(|(index, (device, transport))| {
            let byte = u8::try_from(index).unwrap();
            KeyGrant::issue(
                &authority,
                &keys,
                (*device, transport),
                &GrantEntropy {
                    ephemeral: Zeroizing::new([byte; 32]),
                    encapsulation: Zeroizing::new([byte; 32]),
                },
            )
            .unwrap()
        })
        .collect();
    let signed = sign::<Bytes>(
        &a,
        b.public(),
        plan_body(&approval, grants.clone()),
        &provider("full vault approval"),
    )
    .expect("every supported reader's grant must fit a drive bundle");
    let wire = bytes_of(&signed, "full vault drive");
    let Body::SignedPlan {
        records: carried,
        observed,
    } = opened(&b, &paired(&a, &b), &wire).unwrap().into_body()
    else {
        panic!("an approval");
    };
    assert_eq!(observed, vor_core::EpochId::new(17));
    assert_eq!(carried.approvals()[0].approval, approval);
    assert_eq!(carried.approvals()[0].grants, grants);
    // No approval escapes receive before every grant record and the end
    // of the bundle authenticate, even if the envelope is intact.
    let pairings = paired(&a, &b);
    for at in [wire.len() / 2, wire.len() - 1] {
        let mut damaged = wire.clone();
        damaged[at] ^= 1;
        assert!(opened(&b, &pairings, &damaged).is_err());
        assert!(opened(&b, &pairings, &wire[..at]).is_err());
    }
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(opened(&b, &pairings, &trailing).is_err());
    assert!(matches!(
        QrSequence.pack(
            signed
                .stream(
                    |bytes| Ok::<_, BundleError>(reader(bytes)),
                    &provider("full vault qr")
                )
                .unwrap()
        ),
        Err(BundleError::TooLargeForQr)
    ));
}

/// Whether `wire` opens, without reading what it carries.
fn opened_or(keys: &HomeKeys, pairings: &Pairings, wire: &[u8]) -> Result<(), BundleError> {
    opened(keys, pairings, wire).map(drop)
}

fn plan_body<S>(
    approval: &vor_crypto::approvals::Approval,
    grants: Vec<vor_crypto::keys::KeyGrant>,
) -> Body<S> {
    let authority = vor_test_fixtures::authority(approval.group()).public();
    Body::SignedPlan {
        observed: vor_core::EpochId::new(17),
        records: Box::new(
            vor_crypto::approved::ApprovedRecords::new(
                approval.group(),
                authority,
                vec![vor_crypto::approved::SignedApproval {
                    approval: *approval,
                    grants,
                }],
                Vec::new(),
            )
            .unwrap(),
        ),
    }
}

#[test]
fn complete_plans_and_prune_only_plans_cross_without_losing_records() {
    use vor_core::vault::{Ending, EntryId, PrunedVersion, RevisionId};
    use vor_crypto::approved::{ApprovedRecords, SignedApproval};
    let (a, b) = (home(1), home(2));
    let group = vor_ids::GroupId::from_bytes([46; 32]);
    let authority = vor_test_fixtures::authority(group);
    let prunes = authority
        .sign_prune(
            EntryId::from_bytes([8; 32]),
            vec![(
                RevisionId::from_bytes([9; 32]),
                PrunedVersion::new(
                    vor_test_fixtures::clock::fixture_device(3),
                    std::collections::BTreeMap::new(),
                    Ending::Replaced,
                )
                .unwrap(),
            )],
        )
        .unwrap();
    let approvals: Vec<_> = [3, 4]
        .into_iter()
        .map(|device| SignedApproval {
            approval: vor_test_fixtures::approve(
                group,
                vor_crypto::approvals::Action::Remove {
                    device: vor_test_fixtures::clock::fixture_device(device),
                    admitted: vor_core::EpochId::FIRST,
                },
            ),
            grants: Vec::new(),
        })
        .collect();
    for approvals in [approvals, Vec::new()] {
        let plan =
            ApprovedRecords::new(group, authority.public(), approvals.clone(), prunes.clone())
                .unwrap();
        let (_, wire) = sealed(
            &a,
            &b,
            Body::SignedPlan {
                records: Box::new(plan),
                observed: vor_core::EpochId::new(23),
            },
            "complete plan",
        );
        let Body::SignedPlan {
            records: received,
            observed,
        } = opened(&b, &paired(&a, &b), &wire).unwrap().into_body()
        else {
            panic!("a signed plan");
        };
        assert_eq!(observed, vor_core::EpochId::new(23));
        assert_eq!(received.prunes(), prunes);
        assert_eq!(received.approvals().len(), approvals.len());
        for (actual, expected) in received.approvals().iter().zip(&approvals) {
            assert_eq!(actual.approval, expected.approval);
            assert_eq!(actual.grants, expected.grants);
        }
        for at in [wire.len() / 2, wire.len() - 1] {
            let mut damaged = wire.clone();
            damaged[at] ^= 1;
            assert!(opened(&b, &paired(&a, &b), &damaged).is_err());
            assert!(opened(&b, &paired(&a, &b), &wire[..at]).is_err());
        }
    }
}

#[test]
fn approval_requests_authenticate_the_entire_carried_policy() {
    use vor_crypto::{membership::Removal, policy_batch::PolicyBatch, MembershipCommit};
    let (sender, receiver) = (home(1), home(2));
    let group = vor_ids::GroupId::from_bytes([46; 32]);
    let clock = vor_test_fixtures::clock();
    let mut members = vor_test_fixtures::create_n_member_group(group, 3, 723, &clock);
    let mut checkpoint = members[0].policy_checkpoint();
    let mut policy = PolicyBatch::new(group, members[0].epoch());
    let removed = members[2].device_id().unwrap();
    let commit = vor_test_fixtures::remove_member(&mut members[0], removed).unwrap();
    policy
        .push(&MembershipCommit::decode(&commit).unwrap())
        .unwrap();
    let request = members[0]
        .as_committer()
        .unwrap()
        .ask_removal(&Removal::new(
            members[0].device_id().unwrap(),
            members[1].device_id().unwrap(),
        ))
        .unwrap();
    let expected = request.encode();
    let (_, wire) = sealed(
        &sender,
        &receiver,
        Body::ApprovalRequest {
            request: Box::new(request),
            policy: Box::new(policy),
        },
        "policy request",
    );
    let pairings = paired(&sender, &receiver);
    let Body::ApprovalRequest { request, policy } =
        opened(&receiver, &pairings, &wire).unwrap().into_body()
    else {
        panic!("an approval request");
    };
    assert_eq!(request.encode(), expected);
    policy.apply(&mut checkpoint).unwrap();
    assert_eq!(
        checkpoint.encode_stored(),
        members[0].policy_checkpoint().encode_stored()
    );
    request
        .verify(
            group,
            checkpoint.roster().committer(),
            &provider("verify request"),
        )
        .unwrap();
    for at in [wire.len() / 2, wire.len() - 1] {
        let mut damaged = wire.clone();
        damaged[at] ^= 1;
        assert!(opened(&receiver, &pairings, &damaged).is_err());
        assert!(opened(&receiver, &pairings, &wire[..at]).is_err());
    }
    let mut trailing = wire;
    trailing.push(0);
    assert!(opened(&receiver, &pairings, &trailing).is_err());
}

#[test]
fn policy_continuation_and_receipts_cross_only_between_paired_computers() {
    let (sender, receiver) = (home(1), home(2));
    let group = vor_ids::GroupId::from_bytes([47; 32]);
    let epoch = vor_core::EpochId::new(19);
    let policy = vor_crypto::policy_batch::PolicyBatch::new(group, epoch);
    let (_, wire) = sealed(
        &sender,
        &receiver,
        Body::PolicyHistory(Box::new(policy)),
        "policy continuation",
    );
    let pairings = paired(&sender, &receiver);
    let Body::PolicyHistory(carried) = opened(&receiver, &pairings, &wire).unwrap().into_body()
    else {
        panic!("a policy batch");
    };
    assert_eq!(
        (carried.group(), carried.after(), carried.through()),
        (group, epoch, epoch)
    );
    assert!(matches!(
        opened(&receiver, &Pairings::default(), &wire),
        Err(BundleError::UnknownSender)
    ));
    let (_, wire) = sealed(
        &receiver,
        &sender,
        Body::PolicyObserved {
            group,
            observed: epoch,
        },
        "policy receipt",
    );
    let pairings = paired(&receiver, &sender);
    let Body::PolicyObserved {
        group: acknowledged,
        observed,
    } = opened(&sender, &pairings, &wire).unwrap().into_body()
    else {
        panic!("a policy receipt");
    };
    assert_eq!((acknowledged, observed), (group, epoch));
    assert!(matches!(
        opened(&sender, &Pairings::default(), &wire),
        Err(BundleError::UnknownSender)
    ));
    let mut changed = wire.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(opened(&sender, &pairings, &changed).is_err());
    assert!(opened(&sender, &pairings, &wire[..wire.len() - 1]).is_err());
    let mut trailing = wire;
    trailing.push(0);
    assert!(opened(&sender, &pairings, &trailing).is_err());
}

#[test]
fn prune_requests_authenticate_the_whole_bundle_before_exposing_history() {
    let sender = home(81);
    let receiver = home(82);
    let pairings = paired(&sender, &receiver);
    let group = vor_ids::GroupId::from_bytes([83; 32]);
    let clock = vor_test_fixtures::clock();
    let members = vor_test_fixtures::create_n_member_group(group, 1, 831, &clock);
    let member = &members[0];
    let request = member
        .as_committer()
        .unwrap()
        .ask_prunes(
            vor_core::vault::EntryId::from_bytes([84; 32]),
            [(
                vor_core::vault::RevisionId::from_bytes([85; 32]),
                vor_core::vault::Ending::Replaced,
            )],
        )
        .unwrap();
    let payload = || {
        vor_bundle::PruneRequest::new(
            vor_crypto::policy_batch::PolicyBatch::new(group, member.epoch()),
            request.clone(),
            member.attest_prune_history(&request, &[], &[]).unwrap(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
    };
    let (_, bytes) = sealed(
        &sender,
        &receiver,
        Body::PruneRequest(Box::new(payload())),
        "prune courier",
    );
    let Body::PruneRequest(carried) = opened(&receiver, &pairings, &bytes).unwrap().into_body()
    else {
        panic!("a prune request must keep its type");
    };
    assert_eq!(carried.request().encode(), request.encode());
    assert_eq!(carried.policy().group(), group);
    // A valid envelope is not approval evidence: this request omitted its history.
    assert!(carried.verify(&member.policy_checkpoint()).is_err());
    assert!(matches!(
        opened(&receiver, &Pairings::default(), &bytes),
        Err(BundleError::UnknownSender)
    ));
    for end in [bytes.len() / 2, bytes.len() - 1] {
        assert!(opened(&receiver, &pairings, &bytes[..end]).is_err());
    }
    for at in [bytes.len() / 2, bytes.len() - 1] {
        let mut damaged = bytes.clone();
        damaged[at] ^= 1;
        assert!(opened(&receiver, &pairings, &damaged).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(opened(&receiver, &pairings, &trailing).is_err());
    let (_, own) = sealed(
        &sender,
        &sender,
        Body::PruneRequest(Box::new(payload())),
        "own prune",
    );
    assert!(matches!(
        opened(&sender, &Pairings::default(), &own),
        Err(BundleError::OwnBundle)
    ));
}
