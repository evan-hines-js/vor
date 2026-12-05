//! Read-only rights are MLS-authenticated and enforced on both write
//! boundaries. Membership requests are open to every member.
use vor_core::vault::{EntryValue, MemberAccess};
use vor_crypto::membership::MembershipAction;
use vor_crypto::GroupSession;
use vor_ids::GroupId;
use vor_test_fixtures::{
    link::{End, Ends, Link},
    RevealAllForTest,
};
use vor_vault::{
    connection::{Payload, PeerError, PeerFrame},
    Vault, VaultError,
};

/// Whether the home of `vault`, a reader's whose root derives no key of
/// this vault, approves nothing `ask` names: it plans nothing for it, or
/// what it plans its key cannot sign.
fn signs_nothing(vault: &Vault, ask: vor_vault::approve::Ask) -> bool {
    let home = vor_keys::MasterKey::for_test(b"a reader's home", b"readonly").unwrap();
    let signer =
        vor_crypto::approvals::AuthoritySigner::derive(home.authority_root(), vault.group_id());
    match vault.plan(&[ask]) {
        Err(_) | Ok(None) => true,
        Ok(Some(plan)) => matches!(
            plan.sign(
                &signer,
                &vor_test_fixtures::provider(1, "reader", &vor_test_fixtures::clock())
            ),
            Err(VaultError::OwnerOnly(vor_vault::OwnerAction::Membership))
        ),
    }
}

/// Send `payload` from `from`'s end of a fresh connection to `to`, as a
/// modified client sealing its own transport message would.
fn inject(from: &mut Vault, to: &mut Vault, payload: Payload) -> Result<(), PeerError> {
    let mut link = Link::open(from, to)?;
    link.inject(
        &mut Ends { a: from, b: to },
        End::A,
        PeerFrame::Data(payload),
    )
}

/// A reader's sweep offers no entry, it holds no membership authority, and
/// an entry a modified reader signs into a frame is refused on arrival.
fn reader_relays_nothing(
    reader: &mut Vault,
    owner: &mut Vault,
    writer_session: &GroupSession,
    malicious: &GroupSession,
) {
    // A reader's sweep offers no entry, so it relays nothing.
    let mut link = Link::open(&mut *reader, &mut *owner).unwrap();
    let offered = link
        .intercept(
            &mut Ends {
                a: &mut *reader,
                b: &mut *owner,
            },
            End::A,
            |frame| matches!(frame, PeerFrame::Data(_) | PeerFrame::EntryQuery(_)),
        )
        .unwrap();
    assert!(offered.is_none(), "a reader offered an entry");
    assert!(signs_nothing(
        reader,
        vor_vault::approve::Ask::Removal(vor_crypto::membership::RemovalId::from_bytes([0; 32]))
    ));
    // A modified client can sign a transport message; recipients still reject it.
    // Encode the entry wire variant (tag + bounded serialized entry) at the boundary.
    assert!(
        malicious.entry_signer().is_err(),
        "readers have no writer grant"
    );
    {
        let entry = vor_test_fixtures::clock::seal(
            vor_test_fixtures::clock::next(
                &writer_session.entry_signer().unwrap(),
                &vor_test_fixtures::clock::path("injected"),
                std::iter::empty(),
                None,
            )
            .unwrap(),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![1]).unwrap()),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap();
        assert!(matches!(
            inject(reader, owner, Payload::Entry(Box::new(entry.into_sealed()))),
            Err(PeerError::Vault(VaultError::ReadOnly))
        ));
    }
    assert_eq!(
        owner.access().unwrap().reveal_all_for_test().unwrap().len(),
        1
    );
}

/// A reader may ask for a removal; the owner's one removal rule declines an
/// ask to remove the owner.
fn readers_removal_ask_is_declined(
    reader: &mut Vault,
    owner: &mut Vault,
    reader_device: vor_ids::DeviceKey,
) {
    // A reader may ask; the owner's one removal rule still declines this ask.
    let doomed = vor_crypto::membership::MembershipRequest::new(
        reader_device,
        MembershipAction::Remove(owner.device_id().unwrap()),
    );
    inject(reader, owner, Payload::MembershipRequest(doomed.clone())).unwrap();
    let vor_crypto::membership::MembershipRequestId::Removal(doomed) = doomed.id() else {
        panic!("a removal request");
    };
    vor_test_fixtures::approve_in(owner, &[vor_vault::approve::Ask::Removal(doomed)]).unwrap();
    assert!(owner
        .membership_view()
        .unwrap()
        .declined
        .iter()
        .any(|declined| {
            declined.id == doomed
                && declined.reason == vor_crypto::membership::RejectionReason::TargetIsCommitter
        }));
    assert!(owner
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
}

#[test]
fn readonly_member_reads_but_cannot_write_resolve_or_relay_entries() {
    let clock = vor_test_fixtures::clock();
    let provider = |label| vor_test_fixtures::provider(1414, label, &clock);
    let group = GroupId::from_bytes([21; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let dir = vor_test_fixtures::vault_directory();
    let reader_path = dir.path().join("reader.db");
    let mut owner = Vault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::identity(group, provider("owner")),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let writer_attempt = vor_test_fixtures::invitation_attempt(&mut owner, provider("writer"));
    let writer_session = vor_test_fixtures::admit_attempt(&mut owner, &writer_attempt);
    // The reader joins through a read-only invitation.
    let (mut reader, reader_session) = vor_test_fixtures::joined_with_session(
        &mut owner,
        MemberAccess::ReadOnly,
        &reader_path,
        provider("reader"),
        provider("reader-open"),
    );
    let reader_device = reader_session.device_id().unwrap();
    assert_eq!(
        reader_session.member_level(reader_device).unwrap(),
        vor_core::vault::AccessLevel::Member(MemberAccess::ReadOnly)
    );
    assert_eq!(
        reader_session
            .member_level(writer_session.device_id().unwrap())
            .unwrap(),
        vor_core::vault::AccessLevel::Member(MemberAccess::ReadWrite)
    );
    let snapshot = reader_session.save_sealed(&key).unwrap();
    let malicious = GroupSession::load(&key, &snapshot, provider("malicious")).unwrap();
    assert_eq!(
        reader.access_level().unwrap(),
        vor_core::vault::AccessLevel::Member(MemberAccess::ReadOnly)
    );
    let revision = owner
        .write(
            &vor_test_fixtures::clock::path("secret"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"read me".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut owner, &mut reader).unwrap();
    assert_eq!(
        reader
            .access()
            .unwrap()
            .reveal_all_for_test()
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        reader.write(
            &vor_test_fixtures::clock::path("secret"),
            vor_core::vault::EntryContent::Tombstone,
            &[revision].into(),
        ),
        Err(VaultError::ReadOnly)
    ));
    assert!(matches!(
        reader.resolve(
            &vor_test_fixtures::clock::path("secret"),
            revision,
            &[revision].into()
        ),
        Err(VaultError::ReadOnly)
    ));
    reader_relays_nothing(&mut reader, &mut owner, &writer_session, &malicious);
    readers_removal_ask_is_declined(&mut reader, &mut owner, reader_device);
    drop(reader);
    let mut reader = Vault::open(&reader_path, group, key, provider("restarted")).unwrap();
    assert_eq!(
        reader.access_level().unwrap(),
        vor_core::vault::AccessLevel::Member(MemberAccess::ReadOnly)
    );
    assert!(matches!(
        reader.write(
            &vor_test_fixtures::clock::path("new"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![2]).unwrap()),
            &std::collections::BTreeSet::new(),
        ),
        Err(VaultError::ReadOnly)
    ));
    vor_test_fixtures::remove(&mut owner, reader_device);
    // The owner admits no removed device, so it exchanges nothing more.
    assert!(vor_test_fixtures::sweep(&mut reader, &mut owner).is_err());
}

/// Any current member may ask the owner to remove a device; the owner still
/// decides, and read-only access still writes no entries.
#[test]
fn readonly_member_requests_a_removal_that_the_owner_approves() {
    let clock = vor_test_fixtures::clock();
    let provider = |label| vor_test_fixtures::provider(1415, label, &clock);
    let group = GroupId::from_bytes([22; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let dir = vor_test_fixtures::vault_directory();
    let mut owner = Vault::create(
        &dir.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::identity(group, provider("owner")),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let writer_attempt = vor_test_fixtures::invitation_attempt(&mut owner, provider("writer"));
    let writer_session = vor_test_fixtures::admit_attempt(&mut owner, &writer_attempt);
    let writer_device = writer_session.device_id().unwrap();
    let mut reader = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::ReadOnly,
        &dir.path().join("reader.db"),
        provider("reader"),
        provider("reader-open"),
    );
    let removal = reader.request_removal(writer_device).unwrap();
    assert_eq!(reader.request_removal(writer_device).unwrap(), removal);
    assert!(signs_nothing(
        &reader,
        vor_vault::approve::Ask::Removal(removal)
    ));
    // The request reaches the owner over an ordinary sweep.
    vor_test_fixtures::sync(&mut reader, &mut owner).unwrap();
    let pending = owner.membership_view().unwrap().pending;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].device, writer_device);
    vor_test_fixtures::approve_in(
        &mut owner,
        &[vor_vault::approve::Ask::Removal(pending[0].id)],
    )
    .unwrap();
    assert!(!owner
        .membership_view()
        .unwrap()
        .members
        .iter()
        .any(|member| member.device == writer_device));
}
