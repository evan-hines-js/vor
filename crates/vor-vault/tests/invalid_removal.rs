//! A membership request names devices by their keys. One whose requester or
//! target is not a device key is refused where it arrives, so it never
//! reaches the authority's queue or the views built from it.
use vor_core::vault::MemberAccess;
use vor_ids::GroupId;
use vor_test_fixtures::link::{data_frame, removal_payload, End, Ends, Link};
use vor_vault::{evidence::Refusal, Vault};

#[test]
fn a_removal_naming_no_device_is_refused_and_leaves_the_owner_working() {
    let clock = vor_test_fixtures::clock();
    let provider = |label| vor_test_fixtures::provider(2601, label, &clock);
    let group = GroupId::from_bytes([26; 32]);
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
    let writer = vor_test_fixtures::admit_attempt(&mut owner, &writer_attempt);
    let (mut reader, session) = vor_test_fixtures::joined_with_session(
        &mut owner,
        MemberAccess::ReadOnly,
        &dir.path().join("reader.db"),
        provider("reader"),
        provider("reader-open"),
    );
    let reader_device = session.device_id().unwrap();

    // Each frame fails where the owner's channel decodes it, ends its
    // connection, and counts against the reader that sent it.
    for payload in [
        removal_payload(reader_device.to_bytes(), [0; 32]),
        removal_payload([0; 32], reader_device.to_bytes()),
    ] {
        let mut link = Link::open(&mut reader, &mut owner).unwrap();
        assert!(link
            .inject_bytes(
                &mut Ends {
                    a: &mut reader,
                    b: &mut owner,
                },
                End::A,
                data_frame(&payload),
            )
            .is_err());
    }

    let view = owner.membership_view().unwrap();
    assert!(view.pending.is_empty());
    let shown = &view
        .members
        .iter()
        .find(|member| member.device == reader_device)
        .unwrap()
        .evidence;
    assert_eq!(
        shown
            .refused(Refusal::Forged)
            .map(std::num::NonZeroU64::get),
        Some(2)
    );
    let writer_device = writer.device_id().unwrap();
    owner.request_removal(writer_device).unwrap();
    assert_eq!(owner.membership_view().unwrap().pending.len(), 1);
}
