//! A removed writer's conflicting claims cannot permanently break honest
//! peers, and lose nothing honest: each device keeps the version it held,
//! sync brings both to everyone as a conflict, and one resolution settles
//! it.
use vor_core::vault::{EntryValue, EntryVersion, MemberAccess};
use vor_crypto::connection::ExchangeOutcome;
use vor_ids::GroupId;
use vor_test_fixtures::link::{End, Ends, Link};
use vor_vault::{
    connection::{Payload, PeerFrame},
    Vault,
};

/// `from` sends `entry` inside a connection to `to`, as an authenticated
/// peer may.
fn inject(from: &mut Vault, to: &mut Vault, entry: EntryVersion) {
    let mut link = Link::open(from, to).unwrap();
    link.inject(
        &mut Ends { a: from, b: to },
        End::A,
        PeerFrame::Data(Payload::Entry(Box::new(entry.into_sealed()))),
    )
    .unwrap();
}

/// Two versions of the disputed key that `writer` signs at one write
/// sequence, each with its own value.
fn twin_versions(writer: &vor_crypto::GroupSession) -> (EntryVersion, EntryVersion) {
    let signer = writer.entry_signer().unwrap();
    let clock = vor_test_fixtures::clock::next(
        &signer,
        &vor_test_fixtures::clock::path("disputed"),
        [],
        None,
    )
    .unwrap();
    let version = |byte: u8| {
        vor_test_fixtures::clock::seal(
            clock.clone(),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![byte]).unwrap()),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap()
    };
    (version(7), version(9))
}

/// The current revisions `vault` shows for the disputed key.
fn disputed(vault: &Vault) -> std::collections::BTreeSet<vor_core::vault::RevisionId> {
    vault
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .into_iter()
        .filter(|row| row.name() == "disputed")
        .flat_map(|row| row.revisions())
        .collect()
}

#[test]
fn persisted_equivocation_can_be_reconciled_after_writer_removal() {
    let directory = vor_test_fixtures::vault_directory();
    let group = GroupId::from_bytes([97; 32]);
    let provider =
        |label: &str| vor_test_fixtures::provider(8211, label, &vor_test_fixtures::clock());
    let owner_path = directory.path().join("owner.db");
    let peer_path = directory.path().join("peer.db");
    // The owner, a peer and a writer in one group, every one at its epoch.
    let mut owner = vor_test_fixtures::owner_vault(&owner_path, group, provider("owner"));
    let mut peer = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::ReadWrite,
        &peer_path,
        provider("peer"),
        provider("peer-open"),
    );
    let (mut writer_vault, writer) = vor_test_fixtures::joined_with_session(
        &mut owner,
        MemberAccess::ReadWrite,
        &directory.path().join("writer.db"),
        provider("writer"),
        provider("writer-open"),
    );
    vor_test_fixtures::sync(&mut peer, &mut owner).unwrap();
    let writer_id = writer.device_id().unwrap();
    let (left, right) = twin_versions(&writer);
    // The writer sends each replica a different version at one sequence.
    let (left_revision, right_revision) = (left.revision(), right.revision());
    inject(&mut writer_vault, &mut owner, left);
    inject(&mut writer_vault, &mut peer, right);
    vor_test_fixtures::remove(&mut owner, writer_id);
    // The catch-up meeting carries the removal and nothing else.
    assert_eq!(
        vor_test_fixtures::sweep(&mut peer, &mut owner).unwrap(),
        ExchangeOutcome::Retry
    );
    assert_eq!(peer.epoch(), owner.epoch());
    drop(owner);
    drop(peer);
    let mut owner = vor_test_fixtures::reopen_vault(&owner_path, group, 8211, "owner-restart");
    let mut peer = vor_test_fixtures::reopen_vault(&peer_path, group, 8211, "peer-restart");
    let unrelated = owner
        .write(
            &vor_test_fixtures::clock::path("unrelated"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![3]).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    // Each device kept the version it received while the writer was a
    // member.
    assert_eq!(disputed(&owner), [left_revision].into());
    assert_eq!(disputed(&peer), [right_revision].into());
    vor_test_fixtures::sync(&mut peer, &mut owner)
        .expect("a removed writer's versions must not abort peer synchronization");
    let both: std::collections::BTreeSet<_> = [left_revision, right_revision].into();
    assert_eq!(disputed(&owner), both);
    assert_eq!(disputed(&peer), both);
    assert!(peer.access().unwrap().reveal(unrelated).is_ok());
    let edited = peer
        .write(
            &vor_test_fixtures::clock::path("disputed"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![5]).unwrap()),
            &both,
        )
        .unwrap();
    vor_test_fixtures::sync(&mut peer, &mut owner).unwrap();
    assert_eq!(disputed(&owner), [edited].into());
    assert_eq!(
        owner
            .access()
            .unwrap()
            .reveal(edited)
            .unwrap()
            .content()
            .value()
            .unwrap()
            .as_bytes(),
        [5]
    );
}
