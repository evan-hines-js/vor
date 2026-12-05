//! Sealed content and the blind mailbox, through the real engines and
//! their sweeps. Every version is sealed under the vault's data key; the
//! mailbox, a member that is never given one, keeps, relays and serves
//! every version and reads none, and still refuses what vault policy
//! refuses. A removal of a reader starts a new generation, and a new reader
//! reads the whole history.
use vor_core::vault::{EntryContent, EntryValue, EntryVersion, MemberAccess, SealedVersion};
use vor_ids::GroupId;
use vor_test_fixtures::link::{End, Ends, Link};
use vor_vault::{
    connection::{Payload, PeerError, PeerFrame},
    StoreError, Vault, VaultError,
};

fn value(text: &str) -> EntryContent {
    EntryContent::Value(EntryValue::new(text.as_bytes().to_vec()).unwrap())
}

fn path(name: &str) -> vor_core::vault::EntryPath {
    vor_test_fixtures::clock::path(name)
}

/// Whether `error` is a device's answer that it holds no data key for what
/// it was asked to read.
fn holds_no_key(error: &VaultError) -> bool {
    matches!(
        error,
        VaultError::Storage(StoreError::Vault(vor_core::vault::VaultError::MissingKey))
    )
}

/// How many versions the vault at `path` keeps, read from its rows.
fn kept(path: &std::path::Path, group: GroupId) -> i64 {
    vor_vault::raw_store_for_test(path, vor_test_fixtures::test_master_key(), group)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
        .unwrap()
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

/// The only content `vault` shows for `name`.
fn shown(vault: &Vault, name: &str) -> EntryContent {
    let access = vault.access().unwrap();
    let entry = access
        .directory()
        .unwrap()
        .into_iter()
        .find(|entry| *entry.name() == path(name))
        .expect("the entry");
    let revision = entry
        .revisions()
        .into_iter()
        .next()
        .expect("a current version");
    access.reveal(revision).unwrap().content().clone()
}

struct World {
    _dir: vor_test_fixtures::TemporaryStorageDir,
    group: GroupId,
    owner: Vault,
    writer: Vault,
    writer_session: vor_crypto::GroupSession,
    mailbox: Vault,
    mailbox_path: std::path::PathBuf,
}

fn world(byte: u8) -> World {
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(9400, label, &clock);
    let group = GroupId::from_bytes([byte; 32]);
    let dir = vor_test_fixtures::vault_directory();
    let mut owner =
        vor_test_fixtures::owner_vault(&dir.path().join("owner.db"), group, provider("owner"));
    let (writer, writer_session) = vor_test_fixtures::joined_with_session(
        &mut owner,
        MemberAccess::ReadWrite,
        &dir.path().join("writer.db"),
        provider("writer"),
        provider("writer-open"),
    );
    let mailbox_path = dir.path().join("mailbox.db");
    let mailbox = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::Mailbox,
        &mailbox_path,
        provider("mailbox"),
        provider("mailbox-open"),
    );
    World {
        _dir: dir,
        group,
        owner,
        writer,
        writer_session,
        mailbox,
        mailbox_path,
    }
}

/// The mailbox keeps what the owner wrote, passes it to a writer while the
/// owner is away, and reads none of it: it holds no data key, and every
/// read answers so.
#[test]
fn the_mailbox_relays_and_serves_versions_it_cannot_read() {
    let World {
        _dir,
        group,
        mut owner,
        mut writer,
        mut mailbox,
        mailbox_path,
        ..
    } = world(91);
    // The writer reaches the owner's epoch, and its key grant, first.
    vor_test_fixtures::sync(&mut owner, &mut writer).unwrap();
    owner
        .write(
            &path("Story/Source"),
            value("meet at the bridge"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut owner, &mut mailbox).unwrap();
    assert_eq!(
        kept(&mailbox_path, group),
        1,
        "the mailbox keeps the version"
    );
    let refused = mailbox.access().unwrap().directory().err().unwrap();
    assert!(holds_no_key(&refused), "{refused}");
    // The owner is away: the writer syncs with the mailbox alone.
    vor_test_fixtures::sync(&mut mailbox, &mut writer).unwrap();
    assert_eq!(shown(&writer, "Story/Source"), value("meet at the bridge"));
    // What the writer writes reaches the owner through the mailbox too.
    writer
        .write(
            &path("Story/Reply"),
            value("noon"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut writer, &mut mailbox).unwrap();
    vor_test_fixtures::sync(&mut mailbox, &mut owner).unwrap();
    assert_eq!(shown(&owner, "Story/Reply"), value("noon"));
    assert_eq!(kept(&mailbox_path, group), 2);
}

/// The mailbox preserves padded records across restart and serves them while
/// the owner is away, without acquiring a key or exact plaintext lengths.
#[test]
fn a_restarted_mailbox_relays_small_entries_without_their_exact_lengths() {
    let World {
        _dir,
        group,
        mut owner,
        mut writer,
        mut mailbox,
        mailbox_path,
        ..
    } = world(99);
    vor_test_fixtures::sync(&mut owner, &mut writer).unwrap();
    let entries = [
        ("A", "x".to_owned()),
        ("Passwords/A longer name", "y".repeat(512)),
    ];
    for (name, text) in &entries {
        owner
            .write(&path(name), value(text), &std::collections::BTreeSet::new())
            .unwrap();
    }
    vor_test_fixtures::sync(&mut owner, &mut mailbox).unwrap();
    assert_eq!(kept(&mailbox_path, group), 2);
    drop(owner);
    drop(mailbox);
    let mut mailbox = vor_test_fixtures::reopen_vault(&mailbox_path, group, 9400, "mailbox-again");
    assert!(holds_no_key(
        &mailbox.access().unwrap().directory().err().unwrap()
    ));
    let sizes: i64 =
        vor_vault::raw_store_for_test(&mailbox_path, vor_test_fixtures::test_master_key(), group)
            .unwrap()
            .query_row(
                "SELECT COUNT(DISTINCT length(sealed)) FROM entries",
                [],
                |row| row.get(0),
            )
            .unwrap();
    assert_eq!(
        sizes, 1,
        "small entries must not disclose their exact lengths at the mailbox"
    );
    vor_test_fixtures::sync(&mut mailbox, &mut writer).unwrap();
    for (name, text) in entries {
        assert_eq!(shown(&writer, name), value(&text));
    }
}

/// Members sync with each other whether or not the vault has a mailbox.
#[test]
fn members_sync_peer_to_peer_beside_the_mailbox() {
    let World {
        _dir,
        mut owner,
        mut writer,
        ..
    } = world(92);
    owner
        .write(
            &path("Logins/Router"),
            value("hunter2"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut owner, &mut writer).unwrap();
    assert_eq!(shown(&writer, "Logins/Router"), value("hunter2"));
}

/// A device that reads nothing still checks authorship and levels from the
/// signed metadata: the mailbox keeps no version its author's level does
/// not allow, nor one sealed under another generation than its epoch's.
#[test]
fn the_mailbox_refuses_what_vault_policy_refuses() {
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(9401, label, &clock);
    let group = GroupId::from_bytes([93; 32]);
    let dir = vor_test_fixtures::vault_directory();
    let mut owner =
        vor_test_fixtures::owner_vault(&dir.path().join("owner.db"), group, provider("owner"));
    let (mut contributor, contributor_session) = vor_test_fixtures::joined_with_session(
        &mut owner,
        MemberAccess::Contributor,
        &dir.path().join("contributor.db"),
        provider("contributor"),
        provider("contributor-open"),
    );
    let mailbox_path = dir.path().join("mailbox.db");
    let mut mailbox = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::Mailbox,
        &mailbox_path,
        provider("mailbox"),
        provider("mailbox-open"),
    );
    let theirs = owner
        .write(
            &path("theirs"),
            value("the owner's"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut owner, &mut contributor).unwrap();
    vor_test_fixtures::sync(&mut owner, &mut mailbox).unwrap();
    assert_eq!(kept(&mailbox_path, group), 1);
    let held = contributor.access().unwrap().reveal(theirs).unwrap();
    // A modified contributor signs a version replacing the owner's.
    let replacing = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            &contributor_session.entry_signer().unwrap(),
            &path("theirs"),
            [&held],
            None,
        )
        .unwrap(),
        value("overwritten"),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    // A version sealed under a generation the vault never started.
    let unstarted = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            &contributor_session
                .entry_signer_under(vor_core::keys::Generation::new(1))
                .unwrap(),
            &path("mine"),
            [],
            None,
        )
        .unwrap(),
        value("from the future"),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    for forged in [replacing, unstarted] {
        inject(
            &mut contributor,
            &mut mailbox,
            Payload::Entry(Box::new(forged.into_sealed())),
        )
        .unwrap();
    }
    assert_eq!(kept(&mailbox_path, group), 1, "the mailbox kept a forgery");
}

/// A removal of a reader starts a new data-key generation: what anyone
/// writes after it is sealed under a key the removed device never holds,
/// and a member that stays reads it.
#[test]
fn a_removal_starts_a_generation_the_removed_device_cannot_read() {
    let World {
        _dir,
        group,
        mut owner,
        mut writer,
        writer_session,
        mut mailbox,
        ..
    } = world(94);
    vor_test_fixtures::sync(&mut owner, &mut writer).unwrap();
    let before = owner
        .write(
            &path("before"),
            value("both read this"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let writer_device = writer_session.device_id().unwrap();
    vor_test_fixtures::remove(&mut owner, writer_device);
    let after = owner
        .write(
            &path("after"),
            value("only current readers"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let after: SealedVersion = owner.access().unwrap().reveal(after).unwrap().into_sealed();
    assert_eq!(after.generation(), vor_core::keys::Generation::new(1));
    // The removed writer held only the first generation.
    let removed = vor_test_fixtures::clock::keyring_of(group, 1);
    assert!(matches!(
        EntryVersion::open(after.clone(), &removed),
        Err(vor_core::vault::VaultError::MissingKey)
    ));
    // The mailbox, which stays, keeps and relays it all the same.
    vor_test_fixtures::sync(&mut owner, &mut mailbox).unwrap();
    assert!(owner.access().unwrap().reveal(before).is_ok());
    assert!(holds_no_key(
        &mailbox.access().unwrap().directory().err().unwrap()
    ));
}

/// A reader admitted after a removal reads the whole history, versions
/// sealed under every generation before its own included.
#[test]
fn a_new_reader_reads_every_generation() {
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(9402, label, &clock);
    let group = GroupId::from_bytes([95; 32]);
    let dir = vor_test_fixtures::vault_directory();
    let mut owner =
        vor_test_fixtures::owner_vault(&dir.path().join("owner.db"), group, provider("owner"));
    owner
        .write(
            &path("old"),
            value("first generation"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let (_leaving, leaving_session) = vor_test_fixtures::joined_with_session(
        &mut owner,
        MemberAccess::ReadOnly,
        &dir.path().join("leaving.db"),
        provider("leaving"),
        provider("leaving-open"),
    );
    vor_test_fixtures::remove(&mut owner, leaving_session.device_id().unwrap());
    owner
        .write(
            &path("new"),
            value("second generation"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let mut newcomer = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::ReadOnly,
        &dir.path().join("newcomer.db"),
        provider("newcomer"),
        provider("newcomer-open"),
    );
    vor_test_fixtures::sync(&mut owner, &mut newcomer).unwrap();
    assert_eq!(shown(&newcomer, "old"), value("first generation"));
    assert_eq!(shown(&newcomer, "new"), value("second generation"));
}

/// A reader's newest key grant carries every generation an earlier one
/// did, so a store keeps only the newest grant to each reader: the vault's
/// grants grow with its readers, never with its removals.
#[test]
fn each_reader_keeps_only_its_newest_key_grant() {
    let World {
        _dir: dir,
        group,
        mut owner,
        mut writer,
        writer_session,
        mut mailbox,
        mailbox_path,
    } = world(96);
    vor_test_fixtures::sync(&mut owner, &mut writer).unwrap();
    vor_test_fixtures::remove(&mut owner, writer_session.device_id().unwrap());
    vor_test_fixtures::sync(&mut owner, &mut mailbox).unwrap();
    for path in [dir.path().join("owner.db"), mailbox_path] {
        let grants: Vec<(Vec<u8>, i64)> =
            vor_vault::raw_store_for_test(&path, vor_test_fixtures::test_master_key(), group)
                .unwrap()
                .prepare("SELECT reader, COUNT(*) FROM key_grants GROUP BY reader")
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
        assert!(!grants.is_empty());
        assert!(
            grants.iter().all(|(_, count)| *count == 1),
            "{path:?} keeps superseded grants: {grants:?}"
        );
    }
}

/// A key grant the owner's store failed to keep, as a removal started a new
/// generation, stays owed: the owner's next exchange issues it, and the
/// reader that stayed reads what is written in the new generation.
#[test]
fn a_key_grant_a_storage_failure_cut_short_is_issued_at_the_next_exchange() {
    use vor_test_fixtures::faults::{injected, FaultPoint};
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(9403, label, &clock);
    let group = GroupId::from_bytes([97; 32]);
    let dir = vor_test_fixtures::vault_directory();
    let owner_path = dir.path().join("owner.db");
    let mut owner = vor_test_fixtures::owner_vault(&owner_path, group, provider("owner"));
    let mut staying = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::ReadOnly,
        &dir.path().join("staying.db"),
        provider("staying"),
        provider("staying-open"),
    );
    let (_leaving, leaving_session) = vor_test_fixtures::joined_with_session(
        &mut owner,
        MemberAccess::ReadOnly,
        &dir.path().join("leaving.db"),
        provider("leaving"),
        provider("leaving-open"),
    );
    vor_test_fixtures::sync(&mut owner, &mut staying).unwrap();
    let raw =
        vor_vault::raw_store_for_test(&owner_path, vor_test_fixtures::test_master_key(), group)
            .unwrap();
    FaultPoint::GrantInsert.arm(&raw).unwrap();
    let id = owner
        .request_removal(leaving_session.device_id().unwrap())
        .unwrap();
    let failed = vor_test_fixtures::approve_in(&mut owner, &[vor_vault::approve::Ask::Removal(id)])
        .unwrap_err();
    assert!(injected(&failed), "{failed}");
    FaultPoint::GrantInsert.disarm(&raw).unwrap();
    vor_test_fixtures::sync(&mut owner, &mut staying).unwrap();
    owner
        .write(
            &path("after"),
            value("new generation"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut owner, &mut staying).unwrap();
    assert_eq!(shown(&staying, "after"), value("new generation"));
}

/// A reader that has taken in a removal before the grant of the generation
/// it starts reaches it still reads what it read: the grant it holds opens
/// every earlier generation, through a restart, until the new grant
/// arrives, and then it reads what is written after the removal too.
#[test]
fn a_reader_waiting_for_the_next_generations_grant_still_reads_what_it_read() {
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(9404, label, &clock);
    let group = GroupId::from_bytes([98; 32]);
    let dir = vor_test_fixtures::vault_directory();
    let mut owner =
        vor_test_fixtures::owner_vault(&dir.path().join("owner.db"), group, provider("owner"));
    let reader_path = dir.path().join("reader.db");
    let mut reader = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::ReadOnly,
        &reader_path,
        provider("reader"),
        provider("reader-open"),
    );
    let (_leaving, leaving) = vor_test_fixtures::joined_with_session(
        &mut owner,
        MemberAccess::ReadOnly,
        &dir.path().join("leaving.db"),
        provider("leaving"),
        provider("leaving-open"),
    );
    owner
        .write(
            &path("before"),
            value("read before"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut reader, &mut owner).unwrap();
    assert_eq!(shown(&reader, "before"), value("read before"));
    vor_test_fixtures::remove(&mut owner, leaving.device_id().unwrap());
    // The catch-up meeting carries the removal and nothing else.
    vor_test_fixtures::sweep(&mut reader, &mut owner).unwrap();
    assert_eq!(reader.epoch(), owner.epoch());
    assert_eq!(shown(&reader, "before"), value("read before"));
    drop(reader);
    let mut reader = vor_test_fixtures::reopen_vault(&reader_path, group, 9404, "reader-again");
    assert_eq!(shown(&reader, "before"), value("read before"));
    owner
        .write(
            &path("after"),
            value("read after"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut reader, &mut owner).unwrap();
    assert_eq!(shown(&reader, "after"), value("read after"));
}
