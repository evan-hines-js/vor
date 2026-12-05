//! Each device may erase any entry or earlier version from itself alone,
//! its own or anyone else's: it never returns there, every other device
//! keeps what it holds, and sync settles on it. A deletion by someone else
//! shows as a notice until this device's person erases the entry or keeps
//! its history; a deletion of its own never does.
use std::collections::BTreeSet;
use vor_core::vault::{EntryContent, MemberAccess, RevisionId};
use vor_ids::GroupId;
use vor_test_fixtures::{
    clock::path,
    link::{End, Ends, Link},
    value,
};
use vor_vault::{
    connection::{Payload, PeerFrame},
    history::Erase,
    Vault, VaultError,
};

struct World {
    directory: vor_test_fixtures::TemporaryStorageDir,
    group: GroupId,
    owner: Vault,
    writer: Vault,
    reader: Vault,
}

fn world(seed: u8) -> World {
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(u64::from(seed), label, &clock);
    let directory = vor_test_fixtures::vault_directory();
    let group = GroupId::from_bytes([seed; 32]);
    let mut owner = vor_test_fixtures::owner_vault(
        &directory.path().join("owner.db"),
        group,
        provider("owner"),
    );
    let mut join = |access, label: &str| {
        vor_test_fixtures::join_vault(
            &mut owner,
            access,
            &directory.path().join(format!("{label}.db")),
            provider(label),
            provider(&format!("{label}-open")),
        )
    };
    let writer = join(MemberAccess::ReadWrite, "writer");
    let reader = join(MemberAccess::ReadOnly, "reader");
    let mut world = World {
        directory,
        group,
        owner,
        writer,
        reader,
    };
    world.sync();
    world
}

impl World {
    fn sync(&mut self) {
        for _ in 0..2 {
            for member in [&mut self.writer, &mut self.reader] {
                vor_test_fixtures::sync(member, &mut self.owner).unwrap();
            }
        }
    }
}

fn current(vault: &Vault, name: &str) -> BTreeSet<RevisionId> {
    vault
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .into_iter()
        .find(|row| row.name() == name)
        .map(|row| row.revisions())
        .unwrap_or_default()
}

fn history(vault: &Vault, name: &str) -> Vec<RevisionId> {
    vault
        .access()
        .unwrap()
        .history(&path(name))
        .unwrap()
        .versions
        .iter()
        .map(|version| version.revision)
        .collect()
}

fn notice(vault: &Vault, name: &str) -> Option<vor_ids::DeviceKey> {
    vault
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .into_iter()
        .find(|row| row.name() == name)
        .and_then(|row| row.notice())
        .map(|notice| notice.by())
}

fn generation(vault: &Vault) -> u64 {
    vault.access().unwrap().generation().unwrap().get()
}

/// `name` edited `count` times by `vault`, then deleted by it.
fn edits_then_delete(vault: &mut Vault, name: &str, count: u8) -> Vec<RevisionId> {
    let mut written = Vec::new();
    for byte in 0..count {
        let expected = current(vault, name);
        written.push(vault.write(&path(name), value(byte), &expected).unwrap());
    }
    let expected = current(vault, name);
    written.push(
        vault
            .write(&path(name), EntryContent::Tombstone, &expected)
            .unwrap(),
    );
    written
}

/// Another device's deletion is a notice on every other device, never on
/// its own; keeping its history clears it there alone, and erasing the
/// entry clears it too, leaving nothing of it on that device after any
/// number of syncs or a restart while every other device keeps all of it.
#[test]
fn a_deletion_shows_as_a_notice_until_kept_or_erased() {
    let mut world = world(81);
    let written = edits_then_delete(&mut world.writer, "Bank", 2);
    world.sync();
    let writer = world.writer.device_id().unwrap();
    assert_eq!(notice(&world.writer, "Bank"), None);
    assert_eq!(notice(&world.owner, "Bank"), Some(writer));
    assert_eq!(notice(&world.reader, "Bank"), Some(writer));
    let deleted: BTreeSet<_> = [written[2]].into();
    assert!(matches!(
        world.writer.keep_history(&path("Bank"), &deleted),
        Err(VaultError::NoDeleteNotice)
    ));
    assert!(matches!(
        world.reader.keep_history(&path("Bank"), &BTreeSet::new()),
        Err(VaultError::Entry(vor_core::vault::VaultError::Conflict))
    ));
    world.reader.keep_history(&path("Bank"), &deleted).unwrap();
    assert_eq!(notice(&world.reader, "Bank"), None);
    assert_eq!(history(&world.reader, "Bank"), written);
    let retained = |vault: &Vault| {
        vault
            .access()
            .unwrap()
            .directory()
            .unwrap()
            .into_iter()
            .find(|row| row.name() == &path("Bank"))
            .unwrap()
            .history_kept()
    };
    assert!(retained(&world.reader));
    assert!(!retained(&world.writer));
    drop(world.reader);
    world.reader = Vault::open(
        &world.directory.path().join("reader.db"),
        world.group,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::provider(81, "reader-restart", &vor_test_fixtures::clock()),
    )
    .unwrap();
    assert!(retained(&world.reader));

    world
        .owner
        .erase(
            &path("Bank"),
            &Erase::Entry {
                reviewed: deleted.clone(),
            },
        )
        .unwrap();
    assert_eq!(notice(&world.owner, "Bank"), None);
    assert!(history(&world.owner, "Bank").is_empty());
    world.sync();
    let settled = generation(&world.owner);
    world.sync();
    assert_eq!(
        generation(&world.owner),
        settled,
        "sync brought something back"
    );
    assert!(history(&world.owner, "Bank").is_empty());
    assert_eq!(notice(&world.reader, "Bank"), None);
    for vault in [&world.writer, &world.reader] {
        assert_eq!(history(vault, "Bank"), written);
    }
    let World {
        directory,
        group,
        owner,
        mut writer,
        mut reader,
    } = world;
    drop(owner);
    let mut owner = Vault::open(
        &directory.path().join("owner.db"),
        group,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::provider(81, "owner-restart", &vor_test_fixtures::clock()),
    )
    .unwrap();
    for member in [&mut writer, &mut reader] {
        vor_test_fixtures::sync(member, &mut owner).unwrap();
    }
    assert!(history(&owner, "Bank").is_empty());
}

/// An erased version is never taken back here, however a peer sends it,
/// and a later version building on it arrives and shows as it would after
/// the owner's prune.
#[test]
fn an_erased_version_never_returns_and_later_versions_still_arrive() {
    let mut world = world(82);
    let written = edits_then_delete(&mut world.writer, "Bank", 2);
    world.sync();
    let lagging = world.writer.access().unwrap().reveal(written[2]).unwrap();
    world
        .reader
        .erase(
            &path("Bank"),
            &Erase::Entry {
                reviewed: [written[2]].into(),
            },
        )
        .unwrap();
    let mut link = Link::open(&mut world.reader, &mut world.owner).unwrap();
    link.inject(
        &mut Ends {
            a: &mut world.reader,
            b: &mut world.owner,
        },
        End::B,
        PeerFrame::Data(Payload::Entry(Box::new(lagging.into_sealed()))),
    )
    .unwrap();
    world.sync();
    assert!(history(&world.reader, "Bank").is_empty());
    let restored = world
        .writer
        .write(&path("Bank"), value(9), &[written[2]].into())
        .unwrap();
    world.sync();
    assert_eq!(history(&world.reader, "Bank"), [restored]);
    assert_eq!(current(&world.reader, "Bank"), [restored].into());
    let listed = world
        .reader
        .access()
        .unwrap()
        .history(&path("Bank"))
        .unwrap();
    assert_eq!((listed.removed, listed.erased), (0, 3));
}

/// Earlier versions are erased one by one, own or anyone else's, by any
/// member, read-only ones included; a current version only with its whole
/// entry. Nothing it erases leaves anyone else, and the owner's prune of
/// the same version agrees with it.
#[test]
fn earlier_versions_are_erased_here_alone() {
    let mut world = world(83);
    let mut written = Vec::new();
    for byte in 0..3 {
        let expected = current(&world.writer, "Bank");
        written.push(
            world
                .writer
                .write(&path("Bank"), value(byte), &expected)
                .unwrap(),
        );
    }
    world.sync();
    assert!(matches!(
        world
            .reader
            .erase(&path("Bank"), &Erase::Past([written[2]].into())),
        Err(VaultError::CurrentVersion)
    ));
    assert!(matches!(
        world.reader.erase(
            &path("Bank"),
            &Erase::Past([RevisionId::from_bytes([7; 32])].into())
        ),
        Err(VaultError::NotFound)
    ));
    world
        .reader
        .erase(&path("Bank"), &Erase::Past([written[0]].into()))
        .unwrap();
    assert_eq!(history(&world.reader, "Bank"), written[1..]);
    assert_eq!(current(&world.reader, "Bank"), [written[2]].into());
    world.sync();
    assert_eq!(history(&world.reader, "Bank"), written[1..]);
    for vault in [&world.owner, &world.writer] {
        assert_eq!(history(vault, "Bank"), written);
    }
    vor_test_fixtures::approve_in(
        &mut world.owner,
        &[vor_vault::approve::Ask::Prune {
            name: path("Bank"),
            revisions: [written[0]].into(),
        }],
    )
    .unwrap();
    world.sync();
    for vault in [&world.owner, &world.writer, &world.reader] {
        assert_eq!(history(vault, "Bank"), written[1..]);
        let listed = vault.access().unwrap().history(&path("Bank")).unwrap();
        assert_eq!((listed.removed, listed.erased), (1, 0));
    }
}
