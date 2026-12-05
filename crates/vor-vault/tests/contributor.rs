//! Contributor access: a contributor adds entries, and edits or deletes only
//! the versions it wrote. One check on signed authorship refuses the rest,
//! on this device and on every device a forged version reaches.
use std::collections::BTreeSet;
use vor_core::vault::{EntryContent, EntryVersion, MemberAccess, RevisionId};
use vor_crypto::{AuthorRefusal, GroupSession};
use vor_ids::GroupId;
use vor_test_fixtures::value;
use vor_test_fixtures::{
    clock::path,
    link::{End, Ends, Link},
    RevealAllForTest,
};
use vor_vault::{
    connection::{Payload, PeerFrame},
    Vault, VaultError,
};

const GROUP: GroupId = GroupId::from_bytes([47; 32]);

struct World {
    dir: vor_test_fixtures::TemporaryStorageDir,
    key: std::sync::Arc<vor_keys::MasterKey>,
    owner: Vault,
    writer: Vault,
    first: Vault,
    second: Vault,
}

fn world(seed: u64) -> World {
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(seed, label, &clock);
    let group = GROUP;
    let key = vor_test_fixtures::test_master_key_arc();
    let dir = vor_test_fixtures::vault_directory();
    let mut owner =
        vor_test_fixtures::owner_vault(&dir.path().join("owner.db"), group, provider("owner"));
    let mut join = |access, name: &str| {
        vor_test_fixtures::join_vault(
            &mut owner,
            access,
            &dir.path().join(format!("{name}.db")),
            provider(name),
            provider(&format!("{name}-open")),
        )
    };
    let writer = join(MemberAccess::ReadWrite, "writer");
    let first = join(MemberAccess::Contributor, "first");
    let second = join(MemberAccess::Contributor, "second");
    let mut world = World {
        dir,
        key,
        owner,
        writer,
        first,
        second,
    };
    world.sync_all();
    world
}

impl World {
    /// Every member meets the owner, then the owner meets every member, so
    /// each holds what any held.
    fn sync_all(&mut self) {
        for _ in 0..2 {
            for member in [&mut self.writer, &mut self.first, &mut self.second] {
                vor_test_fixtures::sync(member, &mut self.owner).unwrap();
            }
        }
    }

    fn vaults(&self) -> [&Vault; 4] {
        [&self.owner, &self.writer, &self.first, &self.second]
    }

    /// The first contributor's stored MLS state, as a forked client of it
    /// holds it.
    fn forked(&self) -> GroupSession {
        vor_test_fixtures::faults::stored_session(
            self.dir.path().join("first.db"),
            &self.key,
            GROUP,
            vor_test_fixtures::provider(4799, "forked", &vor_test_fixtures::clock()),
        )
        .unwrap()
    }
}

fn revisions(vault: &Vault, name: &str) -> BTreeSet<RevisionId> {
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

fn shown(vault: &Vault, name: &str) -> Vec<Option<Vec<u8>>> {
    vault
        .access()
        .unwrap()
        .reveal_all_for_test()
        .unwrap()
        .into_iter()
        .filter(|version| *version.name() == name)
        .map(|version| {
            version
                .content()
                .value()
                .map(|value| value.as_bytes().to_vec())
        })
        .collect()
}

#[test]
fn every_device_sees_a_contributor_as_a_contributor() {
    let world = world(4701);
    let first = world.first.device_id().unwrap();
    assert_eq!(
        world.first.access_level().unwrap(),
        vor_core::vault::AccessLevel::Member(MemberAccess::Contributor)
    );
    for vault in world.vaults() {
        assert!(vault
            .membership_view()
            .unwrap()
            .members
            .iter()
            .any(|member| {
                member.device == first
                    && matches!(
                        member.level,
                        vor_core::vault::AccessLevel::Member(MemberAccess::Contributor)
                    )
            }));
    }
}

#[test]
fn a_contributor_creates_edits_and_deletes_its_own_entries_everywhere() {
    let mut world = world(4702);
    let created = world
        .first
        .write(&path("mine"), value(1), &BTreeSet::new())
        .unwrap();
    world.sync_all();
    for vault in world.vaults() {
        assert_eq!(shown(vault, "mine"), [Some(vec![1])]);
    }
    world
        .first
        .write(&path("mine"), value(2), &[created].into())
        .unwrap();
    world.sync_all();
    for vault in world.vaults() {
        assert_eq!(shown(vault, "mine"), [Some(vec![2])]);
    }
    let edited = revisions(&world.first, "mine");
    world
        .first
        .write(&path("mine"), EntryContent::Tombstone, &edited)
        .unwrap();
    world.sync_all();
    for vault in world.vaults() {
        assert_eq!(shown(vault, "mine"), [None]);
    }
}

#[test]
fn a_contributor_cannot_edit_delete_or_recreate_another_authors_entry() {
    let mut world = world(4703);
    let theirs = world
        .owner
        .write(&path("theirs"), value(1), &BTreeSet::new())
        .unwrap();
    let mine = world
        .first
        .write(&path("mine"), value(2), &BTreeSet::new())
        .unwrap();
    world.sync_all();
    for content in [value(3), EntryContent::Tombstone] {
        assert!(matches!(
            world
                .first
                .write(&path("theirs"), content, &[theirs].into()),
            Err(VaultError::Refused(AuthorRefusal::OthersVersion))
        ));
    }
    // Another contributor's version is just as out of reach.
    assert!(matches!(
        world.second.write(&path("mine"), value(4), &[mine].into()),
        Err(VaultError::Refused(AuthorRefusal::OthersVersion))
    ));
    // A deletion the owner made is the owner's version too.
    world
        .owner
        .write(&path("theirs"), EntryContent::Tombstone, &[theirs].into())
        .unwrap();
    world.sync_all();
    let deleted = revisions(&world.first, "theirs");
    assert!(matches!(
        world.first.write(&path("theirs"), value(5), &deleted),
        Err(VaultError::Refused(AuthorRefusal::OthersVersion))
    ));
    world.sync_all();
    for vault in world.vaults() {
        assert_eq!(shown(vault, "theirs"), [None]);
        assert_eq!(shown(vault, "mine"), [Some(vec![2])]);
    }
}

#[test]
fn the_owner_and_read_write_members_moderate_a_contributors_entry() {
    let mut world = world(4704);
    let created = world
        .first
        .write(&path("mine"), value(1), &BTreeSet::new())
        .unwrap();
    world.sync_all();
    let edited = world
        .writer
        .write(&path("mine"), value(2), &[created].into())
        .unwrap();
    world.sync_all();
    world
        .owner
        .write(&path("mine"), EntryContent::Tombstone, &[edited].into())
        .unwrap();
    world.sync_all();
    for vault in world.vaults() {
        assert_eq!(shown(vault, "mine"), [None]);
    }
    // Once someone else changed it, the contributor's own entry is out of
    // its reach.
    let deleted = revisions(&world.first, "mine");
    assert!(matches!(
        world.first.write(&path("mine"), value(3), &deleted),
        Err(VaultError::Refused(AuthorRefusal::OthersVersion))
    ));
}

#[test]
fn concurrent_creations_stay_a_conflict_only_moderators_resolve() {
    let mut world = world(4705);
    let first = world
        .first
        .write(&path("shared"), value(1), &BTreeSet::new())
        .unwrap();
    let second = world
        .second
        .write(&path("shared"), value(2), &BTreeSet::new())
        .unwrap();
    world.sync_all();
    let both: BTreeSet<_> = [first, second].into();
    for vault in world.vaults() {
        assert_eq!(revisions(vault, "shared"), both);
    }
    for (contributor, own) in [(&mut world.first, first), (&mut world.second, second)] {
        assert!(matches!(
            contributor.resolve(&path("shared"), own, &both),
            Err(VaultError::Refused(AuthorRefusal::OthersVersion))
        ));
        assert!(matches!(
            contributor.write(&path("shared"), value(9), &both),
            Err(VaultError::Refused(AuthorRefusal::OthersVersion))
        ));
    }
    world
        .writer
        .resolve(&path("shared"), second, &both)
        .unwrap();
    world.sync_all();
    for vault in world.vaults() {
        assert_eq!(shown(vault, "shared"), [Some(vec![2])]);
    }
}

/// Send `version` to `to` inside a fresh connection from `from`, as a
/// modified client would.
fn inject(from: &mut Vault, to: &mut Vault, version: &EntryVersion) {
    let mut link = Link::open(from, to).unwrap();
    link.inject(
        &mut Ends { a: from, b: to },
        End::A,
        PeerFrame::Data(Payload::Entry(Box::new(version.sealed().clone()))),
    )
    .unwrap();
}

#[test]
fn a_forked_contributors_edit_of_another_authors_entry_is_refused_on_arrival() {
    let mut world = world(4706);
    let theirs = world
        .owner
        .write(&path("theirs"), value(1), &BTreeSet::new())
        .unwrap();
    world.sync_all();
    let held = world.first.access().unwrap().reveal(theirs).unwrap();
    let copy = world.forked();
    let signer = copy.entry_signer().unwrap();
    let forged = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(&signer, &path("theirs"), [&held], None).unwrap(),
        value(0xEE),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    assert_eq!(
        copy.authorize_author(forged.sealed(), copy.device_id().unwrap()),
        Err(AuthorRefusal::OthersVersion)
    );
    for target in [&mut world.owner, &mut world.writer, &mut world.second] {
        inject(&mut world.first, target, &forged);
    }
    world.sync_all();
    for vault in world.vaults() {
        assert_eq!(shown(vault, "theirs"), [Some(vec![1])]);
        assert!(vault.access().unwrap().reveal(forged.revision()).is_err());
    }
}

/// The capability table at the one central check: each level adds, edits
/// its own versions, and edits another author's version exactly as
/// `AccessLevel::allows` says, on its own device and on every device its
/// versions reach.
#[test]
fn each_level_writes_exactly_what_its_capabilities_allow() {
    use vor_core::vault::{AccessLevel, Capability};
    let mut world = world(4708);
    world
        .second
        .write(&path("theirs"), value(1), &BTreeSet::new())
        .unwrap();
    world.sync_all();
    let mut expected_theirs = vec![Some(vec![1])];
    for label in ["owner", "writer", "first"] {
        let vault = match label {
            "owner" => &mut world.owner,
            "writer" => &mut world.writer,
            _ => &mut world.first,
        };
        let level = vault.access_level().unwrap();
        let own = vault
            .write(&path(label), value(2), &BTreeSet::new())
            .map(|_| ());
        assert_eq!(own.is_ok(), level.allows(Capability::Add), "{level:?} add");
        let held = revisions(vault, label);
        let edited = vault.write(&path(label), value(3), &held).map(|_| ());
        assert_eq!(
            edited.is_ok(),
            level.allows(Capability::EditOwn),
            "{level:?} edit own"
        );
        let current = revisions(vault, "theirs");
        let other = vault.write(&path("theirs"), value(4), &current);
        assert_eq!(
            other.is_ok(),
            level.allows(Capability::EditAny),
            "{level:?} edit another's"
        );
        if other.is_ok() {
            expected_theirs = vec![Some(vec![4])];
        } else {
            assert!(matches!(
                other,
                Err(VaultError::Refused(AuthorRefusal::OthersVersion))
            ));
        }
        assert_ne!(level, AccessLevel::Member(MemberAccess::ReadOnly));
        world.sync_all();
    }
    for vault in world.vaults() {
        assert_eq!(shown(vault, "theirs"), expected_theirs);
        for label in ["owner", "writer", "first"] {
            assert_eq!(shown(vault, label), [Some(vec![3])], "{label}");
        }
    }
}

/// A version by a current member is judged by its own author's level, never
/// by the level of the member that relays it: a read/write member relaying
/// a forked contributor's edit of another author's entry gives it nothing.
#[test]
fn a_relayed_version_by_a_current_member_keeps_its_authors_level() {
    let mut world = world(4709);
    let theirs = world
        .owner
        .write(&path("theirs"), value(1), &BTreeSet::new())
        .unwrap();
    world.sync_all();
    let held = world.first.access().unwrap().reveal(theirs).unwrap();
    let copy = world.forked();
    let signer = copy.entry_signer().unwrap();
    let forged = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(&signer, &path("theirs"), [&held], None).unwrap(),
        value(0xEE),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    for target in [&mut world.owner, &mut world.second] {
        inject(&mut world.writer, target, &forged);
    }
    world.sync_all();
    for vault in world.vaults() {
        assert_eq!(shown(vault, "theirs"), [Some(vec![1])]);
        assert!(vault.access().unwrap().reveal(forged.revision()).is_err());
    }
}
