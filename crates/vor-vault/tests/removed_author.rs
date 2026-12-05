//! A removed device never connects again, and the versions it wrote while it
//! was a member stay in the vault: every honest member that received one
//! keeps it, and a current member relays it within that member's own level.
use std::{
    collections::BTreeSet,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};
use vor_core::vault::Arrival;
use vor_core::{
    vault::{EntryValue, EntryVersion, RevisionId},
    version::{DeviceSigner, WriteSequence, WriteSigner, MAX_SEQUENCE},
    EpochId,
};
use vor_crypto::GroupSession;
use vor_ids::{DeviceKey, GroupId};
use vor_test_fixtures::catch_up;
use vor_test_fixtures::link::{End, Ends, Link};
use vor_vault::{
    connection::{Payload, PeerFrame},
    Vault,
};
fn claimed_epoch(session: &GroupSession, epoch: EpochId) -> DeviceSigner<'_> {
    session.entry_signer_at(epoch).unwrap()
}

/// A version of `name` at write sequence `sequence`, observing nothing.
fn forge(signer: &dyn WriteSigner, name: &str, sequence: u64) -> EntryVersion {
    vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            signer,
            &vor_test_fixtures::clock::path(name),
            [],
            WriteSequence::new(sequence - 1),
        )
        .unwrap(),
        vor_core::vault::EntryContent::Value(
            EntryValue::new(b"pay the removed device".to_vec()).unwrap(),
        ),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap()
}

fn stored(vault: &Vault, revision: RevisionId) -> bool {
    vault.access().unwrap().reveal(revision).is_ok()
}

fn write(vault: &mut Vault, name: &str, value: &[u8], expected: &[RevisionId]) -> EntryVersion {
    let revision = vault
        .write(
            &vor_test_fixtures::clock::path(name),
            vor_core::vault::EntryContent::Value(EntryValue::new(value.to_vec()).unwrap()),
            &expected.iter().copied().collect(),
        )
        .unwrap();
    vault.access().unwrap().reveal(revision).unwrap()
}

/// Every version `vault` shows for `name`.
fn shown(vault: &Vault, name: &str) -> Vec<EntryVersion> {
    let access = vault.access().unwrap();
    access
        .directory()
        .unwrap()
        .into_iter()
        .filter(|row| row.name() == name)
        .flat_map(|row| row.revisions())
        .map(|revision| access.reveal(revision).unwrap())
        .collect()
}

fn values(vault: &Vault, name: &str) -> BTreeSet<Vec<u8>> {
    shown(vault, name)
        .iter()
        .map(|version| version.content().value().unwrap().as_bytes().to_vec())
        .collect()
}

/// Each loaded session draws its own entropy stream.
static SESSIONS: AtomicU64 = AtomicU64::new(0);

/// The current session of the vault stored at `path` in group `group`.
fn session_at(path: &Path, group: GroupId) -> GroupSession {
    let label = format!("session-{}", SESSIONS.fetch_add(1, Ordering::Relaxed));
    vor_test_fixtures::faults::stored_session(
        path,
        vor_test_fixtures::test_master_key(),
        group,
        vor_test_fixtures::provider(4242, &label, &vor_test_fixtures::clock()),
    )
    .unwrap()
}

/// `from` sends `entries` inside one connection to `to`, as an
/// authenticated peer may, relaying other authors' versions among them.
fn inject(from: &mut Vault, to: &mut Vault, entries: &[EntryVersion]) {
    let mut link = Link::open(from, to).unwrap();
    for entry in entries {
        link.inject(
            &mut Ends { a: from, b: to },
            End::A,
            PeerFrame::Data(Payload::Entry(Box::new(entry.sealed().clone()))),
        )
        .unwrap();
    }
}

fn remove(owner: &mut Vault, device: DeviceKey) {
    vor_test_fixtures::remove(owner, device);
}

struct Vaults {
    directory: vor_test_fixtures::TemporaryStorageDir,
    owner: Vault,
    member: Vault,
    removed: Vault,
    colluder: Vault,
    /// The removed device's session from before its removal.
    stale: GroupSession,
}

fn vaults(group: u8) -> Vaults {
    let directory = vor_test_fixtures::vault_directory();
    let id = GroupId::from_bytes([group; 32]);
    let provider = |label: &str| {
        vor_test_fixtures::provider(
            4242,
            &format!("{group}-{label}"),
            &vor_test_fixtures::clock(),
        )
    };
    let mut owner =
        vor_test_fixtures::owner_vault(&directory.path().join("owner.db"), id, provider("owner"));
    let [mut colluder, mut removed, mut member] = ["colluder", "removed", "member"].map(|label| {
        vor_test_fixtures::join_vault(
            &mut owner,
            vor_core::vault::MemberAccess::ReadWrite,
            &directory.path().join(format!("{label}.db")),
            provider(label),
            provider(&format!("{label}-open")),
        )
    });
    // Every member holds the owner's epoch.
    for vault in [&mut colluder, &mut removed, &mut member] {
        vor_test_fixtures::sync(vault, &mut owner).unwrap();
    }
    let stale = session_at(&directory.path().join("removed.db"), id);
    Vaults {
        directory,
        owner,
        member,
        removed,
        colluder,
        stale,
    }
}

/// A removed device's versions stay in the vault once an honest member
/// holds them: the owner keeps the one it held, a member keeps the one only
/// it held, and sync brings both to every device, a later joiner included.
/// A current member relays a removed device's version only within its own
/// level, so a contributor cannot carry one that replaces another member's
/// version.
#[test]
fn a_removed_devices_honest_versions_stay_in_the_vault() {
    let Vaults {
        directory,
        mut owner,
        mut member,
        mut removed,
        mut colluder,
        stale,
    } = vaults(61);
    let removed_id = removed.device_id().unwrap();
    let tenure = removed.epoch();
    let observed = write(&mut removed, "observed", b"seen by the owner", &[]);
    let unobserved = write(&mut removed, "unobserved", b"never reached the owner", &[]);
    inject(&mut removed, &mut owner, std::slice::from_ref(&observed));
    inject(&mut removed, &mut member, std::slice::from_ref(&unobserved));

    remove(&mut owner, removed_id);
    catch_up(&mut member, &mut owner);
    catch_up(&mut colluder, &mut owner);
    assert!(stored(&owner, observed.revision()));
    assert!(stored(&member, unobserved.revision()));
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    for vault in [&owner, &member] {
        assert!(stored(vault, observed.revision()));
        assert!(stored(vault, unobserved.revision()));
    }

    let mut joiner = vor_test_fixtures::join_vault(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &directory.path().join("joiner.db"),
        vor_test_fixtures::provider(4242, "61-joiner", &vor_test_fixtures::clock()),
        vor_test_fixtures::provider(4242, "61-joiner-open", &vor_test_fixtures::clock()),
    );
    vor_test_fixtures::sync(&mut joiner, &mut owner).unwrap();
    assert!(stored(&joiner, observed.revision()));
    assert!(stored(&joiner, unobserved.revision()));

    // A contributor relaying the removed device's edit of another member's
    // version is refused: that edit is beyond a contributor's level.
    let theirs = write(&mut owner, "theirs", b"the owner's", &[]);
    let forged_edit = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            &claimed_epoch(&stale, tenure),
            &vor_test_fixtures::clock::path("theirs"),
            [&theirs],
            None,
        )
        .unwrap(),
        vor_core::vault::EntryContent::Value(EntryValue::new(b"taken over".to_vec()).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let forged_add = forge(&claimed_epoch(&stale, tenure), "added", 50);
    let mut contributor = vor_test_fixtures::join_vault(
        &mut owner,
        vor_core::vault::MemberAccess::Contributor,
        &directory.path().join("contributor.db"),
        vor_test_fixtures::provider(4242, "61-contributor", &vor_test_fixtures::clock()),
        vor_test_fixtures::provider(4242, "61-contributor-open", &vor_test_fixtures::clock()),
    );
    vor_test_fixtures::sync(&mut contributor, &mut owner).unwrap();
    inject(
        &mut contributor,
        &mut owner,
        &[forged_edit.clone(), forged_add.clone()],
    );
    assert!(!stored(&owner, forged_edit.revision()));
    assert!(stored(&owner, forged_add.revision()));
    assert_eq!(values(&owner, "theirs"), [b"the owner's".to_vec()].into());
}

/// A removed device's concurrent versions stay current beside the owner's
/// own edit on every device, and one resolution settles all of them.
#[test]
fn a_removed_devices_concurrent_versions_stay_until_resolved() {
    let Vaults {
        directory: _directory,
        mut owner,
        mut member,
        mut removed,
        stale,
        ..
    } = vaults(62);
    let removed_id = removed.device_id().unwrap();
    write(&mut owner, "Bank", b"owner password", &[]);
    let theirs = write(&mut removed, "Bank", b"removed password", &[]);
    // A restored backup of the removed device signs a second version at the
    // same write sequence.
    let sibling = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            &stale.entry_signer().unwrap(),
            &vor_test_fixtures::clock::path("Bank"),
            [],
            None,
        )
        .unwrap(),
        vor_core::vault::EntryContent::Value(
            EntryValue::new(b"restored password".to_vec()).unwrap(),
        ),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    inject(&mut removed, &mut owner, &[theirs.clone(), sibling.clone()]);
    remove(&mut owner, removed_id);
    catch_up(&mut member, &mut owner);
    let expected: BTreeSet<Vec<u8>> = [
        b"owner password".to_vec(),
        b"removed password".to_vec(),
        b"restored password".to_vec(),
    ]
    .into();
    assert_eq!(values(&owner, "Bank"), expected);
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    assert_eq!(values(&member, "Bank"), expected);
    let reviewed: Vec<_> = shown(&member, "Bank")
        .iter()
        .map(EntryVersion::revision)
        .collect();
    write(&mut member, "Bank", b"settled", &reviewed);
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    for vault in [&owner, &member] {
        assert_eq!(values(vault, "Bank"), [b"settled".to_vec()].into());
        assert!(stored(vault, theirs.revision()));
    }
}

/// A member applying the removal keeps the removed device's edit it held,
/// so the honest version that edit replaced never shows again.
#[test]
fn a_member_that_learns_the_removal_keeps_the_removed_devices_edit() {
    let Vaults {
        directory: _directory,
        mut owner,
        mut member,
        mut removed,
        ..
    } = vaults(63);
    let original = write(&mut member, "Bank", b"honest password", &[]);
    vor_test_fixtures::sync(&mut removed, &mut member).unwrap();
    write(
        &mut removed,
        "Bank",
        b"edited before removal",
        &[original.revision()],
    );
    vor_test_fixtures::sync(&mut removed, &mut member).unwrap();
    remove(&mut owner, removed.device_id().unwrap());
    catch_up(&mut member, &mut owner);
    assert_eq!(
        values(&member, "Bank"),
        [b"edited before removal".to_vec()].into()
    );
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    for vault in [&owner, &member] {
        assert_eq!(
            values(vault, "Bank"),
            [b"edited before removal".to_vec()].into()
        );
        assert!(stored(vault, original.revision()));
    }
}

/// A member edited a removed writer's version before the owner removed it,
/// and the owner never saw the edit. The edit replaces that version on every
/// device, nothing is lost, and the removed writer's version stays in the
/// history beneath it.
#[test]
fn a_members_edit_of_a_removed_writers_version_supersedes_it_everywhere() {
    let Vaults {
        directory: _directory,
        mut owner,
        mut member,
        mut removed,
        ..
    } = vaults(66);
    let theirs = write(&mut removed, "Bank", b"removed password", &[]);
    vor_test_fixtures::sync(&mut removed, &mut owner).unwrap();
    vor_test_fixtures::sync(&mut removed, &mut member).unwrap();
    write(
        &mut member,
        "Bank",
        b"member password",
        &[theirs.revision()],
    );
    remove(&mut owner, removed.device_id().unwrap());
    catch_up(&mut member, &mut owner);
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    for vault in [&owner, &member] {
        assert_eq!(values(vault, "Bank"), [b"member password".to_vec()].into());
        assert!(stored(vault, theirs.revision()));
    }
}

/// No version names a sequence storage cannot hold.
#[test]
fn write_sequences_stay_storable() {
    let Vaults { stale, .. } = vaults(64);
    assert!(vor_test_fixtures::clock::next(
        &stale.entry_signer().unwrap(),
        &vor_test_fixtures::clock::path("inflated"),
        [],
        WriteSequence::new(MAX_SEQUENCE)
    )
    .is_err());
    let mut unstorable = forge(&stale.entry_signer().unwrap(), "inflated", 1)
        .sealed()
        .encode();
    // Format, scope, an empty parent list, then the author's key, grant,
    // and write sequence.
    let sequence = 1 + 96 + 2 + 32 + 64;
    assert_eq!(unstorable[sequence..sequence + 8], 1u64.to_le_bytes());
    unstorable[sequence..sequence + 8].copy_from_slice(&(MAX_SEQUENCE + 1).to_le_bytes());
    assert!(vor_core::vault::SealedVersion::decode(&unstorable).is_err());
}

/// How `vault`'s history shows the arrival of `revision` of `name`.
fn arrival(vault: &Vault, name: &str, revision: RevisionId) -> Arrival {
    vault
        .access()
        .unwrap()
        .history(&vor_test_fixtures::clock::path(name))
        .unwrap()
        .versions
        .into_iter()
        .find(|row| row.revision == revision)
        .unwrap()
        .arrival
}

/// A removed device's version that reaches a device only after it applied
/// that removal shows as such there, and keeps showing after a restart; the
/// same version received while its author was a member, and every version a
/// current member wrote, show no label.
#[test]
fn a_removed_devices_version_that_arrives_after_its_removal_is_labeled() {
    let Vaults {
        directory,
        mut owner,
        mut member,
        mut removed,
        mut colluder,
        ..
    } = vaults(67);
    let removed_id = removed.device_id().unwrap();
    let early = write(&mut removed, "early", b"reached the owner in time", &[]);
    let late = write(&mut removed, "late", b"relayed after removal", &[]);
    let honest = write(&mut colluder, "honest", b"a current member's", &[]);
    inject(&mut removed, &mut owner, std::slice::from_ref(&early));
    inject(&mut removed, &mut colluder, std::slice::from_ref(&late));

    remove(&mut owner, removed_id);
    catch_up(&mut colluder, &mut owner);
    catch_up(&mut member, &mut owner);
    inject(&mut colluder, &mut owner, &[late.clone(), honest.clone()]);
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();

    assert_eq!(
        arrival(&owner, "early", early.revision()),
        Arrival::WhileMember
    );
    assert_eq!(
        arrival(&owner, "late", late.revision()),
        Arrival::AfterRemoval
    );
    assert_eq!(
        arrival(&owner, "honest", honest.revision()),
        Arrival::WhileMember
    );
    assert_eq!(
        arrival(&colluder, "late", late.revision()),
        Arrival::WhileMember
    );
    assert_eq!(
        arrival(&member, "early", early.revision()),
        Arrival::AfterRemoval
    );
    assert_eq!(
        arrival(&member, "late", late.revision()),
        Arrival::AfterRemoval
    );
    assert_eq!(
        arrival(&member, "honest", honest.revision()),
        Arrival::WhileMember
    );

    let group = GroupId::from_bytes([67; 32]);
    drop(owner);
    let owner = Vault::open(
        &directory.path().join("owner.db"),
        group,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::provider(4242, "67-owner-reopen", &vor_test_fixtures::clock()),
    )
    .unwrap();
    assert_eq!(
        arrival(&owner, "early", early.revision()),
        Arrival::WhileMember
    );
    assert_eq!(
        arrival(&owner, "late", late.revision()),
        Arrival::AfterRemoval
    );
}
