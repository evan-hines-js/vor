//! A long-lived vault grants and removes hundreds of writers. Each writer
//! edits a shared key, and the owner can still edit, resolve, and delete
//! it: a version names only the versions it replaced, however many writers
//! the vault ever granted.
use std::collections::BTreeSet;
use vor_core::vault::{EntryValue, RevisionId};
use vor_ids::GroupId;
use vor_vault::Vault;

const CHURNED: usize = 300;

fn shown(vault: &Vault, name: &str) -> BTreeSet<RevisionId> {
    vault
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .into_iter()
        .filter(|row| row.name() == name)
        .flat_map(|row| row.revisions())
        .collect()
}

fn value(text: &str) -> EntryValue {
    EntryValue::new(text.as_bytes().to_vec()).unwrap()
}

#[test]
fn a_vault_keeps_working_after_churning_more_writers_than_a_clock_holds() {
    let directory = vor_test_fixtures::vault_directory();
    let mut owner = vor_test_fixtures::owner_vault(
        &directory.path().join("owner.db"),
        GroupId::from_bytes([77; 32]),
        vor_test_fixtures::provider(5150, "owner", &vor_test_fixtures::clock()),
    );
    // A member that stays offline through every removal still holds the
    // early history and its own concurrent edit.
    let attempt = vor_test_fixtures::invitation_attempt(
        &mut owner,
        vor_test_fixtures::provider(5150, "offline", &vor_test_fixtures::clock()),
    );
    let mut offline =
        vor_test_fixtures::installed(&mut owner, attempt, &directory.path().join("offline.db"));
    let mut offline = offline.state().member().unwrap();
    let name = "Shared";
    let first = owner
        .write(
            &vor_test_fixtures::clock::path(name),
            vor_core::vault::EntryContent::Value(value("first")),
            &BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut offline, &mut owner).unwrap();
    offline
        .write(
            &vor_core::vault::EntryPath::new(name.into()).unwrap(),
            vor_core::vault::EntryContent::Value(value("offline edit")),
            &[first].into(),
        )
        .unwrap();
    for index in 0..CHURNED {
        let label = format!("writer-{index}");
        let attempt = vor_test_fixtures::invitation_attempt(
            &mut owner,
            vor_test_fixtures::provider(5150, &label, &vor_test_fixtures::clock()),
        );
        let path = directory.path().join(format!("{label}.db"));
        let mut writer = vor_test_fixtures::installed(&mut owner, attempt, &path);
        let mut writer = writer.state().member().unwrap();
        vor_test_fixtures::sync(&mut writer, &mut owner).unwrap();
        let current = shown(&writer, name);
        writer
            .write(
                &vor_core::vault::EntryPath::new(name.into()).unwrap(),
                vor_core::vault::EntryContent::Value(value(&format!("edit {index}"))),
                &current,
            )
            .unwrap();
        vor_test_fixtures::sync(&mut writer, &mut owner).unwrap();
        let device = writer.device_id().unwrap();
        drop(writer);
        vor_test_fixtures::remove(&mut owner, device);
        assert_eq!(shown(&owner, name).len(), 1, "after writer {index}");
    }
    // One catch-up meeting crosses every removal, then the peers exchange.
    vor_test_fixtures::sync(&mut offline, &mut owner).unwrap();
    assert_eq!(offline.epoch(), owner.epoch());
    let conflict = shown(&owner, name);
    assert_eq!(conflict.len(), 2);
    let chosen = *conflict.first().unwrap();
    let resolved = owner
        .resolve(&vor_test_fixtures::clock::path(name), chosen, &conflict)
        .unwrap();
    let edited = owner
        .write(
            &vor_test_fixtures::clock::path(name),
            vor_core::vault::EntryContent::Value(value("after resolving")),
            &[resolved].into(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut offline, &mut owner).unwrap();
    let deleted = offline
        .write(
            &vor_core::vault::EntryPath::new(name.into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &[edited].into(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut offline, &mut owner).unwrap();
    for vault in [&owner, &offline] {
        assert_eq!(shown(vault, name), [deleted].into());
    }
}

/// Twenty admissions in one simulated minute, without waiting for earlier
/// members to catch up. Delayed members must cross every epoch, exchange
/// their independent edits, and subsequently exclude removed devices.
#[test]
fn twenty_members_in_one_minute_converge_after_delayed_catch_up_and_removal() {
    for seed in [5151, 5152] {
        let directory = vor_test_fixtures::vault_directory();
        let clock = vor_test_fixtures::clock();
        let group = GroupId::from_bytes([78; 32]);
        let mut owner = vor_test_fixtures::owner_vault(
            &directory.path().join("owner.db"),
            group,
            vor_test_fixtures::provider(seed, "owner", &clock),
        );
        let mut members = Vec::new();
        for index in 0..20 {
            let label = format!("burst-{index}");
            let attempt = vor_test_fixtures::invitation_attempt(
                &mut owner,
                vor_test_fixtures::provider(seed, &label, &clock),
            );
            let mut local = vor_test_fixtures::installed(
                &mut owner,
                attempt,
                &directory.path().join(format!("{label}.db")),
            );
            {
                let mut member = local.state().member().unwrap();
                // A device that was let in syncs first, which brings its key.
                vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
                member
                    .write(
                        &vor_test_fixtures::clock::path(&label),
                        vor_core::vault::EntryContent::Value(value(&label)),
                        &BTreeSet::new(),
                    )
                    .unwrap();
            }
            members.push(local);
            assert!(clock.advance(std::time::Duration::from_secs(3)));
        }
        assert_eq!(clock.now().as_secs(), vor_test_fixtures::BASE_TIME + 60);
        // Reverse order prevents a test that relies on admission order to
        // make already-current members magically receive later writes.
        for local in members.iter_mut().rev() {
            vor_test_fixtures::sync(&mut local.state().member().unwrap(), &mut owner).unwrap();
        }
        let expected: Vec<_> = (0..20)
            .map(|index| {
                let key = format!("burst-{index}");
                let versions = shown(&owner, &key);
                assert_eq!(versions.len(), 1);
                (key, versions)
            })
            .collect();
        for local in &mut members {
            assert_eq!(local.group_id(), group);
            let mut member = local.state().member().unwrap();
            vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
            assert_eq!(member.epoch(), owner.epoch());
            for (key, versions) in &expected {
                assert_eq!(&shown(&member, key), versions);
            }
        }
        // Several removals race with the survivors' next synchronization.
        for local in &mut members[..3] {
            let device = local.state().member().unwrap().device_id().unwrap();
            vor_test_fixtures::remove(&mut owner, device);
        }
        let after = owner
            .write(
                &vor_test_fixtures::clock::path("after-removal"),
                vor_core::vault::EntryContent::Value(value("survivors only")),
                &BTreeSet::new(),
            )
            .unwrap();
        for local in &mut members[3..] {
            let mut member = local.state().member().unwrap();
            vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
            assert_eq!(member.epoch(), owner.epoch());
            assert_eq!(shown(&member, "after-removal"), [after].into());
            for (key, versions) in &expected {
                assert_eq!(&shown(&member, key), versions);
            }
        }
        for local in &mut members[..3] {
            let mut removed = local.state().member().unwrap();
            assert!(vor_test_fixtures::sync(&mut removed, &mut owner).is_err());
            assert!(removed.epoch() < owner.epoch());
        }
    }
}
