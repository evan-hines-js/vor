//! Removing a writer keeps every version it saved while it was a member, and
//! every version those replaced stays in the entry's history, so no honest
//! value disappears; a device's later writes never fall behind its own
//! earlier ones.
use vor_core::vault::{EntryValue, RevisionId};
use vor_test_fixtures::catch_up;

use vor_vault::Vault;

struct Group {
    _directory: vor_test_fixtures::TemporaryStorageDir,
    owner: Vault,
    members: Vec<Vault>,
}

fn vaults(seed: u8, size: usize) -> Group {
    let directory = vor_test_fixtures::vault_directory();
    let mut vaults = vor_test_fixtures::vault_group(
        directory.path(),
        vor_ids::GroupId::from_bytes([seed; 32]),
        size,
        u64::from(seed),
        &vor_test_fixtures::clock(),
    )
    .into_iter();
    let owner = vaults.next().unwrap();
    let members = vaults.collect();
    Group {
        _directory: directory,
        owner,
        members,
    }
}

fn write(vault: &mut Vault, key: &str, text: &str, expected: &[RevisionId]) -> RevisionId {
    vault
        .write(
            &vor_test_fixtures::clock::path(key),
            vor_core::vault::EntryContent::Value(
                EntryValue::new(text.as_bytes().to_vec()).unwrap(),
            ),
            &expected.iter().copied().collect(),
        )
        .unwrap()
}

fn shown(vault: &Vault, key: &str) -> Vec<RevisionId> {
    vault
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .into_iter()
        .filter(|row| row.name() == key)
        .flat_map(|row| row.revisions())
        .collect()
}

fn values(vault: &Vault, key: &str) -> Vec<String> {
    let access = vault.access().unwrap();
    shown(vault, key)
        .into_iter()
        .map(|revision| {
            let entry = access.reveal(revision).unwrap();
            String::from_utf8(entry.content().value().unwrap().as_bytes().to_vec()).unwrap()
        })
        .collect()
}

/// A writer edits an honest version nobody else had seen, then is removed
/// before the authority records that edit. The honest version comes back on
/// the device that held it and reaches the authority on the next exchange.
#[test]
fn a_removed_writers_edit_stays_current_and_the_honest_version_stays_in_history() {
    let Group {
        _directory,
        mut owner,
        mut members,
    } = vaults(91, 3);
    let mut writer = members.pop().unwrap();
    let mut honest = members.pop().unwrap();

    let original = write(&mut honest, "Bank", "honest password", &[]);
    vor_test_fixtures::sync(&mut honest, &mut writer).unwrap();
    let edit = write(&mut writer, "Bank", "edited by writer", &[original]);
    vor_test_fixtures::sync(&mut writer, &mut honest).unwrap();
    assert_eq!(values(&honest, "Bank"), ["edited by writer"]);

    vor_test_fixtures::remove(&mut owner, writer.device_id().unwrap());
    catch_up(&mut honest, &mut owner);
    assert_eq!(values(&honest, "Bank"), ["edited by writer"]);
    assert_eq!(kept(&honest, "Bank"), [original, edit]);
    vor_test_fixtures::sync(&mut honest, &mut owner).unwrap();
    assert_eq!(values(&owner, "Bank"), ["edited by writer"]);
    assert_eq!(kept(&owner, "Bank"), [original, edit]);
}

/// Every version `vault` keeps of `key`, oldest first.
fn kept(vault: &Vault, key: &str) -> Vec<RevisionId> {
    vault
        .access()
        .unwrap()
        .history(&vor_test_fixtures::clock::path(key))
        .unwrap()
        .versions
        .iter()
        .map(|version| version.revision)
        .collect()
}

/// After the removal the person edits the key. That edit is newer than every
/// version the device wrote before, on every device: write counters never
/// depend on which versions the device currently shows.
#[test]
fn an_edit_after_retirement_supersedes_the_devices_earlier_history() {
    let Group {
        _directory,
        mut owner,
        mut members,
    } = vaults(92, 3);
    let mut writer = members.pop().unwrap();
    let mut honest = members.pop().unwrap();

    let first = write(&mut honest, "Bank", "old password 1", &[]);
    let second = write(&mut honest, "Bank", "old password 2", &[first]);
    vor_test_fixtures::sync(&mut honest, &mut owner).unwrap();
    vor_test_fixtures::sync(&mut honest, &mut writer).unwrap();
    write(&mut writer, "Bank", "edited by writer", &[second]);
    vor_test_fixtures::sync(&mut writer, &mut honest).unwrap();

    vor_test_fixtures::remove(&mut owner, writer.device_id().unwrap());
    vor_test_fixtures::sync(&mut honest, &mut owner).unwrap();

    let reviewed = shown(&honest, "Bank");
    write(&mut honest, "Bank", "NEW password", &reviewed);
    vor_test_fixtures::sync(&mut honest, &mut owner).unwrap();
    assert_eq!(values(&owner, "Bank"), ["NEW password"]);
    assert_eq!(values(&honest, "Bank"), ["NEW password"]);
}
