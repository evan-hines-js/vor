//! Every kept version is sealed inside the store: its decrypted pages, which
//! are what `SQLCipher`'s page cache holds while the vault is unlocked, carry
//! no entry plaintext, and a row opens only as the version of this vault it
//! was sealed as.
use crate::store::vault::EntryStore;
use crate::store::{Column, StoreError, Table};
use rusqlite::params;
use vor_core::vault::{EntryContent, EntryPath, EntryValue, EntryVersion, RevisionId};
use vor_ids::GroupId;
use vor_test_fixtures::{clock_signer, faults::raw_store, group, test_master_key};

const VALUE: &[u8] = b"a canary value nobody opened";
const NAME: &str = "sealed entry name";

fn write(store: &mut EntryStore, vault: GroupId) -> EntryVersion {
    store
        .write(
            &clock_signer(vault, 1),
            &EntryPath::new(NAME.into()).unwrap(),
            EntryContent::Value(EntryValue::new(VALUE.to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap()
        .commit()
        .unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn revisions(entries: Result<Vec<EntryVersion>, StoreError>) -> Vec<RevisionId> {
    entries
        .unwrap()
        .iter()
        .map(EntryVersion::revision)
        .collect()
}

fn corrupt_sealed(result: &Result<Vec<EntryVersion>, StoreError>) -> bool {
    matches!(
        result,
        Err(StoreError::Corrupt {
            table: Table::Entries,
            column: Column::Sealed
        })
    )
}

/// The decrypted database, page by page, holds the version's metadata and
/// never its value: `sqlcipher_export` writes every page of the store to an
/// unencrypted copy exactly as the page cache holds it.
#[test]
fn the_decrypted_pages_of_a_stored_version_hold_no_plaintext() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let mut store = EntryStore::create(&path, group(1), test_master_key()).unwrap();
    let entry = write(&mut store, group(1));
    assert_eq!(revisions(store.entries()), [entry.revision()]);
    let connection = raw_store(&path, test_master_key(), group(1)).unwrap();
    let sealed: Vec<u8> = connection
        .query_row("SELECT sealed FROM entries", [], |row| row.get(0))
        .unwrap();
    assert!(!contains(&sealed, VALUE));
    assert!(!contains(&sealed, &entry.sealed().encode()));
    let exported = directory.path().join("exported.db");
    std::fs::File::create(&exported).unwrap();
    connection
        .execute(
            "ATTACH DATABASE ?1 AS exported KEY ''",
            params![exported.to_str().unwrap()],
        )
        .unwrap();
    connection
        .query_row("SELECT sqlcipher_export('exported')", [], |_| Ok(()))
        .unwrap();
    connection
        .execute_batch("DETACH DATABASE exported")
        .unwrap();
    let pages = std::fs::read(&exported).unwrap();
    assert_eq!(&pages[..16], b"SQLite format 3\0", "an unencrypted copy");
    assert!(
        contains(&pages, NAME.as_bytes()),
        "the export holds the rows"
    );
    assert!(!contains(&pages, VALUE), "a stored value is in plaintext");
}

/// A changed ciphertext or tag is refused as a corrupt row, never decoded.
#[test]
fn a_changed_ciphertext_or_tag_is_refused_as_corrupt() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let mut store = EntryStore::create(&path, group(2), test_master_key()).unwrap();
    write(&mut store, group(2));
    let connection = raw_store(&path, test_master_key(), group(2)).unwrap();
    let sealed: Vec<u8> = connection
        .query_row("SELECT sealed FROM entries", [], |row| row.get(0))
        .unwrap();
    for index in [0, sealed.len() / 2, sealed.len() - 16, sealed.len() - 1] {
        let mut changed = sealed.clone();
        changed[index] ^= 1;
        connection
            .execute("UPDATE entries SET sealed = ?1", params![changed])
            .unwrap();
        assert!(corrupt_sealed(&store.entries()), "byte {index} changed");
    }
    connection
        .execute("UPDATE entries SET sealed = ?1", params![sealed])
        .unwrap();
    assert_eq!(
        store.entries().unwrap().len(),
        1,
        "the original opens again"
    );
}

/// A row moved to another revision does not open: the seal is bound to the
/// revision it was made for.
#[test]
fn a_seal_under_another_revision_is_refused_as_corrupt() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let mut store = EntryStore::create(&path, group(3), test_master_key()).unwrap();
    write(&mut store, group(3));
    raw_store(&path, test_master_key(), group(3))
        .unwrap()
        .execute("UPDATE entries SET revision = ?1", params![[9u8; 32]])
        .unwrap();
    assert!(corrupt_sealed(&store.entries()));
}

/// A row copied from one vault's store into another's, under the same
/// master key, does not open there.
#[test]
fn a_version_sealed_in_one_vault_does_not_open_in_another() {
    let directory = vor_test_fixtures::vault_directory();
    let (first, second) = (
        directory.path().join("first.db"),
        directory.path().join("second.db"),
    );
    let mut store = EntryStore::create(&first, group(4), test_master_key()).unwrap();
    write(&mut store, group(4));
    let other = EntryStore::create(&second, group(5), test_master_key()).unwrap();
    let row: (Vec<u8>, String, Vec<u8>, Vec<u8>, Vec<u8>, i64) =
        raw_store(&first, test_master_key(), group(4))
            .unwrap()
            .query_row(
                "SELECT entry, name, revision, sealed, author, sequence FROM entries",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .unwrap();
    raw_store(&second, test_master_key(), group(5))
        .unwrap()
        .execute(
            "INSERT INTO entries (entry, name, revision, sealed, author, sequence, arrival, current, present, since)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 1, 1, 0)",
            params![row.0, row.1, row.2, row.3, row.4, row.5],
        )
        .unwrap();
    assert!(corrupt_sealed(&other.entries()));
}

/// Sealed versions open again after the store closes and reopens.
#[test]
fn sealed_versions_reload_after_reopening() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let entry = write(
        &mut EntryStore::create(&path, group(6), test_master_key()).unwrap(),
        group(6),
    );
    let store = EntryStore::open(&path, group(6), test_master_key()).unwrap();
    let reloaded = store.entry(entry.revision()).unwrap().unwrap();
    assert_eq!(reloaded.revision(), entry.revision());
    assert_eq!(
        reloaded.content().value().map(EntryValue::as_bytes),
        Some(VALUE)
    );
    let current: Vec<_> = store
        .current_rows()
        .unwrap()
        .iter()
        .map(|row| row.revision)
        .collect();
    assert_eq!(current, [entry.revision()]);
}

/// A store of format 9, which kept each version's encoding in plaintext
/// beside an HMAC, is refused at open: there is no migration.
#[test]
fn a_store_of_the_plaintext_format_is_refused_at_open() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    drop(EntryStore::create(&path, group(7), test_master_key()).unwrap());
    raw_store(&path, test_master_key(), group(7))
        .unwrap()
        .pragma_update(None, "user_version", 9)
        .unwrap();
    assert!(matches!(
        EntryStore::open(&path, group(7), test_master_key()),
        Err(StoreError::StaleFormat { found: 9, expected }) if expected == crate::VAULT_STORE_FORMAT
    ));
}
