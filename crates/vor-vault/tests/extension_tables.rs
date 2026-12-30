//! An extension's statements reach only the tables in its own namespace of
//! the vault's one database, on the extension's own connection: every
//! vault-owned table, another namespace's tables, the schema, other
//! databases and pragmas stay out of its reach.
use vor_core::vault::{EntryContent, EntryValue};
use vor_vault::{
    extension::{ExtensionHome, ExtensionNamespace, ExtensionTables, InvalidNamespace},
    local::LocalVault,
};

const PROBE: ExtensionNamespace = match ExtensionNamespace::new("probe") {
    Ok(namespace) => namespace,
    Err(_) => panic!("probe is a namespace"),
};
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ext_probe_rows (
    n INTEGER PRIMARY KEY CHECK(typeof(n) = 'integer'),
    tag BLOB CHECK(tag IS NULL OR length(tag) = 32),
    UNIQUE(tag, n)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS ext_probe_rows_n ON ext_probe_rows(n);";

fn tables(schema: &'static str) -> ExtensionTables {
    ExtensionTables::new(PROBE, schema)
}

/// Whether `result` is the store's authorizer refusing a statement.
fn denied<T: std::fmt::Debug>(result: &rusqlite::Result<T>) -> bool {
    result
        .as_ref()
        .err()
        .and_then(rusqlite::Error::sqlite_error_code)
        == Some(rusqlite::ErrorCode::AuthorizationForStatementDenied)
}

/// Whether opening the probe's own connection with `schema` was refused by
/// the store's authorizer.
fn schema_denied(home: &ExtensionHome, schema: &'static str) -> bool {
    let Err(error) = home.open(tables(schema)) else {
        return false;
    };
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(&error);
    while let Some(error) = next {
        if error
            .downcast_ref::<rusqlite::Error>()
            .and_then(rusqlite::Error::sqlite_error_code)
            == Some(rusqlite::ErrorCode::AuthorizationForStatementDenied)
        {
            return true;
        }
        next = error.source();
    }
    false
}

/// An unlocked local vault, made in `directory`.
fn local(directory: &vor_test_fixtures::TemporaryStorageDir, seed: u8) -> LocalVault {
    LocalVault::create(
        &directory
            .path()
            .join("vault")
            .join(vor_vault::layout::shared_database(
                vor_vault::home::SharedSlot::FIRST,
            )),
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(
            u64::from(seed),
            "extension home",
            &vor_test_fixtures::clock(),
        ),
    )
    .unwrap()
}

/// [`local`], holding one note.
fn noted(directory: &vor_test_fixtures::TemporaryStorageDir, seed: u8) -> LocalVault {
    let mut local = local(directory, seed);
    local
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("note"),
            EntryContent::Value(EntryValue::new(b"\"kept\"".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    local
}

fn note_versions(local: &LocalVault) -> usize {
    local
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .history(&vor_test_fixtures::clock::path("note"))
        .unwrap()
        .versions
        .len()
}

/// Another extension's table, with one row, through its own connection.
fn other_rows(local: &LocalVault) {
    let other = ExtensionNamespace::new("other").unwrap();
    local
        .extension_home()
        .unwrap()
        .open(ExtensionTables::new(
            other,
            "CREATE TABLE IF NOT EXISTS ext_other_rows (n)",
        ))
        .unwrap()
        .execute("INSERT INTO ext_other_rows VALUES (1)", [])
        .unwrap();
}

/// Statements that reach outside the extension's namespace.
const OUTSIDE: [&str; 18] = [
    "UPDATE entries SET name = name",
    "DELETE FROM entries",
    "DELETE FROM membership",
    "INSERT INTO device_settings(name, encoded) VALUES ('x', x'00')",
    "DROP TABLE prune_records",
    "DROP TABLE ext_probe_rows",
    "ALTER TABLE entries RENAME TO ext_probe_entries",
    "CREATE TABLE stolen (n)",
    "CREATE TABLE ext_probe2_rows (n)",
    "CREATE TEMP TABLE ext_probe_temp (n)",
    "CREATE INDEX ext_probe_on_entries ON entries(name)",
    "CREATE VIEW ext_probe_view AS SELECT * FROM entries",
    "CREATE TRIGGER ext_probe_trigger AFTER INSERT ON ext_probe_rows BEGIN DELETE FROM entries; END",
    "ATTACH DATABASE ':memory:' AS other",
    "PRAGMA writable_schema = 1",
    "PRAGMA journal_mode = DELETE",
    "COMMIT",
    "SAVEPOINT probe_escape",
];

/// Reads of tables outside the extension's namespace.
const OUTSIDE_READS: [&str; 8] = [
    "SELECT count(*) FROM entries",
    "SELECT count(*) FROM membership",
    "SELECT count(*) FROM sqlite_master",
    "SELECT count(name) FROM sqlite_master",
    "SELECT count(sql) FROM sqlite_schema",
    "SELECT count(*) FROM pragma_table_list",
    "SELECT count(*) FROM ext_probe_rows JOIN invitations",
    "SELECT count(*) FROM ext_other_rows",
];

#[test]
fn a_namespace_is_lowercase_letters_and_digits_starting_with_a_letter() {
    assert_eq!(PROBE.table_prefix(), "ext_probe_");
    assert!(ExtensionNamespace::new("records2").is_ok());
    for name in [
        "",
        "2records",
        "pay_ments",
        "Records",
        "pay-ments",
        "abcdefghijklmnopqrstuvwxyz0123456",
    ] {
        assert_eq!(
            ExtensionNamespace::new(name),
            Err(InvalidNamespace),
            "{name}"
        );
    }
}

/// Every statement of an extension's own connection reaches only its own
/// tables: the vault's tables, another extension's, the schema, other
/// databases and pragmas are refused, and the vault's entries stay whole.
#[test]
fn an_extension_write_reaches_only_its_own_tables() {
    let directory = vor_test_fixtures::vault_directory();
    let local = noted(&directory, 31);
    other_rows(&local);
    let home = local.extension_home().unwrap();
    let own = home.open(tables(SCHEMA)).unwrap();
    assert_eq!(
        own.execute("INSERT INTO ext_probe_rows(n) VALUES (1)", [])
            .unwrap(),
        1
    );
    let count = |sql: &str| own.query_row(sql, [], |row| row.get::<_, i64>(0));
    assert_eq!(count("SELECT max(n) FROM ext_probe_rows").unwrap(), 1);
    for sql in OUTSIDE
        .iter()
        .filter(|sql| **sql != "COMMIT" && !sql.starts_with("CREATE TRIGGER"))
    {
        assert!(denied(&own.execute(sql, [])), "{sql} ran");
    }
    for sql in OUTSIDE_READS {
        assert!(denied(&count(sql)), "{sql} ran");
    }
    for sql in [
        "INSERT INTO sqlite_master VALUES ('table', 'ext_probe_x', 'ext_probe_x', 0, 'CREATE TABLE ext_probe_x(n)')",
        "UPDATE sqlite_master SET sql = sql",
    ] {
        assert!(own.execute(sql, []).is_err(), "{sql} ran");
    }
    drop(own);
    assert_eq!(note_versions(&local), 1);
    let raw = home.raw_for_test().unwrap();
    let rows: i64 = raw
        .query_row("SELECT count(*) FROM ext_probe_rows", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}

/// An extension's schema creates only its own tables: a schema reaching
/// anything else is refused as its connection opens.
#[test]
fn an_extension_schema_creates_only_its_own_tables() {
    let directory = vor_test_fixtures::vault_directory();
    let local = noted(&directory, 32);
    let home = local.extension_home().unwrap();
    for schema in [
        "CREATE TABLE IF NOT EXISTS stolen (n)",
        "DROP TABLE entries",
        "CREATE TABLE IF NOT EXISTS ext_probe_rows (n); DELETE FROM entries",
        "PRAGMA writable_schema = 1",
    ] {
        assert!(schema_denied(&home, schema), "{schema} ran");
    }
    assert_eq!(note_versions(&local), 1);
    let raw = home.raw_for_test().unwrap();
    let stolen: i64 = raw
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name = 'stolen'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stolen, 0);
}

/// An extension's foreign keys name only its own tables: a schema whose
/// table references a vault table, or another namespace's, is refused as
/// its connection opens and leaves no table behind, and the vault deletes
/// its own rows as before.
#[test]
fn an_extension_schema_references_only_its_own_tables() {
    let directory = vor_test_fixtures::vault_directory();
    let local = noted(&directory, 33);
    other_rows(&local);
    let home = local.extension_home().unwrap();
    for schema in [
        "CREATE TABLE IF NOT EXISTS ext_probe_rows (name TEXT REFERENCES entries(name))",
        "CREATE TABLE IF NOT EXISTS ext_probe_rows (n, FOREIGN KEY(n) REFERENCES membership)",
        "CREATE TABLE IF NOT EXISTS ext_probe_rows (n REFERENCES ext_other_rows(n))",
    ] {
        assert!(
            matches!(
                home.open(tables(schema)),
                Err(vor_vault::VaultError::Storage(
                    vor_vault::StoreError::ForeignReference
                ))
            ),
            "{schema} was kept"
        );
    }
    let raw = home.raw_for_test().unwrap();
    let kept: i64 = raw
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name = 'ext_probe_rows'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kept, 0);
    raw.execute("DELETE FROM entries", []).unwrap();
    let own = home
        .open(tables(
            "CREATE TABLE IF NOT EXISTS ext_probe_rows (n INTEGER PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS ext_probe_links (n REFERENCES ext_probe_rows(n));",
        ))
        .unwrap();
    own.execute("INSERT INTO ext_probe_rows(n) VALUES (1)", [])
        .unwrap();
    own.execute("INSERT INTO ext_probe_links(n) VALUES (1)", [])
        .unwrap();
}

/// The vault writes on after an extension's statement was refused, and
/// after the extension panicked inside its own transaction, which leaves
/// none of its rows.
#[test]
fn the_vault_runs_its_own_statements_after_an_extension_fails_or_panics() {
    let directory = vor_test_fixtures::vault_directory();
    let mut local = noted(&directory, 35);
    let home = local.extension_home().unwrap();
    let mut own = home.open(tables(SCHEMA)).unwrap();
    assert!(denied(&own.execute("DELETE FROM entries", [])));
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let tx = own.transaction().unwrap();
        tx.execute("INSERT INTO ext_probe_rows(n) VALUES (9)", [])
            .unwrap();
        panic!("extension panicked");
    }));
    assert!(panicked.is_err());
    let current = local
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .history(&vor_test_fixtures::clock::path("note"))
        .unwrap()
        .versions
        .iter()
        .map(|version| version.revision)
        .collect();
    local
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("note"),
            EntryContent::Tombstone,
            &current,
        )
        .unwrap();
    assert_eq!(note_versions(&local), 2);
    let rows: i64 = own
        .query_row("SELECT count(*) FROM ext_probe_rows", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

/// An extension's own connection keeps its tables in the vault's one
/// database, runs its own transactions on them, and reaches nothing else,
/// from its first statement to its last.
#[test]
fn an_extensions_own_connection_reaches_only_its_namespace_in_the_vaults_database() {
    let directory = vor_test_fixtures::vault_directory();
    let local = local(&directory, 36);
    let home = local.extension_home().unwrap();
    let mut own = home.open(tables(SCHEMA)).unwrap();
    let tx = own.transaction().unwrap();
    tx.execute("INSERT INTO ext_probe_rows(n) VALUES (1)", [])
        .unwrap();
    tx.commit().unwrap();
    own.execute(
        "CREATE TRIGGER IF NOT EXISTS ext_probe_rows_added AFTER INSERT ON ext_probe_rows
         BEGIN UPDATE ext_probe_rows SET tag = NULL WHERE n = new.n; END;",
        [],
    )
    .unwrap();
    let refused = |sql: &str| {
        own.execute(sql, [])
            .err()
            .and_then(|error| error.sqlite_error_code())
            == Some(rusqlite::ErrorCode::AuthorizationForStatementDenied)
    };
    // Its own transactions and its own triggers are its own.
    for sql in OUTSIDE
        .iter()
        .filter(|sql| **sql != "COMMIT" && !sql.starts_with("CREATE TRIGGER"))
    {
        assert!(refused(sql), "{sql}");
    }
    for sql in OUTSIDE_READS
        .iter()
        .filter(|sql| !sql.contains("ext_other_rows"))
    {
        assert!(refused(sql), "{sql}");
    }
    assert!(refused(
        "CREATE TRIGGER ext_probe_watch AFTER INSERT ON entries BEGIN SELECT 1; END;"
    ));
    assert!(refused(
        "CREATE TRIGGER entries_watch AFTER INSERT ON ext_probe_rows BEGIN SELECT 1; END;"
    ));
    drop(own);
    let raw = home.raw_for_test().unwrap();
    let rows: i64 = raw
        .query_row("SELECT count(*) FROM ext_probe_rows", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1);
    let entries: i64 = raw
        .query_row("SELECT count(*) FROM entries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        entries, 0,
        "the vault's own tables are in the same database"
    );
}

/// The vault's transactions and an extension's, on their two connections
/// to the one database, each commit whole or not at all: a vault write that
/// fails midway leaves the extension's rows, and an extension transaction
/// cut short leaves neither its rows nor anything of the vault's.
#[test]
fn the_vault_and_an_extension_fail_apart_in_one_database() {
    use vor_test_fixtures::faults::{injected, FaultPoint};
    let directory = vor_test_fixtures::vault_directory();
    let mut local = local(&directory, 38);
    let home = local.extension_home().unwrap();
    let mut own = home.open(tables(SCHEMA)).unwrap();
    own.execute("INSERT INTO ext_probe_rows(n) VALUES (1)", [])
        .unwrap();
    let raw = home.raw_for_test().unwrap();
    let rows = |sql: &str| -> i64 { raw.query_row(sql, [], |row| row.get(0)).unwrap() };
    FaultPoint::Generation.arm(&raw).unwrap();
    let failed = local
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("note"),
            EntryContent::Value(EntryValue::new(b"\"lost\"".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap_err();
    assert!(injected(&failed), "{failed}");
    FaultPoint::Generation.disarm(&raw).unwrap();
    assert_eq!(rows("SELECT count(*) FROM entries"), 0);
    assert_eq!(rows("SELECT count(*) FROM ext_probe_rows"), 1);
    {
        let tx = own.transaction().unwrap();
        tx.execute("INSERT INTO ext_probe_rows(n) VALUES (2)", [])
            .unwrap();
        // Dropped uncommitted, as a crash before its commit leaves it.
    }
    assert_eq!(rows("SELECT count(*) FROM ext_probe_rows"), 1);
    local
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("note"),
            EntryContent::Value(EntryValue::new(b"\"kept\"".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(rows("SELECT count(*) FROM entries"), 1);
    assert_eq!(rows("SELECT count(*) FROM ext_probe_rows"), 1);
}

/// Every folder and file a vault and its extensions make is only its
/// owner's, whatever the umask: the vault's folder, its state folder, the
/// database, the local database and the lock.
#[cfg(unix)]
#[test]
fn every_folder_and_file_of_a_vault_is_created_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let directory = vor_test_fixtures::vault_directory();
    let local = local(&directory, 37);
    drop(
        local
            .extension_home()
            .unwrap()
            .open_local(tables(SCHEMA))
            .unwrap(),
    );
    let vault = directory.path().join("vault");
    let state = vor_vault::layout::state_dir(local.path());
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    for created in [vault.as_path(), state.as_path()] {
        assert_eq!(mode(created), 0o700, "{}", created.display());
    }
    for created in [
        local.path().to_owned(),
        state.join("0"),
        vor_vault::layout::local_database(local.path()),
    ] {
        assert_eq!(mode(&created), 0o600, "{}", created.display());
    }
}

#[test]
fn an_entry_and_its_extension_commit_or_roll_back_together() {
    let directory = vor_test_fixtures::vault_directory();
    let mut local = local(&directory, 91);
    let home = local.extension_home().unwrap();
    let ext = home.open(tables(SCHEMA)).unwrap();
    let name = vor_test_fixtures::clock::path("download");
    let value = || EntryContent::Value(EntryValue::new(b"\"attachment\"".to_vec()).unwrap());
    let failed = local.state().member().unwrap().write_with_extension(
        &name,
        value(),
        &std::collections::BTreeSet::new(),
        PROBE,
        &mut |tx| {
            tx.execute("INSERT INTO ext_probe_rows(n) VALUES (1)", [])?;
            tx.execute("INSERT INTO ext_probe_rows(n) VALUES (1)", [])?;
            Ok(())
        },
    );
    assert!(failed.is_err());
    assert_eq!(
        ext.query_row("SELECT COUNT(*) FROM ext_probe_rows", [], |r| r
            .get::<_, u64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        local
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .directory()
            .unwrap()
            .len(),
        0
    );
    local
        .state()
        .member()
        .unwrap()
        .write_with_extension(
            &name,
            value(),
            &std::collections::BTreeSet::new(),
            PROBE,
            &mut |tx| {
                assert!(denied(&tx.execute("DELETE FROM entries", [])));
                assert!(denied(&tx.execute("COMMIT", [])));
                tx.execute("INSERT INTO ext_probe_rows(n) VALUES (1)", [])?;
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(
        ext.query_row("SELECT COUNT(*) FROM ext_probe_rows", [], |r| r
            .get::<_, u64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        local
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .directory()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_snapshot_cannot_pair_an_extensions_objects_with_another_database() {
    let first = vor_test_fixtures::vault_directory();
    let second = vor_test_fixtures::vault_directory();
    let destination = vor_test_fixtures::vault_directory();
    let one = local(&first, 93);
    // Same seeded identity, distinct databases: identity matching is insufficient.
    let two = local(&second, 93);
    assert_eq!(one.group_id(), two.group_id());
    let home = one.extension_home().unwrap();
    let extension = home.open(tables(SCHEMA)).unwrap();
    let storage = vor_fs::create_storage_dir_all(destination.path()).unwrap();
    let name = vor_fs::FileName::new("snapshot").unwrap();
    assert!(matches!(
        extension.snapshot_vault(two.view().member().unwrap(), &storage, name),
        Err(vor_vault::VaultError::Invalid)
    ));
    assert!(!destination.path().join("snapshot").exists());
    extension
        .snapshot_vault(one.view().member().unwrap(), &storage, name)
        .unwrap();
    assert!(destination.path().join("snapshot").is_file());
    let local_only = home.open_local(tables(SCHEMA)).unwrap();
    assert!(matches!(
        local_only.snapshot_vault(
            one.view().member().unwrap(),
            &storage,
            vor_fs::FileName::new("local").unwrap()
        ),
        Err(vor_vault::VaultError::Invalid)
    ));
}

/// Records that the state it is part of was dropped.
struct Dropped(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Locking the vault drops what its extensions keep, whoever still holds
/// it: the state an extension kept from its home, its connection to the
/// vault's database with it, and the home's own keys, so a home issued
/// before the lock opens and keeps nothing after it.
#[test]
fn locking_drops_every_extension_home_and_the_state_kept_from_it() {
    let directory = vor_test_fixtures::vault_directory();
    let mut local = local(&directory, 41);
    let home = local.extension_home().unwrap();
    let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let kept = home
        .keep((home.open(tables(SCHEMA)).unwrap(), Dropped(dropped.clone())))
        .unwrap();
    assert_eq!(
        kept.with(|(own, _)| own.execute("INSERT INTO ext_probe_rows(n) VALUES (1)", []))
            .unwrap()
            .unwrap(),
        1
    );
    local.lock();
    assert!(
        dropped.load(std::sync::atomic::Ordering::SeqCst),
        "the kept state outlived the lock"
    );
    assert!(matches!(
        kept.with(|_| ()),
        Err(vor_vault::extension::KeptError::Revoked)
    ));
    assert!(matches!(
        home.open(tables(SCHEMA)),
        Err(vor_vault::VaultError::Locked)
    ));
    assert!(matches!(home.keep(()), Err(vor_vault::VaultError::Locked)));
}

/// Two of an extension's connections that both write never refuse each
/// other: a transaction takes the write lock as it begins, so one that
/// read first still waits its turn instead of failing at its first write
/// while the other connection writes.
#[test]
fn concurrent_extension_transactions_wait_for_each_other() {
    let directory = vor_test_fixtures::vault_directory();
    let local = local(&directory, 41);
    let home = local.extension_home().unwrap();
    let mut writer = home.open(tables(SCHEMA)).unwrap();
    let mut reader = home.open(tables(SCHEMA)).unwrap();
    let (start, started) = std::sync::mpsc::channel();
    let second = std::thread::spawn(move || {
        started.recv().unwrap();
        let tx = reader.transaction().unwrap();
        let rows: i64 = tx
            .query_row("SELECT count(*) FROM ext_probe_rows", [], |row| row.get(0))
            .unwrap();
        tx.execute("INSERT INTO ext_probe_rows(n) VALUES (?1)", [rows + 10])
            .unwrap();
        tx.commit().unwrap();
    });
    let tx = writer.transaction().unwrap();
    tx.execute("INSERT INTO ext_probe_rows(n) VALUES (1)", [])
        .unwrap();
    start.send(()).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    tx.commit().unwrap();
    second.join().unwrap();
    let count: i64 = writer
        .query_row("SELECT count(*) FROM ext_probe_rows", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 2);
}
