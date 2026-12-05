//! The one way a vault's encrypted database is made and opened. It is made
//! as a new owner-only file through `vor-fs`, before `SQLCipher` writes its
//! first page, and only ever opened afterwards: no connection may create a
//! file. Every connection, the vault's own and each extension's, opens here
//! under the vault's store key with the one set of connection settings, and
//! only in the format the database was made in.
//!
//! A database's file is kept to a bucket of pages ([`settle`]): every open
//! settles it, and so does the vault store as it closes, so a locked home
//! shows each database's size only to within an eighth, at least
//! [`FLOOR_PAGES`].
use super::StoreError;
use rusqlite::{Connection, OpenFlags};
use std::{num::NonZeroU64, path::Path, time::Duration};
use vor_fs::StorageDir;
use vor_keys::StoreKey;

/// The one format of one kind of store. Any change to its schema bumps it:
/// stores have no migrations, so a store keeps the format it was made in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreFormat(std::num::NonZeroU32);

impl StoreFormat {
    /// Format `version`, counted from 1. Name a literal one with
    /// [`store_format!`].
    #[must_use]
    pub const fn new(version: std::num::NonZeroU32) -> Self {
        Self(version)
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

/// The [`StoreFormat`] numbered by an integer literal, checked while
/// compiling: format 0 fails the build.
macro_rules! store_format {
    ($version:literal) => {
        $crate::store::StoreFormat::new(
            const {
                match ::std::num::NonZeroU32::new($version) {
                    Some(version) => version,
                    None => panic!("store formats count from 1"),
                }
            },
        )
    };
}
pub(crate) use store_format;

impl std::fmt::Display for StoreFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Every connection's settings. A transaction's rollback journal holds
/// `SQLCipher`-encrypted pages and is removed when the transaction ends, so
/// only the encrypted database stays on disk: no write-ahead log and no
/// unencrypted shared-memory index. `SQLite` creates the journal with the
/// database's own owner-only permissions. Commits, including the journal's
/// removal, are durable once they return, deleted content is overwritten,
/// and foreign keys hold. Sorts, indexes and temporary tables stay in
/// memory, so plaintext never reaches a temporary file. The file never
/// shrinks on its own (`auto_vacuum` off), so the free pages [`settle`]
/// leaves keep it at its bucket.
const SETTINGS: &str = "PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA; \
    PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON; PRAGMA temp_store=MEMORY; \
    PRAGMA auto_vacuum=NONE;";

/// The fewest pages a settled database holds: 4 MiB of `SQLCipher`'s
/// 4 KiB pages.
pub const FLOOR_PAGES: NonZeroU64 = NonZeroU64::new(1024).expect("a nonzero floor");

/// `SQLCipher` wipes the memory it frees. Set before the key, so the key
/// derivation's own buffers are wiped too.
const MEMORY_SECURITY: &str = "PRAGMA cipher_memory_security=ON;";

/// How long a connection waits for another connection of the same vault,
/// the vault's own or an extension's, to finish its transaction. Each
/// transaction is one short local step, so a wait this long means the
/// database is stuck, and the step fails retryably instead.
const BUSY_WAIT: Duration = Duration::from_secs(30);

/// Make the database `name` in `directory`: a new file only its owner can
/// open, as far as the directory's file system records it, keyed under
/// `key` in `format`. An existing file is never touched.
pub(crate) fn create(
    directory: &StorageDir,
    name: &str,
    key: &StoreKey,
    format: StoreFormat,
) -> Result<Connection, StoreError> {
    drop(
        directory
            .open_options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(name)?,
    );
    vor_fs::sync_directory(directory.path())?;
    open(&directory.path().join(name), key, format)
}

/// A consistent encrypted snapshot in a new staging file. Both connections use
/// the same `SQLCipher` settings; no plaintext database or raw live-file copy.
/// The caller publishes the staging directory only after all archive pieces succeed.
pub(crate) fn snapshot(
    source: &Connection,
    directory: &StorageDir,
    name: &str,
    key: &StoreKey,
    format: StoreFormat,
) -> Result<(), StoreError> {
    let mut destination = create(directory, name, key, format)?;
    {
        let backup = rusqlite::backup::Backup::new(source, &mut destination)?;
        match backup.step(-1)? {
            rusqlite::backup::StepResult::Done => {}
            _ => return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock).into()),
        }
    }
    settle(&destination)?;
    destination.close().map_err(|(_, error)| error)?;
    // Windows requires write access to flush a file handle.
    directory
        .open_options()
        .write(true)
        .open(name)?
        .sync_all()?;
    vor_fs::sync_directory(directory.path())?;
    Ok(())
}

/// Open the existing database at `path` under `key`. The statement that
/// carries the key lives in a single buffer that is wiped when it drops. An
/// empty database takes `format`; one with content opens only in the format
/// it was made in, checked before any other query.
pub(crate) fn open(
    path: &Path,
    key: &StoreKey,
    format: StoreFormat,
) -> Result<Connection, StoreError> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.execute_batch(MEMORY_SECURITY)?;
    connection.execute_batch(key.pragma().as_str())?;
    connection.execute_batch(SETTINGS)?;
    connection.busy_timeout(BUSY_WAIT)?;
    let (found, objects): (u32, u64) = connection.query_row(
        "SELECT user_version, (SELECT count(*) FROM sqlite_master) FROM pragma_user_version",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if found == 0 && objects == 0 {
        connection.pragma_update(None, "user_version", format.get())?;
    } else if found != format.get() {
        return Err(StoreError::StaleFormat {
            found,
            expected: format,
        });
    }
    settle(&connection)?;
    Ok(connection)
}

/// The database's page size. `SQLCipher` answers `page_size` with its own
/// page size, as text.
fn page_bytes(connection: &Connection) -> Result<u64, StoreError> {
    let value: rusqlite::types::Value =
        connection.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let bytes = match value {
        rusqlite::types::Value::Integer(bytes) => u64::try_from(bytes).ok(),
        rusqlite::types::Value::Text(bytes) => bytes.parse().ok(),
        _ => None,
    };
    Ok(bytes.ok_or(rusqlite::Error::InvalidColumnType(
        0,
        "page_size".into(),
        rusqlite::types::Type::Text,
    ))?)
}

/// Round the database's file up to its bucket of pages,
/// `padding::bucket(pages, FLOOR_PAGES)`: in one transaction, rows of
/// zeros fill the missing pages and are dropped again, leaving free pages
/// that `secure_delete` zeroed and `SQLCipher` encrypted like every other.
/// Later growth reuses them before the file grows. Each row stops short of
/// the bucket, and a page or so at a time near it; a row that passes the
/// bucket rounds the file up to the next one instead. A database already
/// at its bucket is left as it is.
pub(crate) fn settle(connection: &Connection) -> Result<(), StoreError> {
    let pages = || connection.query_row("PRAGMA page_count", [], |row| row.get::<_, u64>(0));
    let count = pages()?;
    if vor_keys::padding::bucket(count, FLOOR_PAGES).get() == count {
        return Ok(());
    }
    let page_bytes = page_bytes(connection)?;
    connection.execute_batch("BEGIN IMMEDIATE; CREATE TABLE vor_pad (filler BLOB NOT NULL);")?;
    let filled = (|| {
        loop {
            let count = pages()?;
            let missing = vor_keys::padding::bucket(count, FLOOR_PAGES).get() - count;
            if missing == 0 {
                break;
            }
            let bytes = if missing > 8 {
                (missing - 8) * page_bytes / 2
            } else {
                page_bytes / 4
            };
            connection.execute(
                "INSERT INTO vor_pad VALUES (zeroblob(?1))",
                [i64::try_from(bytes).unwrap_or(i64::MAX)],
            )?;
        }
        connection.execute_batch("DROP TABLE vor_pad; COMMIT;")
    })();
    if filled.is_err() {
        let _ = connection.execute_batch("ROLLBACK");
    }
    Ok(filled?)
}

/// A raw connection to the vault database at `path`, keyed for `group`,
/// for a test that reads or damages what the store keeps.
#[cfg(any(test, feature = "test-utils"))]
/// # Errors
/// Propagates database opening, key authentication, format, and padding errors.
pub fn raw_for_test(
    path: &Path,
    master: &vor_keys::MasterKey,
    group: vor_ids::GroupId,
) -> Result<Connection, StoreError> {
    open(path, &master.store_key(group), crate::VAULT_STORE_FORMAT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vor_ids::GroupId;
    use vor_keys::MasterKey;

    const VAULT: GroupId = GroupId::from_bytes([0x22; 32]);

    fn master() -> MasterKey {
        MasterKey::for_test(b"keyed store", &[3; 16]).unwrap()
    }

    fn directory(root: &vor_test_fixtures::TemporaryStorageDir) -> StorageDir {
        vor_fs::create_storage_dir_all(root.path()).unwrap()
    }

    #[test]
    fn snapshot_is_encrypted_consistent_and_never_overwrites() {
        let root = vor_test_fixtures::vault_directory();
        let directory = directory(&root);
        let key = master().store_key(VAULT);
        let format = store_format!(1);
        let source = create(&directory, "source", &key, format).unwrap();
        source.execute_batch("CREATE TABLE secrets (value TEXT); INSERT INTO secrets VALUES ('snapshot-canary-59dab5');").unwrap();
        snapshot(&source, &directory, "snapshot", &key, format).unwrap();
        source
            .execute("UPDATE secrets SET value = 'later'", [])
            .unwrap();
        let saved = open(&root.path().join("snapshot"), &key, format).unwrap();
        assert_eq!(
            saved
                .query_row("SELECT value FROM secrets", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "snapshot-canary-59dab5"
        );
        drop(saved);
        let bytes = std::fs::read(root.path().join("snapshot")).unwrap();
        assert!(!bytes.starts_with(b"SQLite format 3"));
        assert!(!bytes
            .windows(b"snapshot-canary-59dab5".len())
            .any(|part| part == b"snapshot-canary-59dab5"));
        assert!(snapshot(&source, &directory, "snapshot", &key, format).is_err());
        assert_eq!(bytes, std::fs::read(root.path().join("snapshot")).unwrap());
        assert!(open(
            &root.path().join("snapshot"),
            &master().store_key(GroupId::from_bytes([9; 32])),
            format
        )
        .is_err());
    }

    fn file_pages(path: &Path, connection: &Connection) -> (u64, u64) {
        let page_bytes = page_bytes(connection).unwrap();
        let pages: u64 = connection
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        (std::fs::metadata(path).unwrap().len() / page_bytes, pages)
    }

    fn is_bucket(pages: u64) -> bool {
        vor_keys::padding::bucket(pages, FLOOR_PAGES).get() == pages
    }

    /// A settled database's file is its bucket of pages: the floor while
    /// small, and a bucket again after it grows past the floor.
    #[test]
    fn a_closed_database_is_a_bucket_of_pages() {
        let root = vor_test_fixtures::vault_directory();
        let path = root.path().join("store");
        let conn = create(
            &directory(&root),
            "store",
            &master().store_key(VAULT),
            store_format!(1),
        )
        .unwrap();
        assert_eq!(
            file_pages(&path, &conn),
            (FLOOR_PAGES.get(), FLOOR_PAGES.get())
        );
        conn.execute_batch(
            "CREATE TABLE grown (value BLOB); INSERT INTO grown VALUES (zeroblob(6000000));",
        )
        .unwrap();
        settle(&conn).unwrap();
        let (file, pages) = file_pages(&path, &conn);
        assert_eq!(file, pages);
        assert!(
            pages > FLOOR_PAGES.get() && is_bucket(pages),
            "{pages} pages"
        );
    }

    /// A database left between buckets, as a crash or a pulled drive leaves
    /// it, is a bucket again once opened.
    #[test]
    fn opening_settles_a_database_left_between_buckets() {
        let root = vor_test_fixtures::vault_directory();
        let path = root.path().join("store");
        let key = master().store_key(VAULT);
        let format = store_format!(1);
        let conn = create(&directory(&root), "store", &key, format).unwrap();
        conn.execute_batch(
            "CREATE TABLE grown (value BLOB); INSERT INTO grown VALUES (zeroblob(5000000));",
        )
        .unwrap();
        let (_, between) = file_pages(&path, &conn);
        assert!(!is_bucket(between), "{between} pages");
        drop(conn);
        let conn = open(&path, &key, format).unwrap();
        let (file, pages) = file_pages(&path, &conn);
        assert_eq!(file, pages);
        assert!(is_bucket(pages) && pages > between, "{pages} pages");
        assert_eq!(
            conn.query_row("SELECT length(value) FROM grown", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            5_000_000
        );
    }

    /// Every store opens with the one set of connection settings, and only
    /// its encrypted database stays on disk.
    #[test]
    fn every_connection_opens_with_the_one_set_of_settings() {
        let root = vor_test_fixtures::vault_directory();
        let conn = create(
            &directory(&root),
            "store",
            &master().store_key(VAULT),
            store_format!(1),
        )
        .unwrap();
        assert_eq!(
            vor_test_fixtures::faults::store_settings(&conn).unwrap(),
            vor_test_fixtures::faults::shipped_store_settings()
        );
        conn.execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1);")
            .unwrap();
        let mut files: Vec<_> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        assert_eq!(files, ["store"]);
    }

    /// A store holds the one format its kind had when it was made. Opened as
    /// any other format it is refused before any query, since stores have no
    /// migrations: an older build's store never half-works.
    #[test]
    fn a_store_made_in_another_format_is_refused_at_open() {
        let root = vor_test_fixtures::vault_directory();
        let key = master().store_key(VAULT);
        let [made, other] = [store_format!(1), store_format!(2)];
        create(&directory(&root), "store", &key, made)
            .unwrap()
            .execute_batch("CREATE TABLE kept (value INTEGER)")
            .unwrap();
        let path = root.path().join("store");
        assert!(
            open(&path, &key, made).is_ok(),
            "its own format opens again"
        );
        assert!(matches!(
            open(&path, &key, other),
            Err(StoreError::StaleFormat { found: 1, expected }) if expected == other
        ));
    }

    /// A vault's database opens only under its own vault's key, and never
    /// without a key.
    #[test]
    fn a_database_opens_only_under_its_own_vault_key() {
        let root = vor_test_fixtures::vault_directory();
        let master = master();
        let format = store_format!(1);
        create(&directory(&root), "store", &master.store_key(VAULT), format)
            .unwrap()
            .execute_batch("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (7);")
            .unwrap();
        let path = root.path().join("store");
        let read = |vault: GroupId| -> Result<i64, StoreError> {
            Ok(open(&path, &master.store_key(vault), format)?.query_row(
                "SELECT x FROM t",
                [],
                |row| row.get::<_, i64>(0),
            )?)
        };
        assert_eq!(read(VAULT).unwrap(), 7);
        assert!(read(GroupId::from_bytes([0x33; 32])).is_err());
        let unkeyed = Connection::open(&path).unwrap();
        assert!(unkeyed
            .query_row("SELECT x FROM t", [], |row| row.get::<_, i64>(0))
            .is_err());
    }

    /// Opening never creates a file: a database that is not there stays
    /// missing, and making one over an existing file is refused.
    #[test]
    fn only_create_makes_a_database_and_never_over_an_existing_file() {
        let root = vor_test_fixtures::vault_directory();
        let key = master().store_key(VAULT);
        let format = store_format!(1);
        assert!(open(&root.path().join("store"), &key, format).is_err());
        assert!(!root.path().join("store").exists());
        drop(create(&directory(&root), "store", &key, format).unwrap());
        assert!(matches!(
            create(&directory(&root), "store", &key, format),
            Err(StoreError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists
        ));
    }

    /// The database and its rollback journal are only their owner's,
    /// whatever the umask.
    #[cfg(unix)]
    #[test]
    fn the_database_and_its_journal_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let root = vor_test_fixtures::vault_directory();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let conn = create(
            &directory(&root),
            "store",
            &master().store_key(VAULT),
            store_format!(1),
        )
        .unwrap();
        assert_eq!(mode(&root.path().join("store")), 0o600);
        conn.execute_batch("CREATE TABLE t (x); BEGIN IMMEDIATE; INSERT INTO t VALUES (1);")
            .unwrap();
        assert_eq!(mode(&root.path().join("store-journal")), 0o600);
        conn.execute_batch("COMMIT").unwrap();
    }
}
