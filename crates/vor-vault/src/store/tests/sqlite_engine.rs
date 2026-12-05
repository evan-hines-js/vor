//! The linked `SQLCipher` engine carries the SQLite fixes Vor relies on.
use crate::store::vault::EntryStore;
use vor_keys::MasterKey;
use vor_test_fixtures::{faults::raw_store, group};

fn version(text: &str) -> Vec<u32> {
    text.split(|c: char| !c.is_ascii_digit())
        .take_while(|part| !part.is_empty())
        .map(|part| part.parse().unwrap())
        .collect()
}

/// RUSTSEC-2026-0459: SQLite before 3.54.0 returns uninitialized page-cache
/// memory for a WAL whose page size is smaller than the database's.
#[test]
fn the_store_links_sqlcipher_4_20_on_sqlite_3_54() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("vault.db");
    let key = MasterKey::for_test(b"engine", &[1; 16]).unwrap();
    drop(EntryStore::create(&path, group(1), &key).unwrap());
    let conn = raw_store(&path, &key, group(1)).unwrap();
    let cipher: String = conn
        .query_row("PRAGMA cipher_version", [], |row| row.get(0))
        .unwrap();
    let sqlite: String = conn
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .unwrap();
    assert!(version(&cipher) >= vec![4, 20, 0], "SQLCipher {cipher}");
    assert!(version(&sqlite) >= vec![3, 54, 0], "SQLite {sqlite}");
}

const DB_PAGE: usize = 4096;
const WAL_PAGE: usize = 1024;
const STALE: u8 = 0x5a;
const FROM_WAL: u8 = b'A';
/// The one cell's offset in the page, and its blob's: after the payload
/// size, rowid and record header.
const CELL: usize = 1000;
const BLOB: usize = CELL + 6;

/// SQLite's WAL checksum over big-endian words, continued from `sum`.
fn wal_checksum(bytes: &[u8], mut sum: (u32, u32)) -> (u32, u32) {
    let (pairs, rest) = bytes.as_chunks::<8>();
    assert!(rest.is_empty(), "the WAL checksums whole 8-byte pairs");
    for pair in pairs {
        let first = u32::from_be_bytes([pair[0], pair[1], pair[2], pair[3]]);
        let second = u32::from_be_bytes([pair[4], pair[5], pair[6], pair[7]]);
        sum.0 = sum.0.wrapping_add(first).wrapping_add(sum.1);
        sum.1 = sum.1.wrapping_add(second).wrapping_add(sum.0);
    }
    sum
}

/// A table-leaf page for a database page of `DB_PAGE` bytes, cut to the
/// first `WAL_PAGE` bytes. Its one row is a blob that starts inside those
/// bytes and runs past them, into the part of the page the WAL lacks.
fn truncated_leaf() -> Vec<u8> {
    let mut page = vec![0; WAL_PAGE];
    let cell = u16::try_from(CELL).unwrap().to_be_bytes();
    page[0] = 0x0d;
    page[3..5].copy_from_slice(&1_u16.to_be_bytes());
    page[5..7].copy_from_slice(&cell);
    page[8..10].copy_from_slice(&cell);
    // Payload 200 bytes, rowid 1, record header [3, blob of 197 bytes].
    page[CELL..BLOB].copy_from_slice(&[0x81, 0x48, 0x01, 0x03, 0x83, 0x16]);
    page[BLOB..].fill(FROM_WAL);
    page
}

fn crafted_wal(database_pages: u32) -> Vec<u8> {
    let salts = [0x1234_5678_u32, 0x9abc_def0];
    let mut wal = Vec::new();
    for word in [
        0x377f_0683,
        3_007_000,
        u32::try_from(WAL_PAGE).expect("fixture page size fits u32"),
        0,
        salts[0],
        salts[1],
    ] {
        wal.extend_from_slice(&u32::to_be_bytes(word));
    }
    let sum = wal_checksum(&wal, (0, 0));
    wal.extend_from_slice(&sum.0.to_be_bytes());
    wal.extend_from_slice(&sum.1.to_be_bytes());
    let page = truncated_leaf();
    let mut frame = Vec::new();
    for word in [2, database_pages, salts[0], salts[1]] {
        frame.extend_from_slice(&u32::to_be_bytes(word));
    }
    let sum = wal_checksum(&page, wal_checksum(&frame[..8], sum));
    frame.extend_from_slice(&sum.0.to_be_bytes());
    frame.extend_from_slice(&sum.1.to_be_bytes());
    wal.extend_from_slice(&frame);
    wal.extend_from_slice(&page);
    wal
}

/// The linked library zero-fills the rest of a page read from a WAL frame
/// smaller than the database page, so no earlier page's bytes come back.
#[test]
fn a_wal_with_a_smaller_page_size_reads_back_zeros_beyond_its_frame() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("plain.db");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA page_size={DB_PAGE}; PRAGMA journal_mode=WAL;
             CREATE TABLE t(x); CREATE TABLE filler(x);"
        ))
        .unwrap();
        let mut insert = conn.prepare("INSERT INTO filler VALUES (?1)").unwrap();
        for _ in 0..2000 {
            insert.execute([vec![STALE; 100]]).unwrap();
        }
    }
    assert!(!dir.path().join("plain.db-wal").exists());
    let pages = u32::try_from(std::fs::metadata(&path).unwrap().len() / DB_PAGE as u64).unwrap();
    std::fs::write(dir.path().join("plain.db-wal"), crafted_wal(pages)).unwrap();

    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("PRAGMA cache_size=8;").unwrap();
    let filled: i64 = conn
        .query_row("SELECT sum(length(x)) FROM filler", [], |row| row.get(0))
        .unwrap();
    assert_eq!(filled, 200_000);
    let row: Vec<u8> = conn
        .query_row("SELECT x FROM t", [], |row| row.get(0))
        .unwrap();
    let from_wal = WAL_PAGE - BLOB;
    assert_eq!(row.len(), 197);
    assert!(row[..from_wal].iter().all(|&b| b == FROM_WAL));
    assert!(
        row[from_wal..].iter().all(|&b| b == 0),
        "stale page-cache bytes came back: {:02x?}",
        &row[from_wal..]
    );
}
