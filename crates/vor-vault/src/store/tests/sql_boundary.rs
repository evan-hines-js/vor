//! Domain values cross the store's SQL boundary only through `Sql`: each
//! binds as the integer or text the store keeps and decodes only through its
//! own validation.
use crate::store::Sql;
use vor_core::{vault::EntryPath, EpochId, UnixSeconds};

fn connection() -> rusqlite::Connection {
    rusqlite::Connection::open_in_memory().unwrap()
}

#[test]
fn unix_seconds_round_trip_and_refuse_negative_integers() {
    let conn = connection();
    let stored: Sql<UnixSeconds> = conn
        .query_row("SELECT ?1", [Sql(UnixSeconds::MAX)], |row| row.get(0))
        .unwrap();
    assert_eq!(stored.0, UnixSeconds::MAX);
    assert!(conn
        .query_row("SELECT -1", [], |row| row.get::<_, Sql<UnixSeconds>>(0))
        .is_err());
}

#[test]
fn epochs_round_trip_and_refuse_what_the_store_cannot_hold() {
    let conn = connection();
    let epoch = EpochId::new(u64::try_from(i64::MAX).unwrap());
    let stored: Sql<EpochId> = conn
        .query_row("SELECT ?1", [Sql(epoch)], |row| row.get(0))
        .unwrap();
    assert_eq!(stored.0, epoch);
    assert!(conn
        .query_row("SELECT ?1", [Sql(EpochId::new(u64::MAX))], |row| {
            row.get::<_, i64>(0)
        })
        .is_err());
    assert!(conn
        .query_row("SELECT -1", [], |row| row.get::<_, Sql<EpochId>>(0))
        .is_err());
}

#[test]
fn entry_paths_bind_as_their_text_and_read_back_only_when_canonical() {
    let conn = connection();
    let path = EntryPath::new("Work/Agenda".to_owned()).unwrap();
    let text: String = conn
        .query_row("SELECT ?1", [Sql(&path)], |row| row.get(0))
        .unwrap();
    assert_eq!(text, path.as_str());
    let stored: Sql<EntryPath> = conn
        .query_row("SELECT ?1", [Sql(&path)], |row| row.get(0))
        .unwrap();
    assert_eq!(stored.0, path);
    assert!(conn
        .query_row("SELECT ''", [], |row| row.get::<_, Sql<EntryPath>>(0))
        .is_err());
}
