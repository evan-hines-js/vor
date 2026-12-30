use super::*;
use rusqlite::params;
use std::collections::BTreeSet;
use vor_core::{time::UnixSeconds, vault::EntryPath, EpochId};
use vor_crypto::membership::{MembershipAction, MembershipRequest, MembershipRequestId};
use vor_crypto::SealedState;
use vor_test_fixtures::{clock_signer, group, test_master_key};

#[test]
fn writing_and_receiving_an_edit_do_bounded_work_as_history_grows() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let directory = vor_test_fixtures::vault_directory();
    let create = |name| {
        let mut store =
            EntryStore::create(&directory.path().join(name), group(1), test_master_key()).unwrap();
        let steps = Arc::new(AtomicUsize::new(0));
        let counter = steps.clone();
        store
            .conn
            .progress_handler(
                16,
                Some(move || {
                    counter.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )
            .unwrap();
        (store, steps)
    };
    let (mut writer, write_steps) = create("writer.db");
    let (mut peer, merge_steps) = create("peer.db");
    let signer = clock_signer(group(1), 1);
    let name = EntryPath::new("Bank".into()).unwrap();
    let mut expected = BTreeSet::new();
    let mut baseline = [0; 2];
    for edit in 0..=256u16 {
        write_steps.store(0, Ordering::Relaxed);
        merge_steps.store(0, Ordering::Relaxed);
        let entry = writer
            .write(
                &signer,
                &name,
                vor_core::vault::EntryContent::Value(
                    vor_core::vault::EntryValue::new(edit.to_le_bytes().to_vec()).unwrap(),
                ),
                &expected,
                UnixSeconds::EPOCH,
            )
            .unwrap()
            .commit()
            .unwrap();
        expected = [entry.revision()].into();
        let scoped = peer
            .this_vaults(entry.sealed(), entry.clock().authority())
            .unwrap();
        let (merged, change) = peer
            .merge(
                Ingest::Read(&entry),
                vor_core::vault::Arrival::WhileMember,
                scoped,
                UnixSeconds::EPOCH,
            )
            .unwrap();
        assert_eq!(merged, Merged::Stored);
        change.commit().unwrap();
        let work = [
            write_steps.load(Ordering::Relaxed),
            merge_steps.load(Ordering::Relaxed),
        ];
        if edit == 8 {
            baseline = work;
            assert!(baseline.iter().all(|&steps| steps > 0));
        } else if edit == 256 {
            // With 32 times the history, neither path should approach a full scan.
            for (steps, early) in work.into_iter().zip(baseline) {
                assert!(
                    steps < 2 * early,
                    "work grew from {early} to {steps} groups of 16 VM instructions"
                );
            }
        }
    }
}

#[test]
fn named_entry_lookup_seeks_without_scanning_unrelated_secrets() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    let signer = clock_signer(group(1), 1);
    for number in 0..512 {
        store
            .write(
                &signer,
                &EntryPath::new(format!("key-{number:04}")).unwrap(),
                vor_core::vault::EntryContent::Value(
                    vor_core::vault::EntryValue::new(b"synthetic fixture".to_vec()).unwrap(),
                ),
                &std::collections::BTreeSet::new(),
                vor_core::time::UnixSeconds::EPOCH,
            )
            .unwrap()
            .commit()
            .unwrap();
    }
    store.conn.execute_batch("ANALYZE").unwrap();
    let keyring = store.keyring().unwrap();
    let mut statement = entry_statement(
        &store.conn,
        Some(keyring.entry_id(&EntryPath::new("key-0256".into()).unwrap())),
    )
    .unwrap();
    let query = statement.expanded_sql().unwrap();
    let rows = statement
        .raw_query()
        .mapped(entry_row)
        .map(|row| open_row(&store.seal, keyring, &row.unwrap()).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name().as_str(), "key-0256");
    let plan = store
        .conn
        .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
        .unwrap()
        .query_map([], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        statement.get_status(rusqlite::StatementStatus::FullscanStep),
        0,
        "named lookup scanned unrelated entries: {plan:?}"
    );
    assert!(
        plan.iter()
            .any(|detail| detail.contains("SEARCH entries USING PRIMARY KEY")),
        "{plan:?}"
    );
}

/// The directory reads each key's current versions only, through their
/// own covering index, opening none: a long history adds nothing to it.
#[test]
fn current_versions_are_read_without_their_history() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    let signer = clock_signer(group(1), 1);
    let mut current = BTreeSet::new();
    for number in 0..64 {
        let name = EntryPath::new(format!("key-{number:02}")).unwrap();
        let mut expected = BTreeSet::new();
        for edit in 0..16u8 {
            let written = store
                .write(
                    &signer,
                    &name,
                    vor_core::vault::EntryContent::Value(
                        vor_core::vault::EntryValue::new(vec![edit]).unwrap(),
                    ),
                    &expected,
                    vor_core::time::UnixSeconds::EPOCH,
                )
                .unwrap()
                .commit()
                .unwrap();
            expected = [written.revision()].into();
        }
        current.extend(expected);
    }
    store.conn.execute_batch("ANALYZE").unwrap();
    assert_eq!(store.entries().unwrap().len(), 64 * 16);
    let mut statement = current_statement(&store.conn).unwrap();
    let query = statement.expanded_sql().unwrap();
    history::DECODED.with(std::cell::Cell::take);
    let read: BTreeSet<_> = statement
        .raw_query()
        .mapped(history::current_row)
        .map(|row| row.unwrap().revision)
        .collect();
    assert_eq!(read, current);
    assert_eq!(history::DECODED.with(std::cell::Cell::take), 0);
    let plan = store
        .conn
        .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
        .unwrap()
        .query_map([], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|detail| detail.contains("USING COVERING INDEX entries_named")),
        "{plan:?}"
    );
}

#[test]
fn membership_pages_seek_past_delivered_requests() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    let requester = vor_test_fixtures::clock::fixture_device(7);
    let id = |number: u32| {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&number.to_be_bytes());
        id
    };
    // Exercise index behavior independently of payload decoding. The public
    // membership tests cover signed request/receipt validation.
    let tx = store.conn.transaction().unwrap();
    for number in 0..1024 {
        tx.execute(
            "INSERT INTO membership_requests(kind,id,requester,encoded,receipt,outcome) VALUES (1,?1,?2,?3,?4,?5)",
            params![
                id(number).as_slice(),
                requester.as_bytes().as_slice(),
                b"query fixture".as_slice(),
                (number % 2 == 1).then_some(b"receipt fixture".as_slice()),
                (number % 2 == 1).then_some(0)
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    store.conn.execute_batch("ANALYZE").unwrap();
    for (queue, parity) in [
        (MembershipQueue::Pending, 0),
        (MembershipQueue::Completed, 1),
    ] {
        let measure = |after| {
            let mut statement =
                membership_page_statement(&store.conn, queue, requester, after).unwrap();
            let result: Option<[u8; 32]> = statement
                .raw_query()
                .next()
                .unwrap()
                .map(|row| row.get(1).unwrap());
            (
                result,
                statement.get_status(rusqlite::StatementStatus::VmStep),
            )
        };
        let (first, first_steps) = measure(None);
        assert_eq!(first, Some(id(parity)));
        let removal = |number| {
            MembershipRequestId::Removal(vor_crypto::membership::RemovalId::from_bytes(id(number)))
        };
        let (late, late_steps) = measure(Some(removal(1000)));
        assert_eq!(late, Some(id(if parity == 0 { 1002 } else { 1001 })));
        assert!(
            late_steps <= first_steps + 32,
            "pagination revisited delivered requests: first={first_steps}, late={late_steps}"
        );
        assert_eq!(measure(Some(removal(1023))).0, None);
    }
}

#[test]
fn corrupt_policy_is_distinct_from_missing_invitation() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE invitations(request BLOB, policy);")
        .unwrap();
    let request = vor_crypto::pairing::AccessRequestId::from_bytes([1; 32]);
    assert!(invitations::read_invitation_policy(&conn, request)
        .unwrap()
        .is_none());
    for value in [
        rusqlite::types::Value::Null,
        rusqlite::types::Value::Text("bad".into()),
        rusqlite::types::Value::Blob(vec![0; 257]),
        rusqlite::types::Value::Blob(vec![255]),
    ] {
        conn.execute("DELETE FROM invitations", []).unwrap();
        conn.execute(
            "INSERT INTO invitations VALUES (?, ?)",
            params![request.as_bytes().as_slice(), value],
        )
        .unwrap();
        let error = invitations::read_invitation_policy(&conn, request).unwrap_err();
        assert!(
            matches!(
                error,
                StoreError::Corrupt {
                    table: crate::store::Table::Invitations,
                    column: crate::store::Column::Policy
                }
            ),
            "{error:?}"
        );
    }
}

#[test]
fn membership_schema_rejects_invalid_storage_classes_and_ranges() {
    let directory = vor_test_fixtures::vault_directory();
    let store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    for sql in [
        "INSERT INTO membership VALUES (1, 0, 'text', NULL, 0)",
        "INSERT INTO membership VALUES (1, NULL, zeroblob(28), NULL, 1)",
        "INSERT INTO membership_commits VALUES (-1, x'00')",
        "INSERT INTO membership_requests VALUES (0, x'00', zeroblob(32), x'00', NULL, NULL)",
        "INSERT INTO membership_requests VALUES (3, zeroblob(32), zeroblob(32), x'00', NULL, NULL)",
        "INSERT INTO membership_requests VALUES (0, zeroblob(32), zeroblob(32), x'00', 'text', 0)",
        "INSERT INTO membership_requests VALUES (0, zeroblob(32), zeroblob(32), x'00', x'00', 2)",
        "INSERT INTO membership_requests VALUES (0, zeroblob(32), zeroblob(32), x'00', x'00', NULL)",
        "INSERT INTO membership_requests VALUES (0, zeroblob(32), zeroblob(32), x'00', NULL, 1)",
        "INSERT INTO access_requests VALUES (x'00', x'00')",
        "INSERT INTO access_requests VALUES (zeroblob(32), 'text')",
    ] {
        assert!(
            matches!(store.conn.execute(sql, []), Err(rusqlite::Error::SqliteFailure(code, _)) if code.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK),
            "accepted {sql}"
        );
    }
}

#[test]
fn entry_reads_reject_denormalized_author_and_sequence_mismatches() {
    for column in ["author", "sequence"] {
        let directory = vor_test_fixtures::vault_directory();
        let mut store = EntryStore::create(
            &directory.path().join("vault.db"),
            group(1),
            test_master_key(),
        )
        .unwrap();
        let entry = store
            .write(
                &clock_signer(group(1), 1),
                &vor_core::vault::EntryPath::new("key".into()).unwrap(),
                vor_core::vault::EntryContent::Tombstone,
                &std::collections::BTreeSet::new(),
                vor_core::time::UnixSeconds::EPOCH,
            )
            .unwrap()
            .commit()
            .unwrap();
        let value = if column == "author" {
            "zeroblob(32)"
        } else {
            "sequence + 1"
        };
        store
            .conn
            .execute(&format!("UPDATE entries SET {column} = {value}"), [])
            .unwrap();
        let expected = if column == "author" {
            crate::store::Column::Author
        } else {
            crate::store::Column::Sequence
        };
        assert!(
            matches!(store.entry(entry.revision()), Err(StoreError::Corrupt { table: crate::store::Table::Entries, column: actual }) if actual == expected),
            "accepted mismatched {column}"
        );
    }
}

#[test]
fn zero_author_frontier_is_corruption() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    let signer = clock_signer(group(1), 1);
    store
        .write(
            &signer,
            &vor_core::vault::EntryPath::new("first".into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new(),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap()
        .commit()
        .unwrap();
    store
        .conn
        .execute_batch("PRAGMA ignore_check_constraints=ON; PRAGMA foreign_keys=OFF; UPDATE author_frontier SET sequence=0;")
        .unwrap();
    assert!(matches!(
        store.write(
            &signer,
            &vor_core::vault::EntryPath::new("second".into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new(),
            vor_core::time::UnixSeconds::EPOCH
        ),
        Err(StoreError::Corrupt {
            table: crate::store::Table::AuthorFrontier,
            column: crate::store::Column::Sequence
        })
    ));
}

#[test]
fn joining_state_cannot_carry_an_installed_grant() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    store
        .initialize_joining(
            &SealedState::from_bytes(vec![1; 32]).unwrap(),
            vor_test_fixtures::clock::fixture_device(1),
            &vor_crypto::pairing::JoinCode::from_bytes([1; 32]),
        )
        .unwrap();
    store
        .conn
        .execute_batch(
            "PRAGMA ignore_check_constraints=ON; PRAGMA foreign_keys=OFF; UPDATE membership SET join_grant=zeroblob(32);",
        )
        .unwrap();
    assert!(matches!(
        store.crypto_state(),
        Err(StoreError::Corrupt {
            table: crate::store::Table::Membership,
            column: crate::store::Column::JoinGrant
        })
    ));
}

#[test]
fn a_lagging_floor_requires_its_retained_secret() {
    let directory = vor_test_fixtures::vault_directory();
    let store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    store
        .conn
        .execute(
            "INSERT INTO lagging_members VALUES (?, 0)",
            params![vor_test_fixtures::clock::fixture_device(7)
                .as_bytes()
                .as_slice()],
        )
        .unwrap();
    assert!(matches!(
        store.lagging_members(),
        Err(StoreError::Corrupt {
            table: crate::store::Table::RetainedEpochs,
            column: crate::store::Column::Epoch
        })
    ));
}

#[test]
fn an_invitation_row_must_have_one_lifecycle_state() {
    let directory = vor_test_fixtures::vault_directory();
    let store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    let policy = borsh::to_vec(&vor_core::admission::InvitationPolicy {
        access: vor_core::vault::MemberAccess::ReadOnly,
    })
    .unwrap();
    store
        .conn
        .execute_batch("PRAGMA ignore_check_constraints=ON; PRAGMA foreign_keys=OFF;")
        .unwrap();
    store
        .conn
        .execute(
            // The claiming device is the Ed25519 base point, a valid device key.
            "INSERT INTO invitations VALUES (zeroblob(32), 'invitation', ?, zeroblob(32), zeroblob(32), 100, NULL, x'5866666666666666666666666666666666666666666666666666666666666666', NULL)",
            params![policy],
        )
        .unwrap();
    assert!(matches!(
        store.answerable_invitations(
            UnixSeconds::EPOCH,
            vor_test_fixtures::clock::fixture_device(0)
        ),
        Err(StoreError::Corrupt {
            table: crate::store::Table::Invitations,
            column: crate::store::Column::Request
        })
    ));
}

#[test]
fn failed_join_cleanup_restores_the_joining_checkpoint() {
    use vor_test_fixtures::faults::FaultPoint;
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    let sealed = SealedState::from_bytes(vec![1; 32]).unwrap();
    store
        .initialize_joining(
            &sealed,
            vor_test_fixtures::clock::fixture_device(1),
            &vor_crypto::pairing::JoinCode::from_bytes([1; 32]),
        )
        .unwrap();
    let before = store.crypto_state().unwrap().unwrap();
    let CryptoState::Joining { ref checkpoint } = before else {
        panic!("joining");
    };
    FaultPoint::RefreshRecord.arm(&store.conn).unwrap();
    assert!(store
        .install_membership(
            checkpoint,
            vor_crypto::pairing::AccessGrantId::from_bytes([3; 32]),
            EpochId::new(1),
            &sealed,
            UnixSeconds::EPOCH,
            &joined_generation(),
        )
        .is_err());
    assert_eq!(store.crypto_state().unwrap().unwrap(), before);
    FaultPoint::RefreshRecord.disarm(&store.conn).unwrap();
    store
        .install_membership(
            checkpoint,
            vor_crypto::pairing::AccessGrantId::from_bytes([3; 32]),
            EpochId::new(1),
            &sealed,
            UnixSeconds::EPOCH,
            &joined_generation(),
        )
        .unwrap();
    assert!(matches!(
        store.crypto_state().unwrap().unwrap(),
        CryptoState::Member { .. }
    ));
}

#[test]
fn corrupt_entry_path_reports_the_column() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    store
        .write(
            &clock_signer(group(1), 1),
            &EntryPath::new("key".into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new(),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap()
        .commit()
        .unwrap();
    store
        .conn
        .execute("UPDATE entries SET name='/key'", [])
        .unwrap();
    assert!(matches!(
        store.entries(),
        Err(StoreError::Corrupt {
            table: crate::store::Table::Entries,
            column: crate::store::Column::Name
        })
    ));
}

#[test]
fn malformed_membership_columns_are_corruption() {
    for (value, column) in [
        ("'text'", crate::store::Column::Sealed),
        ("NULL", crate::store::Column::Sealed),
    ] {
        let directory = vor_test_fixtures::vault_directory();
        let store = EntryStore::create(
            &directory.path().join("vault.db"),
            group(1),
            test_master_key(),
        )
        .unwrap();
        // A damaged table can violate NOT NULL as well as CHECK constraints.
        store.conn.execute_batch("DROP TABLE membership; CREATE TABLE membership(singleton, epoch, sealed, join_grant, copied);").unwrap();
        store
            .conn
            .execute(
                &format!("INSERT INTO membership VALUES (1, 0, {value}, NULL, 0)"),
                [],
            )
            .unwrap();
        assert!(
            matches!(store.crypto_state(), Err(StoreError::Corrupt { table: crate::store::Table::Membership, column: actual }) if actual == column)
        );
    }
}

#[test]
fn persisted_column_types_report_their_table_and_column() {
    use crate::store::{Column, Table};
    type Read = fn(&EntryStore) -> Result<(), StoreError>;
    let cases: &[(&str, Table, Column, Read)] = &[
        (
            "UPDATE state_generation SET value='broken'",
            Table::StateGeneration,
            Column::Value,
            |store| store.state_generation().map(|_| ()),
        ),
        (
            "INSERT INTO last_reached VALUES (1,'broken')",
            Table::LastReached,
            Column::Seconds,
            |store| store.last_reached().map(|_| ()),
        ),
        (
            "INSERT INTO key_refresh VALUES (1,'broken',NULL)",
            Table::KeyRefresh,
            Column::Seconds,
            |store| store.last_refresh().map(|_| ()),
        ),
        (
            "INSERT INTO retained_epochs VALUES (0,'broken',0)",
            Table::RetainedEpochs,
            Column::Chain,
            |store| store.retained_epoch(EpochId::new(0)).map(|_| ()),
        ),
        (
            // The Ed25519 base point: a valid device key, so the floor is all that is broken.
            "INSERT INTO lagging_members VALUES (x'5866666666666666666666666666666666666666666666666666666666666666','broken')",
            Table::LaggingMembers,
            Column::Floor,
            |store| store.lagging_members().map(|_| ()),
        ),
        (
            "INSERT INTO membership_requests VALUES (0,zeroblob(32),zeroblob(32),'broken',NULL,NULL)",
            Table::MembershipRequests,
            Column::Encoded,
            |store| store.pending_membership().map(|_| ()),
        ),
        (
            "INSERT INTO membership_commits VALUES (1,'broken')",
            Table::MembershipCommits,
            Column::Encoded,
            |store| store.membership_commit(EpochId::new(1)).map(|_| ()),
        ),
        (
            "INSERT INTO access_requests VALUES (zeroblob(32),'broken')",
            Table::AccessRequests,
            Column::Encoded,
            |store| {
                store
                    .access_request(
                        vor_crypto::pairing::AccessRequestId::from_bytes([0; 32]),
                        vor_test_fixtures::clock::fixture_device(0),
                    )
                    .map(|_| ())
            },
        ),
    ];
    for &(sql, table, column, read) in cases {
        let directory = vor_test_fixtures::vault_directory();
        let store = EntryStore::create(
            &directory.path().join("vault.db"),
            group(1),
            test_master_key(),
        )
        .unwrap();
        store
            .conn
            .execute_batch("PRAGMA ignore_check_constraints=ON; PRAGMA foreign_keys=OFF")
            .unwrap();
        store.conn.execute(sql, []).unwrap();
        let error = read(&store).unwrap_err();
        assert!(
            matches!(error, StoreError::Corrupt { table: actual_table, column: actual_column } if actual_table==table && actual_column==column),
            "{table:?}.{column:?}: {error:?}"
        );
    }
}

#[test]
fn a_malformed_receipt_reports_the_receipt_column() {
    let directory = vor_test_fixtures::vault_directory();
    let store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    let request = MembershipRequest::new(
        vor_test_fixtures::clock::fixture_device(2),
        MembershipAction::Remove(vor_test_fixtures::clock::fixture_device(3)),
    );
    store
        .conn
        .execute(
            "INSERT INTO membership_requests VALUES (?1,?2,?3,?4,x'00',0)",
            params![
                request.id().parts().0,
                request.id().parts().1.as_slice(),
                request.requester().as_bytes().as_slice(),
                borsh::to_vec(&request).unwrap()
            ],
        )
        .unwrap();
    assert!(matches!(
        store.membership_request(&request.id()),
        Err(StoreError::Corrupt {
            table: crate::store::Table::MembershipRequests,
            column: crate::store::Column::Receipt
        })
    ));
}

/// A kept version whose stored name is not a key blocks every read of the
/// history, reported against its own column.
#[test]
fn a_corrupt_kept_name_is_reported_with_its_column() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    let signer = clock_signer(group(1), 1);
    let first = store
        .write(
            &signer,
            &EntryPath::new("key".into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new(),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap()
        .commit()
        .unwrap();
    store
        .write(
            &signer,
            &EntryPath::new("key".into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &[first.revision()].into(),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap()
        .commit()
        .unwrap();
    store
        .conn
        .execute(
            "UPDATE entries SET name = 'a//b' WHERE revision = ?",
            params![first.revision().as_bytes().as_slice()],
        )
        .unwrap();
    assert!(matches!(
        store.entries(),
        Err(StoreError::Corrupt {
            table: crate::store::Table::Entries,
            column: crate::store::Column::Name
        })
    ));
}

/// A kept row that does not open under this device's entry seal key is
/// reported against the entries table, never read as a version.
#[test]
fn a_corrupt_kept_row_is_reported_against_its_own_table() {
    let directory = vor_test_fixtures::vault_directory();
    let store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    store
        .conn
        .execute_batch(
            "PRAGMA ignore_check_constraints=ON; INSERT INTO entries
             (entry, revision, sealed, author, sequence, arrival, current, name, present, since)
             VALUES (zeroblob(32), zeroblob(32), x'00',
             x'5866666666666666666666666666666666666666666666666666666666666666', 1, 0, 1,
             'key', 1, 0);",
        )
        .unwrap();
    let error = store.entries().err();
    assert!(
        matches!(
            error,
            Some(StoreError::Corrupt {
                table: crate::store::Table::Entries,
                column: crate::store::Column::Sealed,
            })
        ),
        "{error:?}"
    );
}

#[test]
fn a_corrupt_pruned_row_is_reported_against_its_own_table() {
    let directory = vor_test_fixtures::vault_directory();
    let store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    store
        .conn
        .execute_batch(
            "PRAGMA ignore_check_constraints=ON; INSERT INTO pruned
             (revision, entry, writer, authority, erased, ending) VALUES (zeroblob(32), zeroblob(32), x'07', 1, 0, 0);",
        )
        .unwrap();
    let entry = vor_core::vault::EntryId::from_bytes([0; 32]);
    assert!(matches!(
        read_pruned(&store.conn, entry),
        Err(StoreError::Corrupt {
            table: crate::store::Table::Pruned,
            column: crate::store::Column::Writer,
        })
    ));
    let writer = vor_test_fixtures::clock::fixture_device(7);
    store
        .conn
        .execute(
            "UPDATE pruned SET writer = ?1",
            params![writer.as_bytes().as_slice()],
        )
        .unwrap();
    store
        .conn
        .execute(
            "INSERT INTO entry_parents
             (entry, parent, writer, child, pruned) VALUES (zeroblob(32), x'07', ?1, zeroblob(32), 1)",
            params![writer.as_bytes().as_slice()],
        )
        .unwrap();
    assert!(matches!(
        read_pruned(&store.conn, entry),
        Err(StoreError::Corrupt {
            table: crate::store::Table::Pruned,
            column: crate::store::Column::Parents,
        })
    ));
}

/// The members view reads declined removals on every call; settled requests
/// it does not show are never read, however many the vault has settled.
#[test]
fn declined_removals_read_only_declined_removal_rows() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    let requester = vor_test_fixtures::clock::fixture_device(7);
    // Undecodable payloads: reading any of these rows fails the call.
    let tx = store.conn.transaction().unwrap();
    for number in 0u32..1024 {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&number.to_be_bytes());
        let (kind, outcome) = match number % 3 {
            0 => (1, 0),
            1 => (2, 1),
            _ => (0, 0),
        };
        tx.execute(
            "INSERT INTO membership_requests(kind,id,requester,encoded,receipt,outcome) VALUES (?1,?2,?3,x'00',x'00',?4)",
            params![kind, id.as_slice(), requester.as_bytes().as_slice(), outcome],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    store.conn.execute_batch("ANALYZE").unwrap();
    assert!(store.declined_removals().unwrap().is_empty());
    let mut statement = declined_removals_statement(&store.conn).unwrap();
    let plan = store
        .conn
        .prepare(&format!(
            "EXPLAIN QUERY PLAN {}",
            statement.expanded_sql().unwrap()
        ))
        .unwrap()
        .query_map([], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|detail| detail.contains("INDEX membership_rejected")),
        "{plan:?}"
    );
    assert!(statement.raw_query().next().unwrap().is_none());
    assert!(
        statement.get_status(rusqlite::StatementStatus::VmStep) < 32,
        "declined removals stepped through settled rows"
    );
}

#[test]
fn a_receipt_whose_outcome_column_disagrees_is_corruption() {
    let directory = vor_test_fixtures::vault_directory();
    let store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    let request = MembershipRequest::new(
        vor_test_fixtures::clock::fixture_device(2),
        MembershipAction::Remove(vor_test_fixtures::clock::fixture_device(3)),
    );
    let receipt = request.removal().unwrap().rejected(
        vor_core::EpochId::new(1),
        vor_crypto::membership::RejectionReason::TargetIsCommitter,
    );
    store
        .conn
        .execute(
            "INSERT INTO membership_requests VALUES (?1,?2,?3,?4,?5,0)",
            params![
                request.id().parts().0,
                request.id().parts().1.as_slice(),
                request.requester().as_bytes().as_slice(),
                borsh::to_vec(&request).unwrap(),
                borsh::to_vec(&receipt).unwrap()
            ],
        )
        .unwrap();
    assert!(matches!(
        store.membership_request(&request.id()),
        Err(StoreError::Corrupt {
            table: crate::store::Table::MembershipRequests,
            column: crate::store::Column::Outcome
        })
    ));
}

/// The address generation carried to a join at epoch 1.
fn joined_generation() -> crate::store::vault::GenerationStart {
    crate::store::vault::GenerationStart::new(
        vor_crypto::addresses::AddressGeneration::from_parts(
            vor_core::EpochId::new(1),
            vor_crypto::onion::EpochAddressSecret::from_bytes(&[5; 32]),
        ),
        std::collections::BTreeSet::new(),
        vor_core::UnixSeconds::new(vor_test_fixtures::BASE_TIME).unwrap(),
    )
}

/// A member's store always records its last key refresh; a store without
/// that row is damaged, reported against the row's table.
#[test]
fn a_missing_refresh_record_is_corruption() {
    let directory = vor_test_fixtures::vault_directory();
    let store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(1),
        test_master_key(),
    )
    .unwrap();
    assert!(matches!(
        store.last_refresh(),
        Err(StoreError::Corrupt {
            table: crate::store::Table::KeyRefresh,
            column: crate::store::Column::Seconds
        })
    ));
}
