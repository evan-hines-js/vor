mod common;
#[path = "object_store/memory.rs"]
mod memory;
use rand::SeedableRng;
use std::{
    io::Read,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use vor_files::{
    objects::{
        ObjectId, ObjectLength, ObjectOffset, ObjectStore, RecordOperation, StageId, VaultObjects,
        BATCH_RECORDS,
    },
    record::{Ciphertext, FileKey, FileSize, Layout, RecordIndex, RECORD_BYTES},
    test_utils::{FaultDisk, Faults, Operation},
    transfer::{Durability, SystemDisk},
};

/// The records the file layer keeps in a fresh vault database in
/// `directory`.
fn vault_objects(directory: &std::path::Path, seed: u8) -> VaultObjects {
    VaultObjects::open(
        &vor_test_fixtures::extension_home(directory, seed),
        Arc::new(SystemDisk),
    )
    .unwrap()
}

#[test]
fn encrypted_objects_publish_resume_and_refuse_replacement() {
    let directory = vor_test_fixtures::vault_directory();
    roundtrip(&vault_objects(directory.path(), 70));
    roundtrip(&memory::Memory::default());
}

fn roundtrip(store: &dyn ObjectStore) {
    let key = FileKey::from_bytes([7; 32]);
    let slot = Layout::new(FileSize::new(6).unwrap())
        .slot(RecordIndex::new(0).unwrap())
        .unwrap();
    let encrypted: Ciphertext = key.seal(slot.chunk(b"secret").unwrap()).unwrap();
    let id = ObjectId::new([1; 32]);
    let mut stage = store.stage(StageId::from_bytes([2; 16])).unwrap();
    stage.append(&encrypted).unwrap();
    assert!(
        store.read(id, ObjectOffset::ZERO).is_err(),
        "staged objects are not published"
    );
    assert_eq!(
        stage.flush().unwrap().publish(id).unwrap(),
        Durability::Durable
    );
    let mut bytes = Vec::new();
    store
        .read(id, ObjectOffset::ZERO)
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes, encrypted.as_bytes());
    assert_eq!(key.open(slot, &bytes).unwrap(), b"secret");

    let mut replacement = store.stage(StageId::from_bytes([3; 16])).unwrap();
    replacement.append(&encrypted).unwrap();
    assert_eq!(
        replacement.flush().unwrap().publish(id).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    let mut partial = store.resume(id).unwrap();
    assert_eq!(partial.len().unwrap().bytes(), bytes.len() as u64);
    partial.truncate(ObjectLength::ZERO).unwrap();
    partial.append(&encrypted).unwrap();
    assert_eq!(partial.sync().unwrap(), Durability::Durable);
    drop(partial);
    assert_eq!(store.list().unwrap(), vec![id]);
    store.remove(id).unwrap();
    assert_eq!(store.list().unwrap().len(), 0);
}

#[test]
fn abandoned_staging_is_removed_and_truncation_cannot_add_bytes() {
    let directory = vor_test_fixtures::vault_directory();
    let store = vault_objects(directory.path(), 74);
    drop(store.stage(StageId::from_bytes([4; 16])).unwrap());
    drop(store.stage(StageId::from_bytes([4; 16])).unwrap());
    let id = ObjectId::new([5; 32]);
    let mut partial = store.resume(id).unwrap();
    assert_eq!(
        partial
            .truncate(ObjectLength::new(1).unwrap())
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(partial.len().unwrap(), ObjectLength::ZERO);
}

#[test]
fn imports_and_recovery_use_the_injected_object_backend() {
    use vor_files::{
        cancel::Cancel,
        payload::FileName,
        store::{Import, StoreGate},
    };
    let directory = vor_test_fixtures::vault_directory();
    let home = vor_test_fixtures::extension_home(directory.path(), 71);
    let objects = Arc::new(memory::Memory::default());
    let devices = common::devices(1);
    let device = devices[0].id();
    let open = || {
        StoreGate::open_with_objects(
            &home,
            device,
            common::Roster::new(&[device].into()),
            Arc::new(SystemDisk),
            objects.clone(),
        )
        .unwrap()
    };
    let gate = open();
    let copy = common::fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(71));
    gate.import(
        &mut &b"payload"[..],
        Import {
            name: FileName::new("file".into()).unwrap(),
            size: FileSize::new(7).unwrap(),
            copy,
        },
        &Cancel::default(),
        &|_| {},
    )
    .unwrap();
    let ids = objects.list().unwrap();
    assert_eq!(ids.len(), 1);
    let mut bytes = Vec::new();
    objects
        .read(ids[0], ObjectOffset::ZERO)
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(!bytes.windows(7).any(|window| window == b"payload"));
    drop(gate);
    let orphan = ObjectId::new([99; 32]);
    drop(objects.resume(orphan).unwrap());
    let reopened = open();
    assert_eq!(
        objects.list().unwrap(),
        ids,
        "recovery keeps metadata-owned objects and drops orphans"
    );
    drop(reopened);
    assert_metadata_only(directory.path(), &home);
}

/// Serving and receiving go through the object port alone, and the
/// recipient keeps the very records its sharer stores: the file is
/// encrypted once, and every holder holds the same bytes.
#[tokio::test]
async fn serving_and_receiving_use_memory_objects_without_payload_files() {
    use vor_files::{
        cancel::Cancel,
        payload::FileName,
        store::{Import, StoreGate},
        test_utils,
        transfer::{receive, serve, DownloadSink, Durability, Served, ServerKeys},
    };
    let devices = common::devices(2);
    let sharer = devices[0].id();
    let members = devices.iter().map(common::Device::id).collect();
    let members_vault = common::Roster::new(&members);
    let sender_home = vor_test_fixtures::vault_directory();
    let receiver_home = vor_test_fixtures::vault_directory();
    let sender_metadata = vor_test_fixtures::extension_home(sender_home.path(), 72);
    let receiver_metadata = vor_test_fixtures::extension_home(receiver_home.path(), 73);
    let sent = Arc::new(memory::Memory::default());
    let received = Arc::new(memory::Memory::default());
    let gate = Arc::new(
        StoreGate::open_with_objects(
            &sender_metadata,
            sharer,
            members_vault.clone(),
            Arc::new(SystemDisk),
            sent.clone(),
        )
        .unwrap(),
    );
    let data = vec![37; vor_files::record::CHUNK_BYTES + 17];
    let file = gate
        .import(
            &mut data.as_slice(),
            Import {
                name: FileName::new("payload".into()).unwrap(),
                size: FileSize::new(data.len() as u64).unwrap(),
                copy: common::fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(72)),
            },
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    let descriptor = test_utils::shared_descriptor(sharer, &file);
    test_utils::commit(&gate, &descriptor).unwrap();
    let mut recipient =
        test_utils::Recipient::open_with_objects(&receiver_metadata, received.clone()).unwrap();
    let copy = recipient.begin(&descriptor, [73; 32]).unwrap();
    let mut sink = test_utils::partial(copy, Cancel::default()).unwrap();
    let credential = test_utils::credential(&devices[1].access(), &descriptor).unwrap();
    let (mut client, mut server) = tokio::io::duplex(1 << 18);
    let serving = tokio::spawn(async move {
        serve(
            &mut server,
            gate.as_ref(),
            vor_onion::StallRule::new(std::time::Duration::from_secs(60)),
            ServerKeys::new(&[2; 32], &[3; 32]),
        )
        .await
        .unwrap()
    });
    let tagged = credential
        .tag(&members_vault.vaults.lock().unwrap()[0].access(), sharer)
        .unwrap();
    receive(&mut client, &credential, &tagged, &mut sink, &|_| {})
        .await
        .unwrap();
    assert_eq!(sink.commit().await.unwrap(), Durability::Durable);
    assert_eq!(serving.await.unwrap(), Served::Completed);
    let whole = |store: &memory::Memory| {
        let [id] = store.list().unwrap()[..] else {
            panic!("one object")
        };
        let mut bytes = Vec::new();
        store
            .read(id, ObjectOffset::ZERO)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        bytes
    };
    assert_eq!(
        whole(&received),
        whole(&sent),
        "the recipient stores the sharer's own records"
    );
    assert_metadata_only(sender_home.path(), &sender_metadata);
    assert_metadata_only(receiver_home.path(), &receiver_metadata);
}

#[test]
fn object_quantities_reject_unaddressable_values_at_construction() {
    assert!(ObjectLength::new(u64::MAX).is_err());
    assert!(ObjectOffset::new(u64::MAX).is_err());
    assert_eq!(
        ObjectLength::new(i64::MAX as u64).unwrap().bytes(),
        i64::MAX as u64
    );
}

fn assert_metadata_only(directory: &std::path::Path, home: &vor_vault::extension::ExtensionHome) {
    let expected: std::collections::BTreeSet<_> = [
        home.raw_for_test().unwrap(),
        home.raw_local_for_test().unwrap(),
    ]
    .iter()
    .map(|connection| {
        std::path::Path::new(connection.path().unwrap())
            .canonicalize()
            .unwrap()
    })
    .collect();
    let files = vor_test_fixtures::at_rest::files_under(directory);
    let actual = files
        .iter()
        .map(|(path, _)| path.canonicalize().unwrap())
        .collect();
    assert_eq!(
        expected, actual,
        "only encrypted metadata and the local cleanup journal belong on disk"
    );
    for (_, bytes) in files {
        assert_ne!(bytes.len(), 0);
        assert!(!bytes.starts_with(b"SQLite format 3"));
    }
}

/// `count` records of the file `size` names under `key`, from its start.
fn sealed(key: &FileKey, size: u64, count: usize) -> Vec<Ciphertext> {
    let layout = Layout::new(FileSize::new(size).unwrap());
    layout
        .slots()
        .take(count)
        .map(|slot| {
            let chunk = vec![5; slot.length()];
            key.seal(slot.chunk(&chunk).unwrap()).unwrap()
        })
        .collect()
}

/// The disk under the vault's database, failing the record removal
/// numbered `fail` (counted from 0) once.
#[derive(Default)]
struct Removals {
    seen: AtomicUsize,
    fail: Option<usize>,
}
impl Faults for Removals {
    fn before(&self, operation: Operation<'_>) -> std::io::Result<()> {
        if operation == Operation::Records(RecordOperation::Remove) {
            let seen = self.seen.fetch_add(1, Ordering::SeqCst);
            if Some(seen) == self.fail {
                return Err(std::io::Error::other("the disk failed"));
            }
        }
        Ok(())
    }
}

/// Removing a copy deletes its records a batch per transaction, from its
/// end, so neither the rollback journal nor `secure_delete` ever holds a
/// whole copy, and an interrupted removal leaves a shorter copy, which the
/// next removal finishes.
#[test]
fn removing_a_large_copy_deletes_in_batches() {
    let directory = vor_test_fixtures::vault_directory();
    let home = vor_test_fixtures::extension_home(directory.path(), 75);
    let disk = Arc::new(FaultDisk::new(Removals {
        fail: Some(1),
        ..Removals::default()
    }));
    let store = VaultObjects::open(&home, disk.clone()).unwrap();
    let key = FileKey::from_bytes([3; 32]);
    let count = 2 * BATCH_RECORDS + 2;
    let id = ObjectId::new([4; 32]);
    let mut writer = store.resume(id).unwrap();
    for record in sealed(&key, (count * RECORD_BYTES) as u64, count) {
        writer.append(&record).unwrap();
    }
    assert_eq!(writer.sync().unwrap(), Durability::Durable);
    drop(writer);
    assert!(store.remove(id).is_err(), "the second batch fails");
    assert_eq!(
        store.resume(id).unwrap().len().unwrap().bytes(),
        ((count - BATCH_RECORDS) * RECORD_BYTES) as u64,
        "one batch went, from the end"
    );
    store.remove(id).unwrap();
    assert_eq!(store.list().unwrap().len(), 0);
    assert_eq!(
        disk.seen.load(Ordering::SeqCst),
        2 + 3,
        "each removal deletes a batch per transaction, then finds none left"
    );
    let raw = home.raw_for_test().unwrap();
    let left: i64 = raw
        .query_row("SELECT count(*) FROM ext_files_record_bytes", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(left, 0, "no record's bytes outlive its row");
}

/// A writer commits its records a batch at a time: a crash between two
/// commits keeps every record up to the last one, and the copy resumes
/// there.
#[test]
fn a_crash_between_batches_resumes_from_the_last_commit() {
    let directory = vor_test_fixtures::vault_directory();
    let home = vor_test_fixtures::extension_home(directory.path(), 76);
    let key = FileKey::from_bytes([6; 32]);
    let count = BATCH_RECORDS + 3;
    let records = sealed(&key, (count * RECORD_BYTES) as u64, count);
    let id = ObjectId::new([7; 32]);
    {
        let store = VaultObjects::open(&home, Arc::new(SystemDisk)).unwrap();
        let mut writer = store.resume(id).unwrap();
        for record in &records {
            writer.append(record).unwrap();
        }
        assert_eq!(writer.len().unwrap().bytes(), (count * RECORD_BYTES) as u64);
        // The process ends here, its last records never committed.
    }
    let store = VaultObjects::open(&home, Arc::new(SystemDisk)).unwrap();
    let mut writer = store.resume(id).unwrap();
    assert_eq!(
        writer.len().unwrap().bytes(),
        (BATCH_RECORDS * RECORD_BYTES) as u64,
        "the committed batch is kept"
    );
    let mut kept = vec![0; BATCH_RECORDS * RECORD_BYTES];
    writer.read_exact(&mut kept).unwrap();
    let expected: Vec<u8> = records[..BATCH_RECORDS]
        .iter()
        .flat_map(|record| record.as_bytes().to_vec())
        .collect();
    assert_eq!(kept, expected);
    for record in &records[BATCH_RECORDS..] {
        writer.append(record).unwrap();
    }
    writer.sync().unwrap();
    drop(writer);
    let mut whole = Vec::new();
    store
        .read(id, ObjectOffset::ZERO)
        .unwrap()
        .read_to_end(&mut whole)
        .unwrap();
    assert_eq!(whole.len(), count * RECORD_BYTES);
}

/// A home keeps the records of every file it stores inside its vault's
/// database: importing a file adds no file to the home, and the database
/// holds each record of the file's padded layout.
#[test]
fn a_home_keeps_file_records_inside_its_vault_database() {
    use vor_files::{
        cancel::Cancel,
        payload::FileName,
        store::{Import, StoreGate},
    };
    let directory = vor_test_fixtures::vault_directory();
    let home = vor_test_fixtures::extension_home(directory.path(), 77);
    let devices = common::devices(1);
    let device = devices[0].id();
    let gate = StoreGate::open(
        &home,
        device,
        common::Roster::new(&[device].into()),
        Arc::new(SystemDisk),
    )
    .unwrap();
    let data = vec![0x5a; 3 * vor_files::record::CHUNK_BYTES + 9];
    gate.import(
        &mut data.as_slice(),
        Import {
            name: FileName::new("kept inside".into()).unwrap(),
            size: FileSize::new(data.len() as u64).unwrap(),
            copy: common::fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(77)),
        },
        &Cancel::default(),
        &|_| {},
    )
    .unwrap();
    drop(gate);
    assert_metadata_only(directory.path(), &home);
    let raw = home.raw_for_test().unwrap();
    let records: u64 = raw
        .query_row("SELECT count(*) FROM ext_files_records", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        records,
        Layout::new(FileSize::new(data.len() as u64).unwrap())
            .records()
            .get(),
        "every record of the padded layout, and nothing else"
    );
}

/// Each vault's records live only in that vault's database, under that
/// vault's key: a file one vault stores leaves another vault's database,
/// beside it or elsewhere, without a record of it.
#[test]
fn each_vaults_records_live_only_in_that_vaults_database() {
    use vor_files::{
        cancel::Cancel,
        payload::FileName,
        store::{Import, StoreGate},
    };
    let (one, other) = (
        vor_test_fixtures::vault_directory(),
        vor_test_fixtures::vault_directory(),
    );
    let (home, other_home) = (
        vor_test_fixtures::extension_home(one.path(), 78),
        vor_test_fixtures::extension_home(other.path(), 79),
    );
    let devices = common::devices(1);
    let device = devices[0].id();
    let open = |home| {
        StoreGate::open(
            home,
            device,
            common::Roster::new(&[device].into()),
            Arc::new(SystemDisk),
        )
        .unwrap()
    };
    let gate = open(&home);
    drop(open(&other_home));
    gate.import(
        &mut &b"one vault's file"[..],
        Import {
            name: FileName::new("mine".into()).unwrap(),
            size: FileSize::new(16).unwrap(),
            copy: common::fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(78)),
        },
        &Cancel::default(),
        &|_| {},
    )
    .unwrap();
    assert_eq!(vor_files::test_utils::stored_objects(&home).len(), 1);
    assert_eq!(
        vor_files::test_utils::stored_objects(&other_home),
        Vec::<Vec<u8>>::new(),
        "the other vault holds no record of it"
    );
    assert!(
        vor_test_fixtures::extension_home(other.path(), 78)
            .raw_for_test()
            .is_err(),
        "the other vault's database opens only under its own key"
    );
}
