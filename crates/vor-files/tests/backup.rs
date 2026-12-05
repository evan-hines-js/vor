#[allow(dead_code)] // Shared fixtures also serve the transport suites.
mod common;
use std::{collections::BTreeSet, io::Read, sync::Arc};
use vor_files::{
    agent::{FileAgent, Offer},
    cancel::Cancel,
    payload::FileName,
    record::FileSize,
    store::NewCopy,
    test_utils,
    transfer::SystemDisk,
};
use vor_vault::backup::{Part, Verified, Writer};

#[test]
fn captured_database_and_attachment_reopen_at_a_different_location() {
    roundtrip(false);
}

/// The records of a stored file travel inside the backup's database, and a
/// restored home checks each copy before it is published: one whose
/// records do not authenticate refuses the restore.
#[test]
fn a_restored_copy_that_does_not_check_refuses_the_restore() {
    roundtrip(true);
}

/// Back up a private vault holding one file, restore it elsewhere, damaged
/// as `damage` asks, and read the file back.
fn roundtrip(damage: bool) {
    let original = vor_test_fixtures::vault_directory();
    let restored = vor_test_fixtures::vault_directory();
    let provider = || vor_test_fixtures::provider(9331, "backup", &vor_test_fixtures::clock());
    let root = vor_test_fixtures::test_master_key_arc();
    let mut local = vor_vault::local::LocalVault::create(
        &original.path().join("vault"),
        root.clone(),
        vor_test_fixtures::authority_root(),
        provider(),
    )
    .unwrap();
    let group = local.group_id();
    let home = local.extension_home().unwrap();
    let members = [local.view().member().unwrap().access().unwrap().device()].into();
    let view = common::Roster::new(&members);
    let agent = FileAgent::open(
        &home,
        &local.view().member().unwrap().access().unwrap(),
        view.clone(),
        Arc::new(SystemDisk),
    )
    .unwrap();
    let data = vec![42; 150_000];
    let descriptor = attach(&agent, &mut local, &data);
    let staging = vor_test_fixtures::vault_directory();
    let directory = vor_fs::create_storage_dir_all(staging.path()).unwrap();
    agent
        .snapshot_storage(
            local.view().member().unwrap(),
            &directory,
            vor_fs::FileName::new("vault").unwrap(),
            &Cancel::default(),
        )
        .unwrap();
    local
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("later"),
            vor_core::vault::EntryContent::Value(
                vor_core::vault::EntryValue::new(b"\"later\"".to_vec()).unwrap(),
            ),
            &BTreeSet::new(),
        )
        .unwrap();
    let restored_home = vor_vault::extension::ExtensionHome::at_for_test(
        &restored.path().join("vault"),
        &root,
        group,
    );
    let mut archive = make_archive(&staging, &root, group);
    assert_eq!(
        archive.parts().collect::<Vec<_>>(),
        vec![Part::PrivateDatabase],
        "the file's records ride inside the database"
    );
    let mut database = vor_fs::create_new_owner_file(&restored.path().join("vault")).unwrap();
    archive.copy(Part::PrivateDatabase, &mut database).unwrap();
    drop(database);
    if damage {
        let [(copy, bytes)] = &test_utils::stored_copies(&restored_home)[..] else {
            panic!("one stored copy")
        };
        let mut record = bytes[..vor_files::record::RECORD_BYTES].to_vec();
        record[3] ^= 1;
        test_utils::replace_record(&restored_home, *copy, 0, &record);
        assert!(matches!(
            vor_files::backup::restore_objects(
                &restored_home,
                Arc::new(SystemDisk),
                &Cancel::default()
            ),
            Err(vor_files::store::StoreError::Record(_))
        ));
        return;
    }
    read_back(
        &restored_home,
        &restored.path().join("vault"),
        group,
        root,
        view,
        &descriptor,
        &data,
    );
}

/// Restore the copies in `home`, whose vault database is at `database`,
/// then open the vault and read the file `descriptor` names: it is `data`.
fn read_back(
    restored_home: &vor_vault::extension::ExtensionHome,
    database: &std::path::Path,
    group: vor_ids::GroupId,
    root: Arc<vor_keys::MasterKey>,
    view: Arc<common::Roster>,
    descriptor: &vor_files::payload::UnboundDescriptor,
    data: &[u8],
) {
    let provider = || vor_test_fixtures::provider(9331, "backup", &vor_test_fixtures::clock());
    vor_files::backup::restore_objects(restored_home, Arc::new(SystemDisk), &Cancel::default())
        .unwrap();
    let vault = vor_vault::Vault::open(database, group, root, provider()).unwrap();
    let restored_agent = FileAgent::open(
        restored_home,
        &vault.access().unwrap(),
        view,
        Arc::new(SystemDisk),
    )
    .unwrap();
    let rows = vault.access().unwrap().directory().unwrap();
    assert_eq!(rows.len(), 1, "the later entry is not part of the snapshot");
    let mut received = Vec::new();
    restored_agent
        .stored_source(descriptor)
        .unwrap()
        .into_reader()
        .read_to_end(&mut received)
        .unwrap();
    assert_eq!(received, data);
}

fn attach(
    agent: &FileAgent,
    local: &mut vor_vault::local::LocalVault,
    data: &[u8],
) -> vor_files::payload::UnboundDescriptor {
    let pending = agent
        .share(
            &mut &data[..],
            Offer::new(
                FileName::new("private attachment.bin".into()).unwrap(),
                FileSize::new(data.len() as u64).unwrap(),
            ),
            NewCopy::draw(&local.view().member().unwrap().access().unwrap()).unwrap(),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    let descriptor = vor_files::payload::UnboundDescriptor::clone(&pending);
    agent
        .publish(
            &mut local.state().member().unwrap(),
            &vor_test_fixtures::clock::path("attachment"),
            &BTreeSet::new(),
            vec![pending],
            &test_utils::attached,
            None,
        )
        .unwrap();
    descriptor
}

/// Build the archive from the captured database, then reopen it elsewhere
/// through its password header before restoring it.
fn make_archive(
    staging: &vor_test_fixtures::TemporaryStorageDir,
    root: &vor_keys::MasterKey,
    group: vor_ids::GroupId,
) -> Verified<std::fs::File> {
    let provider = vor_test_fixtures::provider(9332, "archive", &vor_test_fixtures::clock());
    let password = vor_keys::Password::new("backup password".into()).unwrap();
    let header =
        vor_keys::header::VaultHeader::create(&password, root, group, &mut provider.rng()).unwrap();
    let output = tempfile::NamedTempFile::new_in(staging.path()).unwrap();
    let relocated = output.path().with_extension("relocated");
    let writer = Writer::new(output, &header, group)
        .unwrap()
        .append(
            Part::PrivateDatabase,
            &mut std::fs::File::open(staging.path().join("vault")).unwrap(),
        )
        .unwrap();
    let output = writer.finish(root, &mut provider.rng()).unwrap();
    let mut source = output.persist_noclobber(relocated).unwrap();
    let opening = vor_vault::backup::header(&mut source)
        .unwrap()
        .open(&password)
        .unwrap();
    let vor_keys::header::Opening::Unlocked(unlocked) = opening else {
        panic!("password-only fixture")
    };
    Verified::open(source, &unlocked.master, unlocked.vault).unwrap()
}

/// Locking the vault closes its file store while the agent is still held,
/// as a download task holds it: every later step answers that the store is
/// closed.
#[test]
fn locking_the_vault_closes_its_file_store_whoever_holds_the_agent() {
    let directory = vor_test_fixtures::vault_directory();
    let mut local = vor_vault::local::LocalVault::create(
        &directory.path().join("vault"),
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(9332, "lock", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let home = local.extension_home().unwrap();
    let members = [local.view().member().unwrap().access().unwrap().device()].into();
    let agent = FileAgent::open(
        &home,
        &local.view().member().unwrap().access().unwrap(),
        common::Roster::new(&members),
        Arc::new(SystemDisk),
    )
    .unwrap();
    drop(home);
    let file = vor_files::payload::SharedFileId::new([5; 32]);
    assert!(!agent.holds(file).unwrap());
    local.lock();
    assert!(matches!(
        agent.holds(file),
        Err(vor_files::agent::AgentError::Store(
            vor_files::store::StoreError::Closed
        ))
    ));
}
