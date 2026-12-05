//! Periodic key refresh through the membership queue: members queue a
//! refresh about daily, read-only members included; it reaches the owner
//! like any request, and the owner commits every queued refresh in one
//! batch at most daily. A refresh the owner can no longer apply ends in a
//! rejection, and its requester queues another.
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use vor_core::vault::MemberAccess;
use vor_crypto::membership::MembershipAction;
use vor_sim::Clock;
use vor_test_fixtures::link::{End, Ends, Link};
use vor_vault::{
    connection::{PeerError, PeerFrame},
    refresh::{Refreshed, KEY_REFRESH_INTERVAL_SECONDS},
    Vault, VaultError,
};

const GROUP: vor_ids::GroupId = vor_ids::GroupId::from_bytes([77; 32]);

struct World {
    clock: Arc<Clock>,
    directory: vor_test_fixtures::TemporaryStorageDir,
    owner: Vault,
    writer: Vault,
    reader: Vault,
}

fn path(directory: &Path, name: &str) -> PathBuf {
    directory.join(format!("{name}.db"))
}

fn world() -> World {
    let clock = vor_test_fixtures::clock();
    let key = vor_test_fixtures::test_master_key_arc();
    let directory = vor_test_fixtures::vault_directory();
    let mut owner = Vault::create(
        &path(directory.path(), "owner"),
        key.clone(),
        vor_test_fixtures::identity(GROUP, vor_test_fixtures::provider(7700, "owner", &clock)),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let writer = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::ReadWrite,
        &path(directory.path(), "writer"),
        vor_test_fixtures::provider(7700, "writer", &clock),
        vor_test_fixtures::provider(7700, "writer-open", &clock),
    );
    let reader = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::ReadOnly,
        &path(directory.path(), "reader"),
        vor_test_fixtures::provider(7700, "reader", &clock),
        vor_test_fixtures::provider(7700, "reader-open", &clock),
    );
    let mut world = World {
        clock,
        directory,
        owner,
        writer,
        reader,
    };
    vor_test_fixtures::owner_catch_up(&mut world.owner, &mut world.writer);
    vor_test_fixtures::owner_catch_up(&mut world.owner, &mut world.reader);
    // Every device's keys are fresh when it creates or joins the vault.
    for vault in [&mut world.owner, &mut world.writer, &mut world.reader] {
        assert_eq!(vault.refresh_keys().unwrap(), Refreshed::NotDue);
    }
    day(&world.clock);
    world
}

/// Everything `from` exports to `to` at their shared epoch, over a
/// connection that ends just before `from` would end its export, so the
/// owner's end-of-exchange refresh batch does not run.
fn send(from: &mut Vault, to: &mut Vault) {
    let mut link = Link::open(from, to).unwrap();
    let end = link
        .intercept(&mut Ends { a: from, b: to }, End::A, |frame| {
            matches!(frame, PeerFrame::End { .. })
        })
        .unwrap();
    assert!(end.is_some(), "the export ended");
}

/// One member's whole exchange with the owner: it catches up, then a sweep
/// at the shared epoch.
fn sync(owner: &mut Vault, member: &mut Vault) {
    vor_test_fixtures::sync(owner, member).unwrap();
}

fn day(clock: &Clock) {
    assert!(clock.advance(Duration::from_secs(KEY_REFRESH_INTERVAL_SECONDS)));
}

fn queued(refreshed: Refreshed) -> vor_crypto::membership::MembershipRequestId {
    match refreshed {
        Refreshed::Queued { request } => request,
        other => panic!("expected a queued refresh, got {other:?}"),
    }
}

fn refreshes(vault: &Vault) -> usize {
    vault
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .iter()
        .filter(|request| matches!(request.action(), MembershipAction::Refresh(_)))
        .count()
}

#[test]
fn members_queue_daily_refreshes_and_the_owner_commits_them_in_one_batch() {
    let World {
        clock,
        directory: _directory,
        mut owner,
        mut writer,
        mut reader,
    } = world();
    assert_eq!(
        reader.access_level().unwrap(),
        vor_core::vault::AccessLevel::Member(MemberAccess::ReadOnly)
    );
    let written = queued(writer.refresh_keys().unwrap());
    let read = queued(reader.refresh_keys().unwrap());
    // One refresh at a time: the queued one is still pending.
    assert_eq!(writer.refresh_keys().unwrap(), Refreshed::NotDue);
    send(&mut writer, &mut owner);
    send(&mut reader, &mut owner);
    assert_eq!(refreshes(&owner), 2);

    let epoch = owner.epoch().get();
    let Refreshed::Committed {
        epoch: next,
        applied,
    } = owner.refresh_keys().unwrap()
    else {
        panic!("the owner commits its first batch at once");
    };
    assert_eq!(next.get(), epoch + 1);
    let mut expected = vec![written, read];
    expected.sort_unstable();
    let mut applied = applied;
    applied.sort_unstable();
    assert_eq!(applied, expected);
    assert_eq!(refreshes(&owner), 0);

    sync(&mut owner, &mut writer);
    sync(&mut owner, &mut reader);
    for member in [&writer, &reader] {
        assert_eq!(member.epoch().get(), owner.epoch().get());
        assert!(member
            .access()
            .unwrap()
            .pending_membership()
            .unwrap()
            .is_empty());
    }
    assert_eq!(
        owner.membership_view().unwrap().members.len(),
        3,
        "a refresh changes no one's membership"
    );
    for vault in [&mut owner, &mut writer, &mut reader] {
        assert_eq!(vault.refresh_keys().unwrap(), Refreshed::NotDue);
    }

    // A day later each member refreshes again, and so does the owner.
    day(&clock);
    queued(writer.refresh_keys().unwrap());
    send(&mut writer, &mut owner);
    assert!(matches!(
        owner.refresh_keys().unwrap(),
        Refreshed::Committed { applied, .. } if applied.len() == 1
    ));
    sync(&mut owner, &mut writer);
    assert_eq!(writer.epoch().get(), owner.epoch().get());
    assert!(writer
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
}

#[test]
fn the_owner_commits_at_most_one_refresh_batch_a_day() {
    let World {
        clock,
        directory: _directory,
        mut owner,
        mut writer,
        ..
    } = world();
    assert!(matches!(
        owner.refresh_keys().unwrap(),
        Refreshed::Committed { applied, .. } if applied.is_empty()
    ));
    vor_test_fixtures::owner_catch_up(&mut owner, &mut writer);
    queued(writer.refresh_keys().unwrap());
    send(&mut writer, &mut owner);
    assert!(clock.advance(Duration::from_secs(KEY_REFRESH_INTERVAL_SECONDS - 1)));
    assert_eq!(owner.refresh_keys().unwrap(), Refreshed::NotDue);
    assert_eq!(refreshes(&owner), 1, "the refresh waits for the next batch");
    assert!(clock.advance(Duration::from_secs(1)));
    assert!(matches!(
        owner.refresh_keys().unwrap(),
        Refreshed::Committed { applied, .. } if applied.len() == 1
    ));
}

#[test]
fn a_refresh_staled_by_another_commit_is_declined_and_queued_again() {
    let World {
        directory: _directory,
        mut owner,
        mut writer,
        mut reader,
        ..
    } = world();
    // The owner's own refresh makes it wait a day for the next batch.
    owner.refresh_keys().unwrap();
    vor_test_fixtures::owner_catch_up(&mut owner, &mut writer);
    vor_test_fixtures::owner_catch_up(&mut owner, &mut reader);
    queued(writer.refresh_keys().unwrap());
    let declined = queued(reader.refresh_keys().unwrap());
    send(&mut reader, &mut owner);
    send(&mut writer, &mut owner);
    assert_eq!(refreshes(&owner), 2);
    // Removing the writer moves the epoch past the reader's refresh, and the
    // writer's refresh never applies.
    vor_test_fixtures::remove(&mut owner, writer.device_id().unwrap());
    assert_eq!(owner.refresh_keys().unwrap(), Refreshed::NotDue);
    assert_eq!(refreshes(&owner), 0, "both refreshes end in a rejection");

    // A declined refresh is due again at once: the exchange that brings
    // the rejection restarts the reader's snapshot, which queues a new
    // refresh that travels in the same exchange.
    sync(&mut owner, &mut reader);
    let pending = reader.access().unwrap().pending_membership().unwrap();
    assert_eq!(pending.len(), 1);
    assert_ne!(pending[0].id(), declined);
    assert_eq!(refreshes(&owner), 1);
}

#[test]
fn a_queued_refresh_survives_a_restart() {
    let World {
        clock,
        directory,
        mut owner,
        writer,
        ..
    } = world();
    let mut writer = writer;
    queued(writer.refresh_keys().unwrap());
    drop(writer);
    let mut writer = Vault::open(
        &path(directory.path(), "writer"),
        GROUP,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::provider(7700, "writer-restarted", &clock),
    )
    .unwrap();
    assert_eq!(writer.refresh_keys().unwrap(), Refreshed::NotDue);
    send(&mut writer, &mut owner);
    assert!(matches!(
        owner.refresh_keys().unwrap(),
        Refreshed::Committed { applied, .. } if applied.len() == 1
    ));
    sync(&mut owner, &mut writer);
    assert_eq!(writer.epoch().get(), owner.epoch().get());
    assert!(writer
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
}

#[test]
fn a_device_copied_before_its_refresh_cannot_follow_the_commit_that_applies_it() {
    let World {
        clock,
        directory,
        mut owner,
        mut writer,
        mut reader,
    } = world();
    // A stolen copy of the writer's whole store, with its key.
    let stolen = path(directory.path(), "stolen");
    std::fs::copy(path(directory.path(), "writer"), &stolen).unwrap();
    let mut copy = Vault::open(
        &stolen,
        GROUP,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::provider(7700, "thief", &clock),
    )
    .unwrap();
    // Until the refresh commit, the copy reads what the writer reads. It
    // meets the owner on the copy's first day, before any refresh is due.
    let before = owner
        .write(
            &vor_test_fixtures::clock::path("before"),
            vor_core::vault::EntryContent::Value(
                vor_core::vault::EntryValue::new(b"earlier".to_vec()).unwrap(),
            ),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    assert!(clock.rewind(Duration::from_secs(KEY_REFRESH_INTERVAL_SECONDS)));
    sync(&mut owner, &mut copy);
    day(&clock);
    assert!(copy.access().unwrap().reveal(before).is_ok());
    queued(writer.refresh_keys().unwrap());
    send(&mut writer, &mut owner);
    owner.refresh_keys().unwrap();
    sync(&mut owner, &mut reader);
    // The commit that applies the writer's refresh is the copy's dead end:
    // the receive that meets it ends the copy, whose holder drops it.
    assert!(matches!(
        vor_test_fixtures::sync(&mut owner, &mut copy),
        Err(PeerError::Vault(VaultError::Copied))
    ));
    drop(copy);
    let revision = owner
        .write(
            &vor_test_fixtures::clock::path("after"),
            vor_core::vault::EntryContent::Value(
                vor_core::vault::EntryValue::new(b"later".to_vec()).unwrap(),
            ),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    sync(&mut owner, &mut reader);
    assert!(reader.access().unwrap().reveal(revision).is_ok());
    // The mark is durable: the copy never opens again.
    assert!(matches!(
        Vault::open(
            &stolen,
            GROUP,
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::provider(7700, "thief-again", &clock),
        ),
        Err(VaultError::Copied)
    ));
    sync(&mut owner, &mut writer);
    assert!(writer.access().unwrap().reveal(revision).is_ok());
}

#[test]
fn a_refresh_settles_only_through_the_refresh_batch() {
    let World {
        directory: _directory,
        mut owner,
        mut writer,
        ..
    } = world();
    let id = queued(writer.refresh_keys().unwrap());
    send(&mut writer, &mut owner);
    let vor_crypto::membership::MembershipRequestId::Refresh(digest) = id else {
        panic!("a refresh request");
    };
    assert!(vor_test_fixtures::approve_in(
        &mut owner,
        &[vor_vault::approve::Ask::Removal(
            vor_crypto::membership::RemovalId::from_bytes(digest.to_bytes())
        )]
    )
    .is_err());
    assert_eq!(refreshes(&owner), 1);
}

#[test]
fn backup_during_a_queued_refresh_resumes_the_same_request() {
    let World {
        clock,
        directory,
        mut owner,
        mut writer,
        ..
    } = world();
    let request = queued(writer.refresh_keys().unwrap());
    let key = vor_test_fixtures::test_master_key_arc();
    let backup = writer.recovery_checkpoint(&key).unwrap();
    let backup =
        vor_vault::recovery::MemberRecovery::from_bytes(backup.as_bytes().to_vec()).unwrap();
    drop(writer);
    let restored = backup
        .restore(
            &key,
            vor_test_fixtures::provider(7700, "backup-refresh", &clock),
        )
        .unwrap();
    let mut writer =
        Vault::restore_member(&path(directory.path(), "restored-refresh"), key, restored).unwrap();
    assert_eq!(
        writer.access().unwrap().pending_membership().unwrap()[0].id(),
        request
    );
    assert_eq!(writer.refresh_keys().unwrap(), Refreshed::NotDue);
    send(&mut writer, &mut owner);
    assert!(
        matches!(owner.refresh_keys().unwrap(), Refreshed::Committed { applied, .. } if applied == vec![request])
    );
    sync(&mut owner, &mut writer);
    assert_eq!(writer.epoch(), owner.epoch());
    assert!(writer
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    // A settled request and its receipt must also survive without becoming pending again.
    let key = vor_test_fixtures::test_master_key_arc();
    let settled = writer.recovery_checkpoint(&key).unwrap();
    drop(writer);
    let restored = settled
        .restore(
            &key,
            vor_test_fixtures::provider(7700, "settled-refresh", &clock),
        )
        .unwrap();
    let mut writer =
        Vault::restore_member(&path(directory.path(), "settled-refresh"), key, restored).unwrap();
    assert!(writer
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    assert_eq!(writer.refresh_keys().unwrap(), Refreshed::NotDue);
    day(&clock);
    queued(writer.refresh_keys().unwrap());
}
