//! A stolen copy of a member's device, pulling from the owner after the
//! owner applied a refresh of that device which only the original holds:
//! the production pull's receive meets the overtaking commit and consumes
//! the copy's engine, leaving the vault a copy that leases nothing.
#[path = "support/attempt.rs"]
mod support;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use support::attempt;
use tokio::sync::Mutex;
use vor_core::vault::MemberAccess;
use vor_onion::{MockNetwork, StallRule};
use vor_test_fixtures::link::{End, Ends, Link};
use vor_vault::{
    connection::PeerFrame,
    local::{LocalVault, LocalVaultError, LocalVaultStatus},
    refresh::{Refreshed, KEY_REFRESH_INTERVAL_SECONDS},
    Vault,
};

const GROUP: vor_ids::GroupId = vor_ids::GroupId::from_bytes([79; 32]);

fn path(directory: &Path, name: &str) -> PathBuf {
    directory.join(format!("{name}.db"))
}

/// Everything `from` exports to `to`, over a connection that ends just
/// before `from` would end its export, so the owner's end-of-exchange
/// refresh batch does not run.
fn send(from: &mut Vault, to: &mut Vault) {
    let mut link = Link::open(from, to).unwrap();
    let end = link
        .intercept(&mut Ends { a: from, b: to }, End::A, |frame| {
            matches!(frame, PeerFrame::End { .. })
        })
        .unwrap();
    assert!(end.is_some(), "the export ended");
}

#[tokio::test(start_paused = true)]
async fn a_copy_overtaken_by_its_device_s_refresh_ends_in_the_production_pull() {
    let clock = vor_test_fixtures::clock();
    let directory = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let provider = |label: &str| vor_test_fixtures::provider(7900, label, &clock);
    let day = || assert!(clock.advance(Duration::from_secs(KEY_REFRESH_INTERVAL_SECONDS)));
    let mut owner = Vault::create(
        &path(directory.path(), "owner"),
        key.clone(),
        vor_test_fixtures::identity(GROUP, provider("owner")),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let mut writer = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::ReadWrite,
        &path(directory.path(), "writer"),
        provider("writer"),
        provider("writer-open"),
    );
    vor_test_fixtures::owner_catch_up(&mut owner, &mut writer);
    for vault in [&mut owner, &mut writer] {
        assert_eq!(vault.refresh_keys().unwrap(), Refreshed::NotDue);
    }
    day();
    // A stolen copy of the writer's whole store, with its key, meets the
    // owner on its first day, before any refresh is due.
    let stolen = path(directory.path(), "stolen");
    std::fs::copy(path(directory.path(), "writer"), &stolen).unwrap();
    let mut copy = Vault::open(&stolen, GROUP, key.clone(), provider("thief")).unwrap();
    assert!(clock.rewind(Duration::from_secs(KEY_REFRESH_INTERVAL_SECONDS)));
    vor_test_fixtures::sync(&mut owner, &mut copy).unwrap();
    day();
    assert!(matches!(
        writer.refresh_keys().unwrap(),
        Refreshed::Queued { .. }
    ));
    send(&mut writer, &mut owner);
    owner.refresh_keys().unwrap();
    drop((owner, copy));
    let open = |name: &str, label: &str| {
        let mut local = LocalVault::at(&path(directory.path(), name), GROUP);
        local
            .state()
            .locked()
            .unwrap()
            .unlock(key.clone(), provider(label))
            .unwrap();
        Arc::new(Mutex::new(local))
    };
    let owner = open("owner", "owner-reopen");
    let copy = open("stolen", "thief-reopen");
    let (served, device) = {
        let (owner, copy) = (owner.lock().await, copy.lock().await);
        let owner = owner.view().member().unwrap();
        (
            vor_test_fixtures::reach(copy.view().member().unwrap(), owner).unwrap(),
            owner.device_id().unwrap(),
        )
    };
    let held = copy.lock().await.lease().unwrap();
    let network = MockNetwork::new();
    let (out, inbound) = vor_test_fixtures::pipe(&network, network.dial_port(2).as_ref(), 1).await;
    let rule = StallRule::default();
    let (pulled, _) = tokio::join!(
        attempt(&copy, out, device, rule),
        vor_gossip::serve(&owner, inbound, served, rule),
    );
    assert!(
        matches!(pulled, Err(LocalVaultError::Copied)),
        "{pulled:?}; local state: {:?}",
        copy.lock().await.status()
    );
    let mut copy = copy.lock().await;
    assert_eq!(copy.status(), LocalVaultStatus::Copied);
    assert!(matches!(copy.lease(), Err(LocalVaultError::Copied)));
    // A lease taken before the copy was found says so, not that the
    // session expired.
    assert!(matches!(
        copy.engine_for(&held).err(),
        Some(LocalVaultError::Copied)
    ));
    assert!(copy.view().member().is_none(), "the engine is gone");
}
