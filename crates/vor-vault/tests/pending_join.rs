use vor_ids::GroupId;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_vault::{
    local::{LocalVault, LocalVaultStatus},
    location::Homes,
    Vault,
};

fn password(text: &str) -> vor_keys::Password {
    vor_keys::Password::new(text.to_owned()).unwrap()
}

/// The one vault directory in a storage folder.
fn only_vault(root: &std::path::Path) -> std::path::PathBuf {
    let mut vaults = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_dir());
    let vault = vaults.next().unwrap();
    assert!(vaults.next().is_none());
    vault
}

/// Make every membership update in the joined vault under `root` fail at the
/// SQL boundary production uses, until the returned connection drops the
/// trigger.
fn fail_installs(root: &std::path::Path, group: GroupId) -> rusqlite::Connection {
    let (database, key, found) = Homes::for_test(root.to_owned())
        .find_shared_for_test(&password("test password"))
        .unwrap()
        .expect("the home joins a shared vault");
    assert_eq!(database.parent(), Some(only_vault(root).as_path()));
    assert_eq!(found, group);
    let fault = raw_store(database, &key, group).unwrap();
    FaultPoint::MembershipState.arm(&fault).unwrap();
    fault
}

/// A device in `home` joins through a invitation of `owner`'s, then
/// locks: its pending join opens only with its password. Returns the
/// request it keeps.
fn join_and_lock(home: &Homes, owner: &mut Vault) -> vor_crypto::pairing::SignedAccessRequest {
    let invitation = owner
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let mut local = home
        .join_for_test(
            &vor_vault::location::Place::ThisComputer,
            &password("test password"),
            &invitation,
            vor_test_fixtures::provider(1502, "pending-join", &vor_test_fixtures::clock()),
        )
        .unwrap();
    assert_eq!(local.status(), LocalVaultStatus::Joining);
    assert!(local.view().member().is_none());
    assert!(local.lease().is_err());
    let request = local.view().joining().unwrap().request().clone();
    local.lock();
    assert!(local.view().joining().is_none());
    assert!(home
        .unlock_shared_for_test(
            &password("wrong password"),
            vor_test_fixtures::provider(1503, "pending-join", &vor_test_fixtures::clock())
        )
        .is_err());
    request
}

/// A member's retried grant is acknowledged while the grant is the same,
/// a changed grant never is, and after its removal a retried grant restores
/// nothing.
fn retried_grants_restore_nothing(
    local: &mut LocalVault,
    owner: &mut Vault,
    grant: &vor_crypto::pairing::SignedAccessGrant,
    device: vor_ids::DeviceKey,
) {
    let contact = local
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .dial_candidates(owner.device_id().unwrap())
        .unwrap()[0]
        .clone();
    // The contact's Noise key is the one the owner's handshake proves.
    vor_test_fixtures::connect(&mut local.state().member().unwrap(), owner).unwrap();
    assert_eq!(
        contact.address(),
        owner
            .access()
            .unwrap()
            .service_plan()
            .unwrap()
            .current()
            .address()
    );
    local
        .state()
        .member()
        .unwrap()
        .confirm_access(grant)
        .unwrap();
    let mut altered = grant.encode();
    *altered.last_mut().unwrap() ^= 1;
    let altered = vor_crypto::pairing::SignedAccessGrant::decode(&altered).unwrap();
    assert!(
        local
            .state()
            .member()
            .unwrap()
            .confirm_access(&altered)
            .is_err(),
        "a different grant is never a successful retry"
    );
    vor_test_fixtures::remove(owner, device);
    // A retried grant restores nothing: the owner admits no removed device.
    local
        .state()
        .member()
        .unwrap()
        .confirm_access(grant)
        .unwrap();
    assert!(vor_test_fixtures::sweep(&mut local.state().member().unwrap(), owner).is_err());
}

#[test]
fn pending_join_is_password_locked_and_installs_atomically_after_restart() {
    let dir = vor_test_fixtures::vault_directory();
    let group = GroupId::from_bytes([71; 32]);
    let owner_key = vor_test_fixtures::test_master_key_arc();
    let mut owner = Vault::create(
        &dir.path().join("owner.db"),
        owner_key,
        vor_test_fixtures::identity(
            group,
            vor_test_fixtures::provider(1501, "pending-join", &vor_test_fixtures::clock()),
        ),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let home = Homes::for_test(dir.path().join(".vor"));
    let request = join_and_lock(&home, &mut owner);
    let mut local = home
        .unlock_shared_for_test(
            &password("test password"),
            vor_test_fixtures::provider(1504, "pending-join", &vor_test_fixtures::clock()),
        )
        .unwrap();
    assert_eq!(
        local.view().joining().unwrap().request().encode(),
        request.encode()
    );
    let lease = local.join_lease().unwrap();
    let vor_vault::pairing::AccessPoll::Granted(grant) =
        vor_test_fixtures::approve_local(&mut owner, &mut local, &lease).unwrap()
    else {
        panic!("a invitation admits")
    };
    let fault = fail_installs(&dir.path().join(".vor"), group);
    assert!(local
        .state()
        .joining()
        .unwrap()
        .install_access(&grant)
        .is_err());
    assert_eq!(local.status(), LocalVaultStatus::Joining);
    assert_eq!(
        local.view().joining().unwrap().request().encode(),
        request.encode()
    );
    drop(local);
    FaultPoint::MembershipState.disarm(&fault).unwrap();
    drop(fault);
    let mut local = home
        .unlock_shared_for_test(
            &password("test password"),
            vor_test_fixtures::provider(1505, "pending-join", &vor_test_fixtures::clock()),
        )
        .unwrap();
    local
        .state()
        .joining()
        .unwrap()
        .install_access(&grant)
        .unwrap();
    assert_eq!(local.status(), LocalVaultStatus::Unlocked);
    assert!(local.view().joining().is_none());
    let device = local.view().member().unwrap().device_id().unwrap();
    assert_eq!(local.view().member().unwrap().epoch(), owner.epoch());
    assert!(
        local
            .state()
            .member()
            .unwrap()
            .confirm_access(&grant)
            .is_ok(),
        "lost-response retry acknowledges the same grant"
    );
    drop(local);
    let mut local = home
        .unlock_shared_for_test(
            &password("test password"),
            vor_test_fixtures::provider(1506, "pending-join", &vor_test_fixtures::clock()),
        )
        .unwrap();
    assert_eq!(local.status(), LocalVaultStatus::Unlocked);
    assert_eq!(local.view().member().unwrap().device_id().unwrap(), device);
    retried_grants_restore_nothing(&mut local, &mut owner, &grant, device);
}
