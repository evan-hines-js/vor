//! After a join, both devices keep the same join code with a verification
//! status of their own. Every invitation admits its joiner only once the owner
//! marks the code verified.
use vor_ids::GroupId;
use vor_test_fixtures::{local_poll, test_master_key_arc};
use vor_vault::{
    local::LocalVault,
    members::{JoinVerification, VerificationStatus},
    pairing::AccessPoll,
    Vault,
};

thread_local! {
    /// The one clock every device of a test reads.
    static CLOCK: std::sync::Arc<vor_sim::Clock> = vor_test_fixtures::clock();
}

fn provider(label: &str) -> vor_crypto::Provider {
    CLOCK.with(|clock| vor_test_fixtures::provider(4801, label, clock))
}

struct World {
    dir: vor_test_fixtures::TemporaryStorageDir,
    group: GroupId,
    owner: Vault,
}

impl World {
    fn new(group: u8) -> Self {
        let dir = vor_test_fixtures::vault_directory();
        let group = GroupId::from_bytes([group; 32]);
        let owner =
            vor_test_fixtures::owner_vault(&dir.path().join("owner.db"), group, provider("owner"));
        Self { dir, group, owner }
    }

    /// A joining device's local vault from a new invitation.
    fn joiner(&mut self, label: &str) -> LocalVault {
        let attempt = vor_test_fixtures::invited_attempt(
            &mut self.owner,
            &vor_test_fixtures::invitation_policy(),
            provider(label),
        );
        LocalVault::from_join_attempt(
            &self.dir.path().join(format!("{label}.db")),
            test_master_key_arc(),
            attempt,
        )
        .unwrap()
    }

    fn poll(&mut self, joiner: &mut LocalVault) -> AccessPoll {
        let lease = joiner.join_lease().unwrap();
        local_poll(&mut self.owner, joiner, &lease).unwrap()
    }

    fn reopen_owner(&mut self) {
        let path = self.dir.path().join("owner.db");
        let placeholder = vor_test_fixtures::owner_vault(
            &self.dir.path().join("placeholder.db"),
            self.group,
            provider("placeholder"),
        );
        drop(std::mem::replace(&mut self.owner, placeholder));
        self.owner = Vault::open(
            &path,
            self.group,
            test_master_key_arc(),
            provider("reopened"),
        )
        .unwrap();
    }
}

fn install(joiner: &mut LocalVault, poll: AccessPoll) {
    let AccessPoll::Granted(grant) = poll else {
        panic!("the joiner is admitted")
    };
    let lease = joiner.join_lease().unwrap();
    joiner.install_access_for(&lease, &grant).unwrap();
}

fn joined_device(joiner: &mut LocalVault) -> vor_ids::DeviceKey {
    joiner.state().member().unwrap().device_id().unwrap()
}

fn verification(vault: &Vault, device: vor_ids::DeviceKey) -> JoinVerification {
    vault
        .access()
        .unwrap()
        .join_verification(device)
        .unwrap()
        .unwrap()
}

fn relock(joiner: &mut LocalVault) {
    joiner.lock();
    joiner
        .state()
        .locked()
        .unwrap()
        .unlock(test_master_key_arc(), provider("unlocked again"))
        .unwrap();
}

#[test]
fn both_devices_keep_the_same_code_after_an_approved_join() {
    let mut world = World::new(81);
    let mut joiner = world.joiner("joiner");
    let pending = joiner.view().joining().unwrap().join_code().unwrap();
    if matches!(world.poll(&mut joiner), AccessPoll::AwaitingVerification) {
        let held = world
            .owner
            .access()
            .unwrap()
            .open_invitations()
            .unwrap()
            .into_iter()
            .find_map(|i| i.held)
            .unwrap();
        assert_eq!(
            verification(&world.owner, held).code,
            joiner.view().joining().unwrap().join_code().unwrap()
        );
        vor_test_fixtures::verify_join(&mut world.owner, held).unwrap();
    }
    let poll = world.poll(&mut joiner);
    install(&mut joiner, poll);
    let device = joined_device(&mut joiner);
    let owner_device = world.owner.device_id().unwrap();
    let at_owner = verification(&world.owner, device);
    let at_joiner = verification(&joiner.state().member().unwrap(), owner_device);
    assert_eq!(at_owner.code, pending);
    assert_eq!(at_joiner.code, pending);
    assert_eq!(at_owner.status, VerificationStatus::Verified);
    assert_eq!(at_joiner.status, VerificationStatus::Unverified);
    let view = world.owner.membership_view().unwrap();
    let listed = view.members.iter().find(|m| m.device == device).unwrap();
    assert_eq!(listed.verification, Some(at_owner));
    let owner_listed = view
        .members
        .iter()
        .find(|m| m.device == owner_device)
        .unwrap();
    assert_eq!(
        owner_listed.verification, None,
        "the owner has no code for itself"
    );
}

#[test]
fn each_side_marks_its_own_check_and_it_survives_lock_and_restart() {
    let mut world = World::new(82);
    let mut joiner = world.joiner("joiner");
    if matches!(world.poll(&mut joiner), AccessPoll::AwaitingVerification) {
        let held = world
            .owner
            .access()
            .unwrap()
            .open_invitations()
            .unwrap()
            .into_iter()
            .find_map(|i| i.held)
            .unwrap();
        assert_eq!(
            verification(&world.owner, held).code,
            joiner.view().joining().unwrap().join_code().unwrap()
        );
        vor_test_fixtures::verify_join(&mut world.owner, held).unwrap();
    }
    let poll = world.poll(&mut joiner);
    install(&mut joiner, poll);
    let device = joined_device(&mut joiner);
    let owner_device = world.owner.device_id().unwrap();
    vor_test_fixtures::verify_join(&mut world.owner, device).unwrap();
    assert_eq!(
        verification(&world.owner, device).status,
        VerificationStatus::Verified
    );
    assert_eq!(
        verification(&joiner.state().member().unwrap(), owner_device).status,
        VerificationStatus::Unverified,
        "the owner's check is its own"
    );
    relock(&mut joiner);
    joiner
        .state()
        .member()
        .unwrap()
        .access_mut()
        .unwrap()
        .mark_verified(owner_device)
        .unwrap();
    relock(&mut joiner);
    world.reopen_owner();
    let at_owner = verification(&world.owner, device);
    let at_joiner = verification(&joiner.state().member().unwrap(), owner_device);
    assert_eq!(at_owner.status, VerificationStatus::Verified);
    assert_eq!(at_joiner.status, VerificationStatus::Verified);
    assert_eq!(at_owner.code, at_joiner.code);
    let stranger = vor_test_fixtures::clock::fixture_device(9);
    assert!(vor_test_fixtures::verify_join(&mut world.owner, stranger).is_err());
    assert!(world
        .owner
        .access()
        .unwrap()
        .join_verification(stranger)
        .unwrap()
        .is_none());
}

#[test]
fn a_held_joiner_is_admitted_only_after_the_owner_marks_its_code() {
    let mut world = World::new(83);
    let mut joiner = world.joiner("held");
    let code = joiner.view().joining().unwrap().join_code().unwrap();
    assert!(matches!(
        world.poll(&mut joiner),
        AccessPoll::AwaitingVerification
    ));
    assert_eq!(
        world.owner.epoch().get(),
        0,
        "a held joiner gets no vault keys"
    );
    let held = world
        .owner
        .access()
        .unwrap()
        .open_invitations()
        .unwrap()
        .into_iter()
        .find_map(|open| open.held)
        .expect("the owner sees the held joiner");
    assert_eq!(verification(&world.owner, held).code, code);
    assert!(world
        .owner
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    // The hold and the code outlast a restart of either side.
    world.reopen_owner();
    relock(&mut joiner);
    assert!(matches!(
        world.poll(&mut joiner),
        AccessPoll::AwaitingVerification
    ));
    assert_eq!(joiner.view().joining().unwrap().join_code().unwrap(), code);
    vor_test_fixtures::verify_join(&mut world.owner, held).unwrap();
    assert_eq!(
        world.owner.epoch().get(),
        1,
        "marking the code admits the joiner"
    );
    if matches!(world.poll(&mut joiner), AccessPoll::AwaitingVerification) {
        let held = world
            .owner
            .access()
            .unwrap()
            .open_invitations()
            .unwrap()
            .into_iter()
            .find_map(|i| i.held)
            .unwrap();
        assert_eq!(
            verification(&world.owner, held).code,
            joiner.view().joining().unwrap().join_code().unwrap()
        );
        vor_test_fixtures::verify_join(&mut world.owner, held).unwrap();
    }
    let poll = world.poll(&mut joiner);
    install(&mut joiner, poll);
    assert_eq!(joined_device(&mut joiner), held);
    assert_eq!(
        verification(&world.owner, held).status,
        VerificationStatus::Verified
    );
    let owner_device = world.owner.device_id().unwrap();
    assert_eq!(
        verification(&joiner.state().member().unwrap(), owner_device).status,
        VerificationStatus::Unverified
    );
    assert!(world
        .owner
        .access()
        .unwrap()
        .open_invitations()
        .unwrap()
        .iter()
        .all(|open| open.held.is_none()));
}

#[test]
fn cancelling_a_held_invitation_forgets_its_code() {
    let mut world = World::new(84);
    let mut joiner = world.joiner("held");
    assert!(matches!(
        world.poll(&mut joiner),
        AccessPoll::AwaitingVerification
    ));
    let open = world
        .owner
        .access()
        .unwrap()
        .open_invitations()
        .unwrap()
        .remove(0);
    let held = open.held.unwrap();
    world
        .owner
        .access_mut()
        .unwrap()
        .cancel_invitation(open.id)
        .unwrap();
    assert!(world
        .owner
        .access()
        .unwrap()
        .join_verification(held)
        .unwrap()
        .is_none());
    assert!(vor_test_fixtures::verify_join(&mut world.owner, held).is_err());
    assert_eq!(world.owner.epoch().get(), 0);
}

/// A held request waits at most the bound lifetime of its invitation; the
/// joiner's own clock ends its wait no earlier.
#[test]
fn an_unchecked_held_request_ends_with_its_bound_lifetime() {
    let mut world = World::new(85);
    let mut joiner = world.joiner("held");
    assert!(matches!(
        world.poll(&mut joiner),
        AccessPoll::AwaitingVerification
    ));
    let held = world.owner.access().unwrap().open_invitations().unwrap()[0]
        .held
        .unwrap();
    assert!(CLOCK.with(|clock| clock.advance(vor_vault::pairing::BOUND_INVITATION_LIFETIME)));
    world
        .owner
        .access_mut()
        .unwrap()
        .expire_invitations()
        .unwrap();
    assert_eq!(
        world
            .owner
            .access()
            .unwrap()
            .open_invitations()
            .unwrap()
            .len(),
        0
    );
    assert!(world
        .owner
        .access()
        .unwrap()
        .join_verification(held)
        .unwrap()
        .is_none());
    assert!(vor_test_fixtures::verify_join(&mut world.owner, held).is_err());
    assert_eq!(world.owner.epoch().get(), 0);
}

#[test]
fn every_invitation_waits_for_owner_verification_even_after_repeated_polls_and_restart() {
    let mut world = World::new(86);
    let mut joiner = world.joiner("unapproved");
    for _ in 0..3 {
        assert!(matches!(
            world.poll(&mut joiner),
            AccessPoll::AwaitingVerification
        ));
        assert_eq!(world.owner.epoch().get(), 0);
        assert!(joiner.view().joining().is_some());
    }
    world.reopen_owner();
    relock(&mut joiner);
    assert!(matches!(
        world.poll(&mut joiner),
        AccessPoll::AwaitingVerification
    ));
    let held = world
        .owner
        .access()
        .unwrap()
        .open_invitations()
        .unwrap()
        .into_iter()
        .find_map(|invitation| invitation.held)
        .unwrap();
    vor_test_fixtures::verify_join(&mut world.owner, held).unwrap();
    let grant = world.poll(&mut joiner);
    install(&mut joiner, grant);
    assert_eq!(joined_device(&mut joiner), held);
}
