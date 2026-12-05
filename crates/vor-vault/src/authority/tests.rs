use super::*;
use std::{sync::Arc, time::Duration};
use vor_crypto::membership::MembershipTransition;
use vor_crypto::VersionLimit;
use vor_ids::GroupId;

const GROUP: GroupId = GroupId::from_bytes([48; 32]);

/// An owner and one member it admitted, every draw seeded by `seed`.
struct World {
    _directory: vor_test_fixtures::TemporaryStorageDir,
    clock: Arc<vor_sim::Clock>,
    owner: Vault,
    member: Vault,
}

fn world(seed: u64) -> World {
    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(seed, label, &clock);
    let mut owner = Vault::create(
        &directory.path().join("owner.db"),
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::identity(GROUP, provider("owner")),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let member = crate::test_support::join(
        &mut owner,
        &directory.path().join("member.db"),
        provider("member"),
        provider("member-open"),
    );
    World {
        _directory: directory,
        clock,
        owner,
        member,
    }
}

fn encoded(output: &AuthorityOutput) -> Vec<u8> {
    match output {
        AuthorityOutput::Committed { commit, receipts } => {
            borsh::to_vec(&(0u8, commit.encode(), receipts)).unwrap()
        }
        AuthorityOutput::Declined => vec![1],
        AuthorityOutput::Unchanged => vec![2],
        AuthorityOutput::Answered => vec![3],
    }
}

/// `input` submitted through `port` under the owner's role.
fn submit(
    port: &mut impl AuthorityPort,
    world: &mut World,
    input: &AuthorityInput,
) -> Result<AuthorityOutput, VaultError> {
    let mut committer = world
        .owner
        .access_mut()?
        .role()
        .committer(Refusal::Queued)?;
    port.submit(&mut committer, input)
}

/// Every commit in `vault`'s log, oldest first.
fn log(vault: &Vault) -> Vec<Vec<u8>> {
    (1..=vault.epoch().get())
        .map(|epoch| {
            vault
                .store
                .membership_commit(EpochId::new(epoch))
                .unwrap()
                .unwrap()
                .encode()
        })
        .collect()
}

fn now(world: &World) -> UnixSeconds {
    world.owner.session.provider().unix_seconds().unwrap()
}

/// The owner's approval of `action`.
fn approval(world: &World, action: Action) -> Approval {
    match action {
        Action::Remove { device, .. } => vor_test_fixtures::removal(&world.owner.session, device),
        _ => vor_test_fixtures::approve(GROUP, action),
    }
}

/// The owner's approved settings input for a limit of `versions`.
fn limit(world: &World, versions: u16) -> AuthorityInput {
    AuthorityInput::Settings {
        approval: approval(
            world,
            Action::Settings {
                change: SettingsChange::VersionLimit(VersionLimit::AtMost(
                    std::num::NonZeroU16::new(versions).unwrap(),
                )),
                replaces: world.owner.session.roster().settings_since(),
            },
        ),
        prunes: Vec::new(),
    }
}

/// The owner's input settling queued `removal` of `target`: under its own
/// approval when it applies, or declined.
fn settle_input(world: &World, removal: RemovalId, target: DeviceKey) -> AuthorityInput {
    let request = Settleable::Removal(removal);
    if world
        .owner
        .session
        .removal_target_rejection(target)
        .is_some()
    {
        return AuthorityInput::Decline(request);
    }
    AuthorityInput::Settle(
        request,
        approval(world, world.owner.session.removal_of(target).unwrap()),
    )
}

/// The commit that entered the owner's epoch, as the store's log holds it,
/// framed by the owner and carrying approvals the vault's authority key
/// signed; for a batch or settings output, the one it names.
fn logged(world: &World, output: &AuthorityOutput) -> MembershipCommit {
    let commit = world
        .owner
        .store
        .membership_commit(world.owner.epoch())
        .unwrap()
        .expect("the log holds the commit entering the owner's epoch");
    assert_eq!(commit.epoch().next().unwrap(), world.owner.epoch());
    match output {
        AuthorityOutput::Committed { commit: named, .. } => assert_eq!(&**named, &commit),
        AuthorityOutput::Answered => {}
        AuthorityOutput::Declined | AuthorityOutput::Unchanged => {
            panic!("a commit, not {output:?}")
        }
    }
    assert_eq!(commit.committer(), world.owner.device_id().unwrap());
    for approval in commit.approvals() {
        approval
            .verify(GROUP, world.member.session.authority())
            .unwrap();
    }
    commit
}

/// The receipt the owner's store holds for `request`.
fn receipt_of(world: &World, request: Settleable) -> MembershipReceipt {
    world
        .owner
        .store
        .membership_request(&request.request_id())
        .unwrap()
        .1
        .expect("a settled request has its receipt")
}

/// The owner's stored receipt for `request`, encoded, if it has one.
fn stored_receipt(world: &World, request: Settleable) -> Option<Vec<u8>> {
    world
        .owner
        .store
        .membership_request(&request.request_id())
        .unwrap()
        .1
        .map(|receipt| borsh::to_vec(&receipt).unwrap())
}

/// Submit `input` through `port` and check that a second submission
/// decides nothing new.
fn once(
    port: &mut impl AuthorityPort,
    world: &mut World,
    input: &AuthorityInput,
) -> AuthorityOutput {
    let output = submit(port, world, input).unwrap();
    let epoch = world.owner.epoch();
    if let AuthorityInput::Settle(request, _) | AuthorityInput::Decline(request) = input {
        let request = *request;
        let receipt = stored_receipt(world, request);
        assert!(receipt.is_some(), "a settled request has its receipt");
        let again = submit(port, world, input).unwrap();
        assert!(matches!(again, AuthorityOutput::Answered));
        assert_eq!(stored_receipt(world, request), receipt);
        assert_eq!(world.owner.epoch(), epoch);
    }
    output
}

/// The adapter contract: what every authority adapter does with the same
/// inputs on one replica. Returns each output, encoded, and the log.
fn contract_run(port: &mut impl AuthorityPort, world: &mut World) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut outputs = Vec::new();
    let start = world.owner.epoch().get();

    // A settings commit settles no request.
    let input = limit(world, 2);
    let output = once(port, world, &input);
    logged(world, &output);
    assert!(output.receipts().is_empty());
    assert_eq!(world.owner.epoch().get(), start + 1);
    outputs.push(encoded(&output));
    // The same setting again changes nothing.
    let input = limit(world, 2);
    let output = once(port, world, &input);
    assert!(matches!(output, AuthorityOutput::Unchanged));
    assert_eq!(world.owner.epoch().get(), start + 1);
    outputs.push(encoded(&output));

    // No refresh is due a moment after the owner's own; a day on, one is.
    let output = once(port, world, &AuthorityInput::Refresh { now: now(world) });
    assert!(matches!(&output, AuthorityOutput::Declined));
    assert_eq!(world.owner.epoch().get(), start + 1);
    outputs.push(encoded(&output));
    assert!(world.clock.advance(Duration::from_secs(
        crate::refresh::KEY_REFRESH_INTERVAL_SECONDS
    )));
    let output = once(port, world, &AuthorityInput::Refresh { now: now(world) });
    logged(world, &output);
    assert_eq!(world.owner.epoch().get(), start + 2);
    outputs.push(encoded(&output));

    // A removal that can never apply is declined, durably, with no commit
    // and no approval.
    let owner = world.owner.device_id().unwrap();
    let rejected = world
        .owner
        .access_mut()
        .unwrap()
        .queue_removal(owner)
        .unwrap();
    let input = settle_input(world, rejected, owner);
    assert_eq!(
        input,
        AuthorityInput::Decline(Settleable::Removal(rejected))
    );
    once(port, world, &input);
    let receipt = receipt_of(world, Settleable::Removal(rejected));
    assert!(receipt.transition().is_none());
    assert!(world
        .owner
        .store
        .membership_request(&MembershipRequestId::Removal(rejected))
        .unwrap()
        .1
        .is_some());
    assert_eq!(world.owner.epoch().get(), start + 2);
    outputs.push(encoded(&output));

    // A removal applies in one commit with its receipt, under its approval.
    let member = world.member.device_id().unwrap();
    let removal = world
        .owner
        .access_mut()
        .unwrap()
        .queue_removal(member)
        .unwrap();
    let stay = world.owner.session.removal_of(member).unwrap();
    let input = settle_input(world, removal, member);
    let output = once(port, world, &input);
    let commit = logged(world, &output);
    assert_eq!(
        commit
            .approvals()
            .iter()
            .map(Approval::action)
            .collect::<Vec<_>>(),
        [stay]
    );
    let receipt = receipt_of(world, Settleable::Removal(removal));
    assert_eq!(
        receipt.transition().map(MembershipTransition::commit),
        Some(&commit)
    );
    assert!(!world.owner.session.contains_device(member));
    assert_eq!(world.owner.epoch().get(), start + 3);
    outputs.push(encoded(&output));

    // A frozen committer commits nothing.
    world
        .owner
        .store
        .record_frozen(&crate::frozen::Frozen::Overtaken(commit.attestation()))
        .unwrap();
    let input = limit(world, 3);
    assert!(matches!(
        submit(port, world, &input),
        Err(VaultError::MembershipFrozen)
    ));
    assert_eq!(world.owner.epoch().get(), start + 3);
    (outputs, log(&world.owner))
}

/// The contract a replicated adapter must pass too: equal replicas given
/// equal inputs decide equal outputs and keep equal logs.
fn adapter_contract<P: AuthorityPort>(mut port: impl FnMut() -> P) {
    let mut first = world(4801);
    let mut second = world(4801);
    let mut offline = first.owner.policy_checkpoint();
    let start = first.owner.epoch();
    let ran = contract_run(&mut port(), &mut first);
    assert_eq!(ran, contract_run(&mut port(), &mut second));
    assert_eq!(ran.1, log(&first.owner));
    // The same durable log serves the departed authority: settings, refresh
    // and removal must survive the membership cleanup and reconstruct exactly
    // the policy the online session authenticated, without its MLS secrets.
    let batch = first.owner.policy_batch(start).unwrap();
    assert_eq!(batch.through().get() - batch.after().get(), 3);
    vor_crypto::policy_batch::PolicyBatch::decode(&batch.encode())
        .unwrap()
        .apply(&mut offline)
        .unwrap();
    assert!(offline.roster() == first.owner.session.roster());
    assert_eq!(
        offline.encode_stored(),
        first.owner.policy_checkpoint().encode_stored()
    );
    assert!(first.owner.policy_transition(first.owner.epoch()).is_err());
    assert!(first
        .owner
        .policy_transition(EpochId::new(u64::MAX))
        .is_err());
    // A newly joined device has no transition preceding its admission.
    assert!(first.member.policy_transition(EpochId::new(0)).is_err());
}

#[test]
fn the_single_device_adapter_keeps_the_authority_contract() {
    adapter_contract(|| SingleDevice);
}

#[test]
fn the_state_machine_decides_equal_inputs_equally_and_writes_nothing_until_applied() {
    let first = world(4802);
    let second = world(4802);
    let log_before = log(&first.owner);
    let decide_once = |world: &World| {
        let committer = world
            .owner
            .access()
            .unwrap()
            .role()
            .committer(Refusal::Queued)
            .unwrap();
        match decide(&committer, &limit(world, 1)).unwrap() {
            Decision::Commit(staged) => staged.commit.encode(),
            _ => panic!("a settings commit"),
        }
    };
    let decided = decide_once(&first);
    assert_eq!(decided, decide_once(&second));
    // Deciding wrote nothing.
    assert_eq!(log(&first.owner), log_before);
    assert_eq!(first.owner.session.version_limit(), VersionLimit::Unlimited);
}

/// The state machine commits a removal only under the authority's approval
/// of exactly that removal: an approval of another action, or of another
/// vault, or none, decides nothing.
#[test]
fn the_state_machine_commits_only_the_action_its_approval_approves() {
    let mut world = world(4804);
    let member = world.member.device_id().unwrap();
    let removal = world
        .owner
        .access_mut()
        .unwrap()
        .queue_removal(member)
        .unwrap();
    let owner = world.owner.device_id().unwrap();
    let others = [
        vor_test_fixtures::removal(&world.owner.session, owner),
        vor_test_fixtures::approve(
            GroupId::from_bytes([49; 32]),
            world.owner.session.removal_of(member).unwrap(),
        ),
    ];
    let epoch = world.owner.epoch();
    for approval in others {
        assert!(matches!(
            submit(
                &mut SingleDevice,
                &mut world,
                &AuthorityInput::Settle(Settleable::Removal(removal), approval)
            ),
            Err(VaultError::Crypto(CryptoError::InvalidApproval))
        ));
    }
    assert!(matches!(
        submit(
            &mut SingleDevice,
            &mut world,
            &AuthorityInput::Decline(Settleable::Removal(removal))
        ),
        Err(VaultError::Crypto(CryptoError::InvalidApproval))
    ));
    assert_eq!(world.owner.epoch(), epoch);
    assert!(world.owner.session.contains_device(member));
}

/// The port and the state machine take the committer's role, and only the
/// committer's grant holds it: a member is refused before anything is
/// decided, as the queue or as owner-only.
#[test]
fn only_the_committer_s_device_reaches_the_port() {
    let mut world = world(4803);
    assert!(world.owner.access().unwrap().role().is_committer());
    assert!(!world.member.access().unwrap().role().is_committer());
    let epoch = world.member.epoch();
    assert!(matches!(
        world
            .member
            .access_mut()
            .unwrap()
            .role()
            .committer(Refusal::Queued),
        Err(VaultError::NotCommitter)
    ));
    assert!(matches!(
        world
            .member
            .access()
            .unwrap()
            .role()
            .committer(Refusal::Owner(OwnerAction::History)),
        Err(VaultError::OwnerOnly(OwnerAction::History))
    ));
    // A member holding the authority key approves; the approval waits for
    // the committer, and the member commits nothing.
    crate::test_support::approve_in(
        &mut world.member,
        &[crate::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::VersionLimit(VersionLimit::AtMost(
                std::num::NonZeroU16::MIN,
            )),
        )],
    )
    .unwrap();
    assert_eq!(world.member.epoch(), epoch);
    assert_eq!(
        world.member.session.version_limit(),
        VersionLimit::Unlimited
    );
}

/// A committer approval names the committer once: replayed after the
/// commit it carried, it replaces a committer named at an earlier epoch and
/// decides nothing.
#[test]
fn a_replayed_committer_approval_decides_nothing() {
    let mut world = world(4805);
    let member = world.member.device_id().unwrap();
    let approval = vor_test_fixtures::approve(
        GROUP,
        Action::Committer {
            device: member,
            replaces: world.member.session.roster().committer_since(),
        },
    );
    crate::test_support::approve_in(&mut world.member, &[crate::approve::Ask::Committer(member)])
        .unwrap();
    assert!(world.member.access().unwrap().role().is_committer());
    let epoch = world.member.epoch();
    {
        let mut committer = world
            .member
            .access_mut()
            .unwrap()
            .role()
            .committer(Refusal::Queued)
            .unwrap();
        assert!(matches!(
            SingleDevice.submit(&mut committer, &AuthorityInput::Committer(approval)),
            Err(VaultError::Crypto(CryptoError::InvalidApproval))
        ));
    }
    assert_eq!(world.member.epoch(), epoch);
}
