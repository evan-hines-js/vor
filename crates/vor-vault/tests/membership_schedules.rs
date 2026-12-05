//! Exhaustive delivery/restart schedules over real encrypted storage and MLS.
//! The schedule, time, and every device's entropy are controlled.
use std::path::PathBuf;
use vor_crypto::connection::ExchangeOutcome;
use vor_ids::GroupId;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_test_fixtures::link::{End, Ends, Link};
use vor_test_fixtures::{group, test_master_key_arc, vault_group};
use vor_vault::{connection::PeerFrame, Vault};

#[derive(Clone, Copy, Debug)]
enum Step {
    /// The owner's catch-up meeting with the member runs to its end.
    Membership,
    /// The first data frame or fragment the owner sends in a meeting is
    /// lost, and the connection with it.
    Lost,
    Restart,
}

const SEED: u64 = 3305;

/// A member's removal request the owner approved; the member has not heard.
struct Case {
    _directory: vor_test_fixtures::TemporaryStorageDir,
    id: GroupId,
    member_path: PathBuf,
    owner: Vault,
    /// Absent only while the member restarts.
    member: Option<Vault>,
    request: vor_crypto::membership::RemovalId,
}

fn approved(restart_authority: bool) -> Case {
    let directory = vor_test_fixtures::vault_directory();
    let id = group(47);
    let mut vaults =
        vault_group(directory.path(), id, 3, SEED, &vor_test_fixtures::clock()).into_iter();
    // Where `vault_group` keeps the owner's and the member's vaults.
    let owner_path = directory.path().join("0.db");
    let member_path = directory.path().join("1.db");
    let mut owner = vaults.next().unwrap();
    let mut member = vaults.next().unwrap();
    let removed = vaults.next().unwrap();
    let request = member
        .request_removal(removed.device_id().unwrap())
        .unwrap();
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    vor_test_fixtures::approve_in(&mut owner, &[vor_vault::approve::Ask::Removal(request)])
        .unwrap();
    if restart_authority {
        drop(owner);
        owner = vor_test_fixtures::reopen_vault(&owner_path, id, SEED, "owner-restart");
    }
    Case {
        _directory: directory,
        id,
        member_path,
        owner,
        member: Some(member),
        request,
    }
}

impl Case {
    fn member(&mut self) -> &mut Vault {
        self.member.as_mut().unwrap()
    }

    fn take(&mut self, step: Step, context: &str) {
        let context = &format!("{context}, step={step:?}");
        let owner = &mut self.owner;
        let member = self.member.as_mut().unwrap();
        match step {
            Step::Membership => {
                if member.epoch() < owner.epoch() {
                    assert_eq!(
                        vor_test_fixtures::sweep(member, owner).unwrap(),
                        ExchangeOutcome::Retry,
                        "{context}"
                    );
                }
                assert_eq!(member.epoch(), owner.epoch(), "{context}");
            }
            Step::Lost => {
                let mut link = Link::open(member, owner).unwrap();
                let lost = link
                    .intercept(
                        &mut Ends {
                            a: member,
                            b: owner,
                        },
                        End::B,
                        |frame| matches!(frame, PeerFrame::Data(_) | PeerFrame::Fragment(_)),
                    )
                    .unwrap();
                assert!(lost.is_some(), "{context}");
            }
            Step::Restart => {
                drop(self.member.take());
                self.member = Some(vor_test_fixtures::reopen_vault(
                    &self.member_path,
                    self.id,
                    SEED,
                    "member-restart",
                ));
            }
        }
        // Only a delivered receipt completes the request.
        assert!(
            !self
                .member()
                .access()
                .unwrap()
                .pending_membership()
                .unwrap()
                .is_empty(),
            "{context}"
        );
    }

    /// Once the partition or fault ends, fair redelivery converges.
    fn converge(mut self, fail_receipt: bool, context: &str) {
        if fail_receipt {
            let fault = raw_store(
                &self.member_path,
                vor_test_fixtures::test_master_key(),
                self.id,
            )
            .unwrap();
            FaultPoint::RequestReceipt.arm(&fault).unwrap();
            let member = self.member.as_mut().unwrap();
            assert!(
                vor_test_fixtures::sync(member, &mut self.owner).is_err(),
                "{context}"
            );
            FaultPoint::RequestReceipt.disarm(&fault).unwrap();
            assert!(
                !self
                    .member()
                    .access()
                    .unwrap()
                    .pending_membership()
                    .unwrap()
                    .is_empty(),
                "{context}"
            );
        }
        let member = self.member.as_mut().unwrap();
        vor_test_fixtures::sync(member, &mut self.owner).unwrap();
        vor_test_fixtures::sync(member, &mut self.owner).unwrap();
        drop(self.member.take());
        let member =
            vor_test_fixtures::reopen_vault(&self.member_path, self.id, SEED, "member-final");
        assert!(
            member
                .access()
                .unwrap()
                .pending_membership()
                .unwrap()
                .is_empty(),
            "{context}"
        );
        assert_eq!(member.epoch(), self.owner.epoch());
        // Approving it again finds the applied removal and changes nothing.
        let epoch = self.owner.epoch();
        vor_test_fixtures::approve_in(
            &mut self.owner,
            &[vor_vault::approve::Ask::Removal(self.request)],
        )
        .unwrap();
        assert_eq!(self.owner.epoch(), epoch, "{context}");
        assert!(
            self.owner
                .access()
                .unwrap()
                .pending_membership()
                .unwrap()
                .is_empty(),
            "{context}"
        );
    }
}

/// One step of a held join: the joiner of an invitation that holds it until
/// its code is verified, and the owner who checks that code.
#[derive(Clone, Copy, Debug)]
enum HeldStep {
    /// The joiner asks again.
    Poll,
    RestartOwner,
    /// The joiner's device locks and unlocks.
    RelockJoiner,
    /// The owner marks the code verified, and the admission commit after it
    /// fails at the storage boundary when `faulted`.
    Mark {
        faulted: bool,
    },
}

struct HeldCase {
    directory: vor_test_fixtures::TemporaryStorageDir,
    id: GroupId,
    owner_path: PathBuf,
    owner: Vault,
    joiner: vor_vault::local::LocalVault,
    code: vor_crypto::pairing::JoinCode,
    device: vor_ids::DeviceKey,
    marked: bool,
}

impl HeldCase {
    fn new() -> Self {
        let directory = vor_test_fixtures::vault_directory();
        let id = group(48);
        let owner_path = directory.path().join("owner.db");
        let mut owner = vor_test_fixtures::owner_vault(
            &owner_path,
            id,
            vor_test_fixtures::provider(SEED, "held-owner", &vor_test_fixtures::clock()),
        );
        let policy = vor_core::admission::InvitationPolicy {
            ..vor_test_fixtures::invitation_policy()
        };
        let attempt = vor_test_fixtures::invited_attempt(
            &mut owner,
            &policy,
            vor_test_fixtures::provider(SEED, "held-joiner", &vor_test_fixtures::clock()),
        );
        let code = attempt.join_code();
        let device = attempt.device_id();
        let joiner = vor_vault::local::LocalVault::from_join_attempt(
            &directory.path().join("joiner.db"),
            test_master_key_arc(),
            attempt,
        )
        .unwrap();
        Self {
            directory,
            id,
            owner_path,
            owner,
            joiner,
            code,
            device,
            marked: false,
        }
    }

    fn poll(&mut self) -> vor_vault::pairing::AccessPoll {
        let lease = self.joiner.join_lease().unwrap();
        vor_test_fixtures::local_poll(&mut self.owner, &mut self.joiner, &lease).unwrap()
    }

    fn take(&mut self, step: HeldStep, context: &str) {
        match step {
            HeldStep::Poll => {
                let poll = self.poll();
                if self.marked {
                    assert!(
                        matches!(poll, vor_vault::pairing::AccessPoll::Granted(_)),
                        "{context}"
                    );
                } else {
                    assert!(
                        matches!(poll, vor_vault::pairing::AccessPoll::AwaitingVerification),
                        "{context}"
                    );
                }
            }
            HeldStep::RestartOwner => {
                let placeholder = vor_test_fixtures::owner_vault(
                    &self.directory.path().join("placeholder.db"),
                    self.id,
                    vor_test_fixtures::provider(SEED, "placeholder", &vor_test_fixtures::clock()),
                );
                drop(std::mem::replace(&mut self.owner, placeholder));
                self.owner = vor_test_fixtures::reopen_vault(
                    &self.owner_path,
                    self.id,
                    SEED,
                    "held-owner-restart",
                );
            }
            HeldStep::RelockJoiner => {
                self.joiner.lock();
                self.joiner
                    .state()
                    .locked()
                    .unwrap()
                    .unlock(
                        test_master_key_arc(),
                        vor_test_fixtures::provider(
                            SEED,
                            "held-unlock",
                            &vor_test_fixtures::clock(),
                        ),
                    )
                    .unwrap();
            }
            HeldStep::Mark { faulted } => {
                let device = self.device;
                let fault = raw_store(
                    &self.owner_path,
                    vor_test_fixtures::test_master_key(),
                    self.id,
                )
                .unwrap();
                if faulted {
                    FaultPoint::CommitArchive.arm(&fault).unwrap();
                    assert!(
                        vor_test_fixtures::verify_join(&mut self.owner, device).is_err(),
                        "{context}"
                    );
                    FaultPoint::CommitArchive.disarm(&fault).unwrap();
                    assert_eq!(self.owner.epoch().get(), 0, "{context}");
                } else {
                    vor_test_fixtures::verify_join(&mut self.owner, device).unwrap();
                    assert_eq!(self.owner.epoch().get(), 1, "{context}");
                }
                self.marked = true;
            }
        }
        if !self.marked {
            assert_eq!(
                self.owner.epoch(),
                vor_core::EpochId::FIRST,
                "a held joiner holds no keys: {context}"
            );
        }
        if let Some(joining) = self.joiner.view().joining() {
            assert_eq!(joining.join_code().unwrap(), self.code, "{context}");
        }
    }

    /// The joiner's next poll admits it, and both devices keep the code.
    fn converge(mut self, context: &str) {
        let vor_vault::pairing::AccessPoll::Granted(grant) = self.poll() else {
            panic!("a verified joiner is admitted: {context}")
        };
        let lease = self.joiner.join_lease().unwrap();
        self.joiner.install_access_for(&lease, &grant).unwrap();
        let owner_device = self.owner.device_id().unwrap();
        let member = self.joiner.state().member().unwrap();
        let device = member.device_id().unwrap();
        let at_joiner = member
            .access()
            .unwrap()
            .join_verification(owner_device)
            .unwrap()
            .unwrap();
        let at_owner = self
            .owner
            .access()
            .unwrap()
            .join_verification(device)
            .unwrap()
            .unwrap();
        assert_eq!(at_joiner.code, self.code, "{context}");
        assert_eq!(at_owner.code, self.code, "{context}");
        assert_eq!(
            at_owner.status,
            vor_vault::members::VerificationStatus::Verified,
            "{context}"
        );
        assert_eq!(self.owner.epoch().get(), 1, "{context}");
    }
}

/// Every order of polls, restarts, relocks and the owner's check, with and
/// without a failed admission commit after the check: the joiner holds no
/// keys before the check and is admitted on the poll after it.
#[test]
fn a_held_join_converges_across_check_restart_and_poll_orders() {
    use HeldStep::{Mark, Poll, RelockJoiner, RestartOwner};
    let others = [Poll, RestartOwner, RelockJoiner];
    for faulted in [false, true] {
        for position in 0..=others.len() {
            for rotation in 0..others.len() {
                let mut schedule: Vec<HeldStep> = others
                    .iter()
                    .cycle()
                    .skip(rotation)
                    .take(others.len())
                    .copied()
                    .collect();
                schedule.insert(position, Mark { faulted });
                let context = format!("schedule={schedule:?}");
                let mut case = HeldCase::new();
                assert!(matches!(
                    case.poll(),
                    vor_vault::pairing::AccessPoll::AwaitingVerification
                ));
                for step in schedule {
                    case.take(step, &context);
                }
                case.converge(&context);
            }
        }
    }
}

#[test]
fn lost_approval_response_converges_across_delivery_and_restart_orders() {
    use Step::{Lost, Membership, Restart};
    let schedules = [
        [Membership, Lost, Restart],
        [Membership, Restart, Lost],
        [Lost, Membership, Restart],
        [Lost, Restart, Membership],
        [Restart, Membership, Lost],
        [Restart, Lost, Membership],
    ];
    for schedule in schedules {
        for fail_receipt in [false, true] {
            for restart_authority in [false, true] {
                let context = format!(
                    "schedule={schedule:?}, fault={fail_receipt}, authority_restart={restart_authority}"
                );
                let mut case = approved(restart_authority);
                for step in schedule {
                    case.take(step, &context);
                }
                case.converge(fail_receipt, &context);
            }
        }
    }
}
