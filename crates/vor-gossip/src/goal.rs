//! One driver for admission and member Sync goals, with paced reconnects.
use crate::{
    pairing::{poll_access, AccessError, PollOutcome},
    vault::{exchange, open, ExchangeError},
    PeerFailure,
};
use std::{future::Future, num::NonZeroUsize, sync::Arc};
use tokio::{sync::Mutex, time::Instant};
use vor_crypto::connection::ExchangeOutcome;
use vor_ids::DeviceKey;
use vor_onion::{DialPort, Reconnect};
use vor_vault::{
    connection::PeerError,
    exchanges::ExchangeMark,
    local::{LocalVault, LocalVaultError, LocalVaultStatus, NetworkLease, NoSession, UnlockLease},
};

/// The work requested by a caller. A person's Sync uses `Members`.
#[derive(Clone, Copy, Debug)]
pub enum Target {
    Members,
    Member(DeviceKey),
    Admission,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    Existing,
    Joined { at: Instant },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerEnd {
    Finished,
    /// This engine accepted new state, but no complete exchange was observed.
    ReceivedChanges(vor_vault::exchanges::ReceivedChanges),
    /// The one attempt ended without a completed exchange.
    Deferred,
    /// This device stopped an exchange at its bounded work allowance.
    Yielded,
    /// An authenticated exchange requires a later round at updated state.
    Retry,
    Departed,
    /// This device's membership froze (`vor_vault::frozen`) and the member
    /// holds another epoch or history: the two never meet again.
    Frozen,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerStatus {
    Exchanging,
    Connecting { since: Instant },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemberState {
    Pulling(PeerStatus),
    Done(PeerEnd),
}
#[derive(Clone, Debug)]
pub struct MemberGoal {
    pub member: NonZeroUsize,
    pub state: MemberState,
}

/// The retained outcome for exactly the peers this goal attempted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Completion {
    admission: Admission,
    round: RoundOutcome,
}
/// How a Sync goal ended with its peers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoundOutcome {
    /// There was no other member to pull from.
    NoPeer,
    /// Exchanges completed with two distinct peers, or with every other
    /// member when there are fewer.
    Complete(Attempts),
    /// Every other member was tried; some answered, too few completed.
    Partial(Attempts),
    /// Every other member was tried and none answered.
    Unreached(Attempts),
}
/// Every attempt of one goal, in order, by member number and how it ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attempts {
    first: (NonZeroUsize, PeerEnd),
    rest: Vec<(NonZeroUsize, PeerEnd)>,
}
impl Attempts {
    pub fn iter(&self) -> impl Iterator<Item = &(NonZeroUsize, PeerEnd)> {
        std::iter::once(&self.first).chain(&self.rest)
    }
    /// Whether some attempt reached its peer at all.
    fn answered(&self) -> bool {
        self.iter().any(|(_, end)| end.answered())
    }
}
impl PeerEnd {
    /// Whether the peer answered this attempt, completing it or not.
    fn answered(self) -> bool {
        match self {
            Self::Finished
            | Self::ReceivedChanges(_)
            | Self::Yielded
            | Self::Retry
            | Self::Frozen => true,
            Self::Deferred | Self::Departed => false,
        }
    }
}
impl RoundOutcome {
    /// A goal that tried every other member before it completed.
    fn exhausted(attempts: Option<Attempts>) -> Self {
        match attempts {
            None => Self::NoPeer,
            Some(attempts) if attempts.answered() => Self::Partial(attempts),
            Some(attempts) => Self::Unreached(attempts),
        }
    }
}
impl Completion {
    #[must_use]
    pub fn admission(&self) -> Admission {
        self.admission
    }
    #[must_use]
    pub fn members(&self) -> Vec<PeerEnd> {
        match &self.round {
            RoundOutcome::NoPeer => vec![],
            RoundOutcome::Complete(attempts)
            | RoundOutcome::Partial(attempts)
            | RoundOutcome::Unreached(attempts) => attempts.iter().map(|(_, end)| *end).collect(),
        }
    }
    #[must_use]
    pub fn round(&self) -> &RoundOutcome {
        &self.round
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionEnd {
    Locked,
    Copied,
    Replaced,
}
impl From<NoSession> for SessionEnd {
    fn from(none: NoSession) -> Self {
        match none {
            NoSession::Locked => Self::Locked,
            NoSession::Copied => Self::Copied,
        }
    }
}
impl SessionEnd {
    fn at(phase: LocalVaultStatus) -> Self {
        match phase {
            LocalVaultStatus::Locked => Self::Locked,
            LocalVaultStatus::Copied => Self::Copied,
            LocalVaultStatus::Joining | LocalVaultStatus::Unlocked => Self::Replaced,
        }
    }
    fn of(error: &LocalVaultError, phase: LocalVaultStatus) -> Option<Self> {
        match error {
            LocalVaultError::Locked => Some(Self::Locked),
            LocalVaultError::Copied => Some(Self::Copied),
            LocalVaultError::SessionExpired => Some(Self::at(phase)),
            _ => None,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GoalEnd {
    Finished(Completion),
    Stopped,
    SessionEnded(SessionEnd),
    Full,
    Ended,
    /// This device's own store or state failed; asking again cannot help.
    LocalFailure,
}
#[derive(Clone, Debug)]
pub enum Status {
    Starting,
    Asking {
        since: Instant,
    },
    /// The owner answered, and its invitation holds this device until the
    /// owner verifies its join code.
    AwaitingVerification {
        since: Instant,
    },
    Pulling {
        admission: Admission,
        member: MemberGoal,
    },
    Done(GoalEnd),
}

/// Drive one goal until its requested work finishes, admission is refused,
/// the person stops it, or its local lifetime ends. Dropping this future
/// drops the in-flight exchange. A failed attempt yields to the next peer
/// after the rest.
pub async fn run<D: DialPort + ?Sized>(
    local: &Arc<Mutex<LocalVault>>,
    dial: &D,
    target: Target,
    reconnect: Reconnect,
    status: &(dyn Fn(Status) + Sync),
    stop: impl Future<Output = ()>,
) -> GoalEnd {
    tokio::pin!(stop);
    status(Status::Starting);
    let work = async {
        let bootstrap = local.lock().await.network_bootstrap();
        let lease = match bootstrap {
            Ok(lease) => lease,
            Err(none) => return GoalEnd::SessionEnded(none.into()),
        };
        tokio::select! {
            biased;
            () = lease.ended() => GoalEnd::SessionEnded(SessionEnd::at(local.lock().await.status())),
            end = drive(local, dial, target, reconnect, status, &lease) => {
                // Receiving a frame can end this very lease and finish drive
                // in the same poll. select! already polled ended() before
                // that happened; recheck before publishing a round outcome.
                let guard = local.lock().await;
                match guard.check_network_lease(&lease) {
                    Ok(()) => end,
                    Err(error) => RoundFailure::local(&error, guard.status()).end(),
                }
            },
        }
    };
    let end = tokio::select! {
        biased;
        () = &mut stop => GoalEnd::Stopped,
        end = work => end,
    };
    status(Status::Done(end.clone()));
    end
}

/// Failures of this device's round, distinct from a peer that did not answer.
enum RoundFailure {
    Session(SessionEnd),
    Local,
}

impl RoundFailure {
    fn local(error: &LocalVaultError, phase: LocalVaultStatus) -> Self {
        SessionEnd::of(error, phase).map_or(Self::Local, Self::Session)
    }

    fn end(self) -> GoalEnd {
        match self {
            Self::Session(end) => GoalEnd::SessionEnded(end),
            Self::Local => GoalEnd::LocalFailure,
        }
    }
}

/// The peers a member goal pulls from.
#[derive(Clone, Copy)]
enum Pulled {
    /// A person's Sync: two distinct peers, or every other member.
    Members,
    /// The one named member.
    Member(DeviceKey),
}

/// The goal's next step, under this device's current lease.
enum Prepared {
    Peer {
        attempt: vor_overlay::Attempt<DeviceKey>,
        number: NonZeroUsize,
        unlocked: UnlockLease,
        started: ExchangeMark,
    },
    Complete,
    Exhausted,
}

async fn drive<D: DialPort + ?Sized>(
    local: &Arc<Mutex<LocalVault>>,
    dial: &D,
    target: Target,
    reconnect: Reconnect,
    status: &(dyn Fn(Status) + Sync),
    lease: &NetworkLease,
) -> GoalEnd {
    let admission = if local.lock().await.status() == LocalVaultStatus::Joining {
        let since = Instant::now();
        status(Status::Asking { since });
        let mut retry = reconnect;
        loop {
            let failure = match poll_access(local, dial, retry.stall()).await {
                Ok(PollOutcome::Joined) => break Admission::Joined { at: Instant::now() },
                // The first poll waits for its dispatch time.
                Ok(PollOutcome::Scheduled { wait }) => {
                    tokio::time::sleep(wait).await;
                    continue;
                }
                // A reply from the owner is progress.
                Ok(PollOutcome::AwaitingVerification) => {
                    retry.progressed();
                    status(Status::AwaitingVerification { since });
                    retry.pause(vor_onion::AttemptEnd::Ended).await;
                    continue;
                }
                Err(AccessError::Full) => return GoalEnd::Full,
                Err(AccessError::Ended) => return GoalEnd::Ended,
                Err(AccessError::Local(error)) => {
                    return SessionEnd::of(&error, local.lock().await.status())
                        .map_or(GoalEnd::LocalFailure, GoalEnd::SessionEnded)
                }
                Err(AccessError::Vault(_)) => return GoalEnd::LocalFailure,
                Err(error) => PeerFailure::from(&error),
            };
            tracing::info!(target: "vor_network", ?failure, "admission reconnects");
            retry.pause(failure.attempt_end()).await;
        }
    } else {
        Admission::Existing
    };
    let pulled = match target {
        Target::Admission => {
            return GoalEnd::Finished(Completion {
                admission,
                round: RoundOutcome::NoPeer,
            })
        }
        Target::Members => Pulled::Members,
        Target::Member(device) => Pulled::Member(device),
    };
    drive_round(local, dial, pulled, reconnect, status, lease, admission).await
}

/// Attempt one peer at a time until the goal completes or every other
/// member was tried. Each attempt after the first rests first.
async fn drive_round<D: DialPort + ?Sized>(
    local: &Arc<Mutex<LocalVault>>,
    dial: &D,
    pulled: Pulled,
    reconnect: Reconnect,
    status: &(dyn Fn(Status) + Sync),
    lease: &NetworkLease,
    admission: Admission,
) -> GoalEnd {
    let mut goal = vor_overlay::Goal::default();
    let mut attempts: Option<Attempts> = None;
    let mut since: Option<ExchangeMark> = None;
    loop {
        let prepared = match prepare(local, pulled, lease, goal).await {
            Ok(prepared) => prepared,
            Err(error) => return error.end(),
        };
        let (attempt, number, unlocked, started) = match prepared {
            Prepared::Peer {
                attempt,
                number,
                unlocked,
                started,
            } => (attempt, number, unlocked, *since.get_or_insert(started)),
            Prepared::Complete => {
                // A goal completes only after an attempt completed.
                let Some(attempts) = attempts else {
                    return GoalEnd::LocalFailure;
                };
                return GoalEnd::Finished(Completion {
                    admission,
                    round: RoundOutcome::Complete(attempts),
                });
            }
            Prepared::Exhausted => {
                return GoalEnd::Finished(Completion {
                    admission,
                    round: RoundOutcome::exhausted(attempts),
                });
            }
        };
        if attempts.is_some() {
            // Each attempt after the first starts a rest after the previous
            // one ended.
            let mut guard = local.lock().await;
            if let Err(error) = guard.pull_ended(lease, Instant::now().into_std()) {
                return RoundFailure::local(&error, guard.status()).end();
            }
        }
        let device = *attempt.peer();
        let report = |state| {
            status(Status::Pulling {
                admission,
                member: MemberGoal {
                    member: number,
                    state,
                },
            });
        };
        report(MemberState::Pulling(PeerStatus::Connecting {
            since: Instant::now(),
        }));
        let end = match pull(
            local,
            dial,
            Member { device, started },
            reconnect,
            &unlocked,
            &|progress| report(MemberState::Pulling(progress)),
        )
        .await
        {
            Ok(end) => end,
            Err(error) => return error.end(),
        };
        report(MemberState::Done(end));
        attempts = Some(match attempts {
            None => Attempts {
                first: (number, end),
                rest: Vec::new(),
            },
            Some(mut attempts) => {
                attempts.rest.push((number, end));
                attempts
            }
        });
        goal = attempt.finished(match end {
            PeerEnd::Finished => vor_overlay::Exchange::Completed,
            PeerEnd::ReceivedChanges(_)
            | PeerEnd::Deferred
            | PeerEnd::Yielded
            | PeerEnd::Retry
            | PeerEnd::Departed
            | PeerEnd::Frozen => vor_overlay::Exchange::Failed,
        });
    }
}

/// The goal's next step: for a person's Sync from the vault's own
/// selection, for one named member that member alone.
async fn prepare(
    local: &Arc<Mutex<LocalVault>>,
    pulled: Pulled,
    lease: &NetworkLease,
    goal: vor_overlay::Goal<DeviceKey>,
) -> Result<Prepared, RoundFailure> {
    let mut guard = local.lock().await;
    guard
        .check_network_lease(lease)
        .and_then(|()| {
            let unlocked = guard.lease()?;
            let mut engine = guard.engine_for(&unlocked)?;
            let started = engine.exchange_mark();
            let step = match pulled {
                Pulled::Members => engine.next_pull_step(goal)?,
                Pulled::Member(device) => {
                    let view = engine.membership_view()?;
                    let member = view.members.iter().any(|member| member.device == device);
                    let roster = vor_overlay::PeerSet::new(view.local, member.then_some(device))
                        .with_authority(view.local)
                        .map_err(|vor_overlay::MissingAuthority| {
                            LocalVaultError::Vault(vor_vault::VaultError::Invalid)
                        })?;
                    match goal.next_with(&roster, &mut vor_overlay::Traversal::default(), |_| {
                        Ok::<_, std::convert::Infallible>(())
                    }) {
                        Ok(step) => step,
                        Err(never) => match never {},
                    }
                }
            };
            let attempt = match step {
                vor_overlay::Step::Dial(attempt) => attempt,
                vor_overlay::Step::Complete => return Ok(Prepared::Complete),
                vor_overlay::Step::Exhausted => return Ok(Prepared::Exhausted),
            };
            let view = engine.membership_view()?;
            // The goal chose from this same roster under this same lock.
            let position = view
                .members
                .iter()
                .position(|member| member.device == *attempt.peer())
                .ok_or(LocalVaultError::Vault(vor_vault::VaultError::Invalid))?;
            Ok(Prepared::Peer {
                attempt,
                number: NonZeroUsize::new(position + 1).expect("one-based member position"),
                unlocked,
                started,
            })
        })
        .map_err(|error| RoundFailure::local(&error, guard.status()))
}

/// Whether an exchange ended because this device's membership froze and the
/// member holds another epoch or history.
fn apart(error: &ExchangeError) -> bool {
    matches!(
        error,
        ExchangeError::Vault(vor_vault::VaultError::MembershipFrozen)
            | ExchangeError::Peer(PeerError::Vault(vor_vault::VaultError::MembershipFrozen))
    )
}

/// One member a goal pulls from, and where in this engine's finished
/// exchanges the goal started.
#[derive(Clone, Copy)]
struct Member {
    device: DeviceKey,
    started: ExchangeMark,
}

/// Resolves once an exchange with the member finished after the goal
/// started, whichever side dialed: the one way a member's pull finishes.
async fn finished(
    vault: &Arc<Mutex<LocalVault>>,
    member: Member,
    lease: &UnlockLease,
) -> Result<PeerEnd, RoundFailure> {
    loop {
        let next = {
            let mut guard = vault.lock().await;
            let phase = guard.status();
            // The engine is gone only when the session ended.
            let engine = guard
                .engine_for(lease)
                .map_err(|error| RoundFailure::local(&error, phase))?;
            if engine.finished_since(member.device, member.started) {
                return Ok(PeerEnd::Finished);
            }
            engine.next_finished_exchange()
        };
        next.arrived().await;
    }
}

/// Spend one endpoint attempt on the selected member. A completed incoming
/// exchange can satisfy the attempt while it is waiting for its pacing window.
async fn pull<D: DialPort + ?Sized>(
    vault: &Arc<Mutex<LocalVault>>,
    dial: &D,
    member: Member,
    reconnect: Reconnect,
    lease: &UnlockLease,
    status: &(dyn Fn(PeerStatus) + Sync),
) -> Result<PeerEnd, RoundFailure> {
    use vor_vault::pacing::PullReservation;
    let attempt = loop {
        let reserved = {
            let mut guard = vault.lock().await;
            guard.engine_for(lease).and_then(|mut engine| {
                engine
                    .reserve_pull(member.device, crate::connection::now())
                    .map_err(Into::into)
            })
        };
        match reserved {
            Ok(PullReservation::Ready(attempt)) => break attempt,
            Ok(PullReservation::Departed) => return Ok(PeerEnd::Departed),
            Ok(PullReservation::WaitUntil(opens)) => {
                tokio::select! {
                    biased;
                    end = finished(vault, member, lease) => return end,
                    () = tokio::time::sleep_until(Instant::from_std(opens)) => {}
                }
            }
            Err(error) => {
                return Err(RoundFailure::local(&error, vault.lock().await.status()));
            }
        }
    };
    let opened = tokio::select! {
        biased;
        end = finished(vault, member, lease) => return end,
        opened = open(dial, attempt, reconnect.stall()) => opened,
    };
    let outcome = match opened {
        Ok((stream, contact)) => {
            // The onion endpoint answered. An application refusal (including
            // pacing) is not a reason to discard this working route.
            {
                let mut guard = vault.lock().await;
                let phase = guard.status();
                guard
                    .engine_for(lease)
                    .map_err(|error| RoundFailure::local(&error, phase))?
                    .pull_connected(member.device, contact.address());
            }
            exchange(vault, stream, contact, lease, reconnect.stall(), || {
                status(PeerStatus::Exchanging);
            })
            .await
        }
        Err(error) => Err(error),
    };
    let ended = match outcome {
        Ok(ExchangeOutcome::Finished) => finished(vault, member, lease).await,
        Ok(ExchangeOutcome::Retry) => Ok(PeerEnd::Retry),
        Err(ExchangeError::Peer(PeerError::Yielded)) => Ok(PeerEnd::Yielded),
        Err(error) if apart(&error) => Ok(PeerEnd::Frozen),
        Err(ExchangeError::Local(error)) => {
            Err(RoundFailure::local(&error, vault.lock().await.status()))
        }
        Err(error) => {
            tracing::info!(target: "vor_network", failure = ?PeerFailure::from(&error), "selected peer attempt ended");
            Ok(PeerEnd::Deferred)
        }
    }?;
    let mut guard = vault.lock().await;
    let phase = guard.status();
    let engine = guard
        .engine_for(lease)
        .map_err(|error| RoundFailure::local(&error, phase))?;
    // An inbound exchange may have completed while the outgoing attempt ended.
    if engine.finished_since(member.device, member.started) {
        return Ok(PeerEnd::Finished);
    }
    Ok(match engine.received_since(member.device, member.started) {
        Some(received) => PeerEnd::ReceivedChanges(received),
        None => ended,
    })
}
