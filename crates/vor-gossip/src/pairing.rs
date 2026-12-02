//! Short-lived access-request exchanges over the transport port. Admission
//! never holds a connection open. The same durable request is sent on every poll.
use crate::connection::{close, receive};
use std::sync::Arc;
use tokio::sync::Mutex;
use vor_onion::{DialPort, StallRule, Stalled, SyncDial, TransportError};
use vor_vault::{
    connection::PeerFrame,
    local::{LocalVault, LocalVaultError, PollPlan},
    pairing::AccessPoll,
    VaultError,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PollOutcome {
    /// The first poll is `wait` away by this device's own clock.
    Scheduled {
        wait: std::time::Duration,
    },
    AwaitingVerification,
    Joined,
}

#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    #[error(transparent)]
    Stalled(#[from] Stalled),
    #[error("invalid access protocol frame")]
    Protocol,
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Local(#[from] LocalVaultError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// The owner refused: the vault holds as many devices as it can.
    #[error("This vault is full.")]
    Full,
    /// The owner refused: the invitation ended before this device joined.
    #[error("This invitation has ended.")]
    Ended,
}

/// One attempt, ended by the stall rule if its connection stops moving.
/// Stalls and dropped responses do not mutate or replace the persistent request.
///
/// # Errors
/// Returns transport or stall failures, invalid protocol replies, a full vault,
/// or an ended invitation. Propagates local lease, pending-request, and grant
/// installation errors; a lease invalidated by locking cannot install a grant.
pub async fn poll_access<D: DialPort + ?Sized>(
    local: &Arc<Mutex<LocalVault>>,
    dial: &D,
    rule: StallRule,
) -> Result<PollOutcome, AccessError> {
    let (lease, plan) = {
        let local = local.lock().await;
        let lease = local.join_lease()?;
        let plan = match local.pending_poll_for(&lease)? {
            PollPlan::Wait(wait) => return Ok(PollOutcome::Scheduled { wait }),
            PollPlan::Ready(plan) => plan,
            PollPlan::Ended => return Err(AccessError::Ended),
        };
        (lease, plan)
    };
    // Opening moves no bytes yet, so it gets one whole window.
    let mut stream = rule
        .within_one_window(dial.sync_public(plan.coordinator().address()))
        .await??;
    let (request, first, dialing) = plan.into_exchange();
    let progress = stream.progress();
    let reply = rule
        .guard(&progress, async {
            stream.send(first).await?;
            let answer = stream.recv().await?;
            let (outbound, mut inbound) = dialing
                .complete(&answer)
                .map_err(|_| AccessError::Protocol)?;
            // Recorded before the request goes out: the owner may hold it
            // from here on.
            local.lock().await.answered_for(&lease)?;
            let (sender, mut receiver) = stream.split();
            let exchange = async {
                close(&sender, outbound, &PeerFrame::AccessRequest(request)).await?;
                let reply = receive(&mut receiver, &mut inbound).await?.frame()?;
                Ok::<_, crate::vault::ExchangeError>(reply)
            };
            exchange.await.map_err(|_| AccessError::Protocol)
        })
        .await??;
    let mut local = local.lock().await;
    local.pending_request_for(&lease)?;
    match reply {
        PeerFrame::AccessReply(AccessPoll::AwaitingVerification) => {
            Ok(PollOutcome::AwaitingVerification)
        }
        PeerFrame::AccessReply(AccessPoll::Full) => Err(AccessError::Full),
        PeerFrame::AccessReply(AccessPoll::Ended) => Err(AccessError::Ended),
        PeerFrame::AccessReply(AccessPoll::Granted(grant)) => {
            local.install_access_for(&lease, &grant)?;
            Ok(PollOutcome::Joined)
        }
        _ => Err(AccessError::Protocol),
    }
}
