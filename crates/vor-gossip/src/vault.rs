//! Vault connection adapter over the production `TransportStream`
//! abstraction. Authentication, the sweep and every mutation live in the
//! engine; this module moves the sweep's frames through the channel and runs
//! one exchange under the stall rule. The goal driver owns reconnects.
use crate::connection::{close, dial, receive, send, Wire};
use std::sync::Arc;
use tokio::sync::{
    mpsc::{self, error::TrySendError},
    oneshot, Mutex,
};
use vor_crypto::{connection::ConnectionError, device::Contact};
use vor_onion::{DialPort, StallRule, Stalled, SyncDial, TransportError, TransportSender};
use vor_vault::{
    connection::{channel::Outbound, Connection, PeerError, PeerFrame},
    local::{LocalVault, LocalVaultError, UnlockLease},
    sweep::Output,
};

use vor_crypto::connection::ExchangeOutcome;

#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    #[error(transparent)]
    Local(#[from] LocalVaultError),
    #[error(transparent)]
    Peer(#[from] PeerError),
    #[error(transparent)]
    Vault(#[from] vor_vault::VaultError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("invalid vault connection frame or protocol order")]
    Protocol,
    #[error(transparent)]
    Stalled(#[from] Stalled),
}

impl From<ConnectionError> for ExchangeError {
    fn from(error: ConnectionError) -> Self {
        Self::Peer(error.into())
    }
}

/// One exchange with a member over `stream`, opened to its contact: the
/// handshake, then one bidirectional sweep. The stall rule ends the
/// exchange only when the connection stops moving; the next attempt
/// resumes from durable checkpoints.
pub(crate) async fn exchange(
    vault: &Arc<Mutex<LocalVault>>,
    stream: vor_onion::TransportStream,
    contact: Contact,
    lease: &UnlockLease,
    rule: StallRule,
    answered: impl FnOnce() + Send,
) -> Result<ExchangeOutcome, ExchangeError> {
    let progress = stream.progress();
    rule.guard(
        &progress,
        Box::pin(async {
            let (connection, wire) = dial(vault, stream, contact, lease).await?;
            answered();
            sweep(vault, connection, wire, lease).await
        }),
    )
    .await?
}

/// Spend the vault's reserved attempt on exactly one endpoint. Another address
/// can be selected only in a later paced round.
pub(crate) async fn open<D: DialPort + ?Sized>(
    dial: &D,
    attempt: vor_vault::pacing::PullAttempt,
    rule: StallRule,
) -> Result<(vor_onion::TransportStream, Contact), ExchangeError> {
    let (contact, discovery) = attempt.into_parts();
    let stream = rule
        .within_one_window(dial.sync(contact.address(), &discovery))
        .await??;
    Ok((stream, contact))
}

/// What the writer sends next.
enum Write {
    Frame(Box<PeerFrame>),
    /// The last frame, which closes the direction.
    Last(Box<PeerFrame>),
}

/// Seal and write the sweep's frames in order until this direction closes.
/// `closed` reports that its last frame is out.
async fn write(
    transport: TransportSender,
    outbound: Outbound,
    mut writes: mpsc::Receiver<Write>,
    closed: oneshot::Sender<()>,
) -> Result<(), ExchangeError> {
    let mut outbound = outbound;
    while let Some(next) = writes.recv().await {
        match next {
            Write::Frame(frame) => send(&transport, &mut outbound, &frame).await?,
            Write::Last(frame) => {
                close(&transport, outbound, &frame).await?;
                // The sweep may already have failed; nothing waits then.
                let _ = closed.send(());
                return Ok(());
            }
        }
    }
    Err(ExchangeError::Protocol)
}

/// One bidirectional sweep over an admitted connection: the engine's sweep
/// decides every frame, this loop only moves them. Sending runs beside
/// receiving, so neither side's window of frames waits on the other. Frames
/// move to the writer only while it has room for a window of them; the rest
/// wait in the sweep, which refuses a peer that sends on without reading. A
/// device whose state a received frame shows to be a copy drops its engine
/// in that receive (`EngineMut::receive`), which ends the sweep.
pub(crate) async fn sweep(
    vault: &Arc<Mutex<LocalVault>>,
    connection: Connection,
    wire: Wire,
    lease: &UnlockLease,
) -> Result<ExchangeOutcome, ExchangeError> {
    let (mut sweep, outbound, inbound) = vault.lock().await.engine_for(lease)?.sweep(connection)?;
    let Wire {
        sender,
        mut receiver,
    } = wire;
    let (writes, pending) = mpsc::channel(vor_vault::sweep::INVENTORY_WINDOW);
    let (closed_tx, closed_rx) = oneshot::channel();
    let driver = async {
        // Frames cross until the peer sent its last one; the sweep finishes
        // once this side's last frame is out too.
        let mut inbound = inbound;
        // The next frame for the writer, once it has room.
        let mut held: Option<Write> = None;
        'frames: loop {
            loop {
                if held.is_none() {
                    held = match sweep.poll(&mut *vault.lock().await.engine_for(lease)?)? {
                        Some(Output::Frame(frame)) => Some(Write::Frame(frame)),
                        Some(Output::Last(frame)) => Some(Write::Last(frame)),
                        Some(Output::Finish) => break 'frames,
                        None => None,
                    };
                }
                let Some(next) = held.take() else {
                    break;
                };
                match writes.try_send(next) {
                    Ok(()) => {}
                    Err(TrySendError::Full(next)) => {
                        held = Some(next);
                        break;
                    }
                    Err(TrySendError::Closed(_)) => return Err(ExchangeError::Protocol),
                }
            }
            tokio::select! {
                room = writes.reserve(), if held.is_some() => {
                    let room = room.map_err(|_| ExchangeError::Protocol)?;
                    if let Some(next) = held.take() {
                        room.send(next);
                    }
                }
                frame = receive(&mut receiver, &mut inbound) => {
                    vault.lock().await.engine_for(lease)?.receive(&mut sweep, frame?)?;
                }
            }
        }
        closed_rx.await.map_err(|_| ExchangeError::Protocol)?;
        Ok(sweep.closed(&mut *vault.lock().await.engine_for(lease)?)?)
    };
    let (outcome, ()) = tokio::try_join!(driver, write(sender, outbound, pending, closed_tx))?;
    Ok(outcome)
}
