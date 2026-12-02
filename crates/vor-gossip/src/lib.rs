//! Authenticated vault replication over a transport port.
#![forbid(unsafe_code)]
mod connection;
mod listener;
pub use listener::{listen, Capacities, ListenerError};
pub mod goal;
pub mod pairing;
pub mod services;
pub mod vault;

use std::sync::Arc;
use tokio::sync::Mutex;
use vault::ExchangeError;
use vor_crypto::connection::ExchangeOutcome;

// A hosted service's introduction points pass on every pull that pacing
// lets a full vault's members make; a smaller vault asks for no more
// (`vor_vault::pacing::Pace`).
const _: () = assert!(vor_vault::pacing::FULL_SHORTEST_SECONDS >= vor_onion::INTRODUCTION_SECONDS);
use vor_onion::{Arrival, StallRule, TransportError};
use vor_vault::connection::{FrameError, PeerError, PeerFrame};
use vor_vault::{
    local::{LocalVault, LocalVaultError},
    VaultError,
};

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error(transparent)]
    Local(#[from] LocalVaultError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Exchange(#[from] ExchangeError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("peer sent an invalid opening frame")]
    Protocol,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ServeOutcome {
    Access,
    Exchange(ExchangeOutcome),
}

/// Safe network diagnostics: never retain source errors, addresses or payloads.
/// Both inbound handlers and outbound exchanges use this exhaustive mapping.
#[derive(Debug)]
pub enum PeerFailure {
    /// The connection moved no bytes for a whole stall window.
    Stalled,
    Transport,
    Authentication,
    LocalState,
    PeerState,
    Protocol,
    /// The round exhausted its allowance without transfer progress.
    Yielded,
}

impl PeerFailure {
    /// How the attempt that failed this way ended, for its reconnect pause.
    #[must_use]
    pub fn attempt_end(&self) -> vor_onion::AttemptEnd {
        match self {
            Self::Stalled => vor_onion::AttemptEnd::Stalled,
            Self::Transport
            | Self::Authentication
            | Self::LocalState
            | Self::PeerState
            | Self::Protocol
            | Self::Yielded => vor_onion::AttemptEnd::Ended,
        }
    }
}

impl From<&ExchangeError> for PeerFailure {
    fn from(error: &ExchangeError) -> Self {
        match error {
            ExchangeError::Stalled(_) => Self::Stalled,
            ExchangeError::Transport(_) => Self::Transport,
            ExchangeError::Peer(PeerError::Authentication(_)) => Self::Authentication,
            ExchangeError::Peer(PeerError::Yielded) => Self::Yielded,
            ExchangeError::Local(_)
            | ExchangeError::Vault(_)
            | ExchangeError::Peer(PeerError::MembershipChanged) => Self::LocalState,
            ExchangeError::Peer(PeerError::Protocol) | ExchangeError::Protocol => Self::Protocol,
            ExchangeError::Peer(_) => Self::PeerState,
        }
    }
}

impl From<&pairing::AccessError> for PeerFailure {
    fn from(error: &pairing::AccessError) -> Self {
        use pairing::AccessError;
        match error {
            AccessError::Stalled(_) => Self::Stalled,
            AccessError::Transport(_) => Self::Transport,
            AccessError::Protocol => Self::Protocol,
            AccessError::Local(_) | AccessError::Vault(_) => Self::LocalState,
            AccessError::Full | AccessError::Ended => Self::PeerState,
        }
    }
}

impl From<&ServeError> for PeerFailure {
    fn from(error: &ServeError) -> Self {
        match error {
            ServeError::Exchange(error) => Self::from(error),
            ServeError::Local(_) | ServeError::Vault(_) => Self::LocalState,
            ServeError::Transport(_) => Self::Transport,
            ServeError::Frame(_) | ServeError::Protocol => Self::Protocol,
        }
    }
}

/// Answer one connection that arrived on the service `served`: a Noise
/// handshake, then either a member sweep or one access-request exchange
/// inside the channel. The lease is
/// acquired before waiting for input, so a delayed request cannot cross lock.
/// The caller's first message must arrive within one window of `rule` from
/// the stream's arrival; past that, the stream is dropped unanswered. The
/// stall rule ends a connection that stops moving; the caller reconnects.
///
/// # Errors
/// Returns local lease/access failures, transport or stall errors, invalid
/// handshake/frame errors, or failures answering admission or exchanging vault data.
pub async fn serve(
    local: &Arc<Mutex<LocalVault>>,
    stream: Arrival,
    served: vor_vault::plan::Served,
    rule: StallRule,
) -> Result<ServeOutcome, ServeError> {
    serve_noting(local, stream, served, rule, || {}).await
}

/// As `serve`, calling `admitted` once a member is admitted.
pub(crate) async fn serve_noting(
    local: &Arc<Mutex<LocalVault>>,
    stream: Arrival,
    served: vor_vault::plan::Served,
    rule: StallRule,
    admitted: impl FnOnce() + Send,
) -> Result<ServeOutcome, ServeError> {
    let lease = local.lock().await.lease()?;
    let (first, stream) = stream
        .first_message(rule)
        .await
        .map_err(ExchangeError::from)??;
    let progress = stream.progress();
    rule.guard(
        &progress,
        Box::pin(async move {
            match connection::answer(local, stream, &first, served, &lease).await? {
                connection::Incoming::Member(connection, wire) => {
                    admitted();
                    Ok(ServeOutcome::Exchange(
                        vault::sweep(local, connection, wire, &lease).await?,
                    ))
                }
                connection::Incoming::Join {
                    admission,
                    outbound,
                    mut inbound,
                    mut wire,
                } => {
                    // An invitation proves only that the caller holds it,
                    // so its whole request gets one window, as a first
                    // message does.
                    let request = rule
                        .within_one_window(connection::receive(&mut wire.receiver, &mut inbound))
                        .await
                        .map_err(ExchangeError::from)??
                        .frame()
                        .map_err(ExchangeError::from)?;
                    let PeerFrame::AccessRequest(request) = request else {
                        return Err(ExchangeError::Protocol.into());
                    };
                    let reply = local
                        .lock()
                        .await
                        .engine_for(&lease)?
                        .answer_access(&admission, &request)
                        .map_err(ExchangeError::from)?;
                    connection::close(&wire.sender, outbound, &PeerFrame::AccessReply(reply))
                        .await?;
                    Ok(ServeOutcome::Access)
                }
            }
        }),
    )
    .await
    .map_err(|stalled| ServeError::Exchange(stalled.into()))?
}
