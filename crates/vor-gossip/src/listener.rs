//! Bounded supervision for the shared peer dispatcher.
use crate::services::{ServiceClass, ServiceSet};
use std::{num::NonZeroUsize, sync::Arc};
use tokio::sync::Mutex;
use vor_onion::{handlers::HandlerFailed, StallRule, TransportError};
use vor_vault::local::LocalVault;

#[derive(Debug, thiserror::Error)]
pub enum ListenerError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Handler(#[from] HandlerFailed),
}

/// How many connections each class of service answers at once. Callers of
/// one class cannot take the handlers of another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capacities {
    pub current: NonZeroUsize,
    pub previous: NonZeroUsize,
    pub invitation: NonZeroUsize,
}

impl Default for Capacities {
    fn default() -> Self {
        Self {
            current: NonZeroUsize::new(8).expect("non-zero"),
            previous: NonZeroUsize::new(4).expect("non-zero"),
            invitation: NonZeroUsize::new(4).expect("non-zero"),
        }
    }
}

impl Capacities {
    #[must_use]
    pub fn get(&self, class: ServiceClass) -> usize {
        match class {
            ServiceClass::Current => self.current,
            ServiceClass::Previous => self.previous,
            ServiceClass::Invitation => self.invitation,
        }
        .get()
    }
}

type Handlers = vor_onion::handlers::Handlers<Result<crate::ServeOutcome, crate::ServeError>>;

/// Serve the connections arriving at every service of `set`, each class up
/// to its capacity. Malformed, unauthorized, or stalled connections end only
/// their own handler. A panicked handler ends the listener so its owner can
/// report or restart it. Dropping this future aborts every active handler.
///
/// # Errors
/// Returns an arrival-queue transport error or a handler task failure, such
/// as a panic. Individual peer/protocol errors do not stop the listener.
pub async fn listen(
    local: Arc<Mutex<LocalVault>>,
    set: Arc<ServiceSet>,
    rule: StallRule,
    capacities: Capacities,
) -> Result<(), ListenerError> {
    let mut handlers: [Handlers; 3] = [
        Handlers::new(capacities.current),
        Handlers::new(capacities.previous),
        Handlers::new(capacities.invitation),
    ];
    let [current, previous, invitation] = &mut handlers;
    let result = loop {
        tokio::select! {
            biased;
            Some(completed) = current.next(), if !current.is_empty() => {
                if let Err(error) = finished(completed) { break Err(error); }
            }
            Some(completed) = previous.next(), if !previous.is_empty() => {
                if let Err(error) = finished(completed) { break Err(error); }
            }
            Some(completed) = invitation.next(), if !invitation.is_empty() => {
                if let Err(error) = finished(completed) { break Err(error); }
            }
            incoming = set.accept(ServiceClass::Current), if current.has_room() =>
            {
                match incoming {
                    Ok((stream, served)) => spawn(current, &local, &set, stream, served, rule),
                    Err(error) => break Err(error.into()),
                }
            }
            incoming = set.accept(ServiceClass::Previous), if previous.has_room() =>
            {
                match incoming {
                    Ok((stream, served)) => spawn(previous, &local, &set, stream, served, rule),
                    Err(error) => break Err(error.into()),
                }
            }
            incoming = set.accept(ServiceClass::Invitation), if invitation.has_room() =>
            {
                match incoming {
                    Ok((stream, served)) => spawn(invitation, &local, &set, stream, served, rule),
                    Err(error) => break Err(error.into()),
                }
            }
        }
    };
    for set in &mut handlers {
        set.shutdown().await;
    }
    result
}

fn spawn(
    handlers: &mut Handlers,
    local: &Arc<Mutex<LocalVault>>,
    set: &Arc<ServiceSet>,
    stream: vor_onion::Arrival,
    served: vor_vault::plan::Served,
    rule: StallRule,
) {
    let (local, set) = (local.clone(), set.clone());
    handlers.spawn(async move {
        crate::serve_noting(&local, stream, served, rule, move || set.admitted(served)).await
    });
}

fn finished(
    completed: Result<Result<crate::ServeOutcome, crate::ServeError>, HandlerFailed>,
) -> Result<(), ListenerError> {
    match completed {
        Err(error) => Err(ListenerError::Handler(error)),
        Ok(Err(error)) => {
            let reason = crate::PeerFailure::from(&error);
            tracing::warn!(target: "vor_network", ?reason, "inbound peer handler ended");
            Ok(())
        }
        Ok(Ok(_)) => Ok(()),
    }
}
