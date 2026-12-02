//! The one supervisor of the handlers a service runs for its incoming
//! connections: at most a fixed number at once, each handler's failure its
//! own, and a panicked handler surfaced to the service's owner, which then
//! stops serving and reports it.
use std::{future::Future, num::NonZeroUsize};
use tokio::task::{JoinError, JoinSet};

/// A connection handler that panicked or was aborted.
#[derive(Debug, thiserror::Error)]
#[error("connection handler failed: {0}")]
pub struct HandlerFailed(#[from] JoinError);

/// The running handlers of one class of connections.
pub struct Handlers<T> {
    running: JoinSet<T>,
    limit: NonZeroUsize,
}

impl<T: Send + 'static> Handlers<T> {
    #[must_use]
    pub fn new(limit: NonZeroUsize) -> Self {
        Self {
            running: JoinSet::new(),
            limit,
        }
    }

    /// Whether another connection may be accepted now.
    #[must_use]
    pub fn has_room(&self) -> bool {
        self.running.len() < self.limit.get()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.running.is_empty()
    }

    /// Run `handler` for one accepted connection.
    pub fn spawn(&mut self, handler: impl Future<Output = T> + Send + 'static) {
        self.running.spawn(handler);
    }

    /// The outcome of the next handler to end, or its panic; `None` when
    /// none runs.
    pub async fn next(&mut self) -> Option<Result<T, HandlerFailed>> {
        self.running
            .join_next()
            .await
            .map(|ended| ended.map_err(HandlerFailed))
    }

    /// Abort every running handler and wait for each to end.
    pub async fn shutdown(&mut self) {
        self.running.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_panicked_handler_is_reported_and_room_follows_the_limit() {
        let mut handlers = Handlers::new(NonZeroUsize::new(2).expect("two"));
        assert!(handlers.next().await.is_none());
        handlers.spawn(async { 1 });
        assert!(handlers.has_room());
        handlers.spawn(async { panic!("handler bug") });
        assert!(!handlers.has_room());
        let mut outcomes = [handlers.next().await, handlers.next().await];
        outcomes.sort_by_key(|outcome| matches!(outcome, Some(Err(_))));
        assert!(matches!(outcomes[0], Some(Ok(1))));
        assert!(matches!(outcomes[1], Some(Err(HandlerFailed(_)))));
        assert!(handlers.is_empty());
    }
}
