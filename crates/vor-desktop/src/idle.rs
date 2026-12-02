//! How long the open vault has gone without someone using the window. The
//! page reports interactions; the deadline lives here, so a page the system
//! has paused still locks on time.
use std::{
    sync::{Mutex, PoisonError},
    time::Duration,
};
use tokio::{sync::Notify, time::Instant};

pub struct Idle {
    state: Mutex<State>,
    changed: Notify,
}

/// Whether an open vault holds its master key, and if so how long it may
/// go unused and when someone last used the window.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// No vault holds its master key: nothing expires.
    Unwatched,
    /// The directory reports an auto-lock: the vault is unlocked or joining.
    Watching { limit: Duration, last: Instant },
}

impl Idle {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State::Unwatched),
            changed: Notify::new(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Someone used the window.
    pub fn touch(&self) {
        if let State::Watching { last, .. } = &mut *self.state() {
            *last = Instant::now();
        }
        self.changed.notify_waiters();
    }

    /// The open vault's auto-lock, or `None` when no vault is unlocked. An
    /// unlock starts the clock.
    pub fn observe(&self, limit: Option<Duration>) {
        let mut state = self.state();
        let next = match (*state, limit) {
            (_, None) => State::Unwatched,
            (State::Unwatched, Some(limit)) => State::Watching {
                limit,
                last: Instant::now(),
            },
            (State::Watching { last, .. }, Some(limit)) => State::Watching { limit, last },
        };
        if *state == next {
            return;
        }
        *state = next;
        drop(state);
        self.changed.notify_waiters();
    }

    /// Resolve once the unlocked vault has been idle for its whole limit.
    /// The expiry is consumed: the next one waits for the next unlock.
    pub async fn expired(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let deadline = {
                let mut state = self.state();
                match *state {
                    State::Watching { limit, last } if last + limit <= Instant::now() => {
                        *state = State::Unwatched;
                        return;
                    }
                    State::Watching { limit, last } => Some(last + limit),
                    State::Unwatched => None,
                }
            };
            match deadline {
                Some(deadline) => {
                    tokio::select! {
                        () = tokio::time::sleep_until(deadline) => {}
                        () = &mut changed => {}
                    }
                }
                None => changed.await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const MINUTE: Duration = Duration::from_secs(60);

    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    async fn waiting(idle: &Arc<Idle>) -> tokio::task::JoinHandle<()> {
        let idle = idle.clone();
        let task = tokio::spawn(async move { idle.expired().await });
        settle().await;
        task
    }

    #[tokio::test(start_paused = true)]
    async fn the_vault_locks_once_the_limit_passes_without_activity() {
        let idle = Arc::new(Idle::new());
        idle.observe(Some(10 * MINUTE));
        let task = waiting(&idle).await;
        tokio::time::advance(9 * MINUTE).await;
        idle.touch();
        tokio::time::advance(9 * MINUTE).await;
        settle().await;
        assert!(!task.is_finished(), "activity pushed the deadline back");
        tokio::time::advance(MINUTE).await;
        settle().await;
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_expires_without_an_unlocked_vault_and_unlocking_starts_the_clock() {
        let idle = Arc::new(Idle::new());
        idle.touch();
        let task = waiting(&idle).await;
        tokio::time::advance(48 * 60 * MINUTE).await;
        settle().await;
        assert!(!task.is_finished());
        idle.observe(Some(MINUTE));
        tokio::time::advance(MINUTE / 2).await;
        settle().await;
        assert!(!task.is_finished(), "time before unlocking does not count");
        tokio::time::advance(MINUTE / 2).await;
        settle().await;
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn a_shorter_setting_applies_to_the_time_already_idle() {
        let idle = Arc::new(Idle::new());
        idle.observe(Some(30 * MINUTE));
        let task = waiting(&idle).await;
        tokio::time::advance(2 * MINUTE).await;
        idle.observe(Some(MINUTE));
        settle().await;
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn an_expiry_is_reported_once_until_the_vault_is_unlocked_again() {
        let idle = Arc::new(Idle::new());
        idle.observe(Some(MINUTE));
        waiting(&idle).await.await.unwrap();
        let task = waiting(&idle).await;
        tokio::time::advance(10 * MINUTE).await;
        settle().await;
        assert!(!task.is_finished());
    }
}
