//! Cooperative cancellation for one file job. Every step with an effect a
//! person can observe (writing plaintext, placing a file, committing an
//! entry) runs through [`Cancel::proceed`]. [`Cancel::cancel`] waits for a step
//! in progress, so once it returns no such step runs again.
use std::sync::{Arc, Mutex, PoisonError};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Default)]
pub struct Cancel {
    steps: Arc<Mutex<()>>,
    token: CancellationToken,
}

impl Cancel {
    /// Stop the job. Returns after any step in progress has finished.
    pub fn cancel(&self) {
        let _step = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
        self.token.cancel();
    }

    #[must_use]
    pub fn is_canceled(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Completes once the job is canceled.
    pub async fn canceled(&self) {
        self.token.cancelled().await;
    }

    /// Run `step` unless the job is canceled; `None` if it is.
    pub fn proceed<T>(&self, step: impl FnOnce() -> T) -> Option<T> {
        let _step = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
        (!self.token.is_cancelled()).then(step)
    }
}
