//! The local history sweep: once an hour, every unlocked vault of the open
//! home, the private vault included, applies its history rules on this
//! device (`Vault::settle_history`), so earlier versions and deleted
//! entries leave on time while the vault sits open with nothing syncing.
//! Each run is one job on the blocking pool through the same command path
//! every command takes; it makes no network call and holds no engine
//! between runs, and a locked home makes it a no-op.
use crate::blocking_pool::BlockingPool;
use crate::Application;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// How often the sweep runs.
pub const EVERY: Duration = Duration::from_hours(1);

/// The sweep of the application `app`, until the host drops it.
pub(crate) fn spawn(
    runtime: &tokio::runtime::Handle,
    app: Weak<Mutex<Application>>,
    pool: Arc<dyn BlockingPool>,
) -> tokio::task::JoinHandle<()> {
    let handle = runtime.clone();
    runtime.spawn(async move {
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + EVERY, EVERY);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let Some(app) = app.upgrade() else {
                return;
            };
            let run = pool.spawn(
                &handle,
                Box::new(move || {
                    if let Ok(app) = app.lock() {
                        app.settle_histories();
                    }
                }),
            );
            if run.await.is_err() {
                return;
            }
        }
    })
}
