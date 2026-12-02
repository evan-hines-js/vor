//! Scheduling port for one online vault. No vault lock is held while waiting.
use std::{future::Future, time::Duration};
use tokio::sync::watch;

/// Exactly one reason to wait: existing work, no consent, or a pacing deadline.
pub enum Next<S> {
    Live(watch::Receiver<S>),
    Rest,
    After(Duration),
}

/// Adapter to session consent, authenticated exchanges and pacing permits.
/// The host must revalidate its session lease and consent in both operations.
/// `start` must join existing work and obey the same pacing authority as manual
/// work. It must not create manual intent, reset selection, or mint dial permits.
/// A closed progress channel must be reported as ended on the next `next` call.
pub trait Host {
    type Status: Send + Sync;
    fn finished(status: &Self::Status) -> bool;
    fn next(&self) -> impl Future<Output = Option<Next<Self::Status>>> + Send;
    fn start(&self) -> impl Future<Output = Option<()>> + Send;
}

/// Run independently on the device's schedule. A wake only requests a fresh
/// host decision; it never directly authorizes an exchange. The host returns
/// None when this online session ends. Dropping the driver cancels its wait.
pub async fn run<H: Host>(host: &H, mut wake: watch::Receiver<()>) {
    loop {
        wake.borrow_and_update();
        let Some(next) = host.next().await else {
            return;
        };
        let woken = match next {
            Next::Live(mut goal) => tokio::select! {
                result = goal.wait_for(H::finished) => { drop(result); Ok(()) },
                woken = wake.changed() => woken,
            },
            Next::Rest => wake.changed().await,
            Next::After(gap) => tokio::select! {
                () = tokio::time::sleep(gap) => match host.start().await {
                    Some(()) => Ok(()),
                    None => return,
                },
                woken = wake.changed() => woken,
            },
        };
        if woken.is_err() {
            return;
        }
    }
}
