//! Controlled adapters for the production `NativeHost` lifecycle.
use async_trait::async_trait;
use std::{path::Path, sync::Arc};
use vor_app::network::{Launched, NetworkLauncher, StepReporter};

pub struct Launcher {
    pub dial: Arc<dyn vor_onion::DialPort>,
    pub host: Arc<dyn vor_onion::OnionHostPort>,
    pub release: tokio::sync::watch::Sender<bool>,
    /// How many launches began.
    pub launches: std::sync::atomic::AtomicUsize,
}
impl Launcher {
    pub fn new(network: &Arc<vor_onion::MockNetwork>, device: u64) -> Self {
        let (release, _) = tokio::sync::watch::channel(true);
        Self {
            dial: network.dial_port(device),
            host: network.host_port(device),
            release,
            launches: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}
#[async_trait]
impl NetworkLauncher for Launcher {
    async fn launch(
        &self,
        _: &Path,
        tor: &vor_onion::bridges::TorEntry,
        _: &vor_onion::RelayChoices,
        steps: &StepReporter,
    ) -> Result<Launched, vor_app::NetworkFailure> {
        self.launches
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        steps.send_replace(vor_app::ConnectingStep::entering(tor));
        let mut released = self.release.subscribe();
        released
            .wait_for(|ready| *ready)
            .await
            .expect("launcher owns release");
        Ok(Launched {
            dial: self.dial.clone(),
            host: self.host.clone(),
            relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
        })
    }
    fn rest(&self, _: &Path) {}
}
