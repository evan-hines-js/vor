//! Public Tor gate for restarting a vault's network: every start after the
//! first gets the store's one client again, which owns the store, keeps its
//! full vanguards, and hosts a service other clients can reach. While its
//! vault is locked the client rests and builds no circuits; the next start
//! wakes it.
#![cfg(feature = "tor")]

use std::io::Write;
use std::sync::{Arc, Mutex};

use vor_crypto::onion::{Discovery, DiscoverySecret, HostedKey};
use vor_onion::{
    bridges::TorEntry,
    real::{tor_state_dir, TorClients},
    OnionHostPort, Ports, SyncDial,
};

/// Everything Arti logs while the test runs, also echoed to standard error.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        std::io::stderr().write_all(bytes)?;
        self.0
            .lock()
            .map_err(|_| std::io::Error::other("poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    fn since(&self, mark: usize) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()[mark..]).into_owned()
    }
}

/// Every circuit Arti builds spawns one reactor, which it logs at debug.
const CIRCUIT_BUILT: &str = "Spawning reactor";

/// How long the gate watches resting clients for circuits: longer than
/// Arti's 30-second onion-circuit pool and preemptive circuit periods.
const REST_WATCH: std::time::Duration = std::time::Duration::from_secs(95);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "restarts a vault's network and dials its service over public Tor"]
async fn a_restarted_network_owns_its_store_rests_while_locked_and_wakes() {
    let captured = Captured::default();
    let writer = captured.clone();
    tracing_subscriber::fmt()
        .with_env_filter("info,tor_guardmgr=debug,tor_circmgr=debug")
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .init();
    let (directory, dialer_directory) =
        (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (tor, dialer_tor) = (
        tor_state_dir(directory.path()),
        tor_state_dir(dialer_directory.path()),
    );
    let clients = TorClients::default();
    let unsealed = vor_onion::RelayChoices::default();
    let (first, dialer) = tokio::try_join!(
        clients.bootstrap(&tor, &TorEntry::Direct, &unsealed),
        clients.bootstrap(&dialer_tor, &TorEntry::Direct, &unsealed),
    )
    .expect("bootstrap");
    let hosted = first
        .host(
            &HostedKey::for_tests(&rand::random()),
            Ports::SyncAndFiles,
            &Discovery::Open,
        )
        .expect("host");
    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
    // A restart drops the vault's handles and starts its network again at once.
    drop((hosted, first));
    let restarted = std::time::Instant::now();
    let second = clients
        .bootstrap(&tor, &TorEntry::Direct, &unsealed)
        .await
        .expect("restart");
    let secret = HostedKey::for_tests(&rand::random());
    let hosted = second
        .host(&secret, Ports::SyncAndFiles, &Discovery::Open)
        .expect("host after restart");
    let stranger = DiscoverySecret::from_seed(&rand::random());
    // A published descriptor can take a while to reach the directories the
    // dialer asks; keep dialing the same address.
    while dialer.sync(secret.address(), &stranger).await.is_err() {}
    eprintln!(
        "restarted service dialable {} s after the restart",
        restarted.elapsed().as_secs()
    );

    // Lock: withdraw the services, then rest both stores' clients.
    drop((hosted, second));
    clients.rest(&tor).expect("rest");
    clients.rest(&dialer_tor).expect("rest");
    let mark = captured.len();
    tokio::time::sleep(REST_WATCH).await;
    let built_while_resting = captured.since(mark).matches(CIRCUIT_BUILT).count();
    eprintln!(
        "circuits built while resting for {} s: {built_while_resting}",
        REST_WATCH.as_secs()
    );

    // Unlock: the next start wakes the same client, which serves again.
    let woken = std::time::Instant::now();
    let unsealed = vor_onion::RelayChoices::default();
    let (third, dialer) = tokio::try_join!(
        clients.bootstrap(&tor, &TorEntry::Direct, &unsealed),
        clients.bootstrap(&dialer_tor, &TorEntry::Direct, &unsealed),
    )
    .expect("wake");
    let secret = HostedKey::for_tests(&rand::random());
    let _hosted = third
        .host(&secret, Ports::SyncAndFiles, &Discovery::Open)
        .expect("host after waking");
    while dialer.sync(secret.address(), &stranger).await.is_err() {}
    eprintln!(
        "woken service dialable {} s after the start",
        woken.elapsed().as_secs()
    );

    let logs = captured.text();
    assert_eq!(built_while_resting, 0, "a resting client built circuits");
    assert!(
        !logs.contains("read-only mode"),
        "the restarted network ran without its state lock"
    );
    assert!(
        !logs.contains("Vanguard manager crashed"),
        "the restarted network lost its vanguard manager"
    );
}
