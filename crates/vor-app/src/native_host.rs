//! The one process host shared by the desktop, headless, and UAT clients. It
//! runs commands and the network lifecycle over a network launcher port.
use crate::blocking_pool::{BlockingPool, RuntimePool};
#[cfg(feature = "networked")]
use crate::network::{NetworkLauncher, NetworkRun};
use crate::AppError;
use crate::{Application, Reply, Request};
#[cfg(feature = "networked")]
use crate::{Network, NetworkFailure};

/// What a host's clients may do. A read-write host runs every request and
/// takes vaults online through its launcher. A read-only host has no
/// launcher: it runs only requests that change nothing, opening and locking
/// included, so its vault always stays offline.
enum HostAccess {
    #[cfg(feature = "networked")]
    ReadWrite(Arc<dyn NetworkLauncher>),
    #[cfg(not(feature = "networked"))]
    ReadWrite,
    ReadOnly,
}
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[cfg(feature = "networked")]
use std::sync::Weak;

pub struct NativeHost {
    pub(super) app: Arc<Mutex<Application>>,
    access: HostAccess,
    pool: Arc<dyn BlockingPool>,
    /// The application's own notice, reachable while a command holds it.
    sleep: crate::computer::SleepNotice,
}

/// A front end's own lock path: what it takes off screen and clears around
/// the home's lock. [`NativeHost::run_for`] runs it for every lock.
pub trait Front {
    /// Drop entered and displayed secrets, and clear this front's own clipboard
    /// value, without closing the home or replacing its window.
    fn clear_secrets(&self);

    /// Run `lock`, which locks the home, inside this front's lock path,
    /// for `reason`.
    ///
    /// # Errors
    /// Returns an error if the lock or the front end’s lock path fails.
    fn lock_path(
        &self,
        reason: LockReason,
        lock: &mut dyn FnMut() -> Result<Reply, AppError>,
    ) -> Result<Reply, AppError>;
}

/// Why the open home locked, which a front's page shows once it is replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LockReason {
    /// Lock, sleep, the screen lock or inactivity.
    Locked,
    /// The person forgot the home on this device: it is gone from it.
    Forgotten,
    /// The home's files went away.
    StoreLost,
}

/// What one command left of the open home.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HomeAfter {
    /// It stayed as it was: open, or not open.
    Kept,
    /// It was open, and the command locked it, for this reason.
    Locked(LockReason),
}

/// One command's reply, and what it left of the open home.
struct Ran {
    reply: Result<Reply, AppError>,
    home: HomeAfter,
}

impl Ran {
    fn kept(reply: Result<Reply, AppError>) -> Self {
        Self {
            reply,
            home: HomeAfter::Kept,
        }
    }
}

/// The application, held, and whether its home was open when it was taken.
struct Held<'a> {
    app: std::sync::MutexGuard<'a, Application>,
    open: bool,
}

impl Held<'_> {
    /// What the command run while this was held left of the open home.
    fn home_after(&self) -> HomeAfter {
        if !self.open || self.app.local.is_open() {
            return HomeAfter::Kept;
        }
        HomeAfter::Locked(match &self.app.local {
            crate::Slot::Empty => LockReason::Forgotten,
            crate::Slot::StoreLost => LockReason::StoreLost,
            crate::Slot::Open(_) | crate::Slot::Locked | crate::Slot::Unlocking(_) => {
                LockReason::Locked
            }
        })
    }
}

/// What the home held before a request, for the networks it starts after.
#[cfg(feature = "networked")]
struct Before {
    /// The vault a restart names was online.
    online: bool,
    shared: std::collections::BTreeSet<crate::SharedRef>,
}

/// The application as the network lifecycle reaches it: through the pool
/// that runs each call, while the host lives.
#[derive(Clone)]
#[cfg(feature = "networked")]
struct AppRef {
    app: Weak<Mutex<Application>>,
    pool: Arc<dyn BlockingPool>,
}

impl NativeHost {
    /// The host of a desktop or a server: its homes hold the person's
    /// private vault, which never goes online, and one shared vault, which
    /// goes online through `launcher`. Its local history sweep runs from
    /// here (`history_sweep`).
    pub fn new(
        home: PathBuf,
        runtime: tokio::runtime::Handle,
        #[cfg(feature = "networked")] launcher: Arc<dyn NetworkLauncher>,
        provider: vor_crypto::Provider,
    ) -> Self {
        let sweep = runtime.clone();
        Self::serving(
            Application::new(home, provider, runtime),
            &sweep,
            #[cfg(feature = "networked")]
            launcher,
        )
    }

    /// The portable build's host: as [`NativeHost::new`], with every home
    /// on `stick`, the drive it runs from, and none on the computer.
    pub fn on_stick(
        stick: vor_fs::Drive,
        runtime: tokio::runtime::Handle,
        #[cfg(feature = "networked")] launcher: Arc<dyn NetworkLauncher>,
        provider: vor_crypto::Provider,
    ) -> Self {
        let sweep = runtime.clone();
        Self::serving(
            Application::on_stick(stick, provider, runtime),
            &sweep,
            #[cfg(feature = "networked")]
            launcher,
        )
    }

    /// A host that reads and writes, with its local history sweep.
    fn serving(
        app: Application,
        runtime: &tokio::runtime::Handle,
        #[cfg(feature = "networked")] launcher: Arc<dyn NetworkLauncher>,
    ) -> Self {
        let host = Self::start(app, {
            #[cfg(feature = "networked")]
            {
                HostAccess::ReadWrite(launcher)
            }
            #[cfg(not(feature = "networked"))]
            {
                HostAccess::ReadWrite
            }
        });
        crate::history_sweep::spawn(runtime, Arc::downgrade(&host.app), host.pool.clone());
        host
    }

    /// Before serving commands, a writable host finishes each
    /// erasure an earlier run left, in Vor's folder and on every mounted
    /// drive. One that cannot finish now stays journaled, and the next
    /// writable start, unlock or new home finishes it.
    fn start(mut app: Application, access: HostAccess) -> Self {
        if matches!(access, HostAccess::ReadOnly) {
            app.maintenance = vor_vault::location::OpenMaintenance::Defer;
        } else if app.resume_erasures().is_err() {
            tracing::warn!(target: "vor_app", "an unfinished erasure waits for the next start");
        }
        Self {
            sleep: app.sleep.clone(),
            app: Arc::new(Mutex::new(app)),
            access,
            pool: Arc::new(RuntimePool),
        }
    }

    /// The computer slept before a lock finished: the next `computer_check`
    /// reply says so. Callable from any thread at any time; it never waits
    /// for a running command.
    pub fn slept_before_locking(&self) {
        self.sleep.slept_before_locking();
    }

    /// A host for a read-only client: it refuses every change, and no vault
    /// it opens goes online.
    #[must_use]
    pub fn read_only(
        home: PathBuf,
        runtime: tokio::runtime::Handle,
        provider: vor_crypto::Provider,
    ) -> Self {
        Self::start(
            Application::new(home, provider, runtime),
            HostAccess::ReadOnly,
        )
    }

    /// Inject the pool that runs blocking work, before the host opens a
    /// vault.
    ///
    /// # Errors
    /// Returns an error if the application mutex is poisoned or a home is open.
    pub fn with_pool(mut self, pool: Arc<dyn BlockingPool>) -> Result<Self, AppError> {
        self.configure(|app| app.pool = pool.clone())?;
        self.pool = pool;
        Ok(self)
    }
    /// Inject the filesystem adapter before the host opens a vault.
    ///
    /// # Errors
    /// Returns an error if the application mutex is poisoned or a home is open.
    pub fn with_disk(self, disk: Arc<dyn vor_files::transfer::Disk>) -> Result<Self, AppError> {
        self.configure(|app| app.disk = disk)?;
        Ok(self)
    }

    /// Use security keys through `authenticator`, before the host opens a
    /// vault.
    ///
    /// # Errors
    /// Returns an error if the application mutex is poisoned or a home is open.
    pub fn with_authenticator(
        self,
        authenticator: Arc<dyn vor_authenticator::Authenticator>,
    ) -> Result<Self, AppError> {
        self.configure(|app| app.authenticator = authenticator)?;
        Ok(self)
    }

    /// Change the application's adapters, which only a host that has not
    /// opened a vault yet may do.
    fn configure(&self, change: impl FnOnce(&mut Application)) -> Result<(), AppError> {
        let mut app = self
            .app
            .lock()
            .map_err(|_| AppError::VaultStateUnavailable)?;
        if app.local.is_open() {
            return Err(AppError::HostAlreadyOpened);
        }
        change(&mut app);
        Ok(())
    }

    /// Run on a blocking thread, just like `Application::run`. The vault
    /// goes online only where the request's network effect says so.
    ///
    /// # Errors
    /// Returns an error if a read-only host receives a change, the application
    /// mutex is poisoned, or command execution or its final directory read fails.
    pub fn execute(&self, request: impl Into<Request>) -> Result<Reply, AppError> {
        self.ran(request.into()).reply
    }

    /// The one way a front end runs a command. A lock runs inside the
    /// front's lock path; every other command that leaves the open home
    /// locked, such as forgetting it or its files going away, runs that same
    /// lock path once it is done, so the front clears what it holds for
    /// every lock alike.
    ///
    /// # Errors
    /// Returns command execution errors, or the front’s lock-path error for an
    /// explicit lock. After another command locks the home, its original result
    /// is preserved even if the front’s subsequent cleanup fails.
    pub fn run_for(&self, front: &dyn Front, request: Request) -> Result<Reply, AppError> {
        let mut lock = || self.execute(Request::Session(crate::SessionRequest::Lock {}));
        if matches!(request, Request::Session(crate::SessionRequest::Lock {})) {
            return front.lock_path(LockReason::Locked, &mut lock);
        }
        #[cfg(feature = "networked")]
        let forgetting_shared = matches!(
            &request,
            Request::Change(change) if matches!(change.as_ref(),
                crate::ChangeRequest::Home(crate::HomeChange::ForgetShared { .. }))
        );
        let ran = self.ran(request);
        if let HomeAfter::Locked(reason) = ran.home {
            let _ = front.lock_path(reason, &mut lock);
        }
        #[cfg(feature = "networked")]
        if forgetting_shared && ran.reply.is_ok() {
            front.clear_secrets();
        }
        ran.reply
    }

    fn ran(&self, request: Request) -> Ran {
        self.ran_held(request)
            .unwrap_or_else(|error| Ran::kept(Err(error)))
    }

    /// Hold the application.
    fn held(&self) -> Result<Held<'_>, AppError> {
        let app = self
            .app
            .lock()
            .map_err(|_| AppError::VaultStateUnavailable)?;
        Ok(Held {
            open: app.local.is_open(),
            app,
        })
    }

    /// Release the application mutex while waiting for a security key or
    /// reading import files so a lock can complete during either operation.
    fn ran_held(&self, request: Request) -> Result<Ran, AppError> {
        if matches!(
            (&self.access, &request),
            (HostAccess::ReadOnly, Request::Change(_))
        ) {
            return Ok(Ran::kept(Err(AppError::ReadOnly)));
        }
        #[cfg(feature = "networked")]
        let launcher = match &self.access {
            HostAccess::ReadOnly => None,
            HostAccess::ReadWrite(launcher) => Some(launcher.clone()),
        };
        #[cfg(feature = "networked")]
        let network = launcher
            .as_ref()
            .map_or(Network::Keep, |_| request.network());
        let mut held = self.held()?;
        #[cfg(feature = "networked")]
        let before = Before {
            online: matches!(network, Network::Restart(shared) if held.app.is_online(shared)),
            shared: held.app.shared_refs(),
        };
        let (held, result) = match held.app.begin(request) {
            Ok(crate::Step::Done(reply)) => (held, Ok(reply)),
            Err(error) => (held, Err(error)),
            Ok(crate::Step::ReadImport(request)) => {
                drop(held);
                let files = request.read();
                let mut held = self.held()?;
                let reply = held.app.finish_import(&request, files);
                (held, reply)
            }
            Ok(crate::Step::Touch(touch)) => {
                drop(held);
                let touched = touch.wait();
                let mut held = self.held()?;
                let reply = held.app.touched(touched);
                (held, reply)
            }
        };
        let home = held.home_after();
        #[cfg(feature = "networked")]
        let result = match launcher {
            Some(launcher) => {
                let mut held = held;
                self.follow_network(&mut held.app, &launcher, network, &before, result)
            }
            None => result,
        };
        Ok(Ran {
            reply: result,
            home,
        })
    }

    /// Take each vault online that the request's network effect names,
    /// once it is done.
    #[cfg(feature = "networked")]
    fn follow_network(
        &self,
        app: &mut Application,
        launcher: &Arc<dyn NetworkLauncher>,
        network: Network,
        before: &Before,
        result: Result<Reply, AppError>,
    ) -> Result<Reply, AppError> {
        let done = result.is_ok();
        let online: Vec<crate::SharedRef> = match network {
            Network::Restart(shared) if before.online => vec![shared],
            Network::Online(shared) if done && !app.is_online(shared) => vec![shared],
            Network::Open if done => app.opens_online(),
            Network::Added if done => app
                .shared_refs()
                .difference(&before.shared)
                .copied()
                .collect(),
            Network::Keep
            | Network::Restart(_)
            | Network::Online(_)
            | Network::Open
            | Network::Added
            | Network::Offline(_)
            | Network::Lock => Vec::new(),
        };
        if online.is_empty() {
            return result;
        }
        for shared in online {
            self.start_online(app, launcher, shared);
        }
        match result? {
            Reply::Directory { .. } => app.directory(&crate::Since::new()),
            reply => Ok(reply),
        }
    }

    /// Take the shared vault `shared` online on a network run of its own,
    /// launched through `launcher`: its own Tor client, in its own state
    /// directory, beside every other vault's.
    #[cfg(feature = "networked")]
    fn start_online(
        &self,
        app: &mut Application,
        launcher: &Arc<dyn NetworkLauncher>,
        shared: crate::SharedRef,
    ) {
        let runtime = app.runtime.clone();
        let started = app.go_online(shared, |bootstrap| {
            let rest = {
                let (launcher, vault_state) = (launcher.clone(), bootstrap.vault_state.clone());
                move || launcher.rest(&vault_state)
            };
            let task = start_network(
                AppRef {
                    app: Arc::downgrade(&self.app),
                    pool: self.pool.clone(),
                },
                launcher.clone(),
                bootstrap,
                &runtime,
            );
            NetworkRun::new(task, rest)
        });
        if started.is_err() {
            tracing::warn!(target: "vor_network", "a vault could not go online");
        }
    }
}
impl Drop for NativeHost {
    fn drop(&mut self) {
        if let Ok(mut app) = self.app.lock() {
            let _ = app.run(Request::Session(crate::SessionRequest::Lock {}));
        }
    }
}

/// Answer JSON commands on standard input and output.
///
/// # Errors
/// Returns an error for unsupported arguments, unavailable standard streams,
/// invalid framing, or response serialization or I/O failures. Individual
/// command refusals are returned to the client and do not end the session.
pub fn serve_stdio(
    home: PathBuf,
    runtime: tokio::runtime::Handle,
    #[cfg(feature = "networked")] launcher: Arc<dyn NetworkLauncher>,
    args: &[std::ffi::OsString],
) -> Result<(), Box<dyn std::error::Error>> {
    let provider = vor_crypto::Provider::default();
    let host = match args {
        [api] if api == "--api-stdio" => NativeHost::read_only(home, runtime, provider),
        [api, access] if api == "--api-stdio" && access == "--read-write" => NativeHost::new(
            home,
            runtime,
            #[cfg(feature = "networked")]
            launcher,
            provider,
        ),
        _ => return Err("Usage: --api-stdio [--read-write]".into()),
    };
    let (input, output) = crate::stdio::unbuffered()?;
    crate::stdio::serve(
        crate::stdio::request,
        |request| host.execute(request).map_err(|error| error.to_string()),
        input,
        output,
    )?;
    Ok(())
}

/// Run `operate` on the application from the blocking pool, as every
/// application call must. `None` once the host is gone.
#[cfg(feature = "networked")]
async fn with_app<T: Send + 'static>(
    app: &AppRef,
    operate: impl FnOnce(&mut Application) -> T + Send + 'static,
) -> Option<T> {
    let host = app.app.upgrade()?;
    let (answer, answered) = tokio::sync::oneshot::channel();
    let job = app.pool.spawn(
        &tokio::runtime::Handle::current(),
        Box::new(move || {
            let _ = answer.send(host.lock().ok().map(|mut host| operate(&mut host)));
        }),
    );
    job.await.ok()?;
    answered.await.ok().flatten()
}

/// The network lifecycle of one online vault: start, attach, and wait for
/// the network to end, then start again at a bounded rate. Every step checks
/// that this attempt is still current, so an old lifecycle can never touch a
/// newly opened vault or revive a locked one. It waits on the launch, then on
/// the transport closing or the responder stopping; meanwhile it runs the
/// vault's automatic Sync, which starts goals only while Auto Sync is on.
#[cfg(feature = "networked")]
fn start_network(
    app: AppRef,
    #[cfg(feature = "networked")] launcher: Arc<dyn NetworkLauncher>,
    bootstrap: Arc<crate::NetworkBootstrap>,
    runtime: &tokio::runtime::Handle,
) -> tokio::task::JoinHandle<()> {
    runtime.spawn(async move {
        let mut pacing = vor_onion::Reconnect::default();
        loop {
            let starting = bootstrap.clone();
            let Some(Ok(steps)) = with_app(&app, move |app| app.retry_network_for(&starting)).await
            else {
                return;
            };
            let started = launcher
                .launch(
                    &bootstrap.vault_state,
                    &bootstrap.tor,
                    &bootstrap.relays,
                    &steps,
                )
                .await;
            let failure = match started {
                Ok(network) => {
                    let attaching = bootstrap.clone();
                    let dial = network.dial.clone();
                    let relays = network.relays.clone();
                    match with_app(&app, move |app| {
                        attach(app, &attaching, &network)
                    })
                    .await
                    {
                        Some(Ok(ended)) => {
                            pacing.progressed();
                            let end = tokio::select! {
                                () = dial.closed() => crate::NetworkEnd::Failed(NetworkFailure::Lost),
                                end = ended.wait() => end,
                                () = sync_automatically(&app, &bootstrap) => crate::NetworkEnd::Failed(NetworkFailure::Lost),
                                () = seal_relay_changes(&app, &bootstrap, relays) => crate::NetworkEnd::Failed(NetworkFailure::Lost),
                            };
                            match end {
                                crate::NetworkEnd::Failed(failure) => {
                                    tracing::warn!(target: "vor_network", ?failure, "network connection ended; restarting");
                                    failure
                                }
                                // This device's own failure: the vault goes
                                // offline, which ends this lifecycle and lets
                                // the network rest.
                                crate::NetworkEnd::Stopped(stop) => {
                                    tracing::warn!(target: "vor_network", ?stop, "network stopped");
                                    let stopped = bootstrap.clone();
                                    let _ = with_app(&app, move |app| {
                                        app.network_stopped_for(&stopped, stop)
                                    })
                                    .await;
                                    return;
                                }
                            }
                        }
                        Some(Err(_)) => NetworkFailure::Lost,
                        None => return,
                    }
                }
                Err(failure) => failure,
            };
            tracing::warn!(target: "vor_network", ?failure, "network startup will retry");
            let failed = bootstrap.clone();
            if !matches!(
                with_app(&app, move |app| app.network_failed_for(&failed, failure)).await,
                Some(Ok(()))
            ) {
                return;
            }
            // The failed or lost start's services are withdrawn.
            launcher.rest(&bootstrap.vault_state);
            pacing.pause(vor_onion::AttemptEnd::Ended).await;
        }
    })
}

/// The automatic Sync of the vault under `bootstrap`, for as long as its
/// network stays up. It ends with the network lifecycle.
#[cfg(feature = "networked")]
async fn sync_automatically(app: &AppRef, bootstrap: &Arc<crate::NetworkBootstrap>) {
    let current = bootstrap.clone();
    if let Some(Ok(changes)) = with_app(app, move |app| app.auto_sync_changes(&current)).await {
        let host = Attached {
            app: app.clone(),
            bootstrap: bootstrap.clone(),
        };
        crate::auto_sync::run(&host, changes).await;
    }
    std::future::pending::<()>().await;
}

/// Seal each change the attached network's Tor client makes to its guard
/// and vanguard choices, for as long as the network stays up. A change it
/// cannot seal waits in memory for the next one, or for the next start.
#[cfg(feature = "networked")]
async fn seal_relay_changes(
    app: &AppRef,
    bootstrap: &Arc<crate::NetworkBootstrap>,
    mut relays: tokio::sync::watch::Receiver<vor_onion::RelayChoices>,
) {
    while relays.changed().await.is_ok() {
        let current = bootstrap.clone();
        match with_app(app, move |app| app.seal_relays_for(&current)).await {
            Some(Ok(())) => {}
            Some(Err(_)) => {
                tracing::warn!(target: "vor_network", "Tor relay choices could not be sealed");
            }
            None => return,
        }
    }
    std::future::pending::<()>().await;
}

/// One attached network of one vault, as the automatic Sync sees it.
#[cfg(feature = "networked")]
struct Attached {
    app: AppRef,
    bootstrap: Arc<crate::NetworkBootstrap>,
}
#[cfg(feature = "networked")]
impl crate::auto_sync::Host for Attached {
    type Status = vor_gossip::goal::Status;
    fn finished(status: &Self::Status) -> bool {
        matches!(status, vor_gossip::goal::Status::Done(_))
    }
    async fn next(&self) -> Option<crate::auto_sync::Next> {
        let bootstrap = self.bootstrap.clone();
        with_app(&self.app, move |app| app.auto_sync_next(&bootstrap))
            .await?
            .ok()
    }
    async fn start(&self) -> Option<()> {
        let bootstrap = self.bootstrap.clone();
        with_app(&self.app, move |app| app.sync_automatically(&bootstrap))
            .await?
            .ok()
    }
}

/// Install a launched network as one session under its vault lease.
#[cfg(feature = "networked")]
fn attach(
    app: &mut Application,
    bootstrap: &crate::NetworkBootstrap,
    network: &crate::network::Launched,
) -> Result<crate::NetworkEnded, AppError> {
    app.attach_network_for(bootstrap, network.clone())
}

#[cfg(all(test, feature = "networked"))]
mod tests {
    use super::*;
    use crate::error::CommandPhase;
    #[cfg(feature = "networked")]
    use crate::network::{Launched, StepReporter};
    use crate::ConnectingStep;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Fails its first launch at the Tor step, then hands out mock networks.
    /// Each launch is node 1 of the network; killing that node stops the
    /// launch, as a Tor client that went away does.
    struct Flaky {
        network: Arc<vor_onion::MockNetwork>,
        launches: AtomicUsize,
        /// For each rest, how many services were still hosted.
        rests: std::sync::Mutex<Vec<usize>>,
    }
    #[async_trait]
    impl NetworkLauncher for Flaky {
        async fn launch(
            &self,
            _: &std::path::Path,
            _: &vor_onion::bridges::TorEntry,
            _: &vor_onion::RelayChoices,
            steps: &StepReporter,
        ) -> Result<Launched, NetworkFailure> {
            steps.send_replace(ConnectingStep::Tor);
            if self.launches.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(NetworkFailure::Tor);
            }
            Ok(Launched {
                dial: self.network.dial_port(1),
                host: self.network.host_port(1),

                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            })
        }
        fn rest(&self, _: &std::path::Path) {
            self.rests
                .lock()
                .unwrap()
                .push(self.network.hosted_by(1).len());
        }
    }

    fn connectivity(host: &NativeHost) -> serde_json::Value {
        let reply = host
            .execute(Request::Read(crate::ReadRequest::List {
                since: crate::Since::new(),
            }))
            .unwrap();
        serde_json::to_value(reply).unwrap()["shared"][0]["connectivity"].clone()
    }

    async fn eventually(host: &Arc<NativeHost>, expected: serde_json::Value) {
        let mut state = serde_json::Value::Null;
        for _ in 0..300 {
            let host = host.clone();
            state = tokio::task::spawn_blocking(move || connectivity(&host))
                .await
                .unwrap();
            if state == expected {
                return;
            }
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
        }
        assert_eq!(state, expected, "network did not reach its expected state");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_start_and_a_lost_network_each_restart_the_current_vault() {
        let home = vor_test_fixtures::vault_directory();
        let launcher = Arc::new(Flaky {
            network: vor_onion::MockNetwork::new(),
            launches: AtomicUsize::new(0),
            rests: Mutex::default(),
        });
        let host = Arc::new(NativeHost::new(
            home.path().to_owned(),
            tokio::runtime::Handle::current(),
            launcher.clone(),
            vor_test_fixtures::provider(1102, "host", &vor_test_fixtures::clock()),
        ));
        let creating = host.clone();
        tokio::task::spawn_blocking(move || {
            creating
                .execute(Request::Change(Box::new(crate::ChangeRequest::Home(
                    crate::HomeChange::Create {
                        password: vor_keys::Password::new("synthetic password".into()).unwrap(),
                        place: vor_vault::location::Place::ThisComputer,
                    },
                ))))
                .unwrap();
            creating
                .execute(Request::Change(Box::new(crate::ChangeRequest::Network(
                    crate::NetworkChange::CreateShared {
                        tor: vor_onion::bridges::TorEntry::Direct,
                    },
                ))))
                .unwrap();
            creating
                .execute(Request::Change(Box::new(crate::ChangeRequest::Network(
                    crate::NetworkChange::GoOnline {
                        shared: crate::SharedRef::FIRST,
                    },
                ))))
                .unwrap();
        })
        .await
        .unwrap();
        // The first launch fails at Tor and is retried; the second attaches.
        eventually(
            &host,
            serde_json::json!({"kind": "ready", "address": "alone"}),
        )
        .await;
        assert_eq!(launcher.launches.load(Ordering::SeqCst), 2);

        // The network going away is noticed without polling, and the vault
        // reconnects on a fresh launch.
        launcher.network.kill(1);
        loop {
            if launcher.launches.load(Ordering::SeqCst) == 3 {
                break;
            }
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
        }
        eventually(
            &host,
            serde_json::json!({"kind": "ready", "address": "alone"}),
        )
        .await;
        // Each start that ended let the network rest once its services were
        // withdrawn: the failed first start and the lost second one.
        assert_eq!(*launcher.rests.lock().unwrap(), vec![0, 0]);
        // Locking retires the lifecycle for good.
        let locking = host.clone();
        tokio::task::spawn_blocking(move || {
            locking
                .execute(Request::Session(crate::SessionRequest::Lock {}))
                .unwrap()
        })
        .await
        .unwrap();
        // A locked home names no shared vault, so no network at all.
        eventually(&host, serde_json::Value::Null).await;
        assert_eq!(
            *launcher.rests.lock().unwrap(),
            vec![0, 0, 0],
            "locking lets the network rest after withdrawing its services"
        );
        // The host's vault is released on a blocking thread, as the app's
        // command thread releases it.
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    /// Every launch is node 1 of one mock network whose directories accept
    /// no descriptor, counting launches and rests.
    struct Unpublishable {
        network: Arc<vor_onion::MockNetwork>,
        launches: AtomicUsize,
        rests: AtomicUsize,
    }
    #[async_trait]
    impl NetworkLauncher for Unpublishable {
        async fn launch(
            &self,
            _: &std::path::Path,
            _: &vor_onion::bridges::TorEntry,
            _: &vor_onion::RelayChoices,
            _: &StepReporter,
        ) -> Result<Launched, NetworkFailure> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            Ok(Launched {
                dial: self.network.dial_port(1),
                host: self.network.host_port(1),

                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            })
        }
        fn rest(&self, _: &std::path::Path) {
            self.rests.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Tor publication remains attached while the service is still working.
    #[tokio::test(start_paused = true)]
    async fn slow_publication_keeps_the_network_attached() {
        let home = vor_test_fixtures::vault_directory();
        let launcher = Arc::new(Unpublishable {
            network: vor_onion::MockNetwork::builder()
                .publication(std::time::Duration::from_hours(24))
                .build(),
            launches: AtomicUsize::new(0),
            rests: AtomicUsize::new(0),
        });
        let host = Arc::new(NativeHost::new(
            home.path().to_owned(),
            tokio::runtime::Handle::current(),
            launcher.clone(),
            vor_test_fixtures::provider(1108, "host", &vor_test_fixtures::clock()),
        ));
        // A member hosts its current address for the owner, who never
        // arrives through it.
        let owner_home = vor_test_fixtures::vault_directory();
        let (invitation, owner) = serving_owner(owner_home.path(), &launcher.network).await;
        run(
            &host,
            serde_json::json!({"kind": "create", "password": "synthetic password"}),
        )
        .await;
        run(
            &host,
            serde_json::json!({"kind": "join", "invitation": invitation}),
        )
        .await;
        run(&host, serde_json::json!({"kind": "sync", "shared": 0})).await;
        // This transport deliberately holds the invitation descriptor for a day.
        tokio::time::sleep(std::time::Duration::from_hours(24)).await;
        approve_join(&host, &owner).await;
        eventually(
            &host,
            serde_json::json!({"kind": "ready", "address": "publishing"}),
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_mins(20)).await;
        let checking = host.clone();
        let state = tokio::task::spawn_blocking(move || connectivity(&checking))
            .await
            .unwrap();
        assert_eq!(
            state,
            serde_json::json!({"kind": "ready", "address": "publishing"})
        );
        assert_eq!(launcher.launches.load(Ordering::SeqCst), 1);
        assert_eq!(launcher.rests.load(Ordering::SeqCst), 0);
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    /// Every launch is node 1 of one mock network.
    struct Steady(Arc<vor_onion::MockNetwork>);
    #[async_trait]
    impl NetworkLauncher for Steady {
        async fn launch(
            &self,
            _: &std::path::Path,
            _: &vor_onion::bridges::TorEntry,
            _: &vor_onion::RelayChoices,
            _: &StepReporter,
        ) -> Result<Launched, NetworkFailure> {
            Ok(Launched {
                dial: self.0.dial_port(1),
                host: self.0.host_port(1),

                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            })
        }
        fn rest(&self, _: &std::path::Path) {}
    }

    async fn run(host: &Arc<NativeHost>, request: serde_json::Value) -> serde_json::Value {
        let host = host.clone();
        tokio::task::spawn_blocking(move || {
            serde_json::to_value(
                host.execute(serde_json::from_value::<crate::Request>(request).unwrap())
                    .unwrap(),
            )
            .unwrap()
        })
        .await
        .unwrap()
    }

    /// The virtual moments, a tenth of a second apart, at which this device
    /// opened Sync connections to the owner during `span`.
    async fn dials(network: &vor_onion::MockNetwork, span: std::time::Duration) -> Vec<u64> {
        let tick = std::time::Duration::from_millis(100);
        let mut seen = network.opened(1, 2, vor_onion::Traffic::Sync);
        let mut moments = vec![];
        for step in 1..=span.as_millis() / tick.as_millis() {
            tokio::time::sleep(tick).await;
            let opened = network.opened(1, 2, vor_onion::Traffic::Sync);
            if opened > seen {
                seen = opened;
                moments.push(u64::try_from(step).unwrap());
            }
        }
        moments
    }

    /// How many times the member dialed the owner from the person's Sync
    /// press through `span` after it: the press may dial before its command
    /// returns.
    async fn pressed(
        host: &Arc<NativeHost>,
        network: &vor_onion::MockNetwork,
        span: std::time::Duration,
    ) -> usize {
        let before = network.opened(1, 2, vor_onion::Traffic::Sync);
        run(host, serde_json::json!({"kind": "sync", "shared": 0})).await;
        dials(network, span).await;
        network.opened(1, 2, vor_onion::Traffic::Sync) - before
    }

    /// An owner's vault on node 2 of `network`, serving members, and an
    /// invitation to it.
    async fn serving_owner(
        dir: &std::path::Path,
        network: &Arc<vor_onion::MockNetwork>,
    ) -> (
        String,
        Arc<tokio::sync::Mutex<vor_vault::local::LocalVault>>,
    ) {
        let path = dir.join("owner.db");
        let (mut owner, invitation) = tokio::task::spawn_blocking(move || {
            let mut owner = vor_vault::local::LocalVault::create(
                &path,
                vor_test_fixtures::test_master_key_arc(),
                vor_test_fixtures::authority_root(),
                vor_test_fixtures::provider(1106, "owner", &vor_test_fixtures::clock()),
            )
            .unwrap();
            let invitation = owner
                .state()
                .member_for_command()
                .unwrap()
                .create_invitation(&vor_test_fixtures::policy(
                    vor_core::vault::MemberAccess::ReadWrite,
                ))
                .unwrap()
                .encode()
                .unwrap()
                .to_string();
            (owner, invitation)
        })
        .await
        .unwrap();
        let server = vor_gossip::services::ServiceSet::new(
            network.host_port(2),
            tokio::runtime::Handle::current(),
        );
        let changed = Arc::new(tokio::sync::Notify::new());
        owner.on_services_changed({
            let changed = changed.clone();
            Arc::new(move || changed.notify_one())
        });
        let owner = Arc::new(tokio::sync::Mutex::new(owner));
        tokio::spawn(vor_gossip::services::run(
            owner.clone(),
            server.clone(),
            changed,
        ));
        tokio::spawn(vor_gossip::listen(
            owner.clone(),
            server,
            vor_onion::StallRule::default(),
            vor_gossip::Capacities::default(),
        ));
        (invitation, owner)
    }

    async fn approve_join(
        host: &Arc<NativeHost>,
        owner: &Arc<tokio::sync::Mutex<vor_vault::local::LocalVault>>,
    ) {
        for _ in 0..120 {
            let directory = run(host, serde_json::json!({"kind":"list"})).await;
            if let Some(code) = directory["shared"][0]["join_code"].as_str() {
                let mut local = owner.lock().await;
                let mut vault = local.state().member_for_command().unwrap();
                let held = vault
                    .access()
                    .unwrap()
                    .open_invitations()
                    .unwrap()
                    .into_iter()
                    .find_map(|i| i.held);
                if let Some(device) = held {
                    assert_eq!(
                        vault
                            .access()
                            .unwrap()
                            .join_verification(device)
                            .unwrap()
                            .unwrap()
                            .code
                            .to_string(),
                        code
                    );
                    vor_test_fixtures::verify_join(&mut vault, device).unwrap();
                    return;
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        panic!("the owner did not receive a matching join request");
    }

    /// A member of a two-member vault, joined on `network` through the
    /// owner's invitation, once its first Sync reports synced.
    async fn joined_member(
        dir: &std::path::Path,
        network: &Arc<vor_onion::MockNetwork>,
    ) -> Arc<NativeHost> {
        let (invitation, owner) = serving_owner(dir, network).await;
        let host = Arc::new(NativeHost::new(
            dir.join("member"),
            tokio::runtime::Handle::current(),
            Arc::new(Steady(network.clone())),
            vor_test_fixtures::provider(1107, "member", &vor_test_fixtures::clock()),
        ));
        run(
            &host,
            serde_json::json!({"kind": "create", "password": "member password"}),
        )
        .await;
        run(
            &host,
            serde_json::json!({"kind": "join", "invitation": invitation}),
        )
        .await;
        run(&host, serde_json::json!({"kind": "sync", "shared": 0})).await;
        approve_join(&host, &owner).await;
        loop {
            let directory = run(&host, serde_json::json!({"kind": "list"})).await;
            if directory["shared"][0]["sync"]
                == serde_json::json!({"kind": "synced", "devices": 1, "joined": true})
            {
                assert_eq!(directory["shared"][0]["toggles"]["auto_sync"], false);
                return host;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }

    /// A person's Sync is one goal: in a two-member vault one completed
    /// exchange completes it, and with Auto Sync off nothing dials after it
    /// ends. The next press starts one more goal, which dials once.
    #[tokio::test(start_paused = true)]
    async fn one_manual_sync_ends_after_its_goal_and_dials_nothing_more() {
        let dir = vor_test_fixtures::vault_directory();
        let network = vor_onion::MockNetwork::new();
        let host = joined_member(dir.path(), &network).await;
        let minute = std::time::Duration::from_secs(60);
        assert_eq!(
            dials(&network, 10 * minute).await,
            Vec::<u64>::new(),
            "the Sync ended with its goal"
        );
        let directory = run(&host, serde_json::json!({"kind": "list"})).await;
        assert_eq!(
            directory["shared"][0]["sync"],
            serde_json::json!({"kind": "synced", "devices": 1, "joined": true})
        );
        assert_eq!(
            pressed(&host, &network, 10 * minute).await,
            1,
            "one press, one goal, one exchange"
        );
        run(&host, serde_json::json!({"kind": "lock"})).await;
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    /// A member that turned the setting on pulls from the owner as soon as
    /// the pacer is open, then one random gap after each Sync ends, and only
    /// while the setting stays on and the vault stays unlocked. Real vaults, MLS and synchronization on a mock
    /// network in virtual time.
    #[tokio::test(start_paused = true)]
    async fn automatic_sync_pulls_between_syncs_only_while_on_and_unlocked() {
        let dir = vor_test_fixtures::vault_directory();
        let network = vor_onion::MockNetwork::new();
        let host = joined_member(dir.path(), &network).await;
        let minute = std::time::Duration::from_secs(60);
        assert_eq!(
            dials(&network, 10 * minute).await,
            Vec::<u64>::new(),
            "off by default"
        );

        run(
            &host,
            serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "auto_sync", "on": true}),
        )
        .await;
        let moments = dials(&network, 5 * minute).await;
        assert!(moments.len() >= 8, "{moments:?}");
        assert!(moments[0] <= 10, "the pacer was open: {moments:?}");
        // Each gap is one window of this two-device vault's pace, in tenths
        // of a second, with a tenth for the stepped clock.
        let pace = vor_vault::pacing::Pace::of(2);
        let tenths = |gap: std::time::Duration| u64::try_from(gap.as_millis() / 100).unwrap();
        let gap = tenths(pace.shortest())..=tenths(pace.longest()) + 1;
        for pair in moments.windows(2) {
            assert!(gap.contains(&(pair[1] - pair[0])), "{moments:?}");
        }

        run(
            &host,
            serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "auto_sync", "on": false}),
        )
        .await;
        assert_eq!(
            dials(&network, 10 * minute).await,
            Vec::<u64>::new(),
            "turned off"
        );

        run(
            &host,
            serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "auto_sync", "on": true}),
        )
        .await;
        assert!(!dials(&network, minute).await.is_empty(), "on again");
        run(&host, serde_json::json!({"kind": "lock"})).await;
        assert_eq!(
            dials(&network, 10 * minute).await,
            Vec::<u64>::new(),
            "locked"
        );
        a_sync_ends_with_the_lock(&host, &network).await;
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    /// A person's Sync live at the lock ends with it: reopening and going
    /// online again starts none.
    async fn a_sync_ends_with_the_lock(host: &Arc<NativeHost>, network: &vor_onion::MockNetwork) {
        let minute = std::time::Duration::from_secs(60);
        run(
            host,
            serde_json::json!({"kind": "open", "password": "member password"}),
        )
        .await;
        run(
            host,
            serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "auto_sync", "on": false}),
        )
        .await;
        run(host, serde_json::json!({"kind": "go_online", "shared": 0})).await;
        assert!(pressed(host, network, minute).await > 0);
        run(host, serde_json::json!({"kind": "lock"})).await;
        let reopened = run(
            host,
            serde_json::json!({"kind": "open", "password": "member password"}),
        )
        .await;
        assert_eq!(reopened["shared"][0]["sync"]["kind"], "idle");
        assert_eq!(reopened["shared"][0]["toggles"]["auto_sync"], false);
        run(host, serde_json::json!({"kind": "go_online", "shared": 0})).await;
        assert_eq!(
            dials(network, 10 * minute).await,
            Vec::<u64>::new(),
            "a Sync ends with the lock; reopening starts none"
        );
    }

    /// Every launch is node 1 of one mock network, counting launches and
    /// rests.
    struct Counting {
        network: Arc<vor_onion::MockNetwork>,
        launches: AtomicUsize,
        rests: AtomicUsize,
    }
    impl Counting {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                network: vor_onion::MockNetwork::new(),
                launches: AtomicUsize::new(0),
                rests: AtomicUsize::new(0),
            })
        }
        fn launches(&self) -> usize {
            self.launches.load(Ordering::SeqCst)
        }
        fn rests(&self) -> usize {
            self.rests.load(Ordering::SeqCst)
        }
    }
    #[async_trait]
    impl NetworkLauncher for Counting {
        async fn launch(
            &self,
            _: &std::path::Path,
            _: &vor_onion::bridges::TorEntry,
            _: &vor_onion::RelayChoices,
            _: &StepReporter,
        ) -> Result<Launched, NetworkFailure> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            Ok(Launched {
                dial: self.network.dial_port(1),
                host: self.network.host_port(1),

                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            })
        }
        fn rest(&self, _: &std::path::Path) {
            self.rests.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting_host(home: &std::path::Path, launcher: &Arc<Counting>) -> Arc<NativeHost> {
        Arc::new(NativeHost::new(
            home.to_owned(),
            tokio::runtime::Handle::current(),
            launcher.clone(),
            vor_test_fixtures::provider(1109, "host", &vor_test_fixtures::clock()),
        ))
    }

    /// A front that counts how often its lock path ran: each run's reason,
    /// and whether the home was locked once its lock returned.
    #[derive(Default)]
    struct CountingFront {
        locks: std::sync::Mutex<Vec<(LockReason, serde_json::Value)>>,
        clears: AtomicUsize,
    }
    impl Front for CountingFront {
        fn clear_secrets(&self) {
            self.clears.fetch_add(1, Ordering::SeqCst);
        }

        fn lock_path(
            &self,
            reason: LockReason,
            lock: &mut dyn FnMut() -> Result<Reply, AppError>,
        ) -> Result<Reply, AppError> {
            let reply = lock();
            let status = reply
                .as_ref()
                .map(|reply| serde_json::to_value(reply).unwrap()["status"].clone())
                .unwrap_or_default();
            self.locks.lock().unwrap().push((reason, status));
            reply
        }
    }
    impl CountingFront {
        fn locks(&self) -> Vec<(LockReason, serde_json::Value)> {
            self.locks.lock().unwrap().clone()
        }
    }

    /// Forgetting the home locks it inside the app: the front's one lock
    /// path runs once for it, as for Lock. A refused forget keeps the home
    /// open and runs none.
    #[tokio::test(start_paused = true)]
    async fn forgetting_the_home_runs_the_fronts_lock_path() {
        let home = vor_test_fixtures::vault_directory();
        let launcher = Counting::new();
        let host = counting_host(home.path(), &launcher);
        tokio::task::spawn_blocking(move || {
            let front = CountingFront::default();
            let ask = |request: serde_json::Value| {
                host.run_for(&front, serde_json::from_value(request).unwrap())
            };
            ask(serde_json::json!({"kind": "create", "password": "synthetic password"})).unwrap();
            assert!(ask(serde_json::json!({"kind": "forget_home", "password": "not it"})).is_err());
            assert!(
                front.locks().is_empty(),
                "a refused forget keeps the home open"
            );
            ask(serde_json::json!({"kind": "forget_home", "password": "synthetic password"}))
                .unwrap();
            assert_eq!(
                front.locks(),
                [(LockReason::Forgotten, serde_json::json!("closed"))],
                "forgetting ran the lock path once, saying the home is gone"
            );
            ask(serde_json::json!({"kind": "create", "password": "another password"})).unwrap();
            ask(serde_json::json!({"kind": "lock"})).unwrap();
            assert_eq!(
                front.locks().last(),
                Some(&(LockReason::Locked, serde_json::json!("locked"))),
                "Lock runs inside the lock path"
            );
            assert_eq!(front.locks().len(), 2);
            drop(host);
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn forgetting_one_shared_vault_clears_native_secrets_without_locking_the_home() {
        let home = vor_test_fixtures::vault_directory();
        let launcher = Counting::new();
        let host = counting_host(home.path(), &launcher);
        tokio::task::spawn_blocking(move || {
            let front = CountingFront::default();
            let ask = |request: serde_json::Value| {
                host.run_for(&front, serde_json::from_value(request).unwrap())
            };
            ask(serde_json::json!({"kind": "create", "password": "synthetic password"})).unwrap();
            ask(serde_json::json!({"kind": "create_shared"})).unwrap();
            assert!(ask(serde_json::json!({
                "kind": "forget_shared", "shared": 0, "password": "wrong"
            }))
            .is_err());
            assert_eq!(front.clears.load(Ordering::SeqCst), 0);
            let reply = ask(serde_json::json!({
                "kind": "forget_shared", "shared": 0, "password": "synthetic password"
            }))
            .unwrap();
            let directory = serde_json::to_value(reply).unwrap();
            assert_eq!(directory["status"], "open");
            assert_eq!(directory["shared"], serde_json::json!([]));
            assert_eq!(front.clears.load(Ordering::SeqCst), 1);
            assert!(front.locks().is_empty());
        })
        .await
        .unwrap();
    }

    /// A security key that waits for a touch until its request's Stop
    /// cancels the wait.
    struct WaitingKey {
        /// Told each time a request reaches the key.
        reached: std::sync::Mutex<std::sync::mpsc::Sender<()>>,
        woken: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        wake: std::sync::Mutex<std::sync::mpsc::Sender<()>>,
        canceled: Arc<AtomicUsize>,
    }
    impl WaitingKey {
        fn new() -> (Arc<Self>, std::sync::mpsc::Receiver<()>) {
            let (reached, reaching) = std::sync::mpsc::channel();
            let (wake, woken) = std::sync::mpsc::channel();
            let key = Self {
                reached: std::sync::Mutex::new(reached),
                woken: std::sync::Mutex::new(woken),
                wake: std::sync::Mutex::new(wake),
                canceled: Arc::new(AtomicUsize::new(0)),
            };
            (Arc::new(key), reaching)
        }
        fn wait(&self, stop: &vor_authenticator::Stop) -> vor_authenticator::KeyFault {
            let (wake, canceled) = (self.wake.lock().unwrap().clone(), self.canceled.clone());
            let attending = match stop.attend(move || {
                canceled.fetch_add(1, Ordering::SeqCst);
                wake.send(()).unwrap();
            }) {
                Ok(attending) => attending,
                Err(fault) => return fault,
            };
            self.reached.lock().unwrap().send(()).unwrap();
            self.woken.lock().unwrap().recv().unwrap();
            attending
                .answer(Err::<(), _>(vor_authenticator::KeyFault::NotTouched))
                .unwrap_err()
        }
    }
    impl vor_authenticator::Authenticator for WaitingKey {
        fn enroll(
            &self,
            request: &vor_authenticator::Enroll<'_>,
        ) -> Result<vor_authenticator::Enrolled, vor_authenticator::KeyFault> {
            Err(self.wait(request.stop))
        }
        fn derive(
            &self,
            request: &vor_authenticator::Derive<'_>,
        ) -> Result<vor_authenticator::Derived, vor_authenticator::KeyFault> {
            Err(self.wait(request.stop))
        }
    }

    /// Adding a security key waits for its touch without holding the
    /// application: Lock runs at once, cancels the key's wait, and the add
    /// answers plainly that the vault locked, adding nothing.
    #[tokio::test(start_paused = true)]
    async fn a_lock_runs_while_a_security_key_waits_and_stops_the_wait() {
        let home = vor_test_fixtures::vault_directory();
        let (key, reaching) = WaitingKey::new();
        let host = Arc::new(
            NativeHost::new(
                home.path().to_owned(),
                tokio::runtime::Handle::current(),
                Counting::new(),
                vor_test_fixtures::provider(1110, "host", &vor_test_fixtures::clock()),
            )
            .with_authenticator(key.clone())
            .unwrap(),
        );
        run(
            &host,
            serde_json::json!({"kind": "create", "password": "synthetic password"}),
        )
        .await;
        let adding = tokio::task::spawn_blocking({
            let host = host.clone();
            move || {
                host.execute(
                    serde_json::from_value::<Request>(serde_json::json!({
                        "kind": "add_security_key", "password": "synthetic password", "name": "blue"
                    }))
                    .unwrap(),
                )
            }
        });
        tokio::task::spawn_blocking(move || reaching.recv().unwrap())
            .await
            .unwrap();
        let locked = run(&host, serde_json::json!({"kind": "lock"})).await;
        assert_eq!(locked["status"], "locked");
        assert_eq!(
            key.canceled.load(Ordering::SeqCst),
            1,
            "the lock canceled the wait"
        );
        let added = adding.await.unwrap();
        assert!(
            matches!(
                added,
                Err(AppError::SecurityKey(vor_authenticator::KeyFault::Stopped))
            ),
            "the add answers that the vault locked"
        );
        let opened = run(
            &host,
            serde_json::json!({"kind": "open", "password": "synthetic password"}),
        )
        .await;
        assert_eq!(opened["protection"]["keys"], serde_json::json!([]));
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    /// Run every ready task for a virtual minute.
    async fn a_minute_passes() {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }

    /// Creating and opening a vault start nothing on the network: the vault
    /// reads and writes offline. Going online launches its network once,
    /// going offline withdraws its services and lets the network rest, and
    /// locking while online does the same.
    #[tokio::test(start_paused = true)]
    async fn the_network_starts_only_when_the_person_goes_online() {
        let home = vor_test_fixtures::vault_directory();
        let launcher = Counting::new();
        let host = counting_host(home.path(), &launcher);
        run(
            &host,
            serde_json::json!({"kind": "create", "password": "synthetic password"}),
        )
        .await;
        run(&host, serde_json::json!({"kind": "create_shared"})).await;
        run(
            &host,
            serde_json::json!({"kind": "set_value", "vault": {"shared": 0}, "key": "Logins/Router", "value": vor_test_fixtures::entry::secret_text(&[("password", "hunter2")]), "expected": []}),
        )
        .await;
        a_minute_passes().await;
        let directory = run(&host, serde_json::json!({"kind": "list"})).await;
        assert_eq!(
            directory["shared"][0]["connectivity"],
            serde_json::json!({"kind": "offline"})
        );
        assert_eq!(directory["shared"][0]["file_hosting"], "offline");
        assert_eq!(directory["shared"][0]["entries"][0]["key"], "Logins/Router");
        assert_eq!(launcher.launches(), 0, "creating started no network");

        run(&host, serde_json::json!({"kind": "go_online", "shared": 0})).await;
        eventually(
            &host,
            serde_json::json!({"kind": "ready", "address": "alone"}),
        )
        .await;
        assert_eq!(launcher.launches(), 1);
        // An open invitation is hosted at its own address.
        run(
            &host,
            serde_json::json!({"kind": "share", "shared": 0, "access": "read_write"}),
        )
        .await;
        while launcher.network.hosted_by(1).is_empty() {
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
        }
        run(&host, serde_json::json!({"kind": "go_online", "shared": 0})).await;
        a_minute_passes().await;
        assert_eq!(
            launcher.launches(),
            1,
            "going online again keeps the network"
        );

        let directory = run(
            &host,
            serde_json::json!({"kind": "go_offline", "shared": 0}),
        )
        .await;
        assert_eq!(
            directory["shared"][0]["connectivity"],
            serde_json::json!({"kind": "offline"})
        );
        assert_eq!(directory["shared"][0]["status"], "unlocked");
        assert!(
            launcher.network.hosted_by(1).is_empty(),
            "services withdrawn"
        );
        assert_eq!(launcher.rests(), 1, "the network rested");
        a_minute_passes().await;
        assert_eq!(launcher.launches(), 1, "offline stays offline");

        run(&host, serde_json::json!({"kind": "lock"})).await;
        run(
            &host,
            serde_json::json!({"kind": "open", "password": "synthetic password"}),
        )
        .await;
        a_minute_passes().await;
        assert_eq!(launcher.launches(), 1, "opening started no network");

        run(&host, serde_json::json!({"kind": "go_online", "shared": 0})).await;
        eventually(
            &host,
            serde_json::json!({"kind": "ready", "address": "reachable"}),
        )
        .await;
        let rests = launcher.rests();
        let directory = run(&host, serde_json::json!({"kind": "lock"})).await;
        assert_eq!(directory["status"], "locked");
        assert!(
            directory.get("shared").is_none(),
            "a locked home holds no network"
        );
        assert!(launcher.network.hosted_by(1).is_empty());
        assert_eq!(launcher.rests(), rests + 1, "locking let the network rest");
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    /// "Go online when I open this vault" is off until the person turns it
    /// on; it is kept in the vault, and opening then goes online as well.
    #[tokio::test(start_paused = true)]
    async fn going_online_on_open_is_off_by_default_and_kept_in_the_vault() {
        let home = vor_test_fixtures::vault_directory();
        let launcher = Counting::new();
        let host = counting_host(home.path(), &launcher);
        let open = serde_json::json!({"kind": "open", "password": "synthetic password"});
        run(
            &host,
            serde_json::json!({"kind": "create", "password": "synthetic password"}),
        )
        .await;
        let created = run(&host, serde_json::json!({"kind": "create_shared"})).await;
        assert_eq!(created["shared"][0]["toggles"]["online_on_open"], false);
        run(
            &host,
            serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "online_on_open", "on": true}),
        )
        .await;
        a_minute_passes().await;
        assert_eq!(launcher.launches(), 0, "the setting itself starts nothing");
        run(&host, serde_json::json!({"kind": "lock"})).await;
        let opened = run(&host, open.clone()).await;
        assert_eq!(opened["shared"][0]["toggles"]["online_on_open"], true);
        eventually(
            &host,
            serde_json::json!({"kind": "ready", "address": "alone"}),
        )
        .await;
        assert_eq!(launcher.launches(), 1);

        run(
            &host,
            serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "online_on_open", "on": false}),
        )
        .await;
        run(&host, serde_json::json!({"kind": "lock"})).await;
        let opened = run(&host, open).await;
        assert_eq!(opened["shared"][0]["toggles"]["online_on_open"], false);
        a_minute_passes().await;
        assert_eq!(launcher.launches(), 1);
        assert_eq!(
            opened["shared"][0]["connectivity"],
            serde_json::json!({"kind": "offline"})
        );
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    /// Sync and Share on an offline vault start nothing: each answers that
    /// the vault is offline, naming what needs the network.
    #[tokio::test(start_paused = true)]
    async fn sync_and_share_while_offline_answer_offline_and_start_nothing() {
        let home = vor_test_fixtures::vault_directory();
        let launcher = Counting::new();
        let host = counting_host(home.path(), &launcher);
        run(
            &host,
            serde_json::json!({"kind": "create", "password": "synthetic password"}),
        )
        .await;
        run(&host, serde_json::json!({"kind": "create_shared"})).await;
        assert_eq!(
            run(&host, serde_json::json!({"kind": "sync", "shared": 0})).await,
            serde_json::json!({"kind": "offline", "action": "sync"})
        );
        assert_eq!(
            run(
                &host,
                serde_json::json!({"kind": "share", "shared": 0, "access": "read_write"})
            )
            .await,
            serde_json::json!({"kind": "offline", "action": "share"})
        );
        a_minute_passes().await;
        assert_eq!(launcher.launches(), 0);
        let directory = run(&host, serde_json::json!({"kind": "list"})).await;
        assert_eq!(
            directory["shared"][0]["sync"],
            serde_json::json!({"kind": "idle"})
        );
        assert_eq!(
            directory["shared"][0]["connectivity"],
            serde_json::json!({"kind": "offline"})
        );

        // Going offline ends the person's Sync with the network.
        run(&host, serde_json::json!({"kind": "go_online", "shared": 0})).await;
        let synced = run(&host, serde_json::json!({"kind": "sync", "shared": 0})).await;
        assert_eq!(synced["kind"], "directory");
        let directory = run(
            &host,
            serde_json::json!({"kind": "go_offline", "shared": 0}),
        )
        .await;
        assert_eq!(
            directory["shared"][0]["sync"],
            serde_json::json!({"kind": "idle"})
        );
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    /// Saving bridges on an offline vault keeps it offline; on an online
    /// vault the network restarts with them.
    #[tokio::test(start_paused = true)]
    async fn new_bridges_restart_only_a_network_that_is_online() {
        let home = vor_test_fixtures::vault_directory();
        let launcher = Counting::new();
        let host = counting_host(home.path(), &launcher);
        run(
            &host,
            serde_json::json!({"kind": "create", "password": "synthetic password"}),
        )
        .await;
        run(&host, serde_json::json!({"kind": "create_shared"})).await;
        let direct =
            serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": "", "programs": ""});
        run(&host, direct.clone()).await;
        a_minute_passes().await;
        assert_eq!(launcher.launches(), 0, "an offline vault stays offline");
        run(&host, serde_json::json!({"kind": "go_online", "shared": 0})).await;
        a_minute_passes().await;
        assert_eq!(launcher.launches(), 1);
        run(&host, direct).await;
        eventually(
            &host,
            serde_json::json!({"kind": "ready", "address": "alone"}),
        )
        .await;
        assert_eq!(launcher.launches(), 2, "the online vault restarted");
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    /// Never reaches Tor; records how each launch was told to enter it.
    struct Censored {
        entries: Mutex<Vec<vor_onion::bridges::TorEntry>>,
    }
    #[async_trait]
    impl NetworkLauncher for Censored {
        async fn launch(
            &self,
            _: &std::path::Path,
            tor: &vor_onion::bridges::TorEntry,
            _: &vor_onion::RelayChoices,
            steps: &StepReporter,
        ) -> Result<Launched, NetworkFailure> {
            steps.send_replace(ConnectingStep::entering(tor));
            self.entries.lock().unwrap().push(tor.clone());
            Err(match tor {
                vor_onion::bridges::TorEntry::Direct => NetworkFailure::Tor,
                vor_onion::bridges::TorEntry::Bridges(_) => NetworkFailure::Bridges,
            })
        }
        fn rest(&self, _: &std::path::Path) {}
    }

    /// Saving bridges restarts the network through them, and every retry
    /// after they fail uses them again: none falls back to a direct start.
    #[tokio::test(start_paused = true)]
    async fn failed_bridges_are_retried_as_bridges_and_never_directly() {
        let home = vor_test_fixtures::vault_directory();
        let program = home.path().join("lyrebird");
        std::fs::write(&program, b"").unwrap();
        let launcher = Arc::new(Censored {
            entries: Mutex::new(vec![]),
        });
        let host = Arc::new(NativeHost::new(
            home.path().to_owned(),
            tokio::runtime::Handle::current(),
            launcher.clone(),
            vor_test_fixtures::provider(1102, "host", &vor_test_fixtures::clock()),
        ));
        let bridges = "obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";
        let programs = format!("obfs4 {}", program.display());
        let expected = vor_onion::bridges::TorEntry::parse(bridges, &programs).unwrap();
        let configuring = host.clone();
        tokio::task::spawn_blocking(move || {
            configuring
                .execute(Request::Change(Box::new(crate::ChangeRequest::Home(
                    crate::HomeChange::Create {
                        password: vor_keys::Password::new("synthetic password".into()).unwrap(),
                        place: vor_vault::location::Place::ThisComputer,
                    },
                ))))
                .unwrap();
            configuring
                .execute(Request::Change(Box::new(crate::ChangeRequest::Network(
                    crate::NetworkChange::CreateShared {
                        tor: vor_onion::bridges::TorEntry::Direct,
                    },
                ))))
                .unwrap();
            configuring
                .execute(Request::Change(Box::new(crate::ChangeRequest::Network(
                    crate::NetworkChange::GoOnline {
                        shared: crate::SharedRef::FIRST,
                    },
                ))))
                .unwrap();
            configuring
                .execute(Request::Change(Box::new(crate::ChangeRequest::Network(
                    crate::NetworkChange::SetBridges {
                        shared: crate::SharedRef::FIRST,
                        tor: vor_onion::bridges::TorEntry::check(bridges, &programs).unwrap(),
                    },
                ))))
                .unwrap();
        })
        .await
        .unwrap();
        eventually(
            &host,
            serde_json::json!({"kind": "retrying", "failure": {"kind": "bridges"}}),
        )
        .await;
        loop {
            let entries = launcher.entries.lock().unwrap().clone();
            let after: Vec<_> = entries
                .iter()
                .skip_while(|entry| **entry != expected)
                .collect();
            if after.len() >= 2 {
                assert!(after.iter().all(|entry| **entry == expected));
                break;
            }
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
        }
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }

    /// An invitation to an owner's vault at `owner`, made beside a server
    /// home at `home` whose shared vault opens with "opened password".
    fn invitation_beside_a_home(owner: &std::path::Path, home: std::path::PathBuf) -> String {
        let mut owner = vor_vault::local::LocalVault::create(
            owner,
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(1104, "inviting-owner", &vor_test_fixtures::clock()),
        )
        .unwrap();
        let mut application = crate::Application::new(
            home,
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        application
            .run(
                serde_json::from_value(serde_json::json!({
                    "kind": "create", "password": "opened password",
                }))
                .unwrap(),
            )
            .and_then(|_| {
                application.run(
                    serde_json::from_value(serde_json::json!({"kind": "create_shared"})).unwrap(),
                )
            })
            .unwrap();
        let invitation = owner
            .state()
            .member_for_command()
            .unwrap()
            .create_invitation(&vor_test_fixtures::policy(
                vor_core::vault::MemberAccess::ReadWrite,
            ))
            .unwrap()
            .encode()
            .unwrap()
            .to_string();
        invitation
    }

    /// A shared vault given bridges as it starts, joins, or opens enters Tor
    /// through them from its very first launch, never directly.
    #[tokio::test(start_paused = true)]
    async fn bridges_given_on_start_join_or_open_reach_the_first_launch() {
        let tools = vor_test_fixtures::vault_directory();
        let program = tools.path().join("lyrebird");
        std::fs::write(&program, b"").unwrap();
        let bridges = "obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";
        let programs = format!("obfs4 {}", program.display());
        let expected = vor_onion::bridges::TorEntry::parse(bridges, &programs).unwrap();

        let opened = vor_test_fixtures::vault_directory();
        let (owner, existing) = (tools.path().join("owner.db"), opened.path().to_owned());
        // Vaults are made and opened on blocking threads, as hosts do.
        let invitation =
            tokio::task::spawn_blocking(move || invitation_beside_a_home(&owner, existing))
                .await
                .unwrap();
        let (created, joined) = (
            vor_test_fixtures::vault_directory(),
            vor_test_fixtures::vault_directory(),
        );
        for (home, requests) in [
            (
                created.path(),
                vec![
                    serde_json::json!({"kind": "create", "password": "created password"}),
                    serde_json::json!({
                        "kind": "create_shared", "bridges": bridges, "programs": programs,
                    }),
                ],
            ),
            (
                joined.path(),
                vec![
                    serde_json::json!({"kind": "create", "password": "joined password"}),
                    serde_json::json!({
                        "kind": "join", "invitation": invitation,
                        "bridges": bridges, "programs": programs,
                    }),
                ],
            ),
            (
                opened.path(),
                vec![
                    serde_json::json!({"kind": "open", "password": "opened password"}),
                    serde_json::json!({
                        "kind": "set_bridges", "shared": 0, "bridges": bridges, "programs": programs,
                    }),
                ],
            ),
        ] {
            let launcher = Arc::new(Censored {
                entries: Mutex::new(vec![]),
            });
            let host = Arc::new(NativeHost::new(
                home.to_owned(),
                tokio::runtime::Handle::current(),
                launcher.clone(),
                vor_test_fixtures::provider(1103, "host", &vor_test_fixtures::clock()),
            ));
            let requests: Vec<Request> = requests
                .into_iter()
                .map(|request| serde_json::from_value(request).unwrap())
                .collect();
            let running = host.clone();
            tokio::task::spawn_blocking(move || {
                for request in requests {
                    running.execute(request).unwrap();
                }
                running
                    .execute(Request::Change(Box::new(crate::ChangeRequest::Network(
                        crate::NetworkChange::GoOnline {
                            shared: crate::SharedRef::FIRST,
                        },
                    ))))
                    .unwrap();
            })
            .await
            .unwrap();
            loop {
                let entries = launcher.entries.lock().unwrap().clone();
                if !entries.is_empty() {
                    assert!(
                        entries.iter().all(|entry| *entry == expected),
                        "{entries:?}"
                    );
                    break;
                }
                tokio::time::advance(std::time::Duration::from_secs(1)).await;
            }
            tokio::task::spawn_blocking(move || drop(host))
                .await
                .unwrap();
        }
    }

    /// Hands each launch a mock network node of its own and records the
    /// state folder every launch and every rest was for.
    struct PerVault {
        network: Arc<vor_onion::MockNetwork>,
        launched: Mutex<Vec<std::path::PathBuf>>,
        rested: Mutex<Vec<std::path::PathBuf>>,
    }
    #[async_trait]
    impl NetworkLauncher for PerVault {
        async fn launch(
            &self,
            vault_state: &std::path::Path,
            _: &vor_onion::bridges::TorEntry,
            _: &vor_onion::RelayChoices,
            steps: &StepReporter,
        ) -> Result<Launched, NetworkFailure> {
            steps.send_replace(ConnectingStep::Tor);
            let node = {
                let mut launched = self.launched.lock().unwrap();
                launched.push(vault_state.to_owned());
                10 + launched.len() as u64
            };
            Ok(Launched {
                dial: self.network.dial_port(node),
                host: self.network.host_port(node),
                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            })
        }
        fn rest(&self, vault_state: &std::path::Path) {
            self.rested.lock().unwrap().push(vault_state.to_owned());
        }
    }

    /// The connectivity of the shared vault `index` of the open home.
    async fn connectivity_of(host: &Arc<NativeHost>, index: usize) -> serde_json::Value {
        run(host, serde_json::json!({"kind": "list"})).await["shared"][index]["connectivity"]
            .clone()
    }

    /// Alone in its vault, a device hosts no member address; an invitation
    /// into each of `host`'s two shared vaults gives each network something
    /// to host.
    async fn invite_into_both(host: &Arc<NativeHost>) {
        for shared in [0, 1] {
            run(
                host,
                serde_json::json!({"kind": "share", "shared": shared, "access": "read_write"}),
            )
            .await;
        }
        a_minute_passes().await;
    }

    /// Two shared vaults of one home: a network request naming one reaches
    /// that vault alone, each runs its own network in its own state folder,
    /// going offline in one leaves the other online, and locking ends both.
    #[tokio::test(start_paused = true)]
    async fn each_shared_vault_has_its_own_network_and_locking_ends_every_one() {
        let home = vor_test_fixtures::vault_directory();
        let launcher = Arc::new(PerVault {
            network: vor_onion::MockNetwork::new(),
            launched: Mutex::default(),
            rested: Mutex::default(),
        });
        let host = Arc::new(NativeHost::new(
            home.path().to_owned(),
            tokio::runtime::Handle::current(),
            launcher.clone(),
            vor_test_fixtures::provider(1112, "two vaults", &vor_test_fixtures::clock()),
        ));
        run(
            &host,
            serde_json::json!({"kind": "create", "password": "two shared vaults"}),
        )
        .await;
        run(&host, serde_json::json!({"kind": "create_shared"})).await;
        let created = run(&host, serde_json::json!({"kind": "create_shared"})).await;
        assert_eq!(
            created["shared"]
                .as_array()
                .unwrap()
                .iter()
                .map(|shared| shared["shared"].clone())
                .collect::<Vec<_>>(),
            [0, 1]
        );
        a_minute_passes().await;
        assert!(
            launcher.launched.lock().unwrap().is_empty(),
            "adding a vault starts no network"
        );

        run(&host, serde_json::json!({"kind": "go_online", "shared": 1})).await;
        a_minute_passes().await;
        assert_eq!(
            connectivity_of(&host, 1).await,
            serde_json::json!({"kind": "ready", "address": "alone"})
        );
        assert_eq!(
            connectivity_of(&host, 0).await,
            serde_json::json!({"kind": "offline"}),
            "the vault the request did not name stays offline"
        );
        assert_eq!(launcher.launched.lock().unwrap().len(), 1);

        run(&host, serde_json::json!({"kind": "go_online", "shared": 0})).await;
        a_minute_passes().await;
        assert_eq!(
            connectivity_of(&host, 0).await,
            serde_json::json!({"kind": "ready", "address": "alone"})
        );
        let folders = launcher.launched.lock().unwrap().clone();
        assert_eq!(folders.len(), 2);
        assert_ne!(
            folders[0], folders[1],
            "each vault's Tor client keeps its own state folder"
        );
        invite_into_both(&host).await;
        assert!(!launcher.network.hosted_by(11).is_empty());
        assert!(!launcher.network.hosted_by(12).is_empty());

        let offline = run(
            &host,
            serde_json::json!({"kind": "go_offline", "shared": 1}),
        )
        .await;
        assert_eq!(
            offline["shared"][1]["connectivity"],
            serde_json::json!({"kind": "offline"})
        );
        assert_eq!(
            offline["shared"][0]["connectivity"]["kind"], "ready",
            "going offline in one vault leaves the other online"
        );
        assert_eq!(*launcher.rested.lock().unwrap(), [folders[0].clone()]);
        assert!(launcher.network.hosted_by(11).is_empty());
        assert!(!launcher.network.hosted_by(12).is_empty());

        run(&host, serde_json::json!({"kind": "go_online", "shared": 1})).await;
        a_minute_passes().await;
        let locked = run(&host, serde_json::json!({"kind": "lock"})).await;
        assert_eq!(locked["status"], "locked");
        assert!(launcher.network.hosted_by(12).is_empty());
        assert!(launcher.network.hosted_by(13).is_empty());
        let rested = launcher.rested.lock().unwrap().clone();
        for folder in &folders {
            assert!(
                rested.contains(folder),
                "locking let every vault's network rest"
            );
        }
        assert_eq!(
            rested.iter().filter(|rest| **rest == folders[1]).count(),
            1,
            "locking rested the first vault's network once"
        );
        tokio::task::spawn_blocking(move || drop(host))
            .await
            .unwrap();
    }
}
