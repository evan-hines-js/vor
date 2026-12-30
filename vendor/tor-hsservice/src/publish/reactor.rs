//! The onion service publisher reactor.
//!
//! Generates and publishes hidden service descriptors in response to various events.
//!
//! [`Reactor::run`] is the entry-point of the reactor. It starts the reactor,
//! and runs until [`Reactor::run_once`] returns [`ShutdownStatus::Terminate`]
//! or a fatal error occurs. `ShutdownStatus::Terminate` is returned if
//! any of the channels the reactor is receiving events from is closed
//! (i.e. when the senders are dropped).
//!
//! ## Publisher status
//!
//! The publisher has an internal [`PublishStatus`], distinct from its [`State`],
//! which is used for onion service status reporting.
//!
//! The main loop of the reactor reads the current `PublishStatus` from `publish_status_rx`,
//! and responds by generating and publishing a new descriptor if needed.
//!
//! See [`PublishStatus`] and [`Reactor::publish_status_rx`] for more details.
//!
//! ## When do we publish?
//!
//! We generate and publish a new descriptor if
//!   * the introduction points have changed
//!   * the onion service configuration has changed in a meaningful way (for example,
//!     if the `restricted_discovery` configuration or its [`Anonymity`](crate::Anonymity)
//!     has changed. See [`OnionServiceConfigPublisherView`]).
//!   * there is a new consensus
//!   * it is time to republish the descriptor (after we upload a descriptor,
//!     we schedule it for republishing at a random time between 60 minutes and 120 minutes
//!     in the future)
//!
//! ## Onion service status
//!
//! With respect to [`OnionServiceStatus`] reporting,
//! the following state transitions are possible:
//!
//!
//! ```ignore
//!
//!                 update_publish_status(UploadScheduled|AwaitingIpts|RateLimited)
//!                +---------------------------------------+
//!                |                                       |
//!                |                                       v
//!                |                               +---------------+
//!                |                               | Bootstrapping |
//!                |                               +---------------+
//!                |                                       |
//!                |                                       |           uploaded to at least
//!                |  not enough HsDir uploads succeeded   |        some HsDirs from each ring
//!                |         +-----------------------------+-----------------------+
//!                |         |                             |                       |
//!                |         |              all HsDir uploads succeeded            |
//!                |         |                             |                       |
//!                |         v                             v                       v
//!                |  +---------------------+         +---------+        +---------------------+
//!                |  | DegradedUnreachable |         | Running |        |  DegradedReachable  |
//! +----------+   |  +---------------------+         +---------+        +---------------------+
//! | Shutdown |-- |         |                           |                        |
//! +----------+   |         |                           |                        |
//!                |         |                           |                        |
//!                |         |                           |                        |
//!                |         +---------------------------+------------------------+
//!                |                                     |   invalid authorized_clients
//!                |                                     |      after handling config change
//!                |                                     |
//!                |                                     v
//!                |     run_once() returns an error +--------+
//!                +-------------------------------->| Broken |
//!                                                  +--------+
//! ```
//!
//! We can also transition from `Broken`, `DegradedReachable`, or `DegradedUnreachable`
//! back to `Bootstrapping` (those transitions were omitted for brevity).

use tor_circmgr::{ClientOnionServiceDirTunnel, ServiceOnionServiceDirTunnel};
use tor_config::file_watcher::{
    self, Event as FileEvent, FileEventReceiver, FileEventSender, FileWatcher, FileWatcherBuilder,
};
use tor_config_path::{CfgPath, CfgPathResolver};
use tor_dirclient::{RequestError, SourceInfo};
use tor_netdir::{DirEvent, NetDir};
use tor_persist::state_dir::InstanceRawSubdir;
use tracing::instrument;

use crate::config::restricted_discovery::{
    DirectoryKeyProviderList, RestrictedDiscoveryConfig, RestrictedDiscoveryKeys,
};
use crate::config::OnionServiceConfigPublisherView;
use crate::status::{DescUploadRetryError, Problem};

use super::*;
use derive_more::From;
use fs_mistrust::anon_home::PathExt;

// TODO-CLIENT-AUTH: perhaps we should add a separate CONFIG_CHANGE_REPUBLISH_DEBOUNCE_INTERVAL
// for rate-limiting the publish jobs triggered by a change in the config?
//
// Currently the descriptor publish tasks triggered by changes in the config
// are rate-limited via the usual rate limiting mechanism
// (which rate-limits the uploads for 1m).
//
// I think this is OK for now, but we might need to rethink this if it becomes problematic
// (for example, we might want an even longer rate-limit, or to reset any existing rate-limits
// each time the config is modified).

/// The upload rate-limiting threshold.
///
/// Before initiating an upload, the reactor checks if the last upload was at least
/// `UPLOAD_RATE_LIM_THRESHOLD` seconds ago. If so, it uploads the descriptor to all HsDirs that
/// need it. If not, it schedules the upload to happen `UPLOAD_RATE_LIM_THRESHOLD` seconds from the
/// current time.
//
// TODO: We may someday need to tune this value; it was chosen more or less arbitrarily.
const UPLOAD_RATE_LIM_THRESHOLD: Duration = Duration::from_secs(60);

/// The maximum number of concurrent upload tasks per time period.
//
// TODO: this value was arbitrarily chosen and may not be optimal.  For now, it
// will have no effect, since the current number of replicas is far less than
// this value.
//
// The uploads for all TPs happen in parallel.  As a result, the actual limit for the maximum
// number of concurrent upload tasks is multiplied by a number which depends on the TP parameters
// (currently 2, which means the concurrency limit will, in fact, be 32).
//
// We should try to decouple this value from the TP parameters.
const MAX_CONCURRENT_UPLOADS: usize = 16;

/// The maximum time allowed for uploading a descriptor to a single HSDir,
/// across all attempts.
pub(crate) const OVERALL_UPLOAD_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// A reactor for the HsDir [`Publisher`]
///
/// The entrypoint is [`Reactor::run`].
#[must_use = "If you don't call run() on the reactor, it won't publish any descriptors."]
pub(super) struct Reactor<R: Runtime, M: Mockable> {
    /// The immutable, shared inner state.
    imm: Arc<Immutable<R, M>>,
    /// A source for new network directories that we use to determine
    /// our HsDirs.
    dir_provider: Arc<dyn NetDirProvider>,
    /// The mutable inner state,
    inner: Arc<Mutex<Inner>>,
    /// A channel for receiving IPT change notifications.
    ipt_watcher: IptsPublisherView,
    /// A channel for receiving onion service config change notifications.
    config_rx: watch::Receiver<Arc<OnionServiceConfig>>,
    /// A channel for receiving restricted discovery key_dirs change notifications.
    key_dirs_rx: FileEventReceiver,
    /// A channel for sending restricted discovery key_dirs change notifications.
    ///
    /// A copy of this sender is handed out to every `FileWatcher` created.
    key_dirs_tx: FileEventSender,
    /// A channel for receiving updates regarding our [`PublishStatus`].
    ///
    /// The main loop of the reactor watches for updates on this channel.
    ///
    /// When the [`PublishStatus`] changes to [`UploadScheduled`](PublishStatus::UploadScheduled),
    /// we can start publishing descriptors.
    ///
    /// If the [`PublishStatus`] is [`AwaitingIpts`](PublishStatus::AwaitingIpts), publishing is
    /// paused until we receive a notification on `ipt_watcher` telling us the IPT manager has
    /// established some introduction points.
    publish_status_rx: watch::Receiver<PublishStatus>,
    /// A sender for updating our [`PublishStatus`].
    ///
    /// When our [`PublishStatus`] changes to [`UploadScheduled`](PublishStatus::UploadScheduled),
    /// we can start publishing descriptors.
    publish_status_tx: watch::Sender<PublishStatus>,
    /// A channel for sending upload completion notifications.
    ///
    /// This channel is polled in the main loop of the reactor.
    upload_task_complete_rx: mpsc::Receiver<UploadCompletion>,
    /// A channel for receiving upload completion notifications.
    ///
    /// A copy of this sender is handed to each upload task.
    upload_task_complete_tx: mpsc::Sender<UploadCompletion>,
    /// A sender for notifying any pending upload tasks that the reactor is shutting down.
    ///
    /// Receivers can use this channel to find out when reactor is dropped.
    ///
    /// This is currently only used in [`upload_for_time_period`](Reactor::upload_for_time_period).
    /// Any future background tasks can also use this channel to detect if the reactor is dropped.
    ///
    /// Closing this channel will cause any pending upload tasks to be dropped.
    shutdown_tx: broadcast::Sender<Void>,
    /// Path resolver for configuration files.
    path_resolver: Arc<CfgPathResolver>,
    /// Queue on which we receive messages from the [`PowManager`] telling us that a seed has
    /// rotated and thus we need to republish the descriptor for a particular time period.
    update_from_pow_manager_rx: mpsc::Receiver<TimePeriod>,
}

/// The immutable, shared state of the descriptor publisher reactor.
#[derive(Clone)]
struct Immutable<R: Runtime, M: Mockable> {
    /// Remains alive in upload children after the reactor stops.
    _key_writers: crate::KeyWriterScope,
    /// Lives until the reactor and every upload task have stopped.
    publication: Arc<()>,
    /// The runtime.
    runtime: R,
    /// Mockable state.
    ///
    /// This is used for launching circuits and for obtaining random number generators.
    mockable: M,
    /// The service for which we're publishing descriptors.
    nickname: HsNickname,
    /// The key manager,
    keymgr: Arc<KeyMgr>,
    /// A sender for updating the status of the onion service.
    status_tx: PublisherStatusSender,
    /// Proof-of-work state.
    pow_manager: Arc<PowManager<R>>,
    /// The directory to dump invalid HS descriptors to, if the instance state is on disk.
    bad_hsdescs_dir: Option<InstanceRawSubdir>,
}

impl<R: Runtime, M: Mockable> Immutable<R, M> {
    /// Create an [`AesOpeKey`] for generating revision counters for the descriptors associated
    /// with the specified [`TimePeriod`].
    ///
    /// If the onion service is not running in offline mode, the key of the returned `AesOpeKey` is
    /// the private part of the blinded identity key. Otherwise, the key is the private part of the
    /// descriptor signing key.
    ///
    /// Returns an error if the service is running in offline mode and the descriptor signing
    /// keypair of the specified `period` is not available.
    //
    // TODO (#1194): we don't support "offline" mode (yet), so this always returns an AesOpeKey
    // built from the blinded id key
    fn create_ope_key(&self, period: TimePeriod) -> Result<AesOpeKey, FatalError> {
        let ope_key = match read_blind_id_keypair(&self.keymgr, &self.nickname, period)? {
            Some(key) => {
                let key: ed25519::ExpandedKeypair = key.into();
                key.to_secret_key_bytes()[0..32]
                    .try_into()
                    .expect("Wrong length on slice")
            }
            None => {
                // TODO (#1194): we don't support externally provisioned keys (yet), so this branch
                // is unreachable (for now).
                let desc_sign_key_spec =
                    DescSigningKeypairSpecifier::new(self.nickname.clone(), period);
                let key: ed25519::Keypair = self
                    .keymgr
                    .get::<HsDescSigningKeypair>(&desc_sign_key_spec)?
                    // TODO (#1194): internal! is not the right type for this error (we need an
                    // error type for the case where a hidden service running in offline mode has
                    // run out of its pre-previsioned keys).
                    //
                    // This will be addressed when we add support for offline hs_id mode
                    .ok_or_else(|| {
                        internal!(
                            "identity keys are offline, but descriptor signing key is unavailable?!"
                        )
                    })?
                    .into();
                key.to_bytes()
            }
        };

        Ok(AesOpeKey::from_secret(&ope_key))
    }

    /// Generate a revision counter for a descriptor associated with the specified
    /// [`TimePeriod`].
    ///
    /// Returns a revision counter generated according to the [encrypted time in period] scheme.
    ///
    /// [encrypted time in period]: https://spec.torproject.org/rend-spec/revision-counter-mgt.html#encrypted-time
    fn generate_revision_counter(
        &self,
        params: &HsDirParams,
        now: SystemTime,
    ) -> Result<RevisionCounter, FatalError> {
        // TODO: in the future, we might want to compute ope_key once per time period (as oppposed
        // to each time we generate a new descriptor), for performance reasons.
        let ope_key = self.create_ope_key(params.time_period())?;

        // TODO: perhaps this should be moved to a new HsDirParams::offset_within_sr() function
        let srv_start = params.start_of_shard_rand_period();
        let offset = params.offset_within_srv_period(now).ok_or_else(|| {
            internal!(
                "current wallclock time not within SRV range?! (now={:?}, SRV_start={:?})",
                now,
                srv_start
            )
        })?;
        let rev = ope_key.encrypt(offset);

        Ok(RevisionCounter::from(rev))
    }
}

/// Mockable state for the descriptor publisher reactor.
///
/// This enables us to mock parts of the [`Reactor`] for testing purposes.
#[async_trait]
pub(crate) trait Mockable: Clone + Send + Sync + Sized + 'static {
    /// The type of random number generator.
    type Rng: rand::Rng + rand::CryptoRng;

    /// The type of client circuit.
    type Tunnel: MockableDirTunnel;

    /// A separate download circuit with the consensus download cell limit.
    type ReadbackTunnel: MockableDirTunnel;

    /// Return a random number generator.
    fn thread_rng(&self) -> Self::Rng;

    /// Create a circuit of the specified `kind` to `target`.
    async fn get_or_launch_hs_dir<T>(
        &self,
        netdir: &NetDir,
        target: T,
    ) -> Result<Self::Tunnel, tor_circmgr::Error>
    where
        T: CircTarget + Send + Sync;

    /// Read back from the same directory using a fresh download circuit.
    async fn get_or_launch_hs_dir_readback<T>(
        &self,
        netdir: &NetDir,
        target: T,
    ) -> Result<Self::ReadbackTunnel, tor_circmgr::Error>
    where
        T: CircTarget + Send + Sync;

    /// Return an estimate-based value for how long we should allow a single
    /// directory upload operation to complete.
    ///
    /// Includes circuit construction, stream opening, upload, and waiting for a
    /// response.
    fn estimate_upload_timeout(&self) -> Duration;
}

/// Mockable client circuit
#[async_trait]
pub(crate) trait MockableDirTunnel: Send + Sync {
    /// The data stream type.
    type DataStream: AsyncRead + AsyncWrite + Send + Unpin;

    /// Start a new stream to the last relay in the circuit, using
    /// a BEGIN_DIR cell.
    async fn begin_dir_stream(&self) -> Result<Self::DataStream, tor_circmgr::Error>;

    /// Try to get a SourceInfo for this circuit, for using it in a directory request.
    fn source_info(&self) -> tor_proto::Result<Option<SourceInfo>>;
}

#[async_trait]
impl MockableDirTunnel for ServiceOnionServiceDirTunnel {
    type DataStream = tor_proto::client::stream::DataStream;

    async fn begin_dir_stream(&self) -> Result<Self::DataStream, tor_circmgr::Error> {
        Self::begin_dir_stream(self).await
    }

    fn source_info(&self) -> tor_proto::Result<Option<SourceInfo>> {
        SourceInfo::from_tunnel(self)
    }
}

#[async_trait]
impl MockableDirTunnel for ClientOnionServiceDirTunnel {
    type DataStream = tor_proto::client::stream::DataStream;

    async fn begin_dir_stream(&self) -> Result<Self::DataStream, tor_circmgr::Error> {
        Self::begin_dir_stream(self).await
    }

    fn source_info(&self) -> tor_proto::Result<Option<SourceInfo>> {
        SourceInfo::from_tunnel(self)
    }
}

/// The real version of the mockable state of the reactor.
#[derive(Clone, From, Into)]
pub(crate) struct Real<R: Runtime>(Arc<HsCircPool<R>>);

#[async_trait]
impl<R: Runtime> Mockable for Real<R> {
    type Rng = rand::rngs::ThreadRng;
    type Tunnel = ServiceOnionServiceDirTunnel;
    type ReadbackTunnel = ClientOnionServiceDirTunnel;

    fn thread_rng(&self) -> Self::Rng {
        rand::rng()
    }

    #[instrument(level = "trace", skip_all)]
    async fn get_or_launch_hs_dir<T>(
        &self,
        netdir: &NetDir,
        target: T,
    ) -> Result<Self::Tunnel, tor_circmgr::Error>
    where
        T: CircTarget + Send + Sync,
    {
        self.0.get_or_launch_svc_dir(netdir, target).await
    }

    async fn get_or_launch_hs_dir_readback<T>(
        &self,
        netdir: &NetDir,
        target: T,
    ) -> Result<Self::ReadbackTunnel, tor_circmgr::Error>
    where
        T: CircTarget + Send + Sync,
    {
        // A guarded download circuit: never relax the upload circuit's
        // anti-tagging limit to accommodate a descriptor-sized response.
        self.0.get_or_launch_client_dir(netdir, target).await
    }

    fn estimate_upload_timeout(&self) -> Duration {
        use tor_circmgr::timeouts::Action;
        let est_build = self.0.estimate_timeout(&Action::BuildCircuit { length: 4 });
        let est_roundtrip = self.0.estimate_timeout(&Action::RoundTrip { length: 4 });
        // We assume that in the worst case we'll have to wait for an entire
        // circuit construction and two round-trips to the hsdir.
        let est_total = est_build + est_roundtrip * 2;
        // We always allow _at least_ this much time, in case our estimate is
        // ridiculously low.
        let min_timeout = Duration::from_secs(30);
        max(est_total, min_timeout)
    }
}

/// The mutable state of a [`Reactor`].
struct Inner {
    /// The onion service config.
    config: Arc<OnionServiceConfigPublisherView>,
    /// Watcher for key_dirs.
    ///
    /// Set to `None` if the reactor is not running, or if `watch_configuration` is false.
    ///
    /// The watcher is recreated whenever the `restricted_discovery.key_dirs` change.
    file_watcher: Option<FileWatcher>,
    /// The relevant time periods.
    ///
    /// This includes the current time period, as well as any other time periods we need to be
    /// publishing descriptors for.
    ///
    /// This is empty until we fetch our first netdir in [`Reactor::run`].
    time_periods: Vec<TimePeriodContext>,
    /// Our most up to date netdir.
    ///
    /// This is initialized in [`Reactor::run`].
    netdir: Option<Arc<NetDir>>,
    /// The timestamp of our last upload.
    ///
    /// This is the time when the last update was _initiated_ (rather than completed), to prevent
    /// the publisher from spawning multiple upload tasks at once in response to multiple external
    /// events happening in quick succession, such as the IPT manager sending multiple IPT change
    /// notifications in a short time frame (#1142), or an IPT change notification that's
    /// immediately followed by a consensus change. Starting two upload tasks at once is not only
    /// inefficient, but it also causes the publisher to generate two different descriptors with
    /// the same revision counter (the revision counter is derived from the current timestamp),
    /// which ultimately causes the slower upload task to fail (see #1142).
    ///
    /// Note: This is only used for deciding when to reschedule a rate-limited upload. It is _not_
    /// used for retrying failed uploads (these are handled internally by
    /// [`Reactor::upload_descriptor_with_retries`]).
    last_uploaded: Option<Instant>,
    /// A max-heap containing the time periods for which we need to reupload the descriptor.
    // TODO: we are currently reuploading more than nececessary.
    // Ideally, this shouldn't contain contain duplicate TimePeriods,
    // because we only need to retain the latest reupload time for each time period.
    //
    // Currently, if, for some reason, we upload the descriptor multiple times for the same TP,
    // we will end up with multiple ReuploadTimer entries for that TP,
    // each of which will (eventually) result in a reupload.
    //
    // TODO: maybe this should just be a HashMap<TimePeriod, Instant>
    //
    // See https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/1971#note_2994950
    reupload_timers: BinaryHeap<ReuploadTimer>,
    /// The restricted discovery authorized clients.
    ///
    /// `None`, unless the service is running in restricted discovery mode.
    authorized_clients: Option<Arc<RestrictedDiscoveryKeys>>,
}

/// The part of the reactor state that changes with every time period.
struct TimePeriodContext {
    /// The HsDir params.
    params: HsDirParams,
    /// The HsDirs to use in this time period.
    ///
    // We keep a list of `RelayIds` because we can't store a `Relay<'_>` inside the reactor
    // (the lifetime of a relay is tied to the lifetime of its corresponding `NetDir`. To
    // store `Relay<'_>`s in the reactor, we'd need a way of atomically swapping out both the
    // `NetDir` and the cached relays, and to convince Rust what we're doing is sound)
    hs_dirs: Vec<(RelayIds, DescriptorStatus)>,
    /// Which destinations current clients can use to discover this period.
    client_ring: ClientRing,
    /// The outcome of the last upload, if any.
    upload_results: Vec<HsDirUploadStatus>,
    /// Exclusive batch ownership, including changes queued during that batch.
    batch: UploadBatch,
}

/// The current fetch ring is narrower than the upload ring. Backup-only
/// publication cannot establish reachability for clients using this consensus.
enum ClientRing {
    /// Destinations current clients query, excluding upload-only backups.
    Current(Vec<RelayIds>),
    /// Another period, retained for clients with an older or newer directory.
    Secondary,
}

impl ClientRing {
    /// Whether this accepted upload counts toward this period's reachability.
    fn can_discover(&self, relay: &RelayIds) -> bool {
        match self {
            Self::Current(readers) => readers.contains(relay),
            Self::Secondary => true,
        }
    }
}

/// One batch per period. Changes during a batch survive its older completion.
#[derive(Clone, Debug, Default)]
enum UploadBatch {
    /// No task owns this period.
    #[default]
    Idle,
    /// One task owns the period and its descriptor inputs are unchanged.
    Running(futures::future::AbortHandle),
    /// Cancellation was requested; a replacement waits for task completion.
    ChangedWhileRunning,
}

impl UploadBatch {
    /// Coalesce notifications without allowing another simultaneous batch.
    fn changed(&mut self) {
        match self {
            Self::Idle => {},
            Self::Running(cancel) => {
                cancel.abort();
                *self = Self::ChangedWhileRunning;
            }
            Self::ChangedWhileRunning => {},
        }
    }

    /// Release this period and report whether a newer update is waiting.
    fn finish(&mut self) -> bool {
        matches!(std::mem::replace(self, Self::Idle), Self::ChangedWhileRunning)
    }
}

/// One period with at least one dirty descriptor destination. A clean ring
/// produces no job; it cannot terminate scheduling for another period.
struct PendingUpload {
    /// Parameters for this ring.
    params: HsDirParams,
    /// The first destination, proving this upload is not empty.
    first: RelayIds,
    /// Any remaining dirty destinations.
    remaining: Vec<RelayIds>,
}

impl PendingUpload {
    /// The complete nonempty destination list and its period parameters.
    fn into_parts(self) -> (HsDirParams, Vec<RelayIds>) {
        let targets = iter::once(self.first).chain(self.remaining).collect();
        (self.params, targets)
    }
}

/// Every dirty ring, independently of whether an earlier ring is clean.
fn pending_uploads(periods: &[TimePeriodContext]) -> impl Iterator<Item = PendingUpload> + '_ {
    periods.iter().filter_map(|period| {
        if !matches!(period.batch, UploadBatch::Idle) { return None; }
        let mut dirty = period
            .hs_dirs
            .iter()
            .filter(|(_, status)| *status == DescriptorStatus::Dirty)
            .map(|(relay, _)| relay.clone());
        Some(PendingUpload {
            params: period.params.clone(),
            first: dirty.next()?,
            remaining: dirty.collect(),
        })
    })
}

/// An exclusively claimed batch with the receiver for obsolete-input cancellation.
struct ClaimedUpload {
    /// The destinations selected while the period was idle.
    pending: PendingUpload,
    /// Completes cancellation only after the upload future has been dropped.
    cancellation: futures::future::AbortRegistration,
}

impl ClaimedUpload {
    /// The inputs and cancellation registration consumed by one upload task.
    fn into_parts(self) -> (HsDirParams, Vec<RelayIds>, futures::future::AbortRegistration) {
        let (params, targets) = self.pending.into_parts();
        (params, targets, self.cancellation)
    }
}

/// Reserve each selected period before starting its asynchronous upload.
fn claim_uploads(periods: &mut [TimePeriodContext]) -> Vec<ClaimedUpload> {
    let jobs: Vec<_> = pending_uploads(periods).collect();
    jobs.into_iter().map(|pending| {
        let period = periods.iter_mut()
            .find(|period| period.params.time_period() == pending.params.time_period())
            .expect("job came from these periods");
        let (cancel, cancellation) = futures::future::AbortHandle::new_pair();
        period.batch = UploadBatch::Running(cancel);
        ClaimedUpload { pending, cancellation }
    }).collect()
}

impl TimePeriodContext {
    /// Create a new `TimePeriodContext`.
    ///
    /// Any of the specified `old_hsdirs` also present in the new list of HsDirs
    /// (returned by `NetDir::hs_dirs_upload`) will have their `DescriptorStatus` preserved.
    fn new<'r>(
        params: HsDirParams,
        blind_id: HsBlindId,
        netdir: &Arc<NetDir>,
        old_hsdirs: impl Iterator<Item = &'r (RelayIds, DescriptorStatus)> + Clone,
        old_upload_results: Vec<HsDirUploadStatus>,
    ) -> Result<Self, FatalError> {
        let period = params.time_period();
        let hs_dirs = Self::compute_hsdirs(period, blind_id, netdir, old_hsdirs)?;
        let client_ring = if period == netdir.hs_time_period() {
            ClientRing::Current(netdir
                .hs_dirs_download(blind_id, period, &mut rand::rng())?
                .into_iter()
                .map(|relay| RelayIds::builder()
                    .ed_identity(*relay.id())
                    .rsa_identity(*relay.rsa_id())
                    .build()
                    .expect("a relay supplies both identities"))
                .collect())
        } else {
            ClientRing::Secondary
        };
        let upload_results = old_upload_results
            .into_iter()
            .filter(|res|
                // Check if the HsDir of this result still exists
                hs_dirs
                    .iter()
                    .any(|(relay_ids, _status)| relay_ids == &res.relay_ids))
            .collect();

        Ok(Self {
            params,
            hs_dirs,
            client_ring,
            upload_results,
            batch: UploadBatch::Idle,
        })
    }

    /// Recompute the HsDirs for this time period.
    fn compute_hsdirs<'r>(
        period: TimePeriod,
        blind_id: HsBlindId,
        netdir: &Arc<NetDir>,
        old_hsdirs: impl Iterator<Item = &'r (RelayIds, DescriptorStatus)> + Clone,
    ) -> Result<Vec<(RelayIds, DescriptorStatus)>, FatalError> {
        let hs_dirs = netdir.hs_dirs_upload(blind_id, period)?;
        let old_hsdirs: Vec<_> = old_hsdirs.collect();

        Ok(hs_dirs
            .map(|hs_dir| {
                let mut builder = RelayIds::builder();
                if let Some(ed_id) = hs_dir.ed_identity() {
                    builder.ed_identity(*ed_id);
                }

                if let Some(rsa_id) = hs_dir.rsa_identity() {
                    builder.rsa_identity(*rsa_id);
                }

                let relay_id = builder.build().unwrap_or_else(|_| RelayIds::empty());

                // Have we uploaded the descriptor to this relay before? If so, we don't need to
                // reupload it unless it was already dirty and due for a reupload.
                let status = match old_hsdirs.iter().copied().find(|(id, _)| *id == relay_id) {
                    Some((_, status)) => *status,
                    None => DescriptorStatus::Dirty,
                };

                (relay_id, status)
            })
            .collect::<Vec<_>>())
    }

    /// Select pending work without turning a recovery into a full refresh.
    fn prepare_reupload(&mut self, kind: ReuploadKind) -> bool {
        match kind {
            ReuploadKind::Refresh => self.mark_all_dirty(),
            ReuploadKind::Retry => {},
        }
        self.hs_dirs.iter().any(|(_, status)| *status == DescriptorStatus::Dirty)
    }

    /// Mark the descriptor dirty for all HSDirs of this time period.
    fn mark_all_dirty(&mut self) {
        self.batch.changed();
        self.hs_dirs
            .iter_mut()
            .for_each(|(_relay_id, status)| *status = DescriptorStatus::Dirty);
    }

    /// Update only the destinations attempted in this batch. Late descriptors
    /// can add a single destination; its result must not erase other successes.
    /// Record completed destinations without releasing the period's active batch.
    fn record_upload_results(&mut self, results: Vec<HsDirUploadStatus>) {
        let mut relevant = Vec::new();
        for result in results {
            let Some((_, status)) = self.hs_dirs.iter_mut()
                .find(|(id, _)| id == &result.relay_ids) else { continue; };
            if result.upload_res.is_ok()
                && self.upload_results.iter()
                    .find(|previous| previous.relay_ids == result.relay_ids)
                    .is_none_or(|previous| previous.revision_counter <= result.revision_counter)
            {
                if !matches!(self.batch, UploadBatch::ChangedWhileRunning) {
                    *status = DescriptorStatus::Clean;
                }
            }
            relevant.push(result);
        }
        self.set_upload_results(relevant);
    }

    /// Merge each destination's latest outcome without discarding other destinations.
    fn set_upload_results(&mut self, upload_results: Vec<HsDirUploadStatus>) {
        for result in upload_results {
            match self.upload_results.iter_mut().find(|old| old.relay_ids == result.relay_ids) {
                Some(old) if old.revision_counter <= result.revision_counter => *old = result,
                Some(_) => {},
                None => self.upload_results.push(result),
            }
        }
    }
}

/// Send an upload and, after a rejection, check whether its exact bytes are
/// already stored. An acknowledgement can be lost after the directory commits.
/// Verification uses a separate, guarded download circuit to the same directory
/// within the existing per-attempt timeout. The upload circuit retains its
/// small anti-tagging cell limit; a rejection alone never counts as success.
async fn upload_to_directory<R: Runtime, T: MockableDirTunnel, D: MockableDirTunnel>(
    runtime: &R,
    tunnel: &T,
    readback: impl std::future::Future<Output = Result<D, tor_circmgr::Error>>,
    hsdesc: Arc<str>,
    blind_id: HsBlindId,
    response_timeout: Duration,
) -> Result<(), UploadError> {
    let request = HsDescUploadRequest::new(hsdesc.clone());
    let source = tunnel.source_info()
        .map_err(into_internal!("Couldn't get SourceInfo for circuit"))?;
    let mut stream = tunnel.begin_dir_stream().await.map_err(UploadError::Stream)?;
    let result = send_request_with_response_timeout(runtime, &request, &mut stream, source, response_timeout).await
        .map_err(upload_request_error)
        .and_then(|response| response.into_output_string().map_err(UploadError::from));
    if result.as_ref().is_err_and(|error| error.needs_new_descriptor()) {
        drop(stream);
        let confirmed = async {
            let tunnel = readback.await?;
            let mut request = tor_dirclient::request::HsDescDownloadRequest::new(blind_id);
            request.set_max_len(hsdesc.len());
            let source = tunnel.source_info()
                .map_err(into_internal!("Couldn't get SourceInfo for circuit"))?;
            let mut stream = tunnel.begin_dir_stream().await.map_err(UploadError::Stream)?;
            let stored = send_request_with_response_timeout(runtime, &request, &mut stream, source, response_timeout).await
                .map_err(upload_request_error)?.into_output_string()?;
            Ok::<_, UploadError>(stored == hsdesc.as_ref())
        }.await;
        if matches!(confirmed, Ok(true)) {
            debug!("confirmed stored descriptor after rejected duplicate upload");
            return Ok(());
        }
    }
    result.map(|_| ())
}

/// Preserve the upload error boundary for both the write and its read-back.
fn upload_request_error(error: DirClientError) -> UploadError {
    match error {
        DirClientError::RequestFailed(error) => error.into(),
        DirClientError::CircMgr(error) => into_internal!(
            "tor-dirclient complains about circmgr going wrong but we gave it a stream"
        )(error).into(),
        error => into_internal!("unexpected error")(error).into(),
    }
}

/// An error that occurs while trying to upload a descriptor.
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UploadError {
    /// An error that has occurred after we have contacted a directory cache and made a circuit to it.
    #[error("descriptor upload request failed: {}", _0.error)]
    Request(#[from] RequestFailedError),

    /// Failed to establish circuit to hidden service directory
    #[error("could not build circuit to HsDir")]
    Circuit(#[from] tor_circmgr::Error),

    /// Failed to establish stream to hidden service directory
    #[error("failed to establish directory stream to HsDir")]
    Stream(#[source] tor_circmgr::Error),

    /// An internal error.
    #[error("Internal error")]
    Bug(#[from] tor_error::Bug),
}
define_asref_dyn_std_error!(UploadError);

impl UploadError {
    /// C Tor also rejects an otherwise valid descriptor when it already holds
    /// an equal/newer revision. Retrying these identical bytes cannot help;
    /// the outer publisher must build a fresh descriptor after its quiet delay.
    fn needs_new_descriptor(&self) -> bool {
        matches!(self, Self::Request(RequestFailedError {
            error: RequestError::HttpStatus(400, _), ..
        }))
    }

    /// Return true if this error is one that we should report as a suspicious event,
    /// along with the dirserver, and description of the relevant document.
    pub(crate) fn should_report_as_suspicious(&self) -> bool {
        match self {
            UploadError::Request(e) => e.error.should_report_as_suspicious_if_anon(),
            UploadError::Circuit(_) => false, // TODO prop360
            UploadError::Stream(_) => false,  // TODO prop360
            UploadError::Bug(_) => false,
        }
    }
}

impl<R: Runtime, M: Mockable> Reactor<R, M> {
    /// Create a new `Reactor`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        key_writers: crate::KeyWriterScope,
        runtime: R,
        nickname: HsNickname,
        dir_provider: Arc<dyn NetDirProvider>,
        mockable: M,
        config: &OnionServiceConfig,
        ipt_watcher: IptsPublisherView,
        config_rx: watch::Receiver<Arc<OnionServiceConfig>>,
        status_tx: PublisherStatusSender,
        keymgr: Arc<KeyMgr>,
        path_resolver: Arc<CfgPathResolver>,
        pow_manager: Arc<PowManager<R>>,
        update_from_pow_manager_rx: mpsc::Receiver<TimePeriod>,
        bad_hsdescs_dir: Option<InstanceRawSubdir>,
    ) -> Self {
        /// The maximum size of the upload completion notifier channel.
        ///
        /// The channel we use this for is a futures::mpsc channel, which has a capacity of
        /// `UPLOAD_CHAN_BUF_SIZE + num-senders`. We don't need the buffer size to be non-zero, as
        /// each sender will send exactly one message.
        const UPLOAD_CHAN_BUF_SIZE: usize = 0;

        // Internally-generated instructions, no need for mq.
        let (upload_task_complete_tx, upload_task_complete_rx) =
            mpsc_channel_no_memquota(UPLOAD_CHAN_BUF_SIZE);

        let (publish_status_tx, publish_status_rx) = watch::channel();
        // Setting the buffer size to zero here is OK,
        // since we never actually send anything on this channel.
        let (shutdown_tx, _shutdown_rx) = broadcast::channel(0);

        let authorized_clients =
            Self::read_authorized_clients(&config.restricted_discovery, &path_resolver);

        // Create a channel for watching for changes in the configured
        // restricted_discovery.key_dirs.
        let (key_dirs_tx, key_dirs_rx) = file_watcher::channel();

        let imm = Immutable {
            _key_writers: key_writers,
            publication: Arc::new(()),
            runtime,
            mockable,
            nickname,
            keymgr,
            status_tx,
            pow_manager,
            bad_hsdescs_dir,
        };

        let inner = Inner {
            time_periods: vec![],
            config: Arc::new(config.into()),
            file_watcher: None,
            netdir: None,
            last_uploaded: None,
            reupload_timers: Default::default(),
            authorized_clients,
        };

        Self {
            imm: Arc::new(imm),
            inner: Arc::new(Mutex::new(inner)),
            dir_provider,
            ipt_watcher,
            config_rx,
            key_dirs_rx,
            key_dirs_tx,
            publish_status_rx,
            publish_status_tx,
            upload_task_complete_rx,
            upload_task_complete_tx,
            shutdown_tx,
            path_resolver,
            update_from_pow_manager_rx,
        }
    }

    /// Observe completion of the reactor and every upload sharing its state.
    pub(super) fn publication_shutdown(&self) -> crate::PublicationShutdown {
        crate::PublicationShutdown {
            lifetime: Arc::downgrade(&self.imm.publication),
        }
    }

    /// End even while awaiting the first directory or a replacement consensus.
    pub(super) async fn run(self) -> Result<(), FatalError> {
        let mut config = self.config_rx.clone();
        let stopped = async move { while config.next().await.is_some() {} };
        select_biased! {
            () = stopped.fuse() => Ok(()),
            result = self.run_until_stopped().fuse() => result,
        }
    }

    /// Drive publication until an input closes or the service stops.
    async fn run_until_stopped(mut self) -> Result<(), FatalError> {
        debug!(nickname=%self.imm.nickname, "starting descriptor publisher reactor");

        {
            let netdir = self
                .dir_provider
                .wait_for_netdir(Timeliness::Timely)
                .await?;
            let time_periods = self.compute_time_periods(&netdir, &[])?;

            let mut inner = self.inner.lock().expect("poisoned lock");

            inner.netdir = Some(netdir);
            inner.time_periods = time_periods;
        }

        // Create the initial key_dirs watcher.
        self.update_file_watcher();

        loop {
            match self.run_once().await {
                Ok(ShutdownStatus::Continue) => continue,
                Ok(ShutdownStatus::Terminate) => {
                    debug!(nickname=%self.imm.nickname, "descriptor publisher is shutting down!");

                    self.imm.status_tx.send_shutdown();
                    return Ok(());
                }
                Err(e) => {
                    error_report!(
                        e,
                        "HS service {}: descriptor publisher crashed!",
                        self.imm.nickname
                    );

                    self.imm.status_tx.send_broken(e.clone());

                    return Err(e);
                }
            }
        }
    }

    /// Run one iteration of the reactor loop.
    async fn run_once(&mut self) -> Result<ShutdownStatus, FatalError> {
        let mut netdir_events = self.dir_provider.events();

        // Note: TrackingNow tracks the values it is compared with.
        // This is equivalent to sleeping for (until - now) units of time,
        let upload_rate_lim: TrackingNow = TrackingNow::now(&self.imm.runtime);
        if let PublishStatus::RateLimited(until) = self.status() {
            if upload_rate_lim > until {
                // We are no longer rate-limited
                self.expire_rate_limit().await?;
            }
        }

        let reupload_tracking = TrackingNow::now(&self.imm.runtime);
        let mut reupload_periods = vec![];
        {
            let mut inner = self.inner.lock().expect("poisoned lock");
            let inner = &mut *inner;
            while let Some(reupload) = inner.reupload_timers.peek().copied() {
                // First, extract all the timeouts that already elapsed.
                if reupload.when <= reupload_tracking {
                    inner.reupload_timers.pop();
                    reupload_periods.push(reupload);
                } else {
                    // We are not ready to schedule any more reuploads.
                    //
                    // How much we need to sleep is implicitly
                    // tracked in reupload_tracking (through
                    // the TrackingNow implementation)
                    break;
                }
            }
        }

        // Check if it's time to schedule any reuploads.
        for timer in reupload_periods {
            let period = timer.period;
            let should_upload = {
                let mut inner = self.inner.lock().expect("poisoned lock");
                inner.time_periods.iter_mut()
                    .find(|ctx| ctx.params.time_period() == period)
                    .is_some_and(|ctx| ctx.prepare_reupload(timer.kind))
            };
            if should_upload {
                debug!(
                    time_period=?period,
                    "descriptor reupload timer elapsed; scheduling reupload",
                );
                self.update_publish_status_unless_rate_lim(PublishStatus::UploadScheduled)
                    .await?;
            }
        }

        select_biased! {
            res = self.upload_task_complete_rx.next().fuse() => {
                let Some(upload_res) = res else {
                    return Ok(ShutdownStatus::Terminate);
                };

                let changed = match upload_res {
                    UploadCompletion::Published { time_period, relay_ids, revision_counter } => {
                        let mut inner = self.inner.lock().expect("poisoned lock");
                        if let Some(period) = inner.time_periods.iter_mut()
                            .find(|ctx| ctx.params.time_period() == time_period) {
                            period.record_upload_results(vec![HsDirUploadStatus {
                                relay_ids, revision_counter, upload_res: Ok(()),
                            }]);
                        }
                        false
                    }
                    UploadCompletion::Finished(result) => self.handle_upload_results(result),
                    UploadCompletion::Interrupted(period) => {
                        let mut inner = self.inner.lock().expect("poisoned lock");
                        inner.time_periods.iter_mut()
                            .find(|ctx| ctx.params.time_period() == period)
                            .is_some_and(|ctx| ctx.batch.finish())
                    }
                };
                if changed {
                    self.update_publish_status_unless_waiting(PublishStatus::UploadScheduled).await?;
                }
                self.upload_result_to_svc_status()?;
            },
            () = upload_rate_lim.wait_for_earliest(&self.imm.runtime).fuse() => {
                self.expire_rate_limit().await?;
            },
            () = reupload_tracking.wait_for_earliest(&self.imm.runtime).fuse() => {
                // Run another iteration, executing run_once again. This time, we will remove the
                // expired reupload from self.reupload_timers, mark the descriptor dirty for all
                // relevant HsDirs, and schedule the upload by setting our status to
                // UploadScheduled.
                return Ok(ShutdownStatus::Continue);
            },
            netdir_event = netdir_events.next().fuse() => {
                let Some(netdir_event) = netdir_event else {
                    debug!("netdir event stream ended");
                    return Ok(ShutdownStatus::Terminate);
                };

                if !matches!(netdir_event, DirEvent::NewConsensus | DirEvent::NewDescriptors) {
                    return Ok(ShutdownStatus::Continue);
                };

                // A usable directory can gain HSDirs as missing descriptors arrive.
                // Refresh it while retaining successful uploads to unchanged HSDirs.
                let netdir = match self.dir_provider.netdir(Timeliness::Timely) {
                    Ok(y) => y,
                    Err(e) => {
                        error_report!(e, "HS service {}: netdir unavailable. Retrying...", self.imm.nickname);
                        // Hopefully a netdir will appear in the future.
                        // in the meantime, suspend operations.
                        //
                        // TODO (#1218): there is a bug here: we stop reading on our inputs
                        // including eg publish_status_rx, but it is our job to log some of
                        // these things.  While we are waiting for a netdir, all those messages
                        // are "stuck"; they'll appear later, with misleading timestamps.
                        //
                        // Probably this should be fixed by moving the logging
                        // out of the reactor, where it won't be blocked.
                        self.dir_provider.wait_for_netdir(Timeliness::Timely)
                            .await?
                    }
                };
                let relevant_periods = netdir.hs_all_time_periods();
                self.handle_directory_change(netdir).await?;
                expire_publisher_keys(
                    &self.imm.keymgr,
                    &self.imm.nickname,
                    &relevant_periods,
                ).unwrap_or_else(|e| {
                    error_report!(e, "failed to remove expired keys");
                });
            }
            update = self.ipt_watcher.await_update().fuse() => {
                if self.handle_ipt_change(update).await? == ShutdownStatus::Terminate {
                    return Ok(ShutdownStatus::Terminate);
                }
            },
            config = self.config_rx.next().fuse() => {
                let Some(config) = config else {
                    return Ok(ShutdownStatus::Terminate);
                };

                self.handle_svc_config_change(&config).await?;
            },
            res = self.key_dirs_rx.next().fuse() => {
                let Some(event) = res else {
                    return Ok(ShutdownStatus::Terminate);
                };

                while let Some(_ignore) = self.key_dirs_rx.try_recv() {
                    // Discard other events, so that we only reload once.
                }

                self.handle_key_dirs_change(event).await?;
            }
            should_upload = self.publish_status_rx.next().fuse() => {
                let Some(should_upload) = should_upload else {
                    return Ok(ShutdownStatus::Terminate);
                };

                // Our PublishStatus changed -- are we ready to publish?
                if should_upload == PublishStatus::UploadScheduled {
                    self.update_publish_status_unless_waiting(PublishStatus::Idle).await?;
                    self.upload_all().await?;
                }
            }
            update_tp_pow_seed = self.update_from_pow_manager_rx.next().fuse() => {
                debug!("Update PoW seed for TP!");
                let Some(time_period) = update_tp_pow_seed else {
                    return Ok(ShutdownStatus::Terminate);
                };
                self.mark_dirty(&time_period);
                self.upload_all().await?;
            }
        }

        Ok(ShutdownStatus::Continue)
    }

    /// Returns the current status of the publisher
    fn status(&self) -> PublishStatus {
        *self.publish_status_rx.borrow()
    }

    /// Handle a batch of upload outcomes,
    /// possibly updating the status of the descriptor for the corresponding HSDirs.
    fn handle_upload_results(&self, results: TimePeriodUploadResult) -> bool {
        let mut inner = self.inner.lock().expect("poisoned lock");
        let inner = &mut *inner;

        // Check which time period these uploads pertain to.
        let period = inner
            .time_periods
            .iter_mut()
            .find(|ctx| ctx.params.time_period() == results.time_period);

        let Some(period) = period else {
            // The uploads were for a time period that is no longer relevant, so we
            // can ignore the result.
            return false;
        };

        period.record_upload_results(results.hsdir_result);
        let changed = period.batch.finish();
        let time_period = period.params.time_period();
        let retry = period.upload_results.iter().any(|res| {
            res.upload_res.as_ref().is_err_and(|err| {
                match err {
                    DescUploadRetryError::Timeout(_) | DescUploadRetryError::MaxRetryCountExceeded(_) => true,
                    DescUploadRetryError::FatalError(errors) => errors.sources().any(UploadError::needs_new_descriptor),
                    DescUploadRetryError::Bug(_) => false,
                }
            }) && period.hs_dirs.iter().any(|(id, status)| {
                id == &res.relay_ids && *status == DescriptorStatus::Dirty
            })
        });

        let mut rng = self.imm.mockable.thread_rng();
        // Normal renewal stays at 60–120 minutes. Partial batches must not
        // multiply renewal timers or move the existing deadline later.
        if !inner.reupload_timers.iter().any(|timer| {
            timer.period == time_period && timer.kind == ReuploadKind::Refresh
        }) {
            let minutes = rng.gen_range_checked(60..=120).expect("low > high?!");
            let duration = Duration::from_secs(minutes * 60);
            inner.reupload_timers.push(ReuploadTimer {
                period: time_period,
                when: self.imm.runtime.now() + duration,
                kind: ReuploadKind::Refresh,
            });
            info!(time_period=?time_period,
                "reuploading descriptor in {:?}", duration);
        }
        // A failed bounded batch is not a successful publication. Retry its
        // dirty destinations after a quiet interval, without restarting the
        // service or uploading again to destinations that already succeeded.
        if retry && !inner.reupload_timers.iter().any(|timer| {
            timer.period == time_period && timer.kind == ReuploadKind::Retry
        }) {
            let seconds = rng.gen_range_checked(60..=120).expect("low > high?!");
            let duration = Duration::from_secs(seconds);
            inner.reupload_timers.push(ReuploadTimer {
                period: time_period,
                when: self.imm.runtime.now() + duration,
                kind: ReuploadKind::Retry,
            });
            info!(time_period=?time_period,
                "retrying failed descriptor destinations in {:?}",
                duration);
        }
        changed
    }

    /// Maybe update our list of HsDirs.
    async fn handle_directory_change(&mut self, netdir: Arc<NetDir>) -> Result<(), FatalError> {
        trace!("the directory has changed; recomputing HSDirs");

        let _old: Option<Arc<NetDir>> = self.replace_netdir(netdir);

        self.recompute_hs_dirs()?;
        self.update_publish_status_unless_waiting(PublishStatus::UploadScheduled)
            .await?;

        // If the time period has changed, some of our upload results may now be irrelevant,
        // so we might need to update our status (for example, if our uploads are
        // for a no-longer-relevant time period, it means we might be able to update
        // out status from "degraded" to "running")
        self.upload_result_to_svc_status()?;

        Ok(())
    }

    /// Recompute the HsDirs for all relevant time periods.
    fn recompute_hs_dirs(&self) -> Result<(), FatalError> {
        let mut inner = self.inner.lock().expect("poisoned lock");
        let inner = &mut *inner;

        let netdir = Arc::clone(
            inner
                .netdir
                .as_ref()
                .ok_or_else(|| internal!("started upload task without a netdir"))?,
        );

        // Update our list of relevant time periods.
        let new_time_periods = self.compute_time_periods(&netdir, &inner.time_periods)?;
        inner.time_periods = new_time_periods;

        Ok(())
    }

    /// Compute the [`TimePeriodContext`]s for the time periods from the specified [`NetDir`].
    ///
    /// The specified `time_periods` are used to preserve the `DescriptorStatus` of the
    /// HsDirs where possible.
    fn compute_time_periods(
        &self,
        netdir: &Arc<NetDir>,
        time_periods: &[TimePeriodContext],
    ) -> Result<Vec<TimePeriodContext>, FatalError> {
        netdir
            .hs_all_time_periods()
            .iter()
            .map(|params| {
                let period = params.time_period();
                let blind_id_kp =
                    read_blind_id_keypair(&self.imm.keymgr, &self.imm.nickname, period)?
                        // Note: for now, read_blind_id_keypair cannot return Ok(None).
                        // It's supposed to return Ok(None) if we're in offline hsid mode,
                        // but that might change when we do #1194
                        .ok_or_else(|| internal!("offline hsid mode not supported"))?;

                let blind_id: HsBlindIdKey = (&blind_id_kp).into();

                // If our previous `TimePeriodContext`s also had an entry for `period`, we need to
                // preserve the `DescriptorStatus` of its HsDirs. This helps prevent unnecessarily
                // publishing the descriptor to the HsDirs that already have it (the ones that are
                // marked with DescriptorStatus::Clean).
                //
                // In other words, we only want to publish to those HsDirs that
                //   * are part of a new time period (which we have never published the descriptor
                //   for), or
                //   * have just been added to the ring of a time period we already knew about
                if let Some(ctx) = time_periods
                    .iter()
                    .find(|ctx| ctx.params.time_period() == period)
                {
                    let mut next = TimePeriodContext::new(
                        params.clone(),
                        blind_id.into(),
                        netdir,
                        ctx.hs_dirs.iter(),
                        ctx.upload_results.clone(),
                    )?;
                    next.batch = ctx.batch.clone();
                    if next.hs_dirs.iter().any(|(id, _)| !ctx.hs_dirs.iter().any(|(old, _)| old == id)) {
                        next.batch.changed();
                    }
                    Ok(next)
                } else {
                    // Passing an empty iterator here means all HsDirs in this TimePeriodContext
                    // will be marked as dirty, meaning we will need to upload our descriptor to them.
                    TimePeriodContext::new(
                        params.clone(),
                        blind_id.into(),
                        netdir,
                        iter::empty(),
                        vec![],
                    )
                }
            })
            .collect::<Result<Vec<TimePeriodContext>, FatalError>>()
    }

    /// Replace the old netdir with the new, returning the old.
    fn replace_netdir(&self, new_netdir: Arc<NetDir>) -> Option<Arc<NetDir>> {
        self.inner
            .lock()
            .expect("poisoned lock")
            .netdir
            .replace(new_netdir)
    }

    /// Replace our view of the service config with `new_config` if `new_config` contains changes
    /// that would cause us to generate a new descriptor.
    fn replace_config_if_changed(&self, new_config: Arc<OnionServiceConfigPublisherView>) -> bool {
        let mut inner = self.inner.lock().expect("poisoned lock");
        let old_config = &mut inner.config;

        // The fields we're interested in haven't changed, so there's no need to update
        // `inner.config`.
        if *old_config == new_config {
            return false;
        }

        let log_change = match (
            old_config.restricted_discovery.enabled,
            new_config.restricted_discovery.enabled,
        ) {
            (true, false) => Some("Disabling restricted discovery mode"),
            (false, true) => Some("Enabling restricted discovery mode"),
            _ => None,
        };

        if let Some(msg) = log_change {
            info!(nickname=%self.imm.nickname, "{}", msg);
        }

        let _old: Arc<OnionServiceConfigPublisherView> = std::mem::replace(old_config, new_config);

        true
    }

    /// Recreate the FileWatcher for watching the restricted discovery key_dirs.
    fn update_file_watcher(&self) {
        let mut inner = self.inner.lock().expect("poisoned lock");
        if inner.config.restricted_discovery.watch_configuration() {
            debug!("The restricted_discovery.key_dirs have changed, updating file watcher");
            let mut watcher = FileWatcher::builder(self.imm.runtime.clone());

            let dirs = inner.config.restricted_discovery.key_dirs().clone();

            watch_dirs(&mut watcher, &dirs, &self.path_resolver);

            let watcher = watcher
                .start_watching(self.key_dirs_tx.clone())
                .map_err(|e| {
                    // TODO: update the publish status (see also the module-level TODO about this).
                    error_report!(e, "Cannot set file watcher");
                })
                .ok();
            inner.file_watcher = watcher;
        } else {
            if inner.file_watcher.is_some() {
                debug!("removing key_dirs watcher");
            }
            inner.file_watcher = None;
        }
    }

    /// Read the intro points from `ipt_watcher`, and decide whether we're ready to start
    /// uploading.
    fn note_ipt_change(&self) -> PublishStatus {
        let mut ipts = self.ipt_watcher.borrow_for_publish();
        match ipts.ipts.as_mut() {
            Some(_ipts) => PublishStatus::UploadScheduled,
            None => PublishStatus::AwaitingIpts,
        }
    }

    /// Update our list of introduction points.
    async fn handle_ipt_change(
        &mut self,
        update: Option<Result<(), crate::FatalError>>,
    ) -> Result<ShutdownStatus, FatalError> {
        trace!(nickname=%self.imm.nickname, "received IPT change notification from IPT manager");
        match update {
            Some(Ok(())) => {
                let should_upload = self.note_ipt_change();
                debug!(nickname=%self.imm.nickname, "the introduction points have changed");

                self.mark_all_dirty();
                self.update_publish_status_unless_rate_lim(should_upload)
                    .await?;
                Ok(ShutdownStatus::Continue)
            }
            Some(Err(e)) => Err(e),
            None => {
                debug!(nickname=%self.imm.nickname, "received shut down signal from IPT manager");
                Ok(ShutdownStatus::Terminate)
            }
        }
    }

    /// Update the `PublishStatus` of the reactor with `new_state`,
    /// unless the current state is `AwaitingIpts`.
    async fn update_publish_status_unless_waiting(
        &mut self,
        new_state: PublishStatus,
    ) -> Result<(), FatalError> {
        // Only update the state if we're not waiting for intro points.
        if self.status() != PublishStatus::AwaitingIpts {
            self.update_publish_status(new_state).await?;
        }

        Ok(())
    }

    /// Update the `PublishStatus` of the reactor with `new_state`,
    /// unless the current state is `RateLimited`.
    async fn update_publish_status_unless_rate_lim(
        &mut self,
        new_state: PublishStatus,
    ) -> Result<(), FatalError> {
        // We can't exit this state until the rate-limit expires.
        if !matches!(self.status(), PublishStatus::RateLimited(_)) {
            self.update_publish_status(new_state).await?;
        }

        Ok(())
    }

    /// Unconditionally update the `PublishStatus` of the reactor with `new_state`.
    async fn update_publish_status(&mut self, new_state: PublishStatus) -> Result<(), Bug> {
        let onion_status = scheduling_status(new_state, self.imm.status_tx.state());

        if let Some(onion_status) = onion_status {
            self.imm.status_tx.send(onion_status, None);
        }

        trace!(
            "publisher reactor status change: {:?} -> {:?}",
            self.status(),
            new_state
        );

        self.publish_status_tx.send(new_state).await.map_err(
            |_: postage::sink::SendError<_>| internal!("failed to send upload notification?!"),
        )?;

        Ok(())
    }

    /// Update the onion svc status based on the results of the last descriptor uploads.
    fn upload_result_to_svc_status(&self) -> Result<(), FatalError> {
        let inner = self.inner.lock().expect("poisoned lock");
        let netdir = inner
            .netdir
            .as_ref()
            .ok_or_else(|| internal!("handling upload results without netdir?!"))?;

        let (state, err) = upload_result_state(netdir, &inner.time_periods);
        self.imm.status_tx.send(state, err);

        Ok(())
    }

    /// Update the descriptors based on the config change.
    async fn handle_svc_config_change(
        &mut self,
        config: &OnionServiceConfig,
    ) -> Result<(), FatalError> {
        let new_config = Arc::new(config.into());
        if self.replace_config_if_changed(Arc::clone(&new_config)) {
            self.update_file_watcher();
            self.update_authorized_clients_if_changed();

            info!(nickname=%self.imm.nickname, "Config has changed, generating a new descriptor");
            self.mark_all_dirty();

            // Schedule an upload, unless we're still waiting for IPTs.
            self.update_publish_status_unless_waiting(PublishStatus::UploadScheduled)
                .await?;
        }

        Ok(())
    }

    /// Update the descriptors based on a restricted discovery key_dirs change.
    ///
    /// If the authorized clients from the [`RestrictedDiscoveryConfig`] have changed,
    /// this marks the descriptor as dirty for all time periods,
    /// and schedules a reupload.
    async fn handle_key_dirs_change(&mut self, event: FileEvent) -> Result<(), FatalError> {
        debug!("The configured key_dirs have changed");
        match event {
            FileEvent::Rescan | FileEvent::FileChanged => {
                // These events are handled in the same way, by re-reading the keys from disk
                // and republishing the descriptor if necessary
            }
            _ => return Err(internal!("file watcher event {event:?}").into()),
        };

        // Update the file watcher, in case the change was triggered by a key_dir move.
        self.update_file_watcher();

        if self.update_authorized_clients_if_changed() {
            self.mark_all_dirty();

            // Schedule an upload, unless we're still waiting for IPTs.
            self.update_publish_status_unless_waiting(PublishStatus::UploadScheduled)
                .await?;
        }

        Ok(())
    }

    /// Recreate the authorized_clients based on the current config.
    ///
    /// Returns `true` if the authorized clients have changed.
    fn update_authorized_clients_if_changed(&mut self) -> bool {
        let mut inner = self.inner.lock().expect("poisoned lock");
        let authorized_clients =
            Self::read_authorized_clients(&inner.config.restricted_discovery, &self.path_resolver);

        let clients = &mut inner.authorized_clients;
        let changed = clients.as_ref() != authorized_clients.as_ref();

        if changed {
            info!("The restricted discovery mode authorized clients have changed");
            *clients = authorized_clients;
        }

        changed
    }

    /// Read the authorized `RestrictedDiscoveryKeys` from `config`.
    fn read_authorized_clients(
        config: &RestrictedDiscoveryConfig,
        path_resolver: &CfgPathResolver,
    ) -> Option<Arc<RestrictedDiscoveryKeys>> {
        let authorized_clients = config.read_keys(path_resolver);

        if matches!(authorized_clients.as_ref(), Some(c) if c.is_empty()) {
            warn!(
                "Running in restricted discovery mode, but we have no authorized clients. Service will be unreachable"
            );
        }

        authorized_clients.map(Arc::new)
    }

    /// Mark the descriptor dirty for all time periods.
    fn mark_all_dirty(&self) {
        trace!("marking the descriptor dirty for all time periods");

        self.inner
            .lock()
            .expect("poisoned lock")
            .time_periods
            .iter_mut()
            .for_each(|tp| tp.mark_all_dirty());
    }

    /// Mark the descriptor dirty for the specified time period.
    ///
    /// Returns `true` if the specified period is still relevant, and `false` otherwise.
    fn mark_dirty(&self, period: &TimePeriod) -> bool {
        let mut inner = self.inner.lock().expect("poisoned lock");
        let period_ctx = inner
            .time_periods
            .iter_mut()
            .find(|tp| tp.params.time_period() == *period);

        match period_ctx {
            Some(ctx) => {
                trace!(time_period=?period, "marking the descriptor dirty");
                ctx.mark_all_dirty();
                true
            }
            None => false,
        }
    }

    /// Try to upload our descriptor to the HsDirs that need it.
    ///
    /// If we've recently uploaded some descriptors, we return immediately and schedule the upload
    /// to happen after [`UPLOAD_RATE_LIM_THRESHOLD`].
    ///
    /// Failed uploads are retried
    /// (see [`upload_descriptor_with_retries`](Reactor::upload_descriptor_with_retries)).
    ///
    /// If restricted discovery mode is enabled and there are no authorized clients,
    /// we abort the upload and set our status to [`State::Broken`].
    //
    // Note: a broken restricted discovery config won't prevent future uploads from being scheduled
    // (for example if the IPTs change),
    // which can can cause the publisher's status to oscillate between `Bootstrapping` and `Broken`.
    // TODO: we might wish to refactor the publisher to be more sophisticated about this.
    //
    /// For each current time period, we spawn a task that uploads the descriptor to
    /// all the HsDirs on the HsDir ring of that time period.
    /// Each task shuts down on completion, or when the reactor is dropped.
    ///
    /// Each task reports its upload results (`TimePeriodUploadResult`)
    /// via the `upload_task_complete_tx` channel.
    /// The results are received and processed in the main loop of the reactor.
    ///
    /// Returns an error if it fails to spawn a task, or if an internal error occurs.
    async fn upload_all(&mut self) -> Result<(), FatalError> {
        trace!("starting descriptor upload task...");

        // Abort the upload entirely if we have an empty list of authorized clients
        let authorized_clients = match self.authorized_clients() {
            Ok(authorized_clients) => authorized_clients,
            Err(e) => {
                error_report!(e, "aborting upload");
                self.imm.status_tx.send_broken(e.clone());

                // Returning an error would shut down the reactor, so we have to return Ok here.
                return Ok(());
            }
        };

        let last_uploaded = self.inner.lock().expect("poisoned lock").last_uploaded;
        let now = self.imm.runtime.now();
        // Check if we should rate-limit this upload.
        if let Some(ts) = last_uploaded {
            let duration_since_upload = now.duration_since(ts);

            if duration_since_upload < UPLOAD_RATE_LIM_THRESHOLD {
                return Ok(self.start_rate_limit(UPLOAD_RATE_LIM_THRESHOLD).await?);
            }
        }

        let mut inner = self.inner.lock().expect("poisoned lock");
        let inner = &mut *inner;

        let jobs = claim_uploads(&mut inner.time_periods);
        if jobs.is_empty() {
            // Waiting for cancellation is not a publication. Charging this
            // empty attempt would delay the replacement by another rate window.
            return Ok(());
        }
        let _ = inner.last_uploaded.insert(now);

        for pending in jobs {
            let (params, hs_dirs, cancellation) = pending.into_parts();
            let mut upload_task_complete_tx = self.upload_task_complete_tx.clone();
            let time_period = params.time_period();
            // This scope exists because rng is not Send, so it needs to fall out of scope before we
            // await anything.
            let netdir = Arc::clone(
                inner
                    .netdir
                    .as_ref()
                    .ok_or_else(|| internal!("started upload task without a netdir"))?,
            );

            let imm = Arc::clone(&self.imm);
            let ipt_upload_view = self.ipt_watcher.upload_view();
            let config = Arc::clone(&inner.config);
            let authorized_clients = authorized_clients.clone();

            trace!(nickname=%self.imm.nickname, time_period=?time_period,
                "spawning upload task"
            );

            let shutdown_rx = self.shutdown_tx.subscribe();

            // Spawn a task to upload the descriptor to all HsDirs of this time period.
            //
            // This task will shut down when the reactor is dropped (i.e. when shutdown_rx is
            // dropped).
            let _handle: () = self
                .imm
                .runtime
                .spawn(async move {
                    let result = futures::future::Abortable::new(Self::upload_for_time_period(
                        hs_dirs,
                        &netdir,
                        config,
                        params,
                        Arc::clone(&imm),
                        ipt_upload_view.clone(),
                        authorized_clients.clone(),
                        shutdown_rx,
                        upload_task_complete_tx.clone(),
                    ), cancellation).await;
                    let completion = match result {
                        Ok(Ok(completion)) => completion,
                        Err(_) => UploadCompletion::Interrupted(time_period),
                        Ok(Err(e)) => {
                            error_report!(e, "descriptor upload failed for HS service {} and time period {:?}", imm.nickname, time_period);
                            UploadCompletion::Interrupted(time_period)
                        }
                    };
                    // Always release the period, including loss of introduction
                    // points or an error. A queued update must not be stranded.
                    let _ = upload_task_complete_tx.send(completion).await;
                })
                .map_err(|e| FatalError::from_spawn("upload_for_time_period task", e))?;
        }

        Ok(())
    }

    /// Upload the descriptor for the time period specified in `params`.
    ///
    /// Failed uploads are retried
    /// (see [`upload_descriptor_with_retries`](Reactor::upload_descriptor_with_retries)).
    #[allow(clippy::too_many_arguments)] // TODO: refactor
    async fn upload_for_time_period(
        hs_dirs: Vec<RelayIds>,
        netdir: &Arc<NetDir>,
        config: Arc<OnionServiceConfigPublisherView>,
        params: HsDirParams,
        imm: Arc<Immutable<R, M>>,
        ipt_upload_view: IptsPublisherUploadView,
        authorized_clients: Option<Arc<RestrictedDiscoveryKeys>>,
        shutdown_rx: broadcast::Receiver<Void>,
        progress_tx: mpsc::Sender<UploadCompletion>,
    ) -> Result<UploadCompletion, FatalError> {
        let time_period = params.time_period();
        trace!(time_period=?time_period, "uploading descriptor to all HSDirs for this time period");

        let blind_key = read_blind_id_keypair(&imm.keymgr, &imm.nickname, time_period)?
            .ok_or_else(|| internal!("offline hsid mode not supported"))?;
        let blind_id: HsBlindId = HsBlindIdKey::from(&blind_key).into();

        let hsdir_count = hs_dirs.len();

        /// An error returned from an upload future.
        //
        // Exhaustive, because this is a private type.
        #[derive(Clone, Debug, thiserror::Error)]
        enum PublishError {
            /// The upload was aborted because there are no IPTs.
            ///
            /// This happens because of an inevitable TOCTOU race, where after being notified by
            /// the IPT manager that the IPTs have changed (via `self.ipt_watcher.await_update`),
            /// we find out there actually are no IPTs, so we can't build the descriptor.
            ///
            /// This is a special kind of error that interrupts the current upload task, and is
            /// logged at `debug!` level rather than `warn!` or `error!`.
            ///
            /// Ideally, this shouldn't happen very often (if at all).
            #[error("No IPTs")]
            NoIpts,

            /// The reactor has shut down
            #[error("The reactor has shut down")]
            Shutdown,

            /// An fatal error.
            #[error("{0}")]
            Fatal(#[from] FatalError),
        }

        let max_hsdesc_len: usize = netdir
            .params()
            .hsdir_max_desc_size
            .try_into()
            .expect("Unable to convert positive int32 to usize!?");

        let upload_results = futures::stream::iter(hs_dirs)
            .map(|relay_ids| {
                let netdir = netdir.clone();
                let config = Arc::clone(&config);
                let imm = Arc::clone(&imm);
                let ipt_upload_view = ipt_upload_view.clone();
                let authorized_clients = authorized_clients.clone();
                let params = params.clone();
                let mut shutdown_rx = shutdown_rx.clone();

                let ed_id = relay_ids
                    .rsa_identity()
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "unknown".into());
                let rsa_id = relay_ids
                    .rsa_identity()
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "unknown".into());

                async move {
                    let run_upload = |desc| async {
                        let Some(hsdir) = netdir.by_ids(&relay_ids) else {
                            // This should never happen (all of our relay_ids are from the stored
                            // netdir).
                            let err =
                                "tried to upload descriptor to relay not found in consensus?!";
                            warn!(
                                nickname=%imm.nickname, hsdir_id=%ed_id, hsdir_rsa_id=%rsa_id,
                                "{err}"
                            );
                            return Err(internal!("{err}").into());
                        };

                        Self::upload_descriptor_with_retries(
                            desc,
                            blind_id,
                            &netdir,
                            &hsdir,
                            &ed_id,
                            &rsa_id,
                            Arc::clone(&imm),
                        )
                        .await
                    };

                    // How long until we're supposed to time out?
                    let worst_case_end = imm.runtime.now() + OVERALL_UPLOAD_TIMEOUT;
                    // We generate a new descriptor before _each_ HsDir upload. This means each
                    // HsDir could, in theory, receive a different descriptor (not just in terms of
                    // revision-counters, but also with a different set of IPTs). It may seem like
                    // this could lead to some HsDirs being left with an outdated descriptor, but
                    // that's not the case: after the upload completes, the publisher will be
                    // notified by the ipt_watcher of the IPT change event (if there was one to
                    // begin with), which will trigger another upload job.
                    let hsdesc = {
                        // This scope is needed because the ipt_set MutexGuard is not Send, so it
                        // needs to fall out of scope before the await point below
                        let mut ipt_set = ipt_upload_view.borrow_for_publish();

                        // If there are no IPTs, we abort the upload. At this point, we might have
                        // uploaded the descriptor to some, but not all, HSDirs from the specified
                        // time period.
                        //
                        // Successes already reported remain recorded. The interrupted task
                        // releases its batch; the IPT change marks destinations dirty so a
                        // later batch publishes the fresh introduction points.
                        //
                        // Ideally, this shouldn't happen very often (if at all).
                        let Some(ipts) = ipt_set.ipts.as_mut() else {
                            return Err(PublishError::NoIpts);
                        };

                        let hsdesc = {
                            trace!(
                                nickname=%imm.nickname, time_period=?time_period,
                                "building descriptor"
                            );
                            let mut rng = imm.mockable.thread_rng();
                            let mut key_rng = tor_llcrypto::rng::CautiousRng;

                            // We're about to generate a new version of the descriptor,
                            // so let's generate a new revision counter.
                            let now = imm.runtime.wallclock();
                            let revision_counter = imm.generate_revision_counter(&params, now)?;

                            build_sign(
                                &imm.keymgr,
                                &imm.pow_manager,
                                &config,
                                netdir.params(),
                                authorized_clients.as_deref(),
                                ipts,
                                time_period,
                                revision_counter,
                                &mut rng,
                                &mut key_rng,
                                imm.runtime.wallclock(),
                                max_hsdesc_len,
                            )?
                        };

                        if let Err(e) =
                            ipt_set.note_publication_attempt(&imm.runtime, worst_case_end)
                        {
                            let wait = e.log_retry_max(&imm.nickname)?;
                            // TODO (#1226): retry instead of this
                            return Err(FatalError::Bug(internal!(
                                "ought to retry after {wait:?}, crashing instead"
                            ))
                            .into());
                        }

                        hsdesc
                    };

                    let VersionedDescriptor {
                        desc,
                        revision_counter,
                    } = hsdesc;
                    let desc: Arc<str> = desc.into();

                    trace!(
                        nickname=%imm.nickname, time_period=?time_period,
                        revision_counter=?revision_counter,
                        "generated new descriptor for time period",
                    );

                    // (Actually launch the upload attempt. No timeout is needed
                    // here, since the backoff::Runner code will handle that for us.)
                    let upload_res: UploadResult = select_biased! {
                        shutdown = shutdown_rx.next().fuse() => {
                            // This will always be None, since Void is uninhabited.
                            let _: Option<Void> = shutdown;

                            // It looks like the reactor has shut down,
                            // so there is no point in uploading the descriptor anymore.
                            //
                            // Let's shut down the upload task too.
                            trace!(
                                nickname=%imm.nickname, time_period=?time_period,
                                "upload task received shutdown signal"
                            );

                            return Err(PublishError::Shutdown);
                        },
                        res = run_upload(desc.clone()).fuse() => res,
                    };

                    // Note: UploadResult::Failure is only returned when
                    // upload_descriptor_with_retries fails, i.e. if all our retry
                    // attempts have failed
                    Ok(HsDirUploadStatus {
                        relay_ids,
                        upload_res,
                        revision_counter,
                    })
                }
            })
            // This fails to compile unless the stream is boxed. See https://github.com/rust-lang/rust/issues/104382
            .boxed()
            .buffer_unordered(MAX_CONCURRENT_UPLOADS)
            .then(|result| {
                let mut progress_tx = progress_tx.clone();
                async move {
                    if let Ok(ref status) = result {
                        // Reachability can be established immediately. Report failures
                        // with the final batch, once its remaining retries have ended.
                        if status.upload_res.is_ok() {
                            progress_tx.send(UploadCompletion::Published {
                                time_period,
                                relay_ids: status.relay_ids.clone(),
                                revision_counter: status.revision_counter,
                            }).await.map_err(|_| PublishError::Shutdown)?;
                        }
                    }
                    result
                }
            })
            .try_collect::<Vec<_>>()
            .await;

        let upload_results = match upload_results {
            Ok(v) => v,
            Err(PublishError::Fatal(e)) => return Err(e),
            Err(PublishError::NoIpts) => {
                debug!(
                    nickname=%imm.nickname, time_period=?time_period,
                     "no introduction points; skipping upload"
                );

                return Ok(UploadCompletion::Interrupted(time_period));
            }
            Err(PublishError::Shutdown) => {
                debug!(
                    nickname=%imm.nickname, time_period=?time_period,
                     "the reactor has shut down; aborting upload"
                );

                return Ok(UploadCompletion::Interrupted(time_period));
            }
        };

        let (succeeded, _failed): (Vec<_>, Vec<_>) = upload_results
            .iter()
            .partition(|res| res.upload_res.is_ok());

        debug!(
            nickname=%imm.nickname, time_period=?time_period,
            "descriptor uploaded successfully to {}/{} HSDirs",
            succeeded.len(), hsdir_count
        );

        Ok(UploadCompletion::Finished(TimePeriodUploadResult {
            time_period,
            hsdir_result: upload_results,
        }))
    }

    /// Upload a descriptor to the specified HSDir.
    ///
    /// If an upload fails, this returns an `Err`. This function does not handle retries. It is up
    /// to the caller to retry on failure.
    ///
    /// The backoff controller bounds the whole attempt. HTTP response phases
    /// use that same adaptive budget rather than a shorter generic deadline.
    async fn upload_descriptor(
        hsdesc: Arc<str>,
        blind_id: HsBlindId,
        netdir: &Arc<NetDir>,
        hsdir: &Relay<'_>,
        imm: Arc<Immutable<R, M>>,
    ) -> Result<(), UploadError> {
        trace!(nickname=%imm.nickname, hsdir_id=%hsdir.id(), hsdir_rsa_id=%hsdir.rsa_id(),
            "starting descriptor upload",
        );

        let tunnel = imm
            .mockable
            .get_or_launch_hs_dir(netdir, OwnedCircTarget::from_circ_target(hsdir))
            .await?;
        upload_to_directory(
            &imm.runtime, &tunnel,
            imm.mockable.get_or_launch_hs_dir_readback(netdir, OwnedCircTarget::from_circ_target(hsdir)),
            hsdesc, blind_id, imm.mockable.estimate_upload_timeout(),
        ).await
    }

    /// Upload a descriptor to the specified HSDir, retrying if appropriate.
    ///
    /// Any failed uploads are retried according to a [`PublisherBackoffSchedule`].
    /// Each failed upload is retried until it succeeds, or until the overall timeout specified
    /// by [`BackoffSchedule::overall_timeout`] elapses. Individual attempts are timed out
    /// according to the [`BackoffSchedule::single_attempt_timeout`].
    /// This function gives up after the overall timeout elapses,
    /// declaring the upload a failure, and never retrying it again.
    ///
    /// See also [`BackoffSchedule`].
    async fn upload_descriptor_with_retries(
        hsdesc: Arc<str>,
        blind_id: HsBlindId,
        netdir: &Arc<NetDir>,
        hsdir: &Relay<'_>,
        ed_id: &str,
        rsa_id: &str,
        imm: Arc<Immutable<R, M>>,
    ) -> UploadResult {
        /// The base delay to use for the backoff schedule.
        const BASE_DELAY_MSEC: u32 = 1000;
        let schedule = PublisherBackoffSchedule {
            retry_delay: RetryDelay::from_msec(BASE_DELAY_MSEC),
            mockable: imm.mockable.clone(),
        };

        let runner = Runner::new(
            "upload a hidden service descriptor".into(),
            schedule.clone(),
            imm.runtime.clone(),
        );

        let fallible_op = || async {
            let r = Self::upload_descriptor(hsdesc.clone(), blind_id, netdir, hsdir, Arc::clone(&imm)).await;

            if let Err(e) = &r {
                if e.should_report_as_suspicious() {
                    // Note that not every protocol violation is suspicious:
                    // we only warn on the protocol violations that look like attempts
                    // to do a traffic tagging attack via hsdir inflation.
                    // (See proposal 360.)
                    warn_report!(
                        e,
                        "Suspicious error while uploading descriptor to {}/{}",
                        ed_id,
                        rsa_id
                    );
                }

                if let UploadError::Request(req_err) = e {
                    if let RequestError::HttpStatus(status, _msg) = &req_err.error {
                        if (400..500).contains(status) {
                            // This should never happen (it's a bug if it does!)
                            log_ratelim!(
                                "The peer says our HS descriptor upload request was invalid. This is a bug (maybe theirs; maybe ours)";
                                Err::<(), _>(e.clone());
                            );
                        }

                        // C Tor HsDirs return a 400 status code if they deem
                        // the descriptor to be invalid.
                        if let (400, Some(bad_hsdescs_dir)) = (*status, &imm.bad_hsdescs_dir) {
                            let res = dump_invalid_hsdesc(&hsdesc, bad_hsdescs_dir, &imm);

                            log_ratelim!(
                                "Dumping rejected HS descriptor to {}",
                                bad_hsdescs_dir.as_path().display_lossy();
                                res;
                            );

                            // TODO: we might want to garbage-collect this at some point
                            // (e.g. if the mtime of the last dumped
                            // bad descriptor is far enough into the past?)
                        }
                    }
                }
            }
            r
        };

        let outcome: Result<(), BackoffError<UploadError>> = runner.run(fallible_op).await;
        match outcome {
            Ok(()) => {
                debug!(
                    nickname=%imm.nickname, hsdir_id=%ed_id, hsdir_rsa_id=%rsa_id,
                    "successfully uploaded descriptor to HSDir",
                );

                Ok(())
            }
            Err(e) => {
                warn_report!(
                    e,
                    "failed to upload descriptor for service {} (hsdir_id={}, hsdir_rsa_id={})",
                    imm.nickname,
                    ed_id,
                    rsa_id
                );

                Err(e.into())
            }
        }
    }

    /// Stop publishing descriptors until the specified delay elapses.
    async fn start_rate_limit(&mut self, delay: Duration) -> Result<(), Bug> {
        if !matches!(self.status(), PublishStatus::RateLimited(_)) {
            debug!(
                "We are rate-limited for {:?}; pausing descriptor publication",
                delay
            );
            let until = self.imm.runtime.now() + delay;
            self.update_publish_status(PublishStatus::RateLimited(until))
                .await?;
        }

        Ok(())
    }

    /// Handle the upload rate-limit being lifted.
    async fn expire_rate_limit(&mut self) -> Result<(), Bug> {
        debug!("We are no longer rate-limited; resuming descriptor publication");
        self.update_publish_status(PublishStatus::UploadScheduled)
            .await?;
        Ok(())
    }

    /// Return the authorized clients, if restricted mode is enabled.
    ///
    /// Returns `Ok(None)` if restricted discovery mode is disabled.
    ///
    /// Returns an error if restricted discovery mode is enabled, but the client list is empty.
    #[cfg_attr(
        not(feature = "restricted-discovery"),
        allow(clippy::unnecessary_wraps)
    )]
    fn authorized_clients(&self) -> Result<Option<Arc<RestrictedDiscoveryKeys>>, FatalError> {
        cfg_if::cfg_if! {
            if #[cfg(feature = "restricted-discovery")] {
                let authorized_clients = self
                    .inner
                    .lock()
                    .expect("poisoned lock")
                    .authorized_clients
                    .clone();

                if authorized_clients.as_ref().as_ref().map(|v| v.is_empty()).unwrap_or_default() {
                    return Err(FatalError::RestrictedDiscoveryNoClients);
                }

                Ok(authorized_clients)
            } else {
                Ok(None)
            }
        }
    }
}

/// Dump an invalid HS descriptor to disk, for debugging purposes.
///
/// The descriptor will get written to the state directory,
/// in `hss/<HS_NICKNAME>/bad_hsdescs/current`.
///
// TODO(#2760): this is a quick and dirty hack for debugging #2760.
// We may want to eventually replace this with a more principled
// "invalid descriptor" dumping utility, like the one C Tor has
// in dirparse/unparseable.c.
fn dump_invalid_hsdesc<R, M>(
    hsdesc: &Arc<str>,
    bad_hsdescs_dir: &InstanceRawSubdir,
    imm: &Arc<Immutable<R, M>>,
) -> Result<(), HsDescDumpError>
where
    R: Runtime,
    M: Mockable,
{
    use rand::distr::{Alphanumeric, SampleString};
    // If multiple upload tasks have an invalid
    // descriptor, they will all race to write to "filename.tmp",
    // so we need a unique id for the temporary file
    // (TODO: maybe it would be useful to have a FileAccess API for this?):
    //
    // Case-insensitive file systems are going to have a higher risk
    // of tmpname collisions for the tasks trying to write an invalid descriptor,
    // but we can try mitigate that by generating a relatively long string
    // (in practice, the chances of this happening are going to be very slim).
    let mut rng = imm.mockable.thread_rng();
    let tmpname = Alphanumeric.sample_string(&mut rng, 16);
    bad_hsdescs_dir.write_and_replace(&tmpname, hsdesc.as_ref())?;

    let tmp_path = bad_hsdescs_dir.as_path().join(tmpname);
    let target = bad_hsdescs_dir.as_path().join("current");

    // This rename() bypasses the fs-mistrust checks, but I believe that's okay,
    // because the write_and_replace() above already checked the permissions
    // of the parent dir.
    let res = std::fs::rename(&tmp_path, &target).map_err(|err| HsDescDumpError::Rename {
        filename: target,
        err: Arc::new(err),
    });

    if res.is_err() {
        // Try to at least clean up the temp file...
        let _ = std::fs::remove_file(tmp_path);
    }

    Ok(())
}

/// An error returned when trying to dump an invalid HS desc to disk.
#[derive(Clone, Debug, thiserror::Error)]
enum HsDescDumpError {
    /// We encountered a problem while inspecting or creating a directory.
    #[error("Problem accessing filesystem")]
    FsMistrust(#[from] fs_mistrust::Error),

    /// We encountered an error while attempting an IO operation on a file.
    #[error(r#"IO error while attempting to rename file to {}"#, filename.anonymize_home())]
    Rename {
        /// The file that we were trying to modify or inspect
        filename: PathBuf,
        /// The error that we got when trying to perform the operation.
        #[source]
        err: Arc<std::io::Error>,
    },
}

/// Try to expand a path, logging a warning on failure.
fn maybe_expand_path(p: &CfgPath, r: &CfgPathResolver) -> Option<PathBuf> {
    // map_err returns unit for clarity
    #[allow(clippy::unused_unit, clippy::semicolon_if_nothing_returned)]
    p.path(r)
        .map_err(|e| {
            tor_error::warn_report!(e, "invalid path");
            ()
        })
        .ok()
}

/// Add `path` to the specified `watcher`.
macro_rules! watch_path {
    ($watcher:expr, $path:expr, $watch_fn:ident, $($watch_fn_args:expr,)*) => {{
        if let Err(e) = $watcher.$watch_fn(&$path, $($watch_fn_args)*) {
            warn_report!(e, "failed to watch path {:?}", $path);
        } else {
            debug!("watching path {:?}", $path);
        }
    }}
}

/// Add the specified directories to the watcher.
fn watch_dirs<R: Runtime>(
    watcher: &mut FileWatcherBuilder<R>,
    dirs: &DirectoryKeyProviderList,
    path_resolver: &CfgPathResolver,
) {
    for path in dirs {
        let path = path.path();
        let Some(path) = maybe_expand_path(path, path_resolver) else {
            warn!("failed to expand key_dir path {:?}", path);
            continue;
        };

        // If the path doesn't exist, the notify watcher will return an error if we attempt to watch it,
        // so we skip over paths that don't exist at this time
        // (this obviously suffers from a TOCTOU race, but most of the time,
        // it is good enough at preventing the watcher from failing to watch.
        // If the race *does* happen it is not disastrous, i.e. the reactor won't crash,
        // but it will fail to set the watcher).
        if matches!(path.try_exists(), Ok(true)) {
            watch_path!(watcher, &path, watch_dir, "auth",);
        }
        // FileWatcher::watch_path causes the parent dir of the path to be watched.
        if matches!(path.parent().map(|p| p.try_exists()), Some(Ok(true))) {
            watch_path!(watcher, &path, watch_path,);
        }
    }
}

/// Try to read the blinded identity key for a given `TimePeriod`.
///
/// Returns `None` if the service is running in "offline" mode.
///
// TODO (#1194): we don't currently have support for "offline" mode so this can never return
// `Ok(None)`.
pub(super) fn read_blind_id_keypair(
    keymgr: &Arc<KeyMgr>,
    nickname: &HsNickname,
    period: TimePeriod,
) -> Result<Option<HsBlindIdKeypair>, FatalError> {
    let svc_key_spec = HsIdKeypairSpecifier::new(nickname.clone());
    let hsid_kp = keymgr
        .get::<HsIdKeypair>(&svc_key_spec)?
        .ok_or_else(|| FatalError::MissingHsIdKeypair(nickname.clone()))?;

    let blind_id_key_spec = BlindIdKeypairSpecifier::new(nickname.clone(), period);

    // TODO: make the keystore selector configurable
    let keystore_selector = Default::default();
    match keymgr.get::<HsBlindIdKeypair>(&blind_id_key_spec)? {
        Some(kp) => Ok(Some(kp)),
        None => {
            let (_hs_blind_id_key, hs_blind_id_kp, _subcredential) = hsid_kp
                .compute_blinded_key(period)
                .map_err(|_| internal!("failed to compute blinded key"))?;

            // Note: we can't use KeyMgr::generate because this key is derived from the HsId
            // (KeyMgr::generate uses the tor_keymgr::Keygen trait under the hood,
            // which assumes keys are randomly generated, rather than derived from existing keys).

            keymgr.insert(hs_blind_id_kp, &blind_id_key_spec, keystore_selector, true)?;

            let arti_path = |spec: &dyn KeySpecifier| {
                spec.arti_path()
                    .map_err(into_internal!("invalid key specifier?!"))
            };

            Ok(Some(
                keymgr.get::<HsBlindIdKeypair>(&blind_id_key_spec)?.ok_or(
                    FatalError::KeystoreRace {
                        action: "read",
                        path: arti_path(&blind_id_key_spec)?,
                    },
                )?,
            ))
        }
    }
}

/// Determine the [`State`] of the publisher based on the upload results
/// from the current `time_periods`.
fn upload_result_state(
    netdir: &NetDir,
    time_periods: &[TimePeriodContext],
) -> (State, Option<Problem>) {
    let current_period = netdir.hs_time_period();
    let current_period_res = time_periods
        .iter()
        .find(|ctx| ctx.params.time_period() == current_period);

    let succeeded_current_tp = current_period_res
        .iter()
        .flat_map(|ctx| ctx.upload_results.iter().filter(|res|
            res.upload_res.is_ok() && ctx.client_ring.can_discover(&res.relay_ids)))
        .collect_vec();

    let secondary_tp_res = time_periods
        .iter()
        .filter(|ctx| ctx.params.time_period() != current_period)
        .collect_vec();

    let succeeded_secondary_tp = secondary_tp_res
        .iter()
        .flat_map(|res| &res.upload_results)
        .filter(|res| res.upload_res.is_ok())
        .collect_vec();

    // All of the failed uploads (for all TPs)
    let failed = time_periods
        .iter()
        .flat_map(|res| &res.upload_results)
        .filter(|res| res.upload_res.is_err())
        .collect_vec();
    let problems: Vec<DescUploadRetryError> = failed
        .iter()
        .flat_map(|e| e.upload_res.as_ref().map_err(|e| e.clone()).err())
        .collect();

    let err = match problems.as_slice() {
        [_, ..] => Some(problems.into()),
        [] => None,
    };

    if time_periods.len() < 2 {
        // We need at least TP contexts (one for the primary TP,
        // and another for the secondary one).
        //
        // If either is missing, we are unreachable for some or all clients.
        return (State::DegradedUnreachable, err);
    }

    let state = match (
        succeeded_current_tp.as_slice(),
        succeeded_secondary_tp.as_slice(),
    ) {
        (&[], &[..]) | (&[..], &[]) if failed.is_empty() => {
            // We don't have any upload results for one or both TPs.
            // We are still bootstrapping.
            State::Bootstrapping
        }
        (&[_, ..], &[_, ..]) if failed.is_empty() => {
            // We have uploaded the descriptor to one or more HsDirs from both
            // HsDir rings (primary and secondary), and none of the uploads failed.
            // We are fully reachable.
            State::Running
        }
        (&[_, ..], &[_, ..]) => {
            // We have uploaded the descriptor to one or more HsDirs from both
            // HsDir rings (primary and secondary), but some of the uploads failed.
            // We are reachable, but we failed to upload the descriptor to all the HsDirs
            // that were supposed to have it.
            State::DegradedReachable
        }
        (&[..], &[]) | (&[], &[..]) => {
            // We have either
            //   * uploaded the descriptor to some of the HsDirs from one of the rings,
            //   but haven't managed to upload it to any of the HsDirs on the other ring, or
            //   * all of the uploads failed
            //
            // Either way, we are definitely not reachable by all clients.
            State::DegradedUnreachable
        }
    };

    (state, err)
}

/// Scheduling work is not evidence that an existing endpoint stopped working.
fn scheduling_status(next: PublishStatus, current: State) -> Option<State> {
    match next {
        PublishStatus::Idle => None,
        PublishStatus::AwaitingIpts => Some(State::Bootstrapping),
        PublishStatus::UploadScheduled | PublishStatus::RateLimited(_) => match current {
            State::Running | State::DegradedReachable | State::Recovering
                | State::DegradedUnreachable => None,
            _ => Some(State::Bootstrapping),
        },
    }
}

/// Whether the reactor should initiate an upload.
#[derive(Copy, Clone, Debug, Default, PartialEq)]
enum PublishStatus {
    /// We need to call upload_all.
    UploadScheduled,
    /// We are rate-limited until the specified [`Instant`].
    ///
    /// We have tried to schedule multiple uploads in a short time span,
    /// and we are rate-limited. We are waiting for a signal from the schedule_upload_tx
    /// channel to unblock us.
    RateLimited(Instant),
    /// We are idle and waiting for external events.
    ///
    /// We have enough information to build the descriptor, but since we have already called
    /// upload_all to upload it to all relevant HSDirs, there is nothing for us to do right nbow.
    Idle,
    /// We are waiting for the IPT manager to establish some introduction points.
    ///
    /// No descriptors will be published until the `PublishStatus` of the reactor is changed to
    /// `UploadScheduled`.
    #[default]
    AwaitingIpts,
}

/// The backoff schedule for the task that publishes descriptors.
#[derive(Clone, Debug)]
struct PublisherBackoffSchedule<M: Mockable> {
    /// The delays
    retry_delay: RetryDelay,
    /// The mockable reactor state, needed for obtaining an rng.
    mockable: M,
}

impl<M: Mockable> BackoffSchedule for PublisherBackoffSchedule<M> {
    fn max_retries(&self) -> Option<usize> {
        None
    }

    fn overall_timeout(&self) -> Option<Duration> {
        Some(OVERALL_UPLOAD_TIMEOUT)
    }

    fn single_attempt_timeout(&self) -> Option<Duration> {
        Some(self.mockable.estimate_upload_timeout())
    }

    fn next_delay<E: RetriableError>(&mut self, _error: &E) -> Option<Duration> {
        Some(self.retry_delay.next_delay(&mut self.mockable.thread_rng()))
    }
}

impl RetriableError for UploadError {
    fn should_retry(&self) -> bool {
        match self {
            UploadError::Request(_) => !self.needs_new_descriptor(),
            UploadError::Circuit(_) | UploadError::Stream(_) => true,
            UploadError::Bug(_) => false,
        }
    }
}

/// Every launched task releases its period, even without any upload result.
enum UploadCompletion {
    /// A destination accepted the descriptor; its period remains exclusively owned.
    Published {
        /// The period whose descriptor was accepted.
        time_period: TimePeriod,
        /// The directory that accepted it.
        relay_ids: RelayIds,
        /// The accepted descriptor's revision.
        revision_counter: RevisionCounter,
    },
    /// All destinations produced their bounded outcomes.
    Finished(TimePeriodUploadResult),
    /// The task ended before results, for example after losing introduction points.
    Interrupted(TimePeriod),
}

/// The outcome of uploading a descriptor to the HSDirs from a particular time period.
#[derive(Debug, Clone)]
struct TimePeriodUploadResult {
    /// The time period.
    time_period: TimePeriod,
    /// The upload results.
    hsdir_result: Vec<HsDirUploadStatus>,
}

/// The outcome of uploading a descriptor to a particular HsDir.
#[derive(Clone, Debug)]
struct HsDirUploadStatus {
    /// The identity of the HsDir we attempted to upload the descriptor to.
    relay_ids: RelayIds,
    /// The outcome of this attempt.
    upload_res: UploadResult,
    /// The revision counter of the descriptor we tried to upload.
    revision_counter: RevisionCounter,
}

/// The outcome of uploading a descriptor.
type UploadResult = Result<(), DescUploadRetryError>;

impl From<BackoffError<UploadError>> for DescUploadRetryError {
    fn from(e: BackoffError<UploadError>) -> Self {
        use BackoffError as BE;
        use DescUploadRetryError as DURE;

        match e {
            BE::FatalError(e) => DURE::FatalError(e),
            BE::MaxRetryCountExceeded(e) => DURE::MaxRetryCountExceeded(e),
            BE::Timeout(e) => DURE::Timeout(e),
            BE::ExplicitStop(_) => {
                DURE::Bug(internal!("explicit stop in publisher backoff schedule?!"))
            }
        }
    }
}

// NOTE: the rest of the publisher tests live in publish.rs
#[cfg(test)]
mod test {
    // @@ begin test lint list maintained by maint/add_warning @@
    #![allow(clippy::bool_assert_comparison)]
    #![allow(clippy::clone_on_copy)]
    #![allow(clippy::dbg_macro)]
    #![allow(clippy::mixed_attributes_style)]
    #![allow(clippy::print_stderr)]
    #![allow(clippy::print_stdout)]
    #![allow(clippy::single_char_pattern)]
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::unchecked_time_subtraction)]
    #![allow(clippy::useless_vec)]
    #![allow(clippy::needless_pass_by_value)]
    #![allow(clippy::string_slice)] // See arti#2571
    //! <!-- @@ end test lint list maintained by maint/add_warning @@ -->
    use super::*;
    use tor_netdir::testnet;

    #[derive(Debug)]
    struct DirectoryReplies {
        delay: Option<(tor_rtmock::MockRuntime, Duration)>,
        replies: std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>,
        requests: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    struct DirectoryStream {
        delay: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
        reply: futures::io::Cursor<Vec<u8>>,
        requests: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        slot: usize,
    }

    #[async_trait]
    impl MockableDirTunnel for DirectoryReplies {
        type DataStream = DirectoryStream;
        async fn begin_dir_stream(&self) -> Result<Self::DataStream, tor_circmgr::Error> {
            let reply = self.replies.lock().unwrap().pop_front().expect("unexpected directory request");
            let mut requests = self.requests.lock().unwrap();
            let slot = requests.len();
            requests.push(Vec::new());
            Ok(DirectoryStream { delay: self.delay.as_ref().map(|(rt, delay)| Box::pin(rt.sleep(*delay)) as _), reply: futures::io::Cursor::new(reply),
                requests: self.requests.clone(), slot })
        }
        fn source_info(&self) -> tor_proto::Result<Option<SourceInfo>> { Ok(None) }
    }

    impl AsyncRead for DirectoryStream {
        fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>,
                     buf: &mut [u8]) -> std::task::Poll<std::io::Result<usize>> {
            if let Some(delay) = &mut self.delay {
                if delay.as_mut().poll(cx).is_pending() { return std::task::Poll::Pending; }
                self.delay = None;
            }
            std::pin::Pin::new(&mut self.reply).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for DirectoryStream {
        fn poll_write(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>,
                      buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            self.requests.lock().unwrap()[self.slot].extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>)
            -> std::task::Poll<std::io::Result<()>> { std::task::Poll::Ready(Ok(())) }
        fn poll_close(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>)
            -> std::task::Poll<std::io::Result<()>> { std::task::Poll::Ready(Ok(())) }
    }

    #[test]
    fn slow_upload_and_confirmation_respect_the_attempt_deadline() {
        tor_rtmock::MockRuntime::test_with_various(|rt| async move {
            let driver = rt.clone();
            let task = driver.spawn_join("publisher response deadline", async move {
                for status in [200, 400] {
                    let body: Arc<str> = Arc::from("synthetic signed descriptor");
                    let tunnel = DirectoryReplies {
                        delay: Some((rt.clone(), Duration::from_secs(12))),
                        replies: std::sync::Mutex::new([format!("HTTP/1.0 {status} reply\r\n\r\n").into_bytes()].into()),
                        requests: Arc::new(std::sync::Mutex::new(Vec::new())),
                    };
                    let readback = async { Ok(DirectoryReplies {
                        delay: Some((rt.clone(), Duration::from_secs(12))),
                        replies: std::sync::Mutex::new([format!("HTTP/1.0 200 OK\r\n\r\n{body}").into_bytes()].into()),
                        requests: tunnel.requests.clone(),
                    }) };
                    let result = rt.timeout(Duration::from_secs(30), upload_to_directory(
                        &rt, &tunnel, readback, body.clone(), HsBlindId::from([7; 32]), Duration::from_secs(30),
                    )).await;
                    assert!(result.as_ref().is_ok_and(|r| r.is_ok()), "{result:?}");
                }
            });
            driver.advance_until_stalled().await;
            task.await;
        });
    }

    #[test]
    fn rejected_upload_is_confirmed_only_by_identical_stored_bytes() {
        use tor_rtcompat::ToplevelBlockOn;
        let body = format!("hs-descriptor 3\nrevision-counter 42\n{}", "synthetic signed bytes\n".repeat(512));
        let sent = body.as_str();
        assert!(sent.len() > 8 * 509, "exercise a descriptor exceeding the upload cell budget");
        let response = |body: &str| format!(
            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
        for (readback, expected) in [
            (response(sent), true),
            (response(&sent.replacen("signed", "SIGNED", 1)), false),
            (response(&format!("{sent}extra")), false),
            ("HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n".into(), false),
            ("HTTP/1.0 200 OK\r\nContent-Length: 100\r\n\r\nshort".into(), false),
        ] {
            let runtime = tor_rtmock::MockRuntime::new();
            runtime.clone().block_on(async {
                let tunnel = DirectoryReplies {
                    delay: None,
                    replies: std::sync::Mutex::new([
                        Vec::new(), // The acknowledgement was lost after storing sent.
                        b"HTTP/1.0 400 Invalid HS descriptor. Rejected.\r\nContent-Length: 0\r\n\r\n".to_vec(),
                    ].into()),
                    requests: Arc::new(std::sync::Mutex::new(Vec::new())),
                };
                let downloads = std::cell::Cell::new(0);
                let download = || async {
                    downloads.set(downloads.get() + 1);
                    Ok(DirectoryReplies {
                        delay: None,
                        replies: std::sync::Mutex::new([readback.clone().into_bytes()].into()),
                        requests: tunnel.requests.clone(),
                    })
                };
                let first = upload_to_directory(&runtime, &tunnel, download(), Arc::from(sent),
                                                HsBlindId::from([7; 32]), Duration::from_secs(30)).await;
                assert!(first.is_err(), "a lost response alone cannot establish publication");
                assert_eq!(downloads.get(), 0, "ordinary failures must not launch read-back circuits");
                let result = upload_to_directory(&runtime, &tunnel, download(), Arc::from(sent),
                                                 HsBlindId::from([7; 32]), Duration::from_secs(30)).await;
                assert_eq!(result.is_ok(), expected,
                    "a duplicate rejection is success only after exact byte confirmation");
                assert_eq!(downloads.get(), 1, "one bounded download after rejection");
                let requests = tunnel.requests.lock().unwrap();
                assert_eq!(requests.len(), 3, "POST retries and one separately budgeted GET");
                assert!(requests[0].starts_with(b"POST /tor/hs/3/publish "));
                assert!(requests[2].starts_with(b"GET /tor/hs/3/"));
            });
        }
    }

    /// Create a `TimePeriodContext` from the specified upload results.
    fn create_time_period_ctx(
        params: &HsDirParams,
        upload_results: Vec<HsDirUploadStatus>,
    ) -> TimePeriodContext {
        TimePeriodContext {
            params: params.clone(),
            hs_dirs: vec![],
            client_ring: if params.time_period() == construct_netdir().hs_time_period() {
                ClientRing::Current(vec![RelayIds::empty()])
            } else {
                ClientRing::Secondary
            },
            upload_results,
            batch: UploadBatch::Idle,
        }
    }

    /// Create a single `HsDirUploadStatus`
    fn create_upload_status(upload_res: UploadResult) -> HsDirUploadStatus {
        HsDirUploadStatus {
            relay_ids: RelayIds::empty(),
            upload_res,
            revision_counter: RevisionCounter::from(13),
        }
    }

    /// Create a bunch of results, all with the specified `upload_res`.
    fn create_upload_results(upload_res: UploadResult) -> Vec<HsDirUploadStatus> {
        std::iter::repeat_with(|| create_upload_status(upload_res.clone()))
            .take(10)
            .collect()
    }

    fn construct_netdir() -> NetDir {
        use tor_netdoc::doc::netstatus::SharedRandStatusConstructor;
        const SRV1: [u8; 32] = *b"The door refused to open.       ";
        const SRV2: [u8; 32] = *b"It said, 'Five cents, please.'  ";

        let dir = testnet::construct_custom_netdir(|_, _, bld| {
            bld.preamble.shared_rand.shared_rand_previous_value = Some(
                SharedRandStatusConstructor {
                    n_reveals: 7,
                    value: SRV1.into(),
                }
                .construct(),
            );
            bld.preamble.shared_rand.shared_rand_current_value = Some(
                SharedRandStatusConstructor {
                    n_reveals: 7,
                    value: SRV2.into(),
                }
                .construct(),
            );
        })
        .unwrap();

        dir.unwrap_if_sufficient().unwrap()
    }

    #[test]
    fn scheduling_a_refresh_does_not_make_a_working_endpoint_bootstrap_again() {
        for state in [State::Running, State::DegradedReachable] {
            assert!(scheduling_status(PublishStatus::UploadScheduled, state).is_none());
            assert!(scheduling_status(PublishStatus::RateLimited(Instant::now()), state).is_none());
        }
        assert_eq!(scheduling_status(PublishStatus::AwaitingIpts, State::Running), Some(State::Bootstrapping));
        assert_eq!(scheduling_status(PublishStatus::UploadScheduled, State::Shutdown), Some(State::Bootstrapping));
    }

    #[test]
    fn a_rejected_descriptor_is_not_retried_unchanged() {
        let rejection = UploadError::Request(RequestFailedError {
            source: None, error: RequestError::HttpStatus(400, "Invalid HS descriptor. Rejected.".into()),
        });
        assert!(!rejection.should_retry(), "retrying identical rejected bytes cannot repair them");
        assert!(rejection.needs_new_descriptor(), "the outer publisher must still recover");
        let unavailable = UploadError::Request(RequestFailedError {
            source: None, error: RequestError::HttpStatus(503, "Unavailable".into()),
        });
        assert!(unavailable.should_retry());
    }

    #[test]
    fn slow_uploads_cannot_overlap_after_another_publication_notification() {
        let netdir = construct_netdir();
        let params = netdir.hs_all_time_periods();
        let mut periods = vec![create_time_period_ctx(&params[0], vec![])];
        periods[0].hs_dirs = vec![(RelayIds::empty(), DescriptorStatus::Dirty)];
        assert_eq!(claim_uploads(&mut periods).len(), 1);
        // The first batch is still waiting on a relay. An intro-point or
        // directory update must not start a newer batch beside its retries.
        periods[0].mark_all_dirty();
        assert!(claim_uploads(&mut periods).is_empty(), "two upload batches for one period");
        assert!(periods[0].batch.finish(), "the intervening update was retained");
        assert_eq!(claim_uploads(&mut periods).len(), 1);
        assert!(claim_uploads(&mut periods).is_empty());
        assert!(!periods[0].batch.finish(), "no phantom follow-up without an update");
    }

    #[test]
    fn reporting_success_never_releases_a_batch_or_loses_a_queued_change() {
        let netdir = construct_netdir();
        let params = netdir.hs_all_time_periods();
        let mut periods = vec![create_time_period_ctx(&params[0], vec![])];
        periods[0].hs_dirs = vec![(RelayIds::empty(), DescriptorStatus::Dirty)];
        assert_eq!(claim_uploads(&mut periods).len(), 1);
        periods[0].record_upload_results(vec![create_upload_status(Ok(()))]);
        assert!(matches!(periods[0].batch, UploadBatch::Running(_)));
        assert_eq!(periods[0].hs_dirs[0].1, DescriptorStatus::Clean);
        assert!(claim_uploads(&mut periods).is_empty());
        periods[0].mark_all_dirty();
        periods[0].record_upload_results(vec![create_upload_status(Ok(()))]);
        assert!(matches!(periods[0].batch, UploadBatch::ChangedWhileRunning));
        assert_eq!(periods[0].hs_dirs[0].1, DescriptorStatus::Dirty);
        assert!(claim_uploads(&mut periods).is_empty());
        assert!(periods[0].batch.finish());
        assert_eq!(claim_uploads(&mut periods).len(), 1);
    }

    #[test]
    fn successful_destinations_are_clean_even_when_revisions_finish_out_of_order() {
        let netdir = construct_netdir();
        let params = netdir.hs_all_time_periods();
        let mut period = create_time_period_ctx(&params[0], vec![]);
        let accepted = |identity: u8, revision| {
            let mut result = create_upload_status(Ok(()));
            result.relay_ids = RelayIds::builder()
                .ed_identity([identity; 32].into()).build().unwrap();
            result.revision_counter = RevisionCounter::from(revision);
            result
        };
        let earlier = accepted(1, 13);
        let later = accepted(2, 14);
        period.hs_dirs = vec![
            (earlier.relay_ids.clone(), DescriptorStatus::Dirty),
            (later.relay_ids.clone(), DescriptorStatus::Dirty),
        ];
        // Each destination builds its descriptor separately. A slower upload
        // can finish after a later revision at a different destination.
        period.record_upload_results(vec![later]);
        period.record_upload_results(vec![earlier]);
        assert!(period.hs_dirs.iter().all(|(_, status)| *status == DescriptorStatus::Clean),
            "a success at another destination must not invalidate this accepted upload");
        assert!(!period.prepare_reupload(ReuploadKind::Retry),
            "a retry timer must not republish already successful destinations");
        period.mark_all_dirty();
        period.record_upload_results(vec![accepted(1, 12)]);
        assert_eq!(period.hs_dirs[0].1, DescriptorStatus::Dirty,
            "an older result for this same destination cannot clear newer pending work");
    }

    #[test]
    fn partial_upload_results_keep_other_reachable_directories() {
        let netdir = construct_netdir();
        let params = netdir.hs_all_time_periods();
        let status = |identity: u8, success: bool| {
            let mut result = create_upload_status(if success { Ok(()) } else {
                Err(DescUploadRetryError::Bug(internal!("test upload failure")))
            });
            result.relay_ids = RelayIds::builder()
                .ed_identity([identity; 32].into()).build().unwrap();
            result
        };
        let mut contexts: Vec<_> = params.iter()
            .map(|params| create_time_period_ctx(params, vec![status(1, true)]))
            .collect();
        for context in &mut contexts {
            if let ClientRing::Current(readers) = &mut context.client_ring {
                *readers = vec![status(1, true).relay_ids, status(2, true).relay_ids];
            }
        }
        assert_eq!(upload_result_state(&netdir, &contexts).0, State::Running);
        // A new directory failing does not erase other directories' successes.
        contexts[0].set_upload_results(vec![status(2, false)]);
        assert_eq!(upload_result_state(&netdir, &contexts).0, State::DegradedReachable);
        // A retry replaces its own failure, without accumulating duplicate results.
        contexts[0].set_upload_results(vec![status(2, true)]);
        assert_eq!(contexts[0].upload_results.len(), 2);
        assert_eq!(upload_result_state(&netdir, &contexts).0, State::Running);
        let mut stale = status(2, false);
        stale.revision_counter = RevisionCounter::from(12);
        contexts[0].set_upload_results(vec![stale]);
        assert_eq!(upload_result_state(&netdir, &contexts).0, State::Running);
        // A later failure at the original directory replaces that result too.
        contexts[0].set_upload_results(vec![status(1, false)]);
        assert_eq!(contexts[0].upload_results.len(), 2);
        assert_eq!(upload_result_state(&netdir, &contexts).0, State::DegradedReachable);
    }

    /// A reupload timer dirties only its own ring. If a preceding ring is
    /// already clean, that must not suppress this ring's upload job.
    #[test]
    fn a_clean_period_cannot_starve_a_later_dirty_ring() {
        let netdir = construct_netdir();
        let params = netdir.hs_all_time_periods();
        assert!(params.len() >= 2);
        let mut periods: Vec<_> = params
            .iter()
            .map(|params| create_time_period_ctx(params, vec![]))
            .collect();
        for period in &mut periods {
            period.hs_dirs = vec![(RelayIds::empty(), DescriptorStatus::Clean)];
        }
        periods[1].mark_all_dirty();
        let jobs: Vec<_> = pending_uploads(&periods)
            .map(PendingUpload::into_parts)
            .collect();
        assert_eq!(
            jobs.len(),
            1,
            "later ring must be scheduled even with a clean first ring"
        );
        assert_eq!(jobs[0].0.time_period(), periods[1].params.time_period());
        assert_eq!(jobs[0].1.len(), 1);

        // Reversing period enumeration must not change which ring uploads.
        periods.reverse();
        let reversed: Vec<_> = pending_uploads(&periods)
            .map(PendingUpload::into_parts)
            .collect();
        assert_eq!(reversed.len(), 1);
        assert_eq!(reversed[0].0.time_period(), jobs[0].0.time_period());

        // The same applies to an earlier ring with no destinations at all.
        periods.reverse();
        periods[0].hs_dirs.clear();
        let after_empty: Vec<_> = pending_uploads(&periods)
            .map(PendingUpload::into_parts)
            .collect();
        assert_eq!(after_empty.len(), 1);
        assert_eq!(after_empty[0].0.time_period(), jobs[0].0.time_period());
    }

    #[test]
    fn only_dirty_destinations_get_upload_jobs_and_clean_periods_get_none() {
        let netdir = construct_netdir();
        let params = netdir.hs_all_time_periods();
        let mut period = create_time_period_ctx(&params[0], vec![]);
        period.hs_dirs = vec![
            (RelayIds::empty(), DescriptorStatus::Clean),
            (RelayIds::empty(), DescriptorStatus::Dirty),
            (RelayIds::empty(), DescriptorStatus::Clean),
            (RelayIds::empty(), DescriptorStatus::Dirty),
        ];
        let mut periods = vec![period];
        let jobs: Vec<_> = pending_uploads(&periods)
            .map(PendingUpload::into_parts)
            .collect();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].1.len(), 2);
        periods[0]
            .hs_dirs
            .iter_mut()
            .for_each(|(_, status)| *status = DescriptorStatus::Clean);
        assert_eq!(pending_uploads(&periods).count(), 0);
    }

    #[test]
    fn recovery_timer_preserves_clean_destinations_and_stale_retry_is_idle() {
        let netdir = construct_netdir();
        let params = netdir.hs_all_time_periods();
        let healthy = RelayIds::builder().ed_identity([1; 32].into()).build().unwrap();
        let failed = RelayIds::builder().ed_identity([2; 32].into()).build().unwrap();
        let mut period = create_time_period_ctx(&params[0], vec![]);
        period.hs_dirs = vec![
            (healthy.clone(), DescriptorStatus::Clean),
            (failed.clone(), DescriptorStatus::Dirty),
        ];
        assert!(period.prepare_reupload(ReuploadKind::Retry));
        let jobs: Vec<_> = pending_uploads(std::slice::from_ref(&period))
            .map(PendingUpload::into_parts).collect();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].1, vec![failed]);
        period.hs_dirs[1].1 = DescriptorStatus::Clean;
        assert!(!period.prepare_reupload(ReuploadKind::Retry));
        assert_eq!(pending_uploads(std::slice::from_ref(&period)).count(), 0);
        // Ordinary renewal still renews the entire descriptor.
        assert!(period.prepare_reupload(ReuploadKind::Refresh));
        let jobs: Vec<_> = pending_uploads(std::slice::from_ref(&period))
            .map(PendingUpload::into_parts).collect();
        assert_eq!(jobs[0].1.len(), 2);
        assert!(jobs[0].1.contains(&healthy));
    }

    #[test]
    fn upload_only_backups_do_not_make_the_current_ring_reachable() {
        let netdir = Arc::new(construct_netdir());
        let blind_id = HsBlindId::from([42; 32]);
        let readers = netdir
            .hs_dirs_download(blind_id, netdir.hs_time_period(), &mut rand::rng())
            .unwrap()
            .into_iter()
            .map(|relay| RelayIds::builder()
                .ed_identity(*relay.id())
                .rsa_identity(*relay.rsa_id())
                .build().unwrap())
            .collect_vec();
        let mut contexts = netdir.hs_all_time_periods().iter().map(|params| {
            let mut context = TimePeriodContext::new(
                params.clone(), blind_id, &netdir, iter::empty(), vec![],
            ).unwrap();
            context.upload_results = context.hs_dirs.iter().map(|(ids, _)| {
                let mut result = create_upload_status(Ok(()));
                result.relay_ids = ids.clone();
                if params.time_period() == netdir.hs_time_period() && readers.contains(ids) {
                    result.upload_res = Err(DescUploadRetryError::Bug(internal!("unavailable directory")));
                }
                result
            }).collect();
            context
        }).collect_vec();
        let primary = contexts.iter().find(|ctx| ctx.params.time_period() == netdir.hs_time_period()).unwrap();
        assert!(primary.upload_results.iter().any(|res| res.upload_res.is_ok()), "the store spread must include a backup outside the fetch spread");
        assert_eq!(upload_result_state(&netdir, &contexts).0, State::DegradedUnreachable);
        // One successful upload to a directory current clients query restores reachability.
        let primary = contexts.iter_mut().find(|ctx| ctx.params.time_period() == netdir.hs_time_period()).unwrap();
        primary.upload_results.iter_mut().find(|res| readers.contains(&res.relay_ids)).unwrap().upload_res = Ok(());
        assert_eq!(upload_result_state(&netdir, &contexts).0, State::DegradedReachable);
    }

    #[test]
    fn upload_result_status_bootstrapping() {
        let netdir = construct_netdir();
        let all_params = netdir.hs_all_time_periods();
        let current_period = netdir.hs_time_period();
        let primary_params = all_params
            .iter()
            .find(|param| param.time_period() == current_period)
            .unwrap();
        let results = [
            (vec![], vec![]),
            (vec![], create_upload_results(Ok(()))),
            (create_upload_results(Ok(())), vec![]),
        ];

        for (primary_result, secondary_result) in results {
            let primary_ctx = create_time_period_ctx(primary_params, primary_result);

            let secondary_params = all_params
                .iter()
                .find(|param| param.time_period() != current_period)
                .unwrap();
            let secondary_ctx = create_time_period_ctx(secondary_params, secondary_result.clone());

            let (status, err) = upload_result_state(&netdir, &[primary_ctx, secondary_ctx]);
            assert_eq!(status, State::Bootstrapping);
            assert!(err.is_none());
        }
    }

    #[test]
    fn upload_result_status_running() {
        let netdir = construct_netdir();
        let all_params = netdir.hs_all_time_periods();
        let current_period = netdir.hs_time_period();
        let primary_params = all_params
            .iter()
            .find(|param| param.time_period() == current_period)
            .unwrap();

        let secondary_result = create_upload_results(Ok(()));
        let secondary_params = all_params
            .iter()
            .find(|param| param.time_period() != current_period)
            .unwrap();
        let secondary_ctx = create_time_period_ctx(secondary_params, secondary_result.clone());

        let primary_result = create_upload_results(Ok(()));
        let primary_ctx = create_time_period_ctx(primary_params, primary_result);
        let (status, err) = upload_result_state(&netdir, &[primary_ctx, secondary_ctx]);
        assert_eq!(status, State::Running);
        assert!(err.is_none());
    }

    #[test]
    fn upload_result_status_reachable() {
        let netdir = construct_netdir();
        let all_params = netdir.hs_all_time_periods();
        let current_period = netdir.hs_time_period();
        let primary_params = all_params
            .iter()
            .find(|param| param.time_period() == current_period)
            .unwrap();

        let primary_result = create_upload_results(Ok(()));
        let primary_ctx = create_time_period_ctx(primary_params, primary_result.clone());
        let failed_res = create_upload_results(Err(DescUploadRetryError::Bug(internal!("test"))));
        let secondary_result = create_upload_results(Ok(()))
            .into_iter()
            .chain(failed_res.iter().cloned())
            .collect();
        let secondary_params = all_params
            .iter()
            .find(|param| param.time_period() != current_period)
            .unwrap();
        let secondary_ctx = create_time_period_ctx(secondary_params, secondary_result);
        let (status, err) = upload_result_state(&netdir, &[primary_ctx, secondary_ctx]);

        // Degraded but reachable (because some of the secondary HsDir uploads failed).
        assert_eq!(status, State::DegradedReachable);
        assert!(matches!(err, Some(Problem::DescriptorUpload(_))));
    }

    #[test]
    fn upload_result_status_unreachable() {
        let netdir = construct_netdir();
        let all_params = netdir.hs_all_time_periods();
        let current_period = netdir.hs_time_period();
        let primary_params = all_params
            .iter()
            .find(|param| param.time_period() == current_period)
            .unwrap();
        let mut primary_result =
            create_upload_results(Err(DescUploadRetryError::Bug(internal!("test"))));
        let primary_ctx = create_time_period_ctx(primary_params, primary_result.clone());
        // No secondary TP (we are unreachable).
        let (status, err) = upload_result_state(&netdir, &[primary_ctx]);
        assert_eq!(status, State::DegradedUnreachable);
        assert!(matches!(err, Some(Problem::DescriptorUpload(_))));

        // Add a successful result
        primary_result.push(create_upload_status(Ok(())));
        let primary_ctx = create_time_period_ctx(primary_params, primary_result.clone());
        let (status, err) = upload_result_state(&netdir, &[primary_ctx]);
        // Still degraded, and unreachable (because we don't have a TimePeriodContext
        // for the secondary TP)
        assert_eq!(status, State::DegradedUnreachable);
        assert!(matches!(err, Some(Problem::DescriptorUpload(_))));

        // If we add another time period where none of the uploads were successful,
        // we're *still* unreachable
        let secondary_result =
            create_upload_results(Err(DescUploadRetryError::Bug(internal!("test"))));
        let secondary_params = all_params
            .iter()
            .find(|param| param.time_period() != current_period)
            .unwrap();
        let secondary_ctx = create_time_period_ctx(secondary_params, secondary_result.clone());
        let primary_ctx = create_time_period_ctx(primary_params, primary_result.clone());
        let (status, err) = upload_result_state(&netdir, &[primary_ctx, secondary_ctx]);
        assert_eq!(status, State::DegradedUnreachable);
        assert!(matches!(err, Some(Problem::DescriptorUpload(_))));
    }
}
