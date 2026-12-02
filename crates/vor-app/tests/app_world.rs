//! The app world: real desktop `NativeHost` clients, each with its own home
//! of a private vault and several shared vaults, file layers and network
//! lifecycle, on one paused current-thread runtime over the simulated
//! network. The owner starts two shared vaults and both founders hold
//! both; any device may start more, up to the most one home holds, and
//! every device joins the vaults it is invited to, each at the next place
//! of its own home. Each shared vault of each device runs on a network
//! node of its own, as each runs a Tor client of its own.
//!
//! A seeded schedule runs the person's commands, each naming the vault it
//! acts on (write to the private vault or a shared vault, copy an entry
//! across either way, share a file, Sync, lock, open, go online or offline,
//! choose whether opening goes online, start a shared vault, fill the home
//! and ask for one more, join a vault as a new device or with a home that
//! has others, remove a member, add or remove a security key, make a
//! recovery code, plug a key in, forget the home on this device, delete a
//! shared entry, erase this device's copy of one, keep the history of one
//! someone else deleted) and app-level faults: a launch held until after
//! lock or reopen, a lost Tor client, a host refusing launches, a failed
//! service, a full disk under the file layer, a damaged file store, and a
//! process restart. Then everything heals and every member of every vault
//! presses Sync until it finishes.
//!
//! Each device's provider clock moves only with `tokio::time`, a second at a
//! time.
//!
//! After every step: an open home reveals every password each of its vaults
//! lists, a home the person opened with its password opens (with one of its
//! security keys plugged in, or its recovery code, once it has a second way
//! in, and with the password alone until then), a locked device runs no
//! network for any of its vaults and hosts nothing, a vault the person kept
//! offline runs no network and hosts nothing, every network any device
//! launched is one of its shared vaults', and no private entry shows
//! anywhere but in its own device's private vault, and nothing of an erased
//! home opens: its password finds nothing, and every header left on disk is
//! zeros. An entry shows a deletion notice only where another device
//! deleted it, never on the device that deleted it, and a version a device
//! erased never shows there again; a later version of the entry shows as
//! it would after the owner's prune.
//!
//! The vaults of one home stay apart: each shared vault lists only entries
//! saved in it; no device key serves two vaults, and no vault lists a
//! device of another as its member; no address is hosted for two vaults,
//! and an invitation's address only by its own vault's network; invitations
//! into two vaults share no vault, device, address or Noise key; a network
//! request naming one vault changes no other vault's network or Sync; and a
//! home holding the most shared vaults refuses another, plainly, and adds
//! nothing.
//!
//! After the final heal: every member of each vault holds every entry of it
//! but the ones it erased and holds nothing newer of, and every member's
//! status reads ready and reachable.
//! Failures shrink to regressions under `tests/regressions/`.
#[path = "support/approval.rs"]
mod approval;
use rand::RngExt;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use vor_app::{
    native_host::NativeHost,
    network::{Launched, NetworkLauncher, StepReporter},
    Reply, Request,
};
use vor_authenticator::software::{SoftwareKey, SoftwareKeys};
use vor_files::{
    test_utils::{FaultDisk, Faults, Operation},
    transfer::Disk as _,
};
use vor_onion::{Launches, MockNetwork};
use vor_sim::{regression::Regressions, replay, run, Clock, Seed, StateDigest};
use vor_vault::home::{SharedSlot, MAX_SHARED_VAULTS};

const WORLD: &str = "app";
const FOUNDERS: usize = 2;
/// The shared vaults the owner starts and every founder holds.
const FOUNDED_VAULTS: usize = 2;
/// The world vaults a seeded action names: the founded ones, and the first
/// one any device starts.
const NAMED_VAULTS: u8 = 3;
const MOST_DEVICES: usize = 3;
/// How long a new service takes to publish on the simulated Tor.
const PUBLICATION: Duration = Duration::from_secs(30);
/// The longest the final heal waits for every member, in virtual time.
const SETTLE: Duration = Duration::from_hours(2);
const SOURCE_BYTES: usize = 4096;
/// How long the final heal lets every address settle and publish after
/// the vault's last membership change.
const ADDRESS_SETTLE: Duration = Duration::from_mins(30);

/// One scheduled decision. `vault` names a vault of the world, which each
/// device keeps at a place of its own home, if it holds it.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
enum Action {
    /// Move every clock and `tokio::time` forward together.
    Advance {
        seconds: u16,
    },
    /// Save a new password entry in a shared vault.
    Write {
        device: u8,
        vault: u8,
    },
    /// Save a new password entry in the device's private vault.
    WritePrivate {
        device: u8,
    },
    /// Copy the device's newest private entry into a shared vault.
    CopyToShared {
        device: u8,
        vault: u8,
    },
    /// Copy the first password a shared vault lists into the device's
    /// private vault.
    CopyToPrivate {
        device: u8,
        vault: u8,
    },
    /// Share a small file under a new entry of a shared vault.
    ShareFile {
        device: u8,
        vault: u8,
    },
    Sync {
        device: u8,
        vault: u8,
    },
    /// Lock the home, every vault of it at once.
    Lock {
        device: u8,
    },
    /// Open the home with its password: each shared vault goes online only
    /// when its "Go online when I open this vault" setting is on.
    Open {
        device: u8,
    },
    GoOnline {
        device: u8,
        vault: u8,
    },
    GoOffline {
        device: u8,
        vault: u8,
    },
    /// Turn the device's "Go online when I open this vault" on or off for
    /// one shared vault.
    SetOnlineOnOpen {
        device: u8,
        vault: u8,
        enabled: bool,
    },
    /// The device's next launches wait at Tor until [`Action::Release`].
    Hold {
        device: u8,
    },
    Release {
        device: u8,
    },
    /// The Tor client of one of the device's shared vaults goes away.
    KillNetwork {
        device: u8,
        vault: u8,
    },
    /// The device's host refuses every service launch until the final heal.
    RefuseHost {
        device: u8,
    },
    /// The device's running services fail after they published.
    FailService {
        device: u8,
    },
    /// The file system under the device's file layer is full.
    FullDisk {
        device: u8,
    },
    /// The device locks and its file store is damaged on disk.
    DamageFiles {
        device: u8,
    },
    /// Plug the device's security key `key` (0 or 1) in and add it to the
    /// open home.
    AddKey {
        device: u8,
        key: u8,
    },
    /// Remove the home's first security key, unless that leaves one key
    /// without a recovery code.
    RemoveKey {
        device: u8,
    },
    /// Make a new recovery code for the open home, which the person keeps.
    RecoveryCode {
        device: u8,
    },
    /// Plug in the device's key `key`: 0 or 1 are its own, 2 is a key no
    /// home knows, and anything else unplugs.
    PlugKey {
        device: u8,
        key: u8,
    },
    /// The device's process dies, and the person opens the home again.
    Restart {
        device: u8,
    },
    /// The vault's owner removes a member from it.
    Remove {
        device: u8,
        vault: u8,
    },
    /// The person forgets the home on this device.
    Forget {
        device: u8,
    },
    /// A new device joins a vault through a fresh invitation of its
    /// owner's.
    Join {
        vault: u8,
    },
    /// A device whose home holds other vaults joins one more through a
    /// fresh invitation of its owner's.
    JoinAnother {
        device: u8,
        vault: u8,
    },
    /// The device starts a new shared vault, which it owns.
    CreateShared {
        device: u8,
    },
    /// The device starts shared vaults until its home holds the most one
    /// home keeps, then asks for one more.
    FillHome {
        device: u8,
    },
    /// Delete the first entry of a shared vault the device lists that
    /// still holds a value.
    Delete {
        device: u8,
        vault: u8,
    },
    /// Erase this device's copy of the first entry of a shared vault it
    /// lists.
    Erase {
        device: u8,
        vault: u8,
    },
    /// Keep the history of the first entry of a shared vault the device
    /// lists as deleted by someone else; first, ask the same of an entry
    /// with no such notice, which is refused.
    KeepHistory {
        device: u8,
        vault: u8,
    },
    /// Heal every fault and press Sync everywhere until it finishes.
    Settle,
}

/// An invariant identity and its witness.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Violation {
    /// The person typed the home's password and its store is intact, and
    /// the home did not open.
    OpenRefused {
        device: usize,
    },
    /// The open home lists a password it cannot reveal.
    PasswordUnreadable {
        device: usize,
    },
    /// A locked device still has a network attached or hosts a service, for
    /// any of its vaults.
    LockedButOnline {
        device: usize,
    },
    /// A shared vault the person kept offline runs a network, hosts a
    /// service, or reads as anything but offline.
    OfflineButOnline {
        device: usize,
    },
    /// After the heal a member's network never attaches.
    NetworkDown {
        device: usize,
    },
    Unsettled {
        device: usize,
    },
    /// After the heal a member's status is anything but ready and reachable.
    StatusStuck {
        device: usize,
    },
    /// The device launched a network for a vault other than one of its
    /// home's shared vaults.
    PrivateNetwork {
        device: usize,
    },
    /// A private entry shows in a shared vault, or in another device's
    /// private vault.
    PrivateLeaked {
        device: usize,
    },
    /// The password alone unlocked a home with a second way in, or a home
    /// without one asked for a key.
    WrongFactorRule {
        device: usize,
    },
    /// Something of an erased home still opens: its password, or a header
    /// left on disk.
    ErasedReadable {
        device: usize,
    },
    /// An entry shows a deletion notice that is not another device's
    /// deletion, or keeping its history left the notice.
    WrongNotice {
        device: usize,
    },
    /// Keeping the history of an entry with no deletion notice was not
    /// refused plainly.
    NoticeRefusal {
        device: usize,
    },
    /// An entry this device erased shows on it again.
    ErasedShown {
        device: usize,
    },
    /// A shared vault lists an entry saved in another vault.
    EntryLeaked {
        device: usize,
        vault: usize,
    },
    /// One device key is this device in two vaults.
    DeviceShared {
        device: usize,
    },
    /// A vault lists as its member a device of another vault.
    MemberLeaked {
        device: usize,
    },
    /// An address is hosted for two vaults, or an invitation's address by a
    /// network other than its own vault's on its owner's device.
    AddressShared {
        device: usize,
    },
    /// Invitations into two vaults share a vault, device, address or Noise
    /// key, or two invitations into one vault name different vaults or
    /// owner devices.
    InvitationCrossed {
        vault: usize,
    },
    /// A network request naming one shared vault changed another vault's
    /// network or Sync.
    RequestStrayed {
        device: usize,
    },
    /// A home holding the most shared vaults added one, or refused it in
    /// other words; or a home below the bound added other than one.
    CapBroken {
        device: usize,
    },
}

/// The simulated network node of device `index`'s shared vault at `place`
/// of its home: each shared vault runs a Tor client of its own.
fn node(index: usize, place: u8) -> u64 {
    1 + index as u64 * u64::from(MAX_SHARED_VAULTS) + u64::from(place)
}

/// Every node a shared vault of device `index` may run on.
fn nodes(index: usize) -> impl Iterator<Item = u64> {
    (0..MAX_SHARED_VAULTS).map(move |place| node(index, place))
}

/// The place of the shared vault whose state folder is `folder`.
fn place_of(folder: &Path) -> Option<u8> {
    let name = folder.file_name()?;
    SharedSlot::all()
        .find(|slot| {
            vor_vault::layout::state_dir(Path::new(&vor_vault::layout::shared_database(*slot)))
                .as_os_str()
                == name
        })
        .map(SharedSlot::index)
}

fn shared_ref(place: u8) -> vor_app::SharedRef {
    vor_app::SharedRef::from(vor_vault::home::SharedId::new(u32::from(place)))
}

/// A network launcher over the simulated network. Each launch takes fresh
/// ports on the node of the vault it is for, as a new Tor client does.
struct Launcher {
    network: Arc<MockNetwork>,
    device: usize,
    release: tokio::sync::watch::Sender<bool>,
    /// The places whose launched network holds keys and runs: each launch
    /// adds its vault's, each rest takes it away.
    awake: Mutex<BTreeSet<u8>>,
    /// The state folder of every vault a network was launched for.
    launched: Mutex<Vec<PathBuf>>,
}

impl Launcher {
    fn new(network: &Arc<MockNetwork>, device: usize) -> Arc<Self> {
        Arc::new(Self {
            network: network.clone(),
            device,
            release: tokio::sync::watch::channel(true).0,
            awake: Mutex::default(),
            launched: Mutex::default(),
        })
    }

    fn awake(&self, place: u8) -> bool {
        self.awake
            .lock()
            .expect("the awake record")
            .contains(&place)
    }

    fn any_awake(&self) -> bool {
        !self.awake.lock().expect("the awake record").is_empty()
    }
}

#[async_trait::async_trait]
impl NetworkLauncher for Launcher {
    async fn launch(
        &self,
        vault_state: &Path,
        tor: &vor_onion::bridges::TorEntry,
        _: &vor_onion::RelayChoices,
        steps: &StepReporter,
    ) -> Result<Launched, vor_app::NetworkFailure> {
        steps.send_replace(vor_app::ConnectingStep::entering(tor));
        self.launched
            .lock()
            .expect("the launch record")
            .push(vault_state.to_owned());
        let Some(place) = place_of(vault_state) else {
            return Err(vor_app::NetworkFailure::Tor);
        };
        let mut released = self.release.subscribe();
        if released.wait_for(|ready| *ready).await.is_err() {
            return Err(vor_app::NetworkFailure::Tor);
        }
        self.awake.lock().expect("the awake record").insert(place);
        let node = node(self.device, place);
        Ok(Launched {
            dial: self.network.dial_port(node),
            host: self.network.host_port(node),
            relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
        })
    }

    fn rest(&self, vault_state: &Path) {
        if let Some(place) = place_of(vault_state) {
            self.awake.lock().expect("the awake record").remove(&place);
        }
    }
}

/// The local file system, until it is full: then nothing new can be
/// written and no space is free.
#[derive(Default)]
struct Full {
    full: AtomicBool,
}

impl Faults for Full {
    fn before(&self, operation: Operation<'_>) -> std::io::Result<()> {
        let writes = matches!(
            operation,
            Operation::Create(_)
                | Operation::Records(vor_files::objects::RecordOperation::Write)
                | Operation::SyncFile
                | Operation::Place(_)
        );
        if writes && self.full.load(Ordering::SeqCst) {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
        }
        Ok(())
    }
    fn available(&self, directory: &Path) -> std::io::Result<u64> {
        if self.full.load(Ordering::SeqCst) {
            return Ok(0);
        }
        vor_files::transfer::SystemDisk.available(directory)
    }
}

/// Runs each blocking job to its end on a thread of its own while its
/// caller waits, so nothing on the runtime runs beside it and a seeded run
/// replays exactly.
struct SerialPool;

impl vor_app::blocking_pool::BlockingPool for SerialPool {
    fn spawn(
        &self,
        runtime: &tokio::runtime::Handle,
        job: vor_app::blocking_pool::Job,
    ) -> tokio::task::JoinHandle<()> {
        let finished = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _entered = runtime.enter();
                    job();
                })
                .join()
        });
        if let Err(panic) = finished {
            std::panic::resume_unwind(panic);
        }
        runtime.spawn(async {})
    }
}

/// What the person last did with the device's home.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HomeState {
    /// Created, joined, restored or opened it.
    Open,
    Locked,
    /// The person erased the home by forgetting it.
    Erased,
}

/// Whether the person last took a shared vault online or kept it offline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Wanted {
    Online,
    Offline,
}

/// Whether the device is still a member of a vault it holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Standing {
    Member,
    /// The vault's owner removed it.
    Removed,
}

/// One shared vault a device's home holds, at the place its position names.
#[derive(Clone, Copy, Debug)]
struct Held {
    /// The world vault.
    vault: usize,
    standing: Standing,
    wanted: Wanted,
    /// The vault's "Go online when I open this vault" setting.
    online_on_open: bool,
}

impl Held {
    const fn joined(vault: usize) -> Self {
        Self {
            vault,
            standing: Standing::Member,
            wanted: Wanted::Online,
            online_on_open: false,
        }
    }

    const fn started(vault: usize) -> Self {
        Self {
            vault,
            standing: Standing::Member,
            wanted: Wanted::Offline,
            online_on_open: false,
        }
    }
}

/// A host whose commands run in its runtime's context, as the desktop's
/// command threads do, so the paused clock times what they report.
struct Client {
    host: NativeHost,
    runtime: tokio::runtime::Handle,
}

impl Client {
    fn execute(&self, request: Request) -> Result<Reply, vor_app::AppError> {
        let _entered = self.runtime.enter();
        self.host.execute(request)
    }
}

struct Device {
    /// Dropped first: the host locks its home as it goes.
    host: Client,
    launcher: Arc<Launcher>,
    disk: Arc<FaultDisk<Full>>,
    clock: Arc<Clock>,
    home: tempfile::TempDir,
    state: HomeState,
    /// The shared vaults the home holds, each at the place of its position.
    held: Vec<Held>,
    restarts: u32,
    /// How many entries the person saved or copied into a shared vault.
    writes: u32,
    /// How many entries the person saved or copied into the private vault.
    private_writes: u32,
    /// The device's USB port, with the software security keys it owns.
    keys: Arc<SoftwareKeys>,
    /// The device's keys this home holds, in the order added.
    enrolled: Vec<u8>,
    /// The recovery code the person wrote down.
    recovery: Option<String>,
    /// Whether the home unlocks with its password and a key or the
    /// recovery code, as it last said.
    keyed: bool,
    /// The shared entries the person erased from this device.
    erased: BTreeSet<String>,
    /// The current versions those entries had when the person erased them.
    erased_versions: BTreeSet<String>,
}

impl Device {
    /// The place of world vault `vault` in this device's home.
    fn place(&self, vault: usize) -> Option<u8> {
        self.held
            .iter()
            .position(|held| held.vault == vault)
            .and_then(|place| u8::try_from(place).ok())
    }

    /// Whether this device is still a member of world vault `vault`.
    fn member_of(&self, vault: usize) -> bool {
        self.state != HomeState::Erased
            && self
                .held
                .iter()
                .any(|held| held.vault == vault && held.standing == Standing::Member)
    }

    /// Each shared vault the home holds, with its place.
    fn places(&self) -> impl Iterator<Item = (u8, &Held)> + '_ {
        (0..MAX_SHARED_VAULTS).zip(&self.held)
    }
}

/// What a device's host runs on: its home, network, disk, clock and USB
/// port, which outlive each run of the app.
#[derive(Clone, Copy)]
struct Parts<'a> {
    home: &'a Path,
    launcher: &'a Arc<Launcher>,
    disk: &'a Arc<FaultDisk<Full>>,
    clock: &'a Arc<Clock>,
    keys: &'a Arc<SoftwareKeys>,
}

/// One shared vault of the world.
struct WorldVault {
    /// The device that started it, which admits and removes its members.
    owner: usize,
    /// Every invitation into it the owner made.
    invitations: Vec<vor_crypto::pairing::Invitation>,
}

struct Sim {
    seed: Seed,
    devices: Vec<Device>,
    vaults: Vec<WorldVault>,
    network: Arc<MockNetwork>,
    runtime: tokio::runtime::Runtime,
    /// A device the person opened with its password that did not open.
    refused: Option<usize>,
    /// A device whose home broke the rule of what unlocks it.
    wrong_factor: Option<usize>,
    /// A device whose erased home still opened.
    erasure: Option<Violation>,
    /// The device that deleted each shared entry the world deleted.
    deleted_by: BTreeMap<String, usize>,
    /// A notice that was wrong as an action saw it.
    notice: Option<Violation>,
    /// A crossing between the vaults of one home, or a broken bound, as an
    /// action saw it.
    crossed: Option<Violation>,
}

fn password(index: usize) -> vor_keys::Password {
    vor_keys::Password::new(password_text(index)).expect("a password")
}

/// The password of device `index`'s home, as its person types it.
fn password_text(index: usize) -> String {
    format!("device {index} password")
}

fn request(value: serde_json::Value) -> Request {
    serde_json::from_value(value).expect("a valid request")
}

/// The keys of a directory's entries.
fn keys(entries: &serde_json::Value) -> BTreeSet<String> {
    entries
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["key"].as_str().map(str::to_owned))
        .collect()
}

/// The world vault a shared entry's name says it was saved in.
fn saved_in(key: &str) -> Option<usize> {
    key.split('-').nth(2)?.strip_prefix('v')?.parse().ok()
}

/// The revision of the newest entry in `entries`, by the name the sim gave
/// it, when it holds one plain value.
fn newest(entries: &serde_json::Value) -> Option<serde_json::Value> {
    entries
        .as_array()?
        .iter()
        .filter(|row| row["versions"][0]["kind"] == "value")
        .max_by_key(|row| {
            row["key"]
                .as_str()
                .and_then(|key| key.rsplit('-').next())
                .and_then(|count| count.parse::<u32>().ok())
        })
        .map(|row| row["versions"][0]["revision"].clone())
}

fn list(host: &Client) -> serde_json::Value {
    host.execute(Request::Read(vor_app::ReadRequest::List {
        since: vor_app::Since::new(),
    }))
    .map(|reply| serde_json::to_value(reply).expect("a reply"))
    .unwrap_or_default()
}

/// The shared vault at `place` as an open home's directory lists it.
fn part(listed: &serde_json::Value, place: u8) -> serde_json::Value {
    listed["shared"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|part| part["shared"] == place)
        .cloned()
        .unwrap_or_default()
}

/// How many shared vaults an open home's directory lists.
fn shared_count(listed: &serde_json::Value) -> usize {
    listed["shared"].as_array().map_or(0, Vec::len)
}

/// The network and Sync of every shared vault a directory lists but the
/// one at `place`.
fn others(listed: &serde_json::Value, place: u8) -> Vec<(serde_json::Value, serde_json::Value)> {
    listed["shared"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|part| part["shared"] != place)
        .map(|part| (part["connectivity"].clone(), part["sync"]["kind"].clone()))
        .collect()
}

/// The refusal of a home that already holds the most shared vaults.
fn cap_refusal() -> String {
    vor_vault::location::LocationError::TooManySharedVaults.to_string()
}

impl Sim {
    fn new(seed: Seed) -> Self {
        let mut runtime_seed = [0; 32];
        seed.stream("runtime").fill(&mut runtime_seed);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .rng_seed(tokio::runtime::RngSeed::from_bytes(&runtime_seed))
            .enable_time()
            .start_paused(true)
            .build()
            .expect("a runtime");
        let network = MockNetwork::builder()
            .publication(PUBLICATION)
            .entropy(seed.stream("network"))
            .build();
        let mut sim = Self {
            seed,
            devices: Vec::new(),
            vaults: Vec::new(),
            network,
            runtime,
            refused: None,
            wrong_factor: None,
            erasure: None,
            deleted_by: BTreeMap::new(),
            notice: None,
            crossed: None,
        };
        sim.add_device();
        sim.devices[0]
            .host
            .execute(request(serde_json::json!({
                "kind": "create", "password": "device 0 password",
            })))
            .expect("the owner creates the home");
        for vault in 0..FOUNDED_VAULTS {
            sim.create_shared(0);
            assert_eq!(
                sim.devices[0].place(vault),
                Some(u8::try_from(vault).expect("a place"))
            );
            // The founders' vaults go online whenever they open.
            sim.set_online_on_open(0, vault, true);
            sim.go_online(0, vault);
        }
        while sim.devices.len() < FOUNDERS {
            sim.until(
                |sim| (0..FOUNDED_VAULTS).all(|vault| sim.ready(0, vault)),
                "the owner's networks start",
            );
            sim.join(0);
            let joiner = sim.devices.len() - 1;
            for vault in 1..FOUNDED_VAULTS {
                sim.join_another(joiner, vault);
            }
            sim.until(
                |sim| {
                    for vault in 0..FOUNDED_VAULTS {
                        sim.sync(joiner, vault);
                    }
                    (0..FOUNDED_VAULTS).all(|vault| sim.vault_status(joiner, vault) == "unlocked")
                },
                "a founder joins",
            );
            for vault in 0..FOUNDED_VAULTS {
                sim.set_online_on_open(joiner, vault, true);
            }
        }
        sim
    }

    /// Send the network request `kind` naming device `index`'s copy of
    /// world vault `vault`, if its home holds it, and note a stray when the
    /// request changed any other shared vault's network or Sync.
    fn named(
        &mut self,
        index: usize,
        vault: usize,
        fields: serde_json::Value,
    ) -> Option<Result<Reply, vor_app::AppError>> {
        let device = &self.devices[index];
        if device.state != HomeState::Open {
            return None;
        }
        let place = device.place(vault)?;
        let mut sent = fields;
        sent["shared"] = serde_json::json!(place);
        let before = others(&list(&device.host), place);
        let reply = device.host.execute(request(sent));
        let after = list(&device.host);
        if after["status"] == "open" && others(&after, place) != before {
            self.crossed
                .get_or_insert(Violation::RequestStrayed { device: index });
        }
        Some(reply)
    }

    fn held_mut(&mut self, index: usize, vault: usize) -> Option<&mut Held> {
        self.devices[index]
            .held
            .iter_mut()
            .find(|held| held.vault == vault)
    }

    fn go_online(&mut self, index: usize, vault: usize) {
        let gone = self.named(index, vault, serde_json::json!({"kind": "go_online"}));
        if matches!(gone, Some(Ok(_))) {
            if let Some(held) = self.held_mut(index, vault) {
                held.wanted = Wanted::Online;
            }
        }
    }

    fn go_offline(&mut self, index: usize, vault: usize) {
        let gone = self.named(index, vault, serde_json::json!({"kind": "go_offline"}));
        if matches!(gone, Some(Ok(_))) {
            if let Some(held) = self.held_mut(index, vault) {
                held.wanted = Wanted::Offline;
            }
        }
    }

    fn sync(&mut self, index: usize, vault: usize) {
        let _ = self.named(index, vault, serde_json::json!({"kind": "sync"}));
    }

    fn set_online_on_open(&mut self, index: usize, vault: usize, enabled: bool) {
        let set = self.named(
            index,
            vault,
            serde_json::json!({"kind": "set_toggle", "setting": "online_on_open", "on": enabled}),
        );
        if matches!(set, Some(Ok(_))) {
            if let Some(held) = self.held_mut(index, vault) {
                held.online_on_open = enabled;
            }
        }
    }

    /// Move time a second at a time until `done`, for at most an hour.
    fn until(&mut self, mut done: impl FnMut(&mut Self) -> bool, what: &str) {
        for _ in 0..3600 {
            if done(self) {
                return;
            }
            self.advance(Duration::from_secs(1));
        }
        panic!("{what}: not within an hour");
    }

    fn add_device(&mut self) -> usize {
        let index = self.devices.len();
        let clock = Arc::new(Clock::new(
            self.devices
                .first()
                .map_or_else(vor_test_fixtures::clock, |owner| owner.clock.clone())
                .now(),
        ));
        let launcher = Launcher::new(&self.network, index);
        let disk = Arc::new(FaultDisk::new(Full::default()));
        let home = tempfile::tempdir().expect("a home");
        let keys = Arc::new(SoftwareKeys::default());
        let parts = Parts {
            home: home.path(),
            launcher: &launcher,
            disk: &disk,
            clock: &clock,
            keys: &keys,
        };
        let host = self.host(index, parts, 0);
        self.devices.push(Device {
            host,
            launcher,
            disk,
            clock,
            home,
            state: HomeState::Open,
            held: Vec::new(),
            restarts: 0,
            writes: 0,
            private_writes: 0,
            erased: BTreeSet::new(),
            erased_versions: BTreeSet::new(),
            keys,
            enrolled: Vec::new(),
            recovery: None,
            keyed: false,
        });
        index
    }

    fn host(&self, index: usize, parts: Parts<'_>, restarts: u32) -> Client {
        let Parts {
            home,
            launcher,
            disk,
            clock,
            keys,
        } = parts;
        let host = NativeHost::new(
            home.to_owned(),
            self.runtime.handle().clone(),
            launcher.clone(),
            vor_test_fixtures::provider(
                self.seed.0,
                &format!("device-{index}-run-{restarts}"),
                clock,
            ),
        )
        .with_disk(disk.clone())
        .and_then(|host| host.with_pool(Arc::new(SerialPool)))
        .and_then(|host| host.with_authenticator(keys.clone()))
        .expect("a fresh host");
        Client {
            host,
            runtime: self.runtime.handle().clone(),
        }
    }

    fn device(&self, index: u8) -> Option<usize> {
        let index = usize::from(index);
        (index < self.devices.len()).then_some(index)
    }

    /// Run every ready task until the runtime is idle.
    fn settle_tasks(&self) {
        self.runtime
            .block_on(async { tokio::time::sleep(Duration::from_nanos(1)).await });
    }

    /// Each owner compares and approves every device that joins its vault.
    fn approve_joins(&self) {
        let _entered = self.runtime.enter();
        for (vault, world) in self.vaults.iter().enumerate() {
            let owner = &self.devices[world.owner];
            let Some(place) = owner.place(vault) else {
                continue;
            };
            for (index, joiner) in self.devices.iter().enumerate() {
                if index != world.owner && joiner.place(vault).is_some() {
                    approval::compare_and_approve(
                        &owner.host.host,
                        shared_ref(place),
                        &joiner.host.host,
                        &password_text(world.owner),
                    );
                }
            }
        }
    }

    fn advance(&mut self, total: Duration) {
        for _ in 0..total.as_secs() {
            // Simulated owner action, separate from the network's admission path.
            self.approve_joins();
            for device in &self.devices {
                assert!(device.clock.advance(Duration::from_secs(1)));
            }
            self.runtime
                .block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
        }
    }

    /// The state of device `index`'s home.
    fn home_status(&self, index: usize) -> String {
        list(&self.devices[index].host)["status"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    /// Device `index`'s copy of world vault `vault`, as its open home lists
    /// it.
    fn part_of(&self, index: usize, vault: usize) -> serde_json::Value {
        self.devices[index]
            .place(vault)
            .map(|place| part(&list(&self.devices[index].host), place))
            .unwrap_or_default()
    }

    fn vault_status(&self, index: usize, vault: usize) -> String {
        self.part_of(index, vault)["status"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    fn connectivity(&self, index: usize, vault: usize) -> serde_json::Value {
        self.part_of(index, vault)["connectivity"].clone()
    }

    fn ready(&self, index: usize, vault: usize) -> bool {
        self.connectivity(index, vault)["kind"] == "ready"
    }

    fn entries(&self, index: usize, vault: usize) -> BTreeSet<String> {
        keys(&self.part_of(index, vault)["entries"])
    }

    fn private_entries(&self, index: usize) -> BTreeSet<String> {
        keys(&list(&self.devices[index].host)["private"]["entries"])
    }

    /// The device's entries of world vault `vault` as it lists them.
    fn rows(&self, index: usize, vault: usize) -> Vec<serde_json::Value> {
        self.part_of(index, vault)["entries"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    fn delete(&mut self, index: usize, vault: usize) {
        let Some(place) = self.devices[index].place(vault) else {
            return;
        };
        let Some(row) = self.rows(index, vault).into_iter().find(|row| {
            row["versions"]
                .as_array()
                .is_some_and(|versions| versions.iter().all(|version| version["kind"] != "deleted"))
        }) else {
            return;
        };
        let deleted = self.devices[index].host.execute(request(serde_json::json!({
            "kind": "delete", "vault": {"shared": place}, "key": row["key"], "expected": row["revisions"],
        })));
        if deleted.is_ok() {
            if let Some(key) = row["key"].as_str() {
                self.deleted_by.insert(key.to_owned(), index);
            }
        }
    }

    fn erase(&mut self, index: usize, vault: usize) {
        let Some(place) = self.devices[index].place(vault) else {
            return;
        };
        let Some(row) = self.rows(index, vault).into_iter().next() else {
            return;
        };
        let erased = self.devices[index].host.execute(request(serde_json::json!({
            "kind": "erase", "vault": {"shared": place}, "key": row["key"], "expected": row["revisions"],
        })));
        if erased.is_ok() {
            let device = &mut self.devices[index];
            if let Some(key) = row["key"].as_str() {
                device.erased.insert(key.to_owned());
            }
            device.erased_versions.extend(
                row["revisions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|revision| revision.as_str().map(str::to_owned)),
            );
        }
    }

    fn keep_history(&mut self, index: usize, vault: usize) {
        let Some(place) = self.devices[index].place(vault) else {
            return;
        };
        let rows = self.rows(index, vault);
        let host = &self.devices[index].host;
        if let Some(row) = rows.iter().find(|row| row["notice"].is_null()) {
            let kept = host.execute(request(serde_json::json!({
                "kind": "keep_history", "vault": {"shared": place}, "key": row["key"], "expected": row["revisions"],
            })));
            if kept.err().map(|error| error.to_string()).as_deref()
                != Some("Nobody else deleted this entry, so there is no deletion to keep.")
            {
                self.notice
                    .get_or_insert(Violation::NoticeRefusal { device: index });
            }
        }
        let Some(row) = rows.iter().find(|row| !row["notice"].is_null()) else {
            return;
        };
        let kept = host.execute(request(serde_json::json!({
            "kind": "keep_history", "vault": {"shared": place}, "key": row["key"], "expected": row["revisions"],
        })));
        let still = self
            .rows(index, vault)
            .iter()
            .any(|other| other["key"] == row["key"] && !other["notice"].is_null());
        if kept.is_ok() && still {
            self.notice
                .get_or_insert(Violation::WrongNotice { device: index });
        }
    }

    /// Whether every notice a shared vault `listed` of device `index` shows
    /// is a deletion by another device, and no version it erased shows.
    fn notices_and_erasures(
        &self,
        index: usize,
        listed: &serde_json::Value,
    ) -> Result<(), Violation> {
        let this = listed["this_device"].clone();
        for row in listed["entries"].as_array().into_iter().flatten() {
            let key = row["key"].as_str().unwrap_or_default();
            if row["revisions"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|revision| {
                    revision.as_str().is_some_and(|revision| {
                        self.devices[index].erased_versions.contains(revision)
                    })
                })
            {
                return Err(Violation::ErasedShown { device: index });
            }
            if row["notice"].is_null() {
                continue;
            }
            let deleted = row["versions"].as_array().is_some_and(|versions| {
                versions.iter().all(|version| version["kind"] == "deleted")
            });
            if !deleted || self.deleted_by.get(key) == Some(&index) || row["notice"]["by"] == this {
                return Err(Violation::WrongNotice { device: index });
            }
        }
        Ok(())
    }

    fn write_private(&mut self, index: usize) {
        let device = &mut self.devices[index];
        let written = device.host.execute(request(serde_json::json!({
            "kind": "set_value", "vault": "private",
            "key": format!("device-{index}-private-{}", device.private_writes),
            "value": vor_test_fixtures::entry::secret([("notes", serde_json::json!(format!("private password {} of device {index}", device.private_writes)))]),
            "expected": [],
        })));
        if written.is_ok() {
            device.private_writes += 1;
        }
    }

    /// Copy the newest entry the private vault lists into world vault
    /// `vault`, under a name of its own there.
    fn copy_to_shared(&mut self, index: usize, vault: usize) {
        let Some(place) = self.devices[index].place(vault) else {
            return;
        };
        let reply = list(&self.devices[index].host);
        let Some(revision) = newest(&reply["private"]["entries"]) else {
            return;
        };
        let device = &mut self.devices[index];
        let copied = device.host.execute(request(serde_json::json!({
            "kind": "copy_entry", "from": "private", "to": {"shared": place}, "revision": revision,
            "key": format!("device-{index}-v{vault}-{}", device.writes), "expected": [],
        })));
        if copied.is_ok() {
            device.writes += 1;
        }
    }

    /// Copy the first password world vault `vault` lists into the private
    /// vault, under a name of its own there.
    fn copy_to_private(&mut self, index: usize, vault: usize) {
        let Some(place) = self.devices[index].place(vault) else {
            return;
        };
        let Some(revision) = self
            .rows(index, vault)
            .iter()
            .flat_map(|row| row["versions"].as_array().into_iter().flatten())
            .find(|version| version["kind"] == "value")
            .map(|version| version["revision"].clone())
        else {
            return;
        };
        let device = &mut self.devices[index];
        let copied = device.host.execute(request(serde_json::json!({
            "kind": "copy_entry", "from": {"shared": place}, "to": "private", "revision": revision,
            "key": format!("device-{index}-private-{}", device.private_writes), "expected": [],
        })));
        if copied.is_ok() {
            device.private_writes += 1;
        }
    }

    /// Whether a private entry shows where it must not: in any shared
    /// vault, or in a private vault other than its own device's.
    fn private_leaked(&self, index: usize, listed: &serde_json::Value) -> bool {
        let private = |name: &str| name.contains("-private-");
        // Search reads key paths, so a private name a shared vault held
        // would show there too.
        let found = self.devices[index].host.execute(request(serde_json::json!({
            "kind": "search", "query": "-private-",
        })));
        let searched = matches!(&found, Ok(Reply::Matches { sections }) if sections
            .iter()
            .any(|section| section.vault != vor_app::VaultName::Private && !section.keys.is_empty()));
        searched
            || listed["shared"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|part| keys(&part["entries"]).iter().any(|name| private(name)))
            || keys(&listed["private"]["entries"])
                .iter()
                .any(|name| private(name) && !name.starts_with(&format!("device-{index}-private-")))
    }

    /// Whether every network the device launched was one of its shared
    /// vaults'.
    fn launched_only_shared(&self, index: usize) -> bool {
        self.devices[index]
            .launcher
            .launched
            .lock()
            .expect("the launch record")
            .iter()
            .all(|state| place_of(state).is_some())
    }

    fn write(&mut self, index: usize, vault: usize) {
        let Some(place) = self.devices[index].place(vault) else {
            return;
        };
        let device = &mut self.devices[index];
        let written = device.host.execute(request(serde_json::json!({
            "kind": "set_value", "vault": {"shared": place},
            "key": format!("device-{index}-v{vault}-{}", device.writes),
            "value": vor_test_fixtures::entry::secret([("notes", serde_json::json!(format!("password {} of device {index}", device.writes)))]), "expected": [],
        })));
        if written.is_ok() {
            device.writes += 1;
        }
    }

    fn share_file(&mut self, index: usize, vault: usize) {
        let Some(place) = self.devices[index].place(vault) else {
            return;
        };
        let device = &mut self.devices[index];
        let source = device
            .home
            .path()
            .join(format!("file-{}.bin", device.writes));
        std::fs::write(&source, vec![7; SOURCE_BYTES]).expect("a source file");
        let shared = device.host.execute(request(serde_json::json!({
            "kind":"set_value", "vault": {"shared": place},
            "key": format!("device-{index}-v{vault}-file-{}", device.writes),
            "value": vor_test_fixtures::entry::secret_text(&[]), "attach": [{"field": "file", "source": source}], "expected": [],
        })));
        if shared.is_ok() {
            device.writes += 1;
        }
    }

    fn lock(&mut self, index: usize) {
        let device = &mut self.devices[index];
        if device.state == HomeState::Open
            && device
                .host
                .execute(Request::Session(vor_app::SessionRequest::Lock {}))
                .is_ok()
        {
            device.state = HomeState::Locked;
        }
    }

    /// Open the home with its password and, once it has a second way in,
    /// the key plugged in or the recovery code. A home with neither at
    /// hand stays locked.
    fn open(&mut self, index: usize) {
        if self.devices[index].state == HomeState::Erased {
            if self.opens(index, password(index)).is_ok() {
                self.erasure
                    .get_or_insert(Violation::ErasedReadable { device: index });
            }
            return;
        }
        if self.devices[index].state != HomeState::Locked {
            return;
        }
        let opened =
            self.devices[index]
                .host
                .execute(Request::Session(vor_app::SessionRequest::Open {
                    password: password(index),
                }));
        let device = &self.devices[index];
        let status =
            opened.map(|reply| serde_json::to_value(reply).expect("a reply")["status"].clone());
        let opened = match status {
            Ok(status) if status == "needs_factor" && device.keyed => {
                let by_key = device
                    .host
                    .execute(request(serde_json::json!({"kind": "unlock_with_key"})));
                let by_code = || {
                    device.recovery.as_ref().map(|code| {
                        device
                            .host
                            .execute(request(serde_json::json!({
                                "kind": "unlock_with_recovery_code", "recovery_code": code,
                            })))
                            .map(drop)
                    })
                };
                match by_key.map(drop).or_else(|_| by_code().unwrap_or(Ok(()))) {
                    Ok(()) if self.home_status(index) == "open" => Ok(()),
                    Ok(()) => {
                        // Neither a key of this home nor its recovery code is at hand.
                        let _ = device
                            .host
                            .execute(Request::Session(vor_app::SessionRequest::Lock {}));
                        return;
                    }
                    Err(error) => Err(error),
                }
            }
            Ok(status) if (status == "needs_factor") != device.keyed => {
                self.wrong_factor.get_or_insert(index);
                return;
            }
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        };
        let device = &mut self.devices[index];
        device.state = HomeState::Open;
        for held in &mut device.held {
            held.wanted = if held.online_on_open {
                Wanted::Online
            } else {
                Wanted::Offline
            };
        }
        if opened.is_err() {
            self.refused.get_or_insert(index);
        }
    }

    /// The person's own key `key` for device `index`: a seed only it has.
    fn key(index: usize, key: u8) -> SoftwareKey {
        let mut seed = [key; 32];
        seed[0] = u8::try_from(index).expect("a few devices");
        SoftwareKey::new(seed, None)
    }

    fn plug(&self, index: usize, key: u8) {
        let device = &self.devices[index];
        if key <= 2 {
            device.keys.plug(Self::key(index, key));
        } else {
            device.keys.unplug();
        }
    }

    /// Record what unlocks the home, from a reply that says so.
    fn protection(&mut self, index: usize, reply: &serde_json::Value) {
        self.devices[index].keyed = reply["protection"]["unlock"] == "password_and_factor";
    }

    fn add_key(&mut self, index: usize, key: u8) {
        let key = key % 2;
        if self.home_status(index) != "open" {
            return;
        }
        self.plug(index, key);
        let added = self.devices[index].host.execute(request(serde_json::json!({
            "kind": "add_security_key", "password": format!("device {index} password"),
            "name": format!("key {key}"),
        })));
        if let Ok(reply) = added {
            let reply = serde_json::to_value(reply).expect("a reply");
            self.devices[index].enrolled.push(key);
            self.protection(index, &reply);
        }
    }

    fn remove_key(&mut self, index: usize) {
        let Some(&first) = self.devices[index].enrolled.first() else {
            return;
        };
        if self.home_status(index) != "open" {
            return;
        }
        let reply = list(&self.devices[index].host);
        let Some(id) = reply["protection"]["keys"][0]["id"]
            .as_str()
            .map(str::to_owned)
        else {
            return;
        };
        let removed = self.devices[index].host.execute(request(serde_json::json!({
            "kind": "remove_security_key", "password": format!("device {index} password"),
            "key": id,
        })));
        if let Ok(reply) = removed {
            let reply = serde_json::to_value(reply).expect("a reply");
            let device = &mut self.devices[index];
            device.enrolled.retain(|key| *key != first);
            self.protection(index, &reply);
        }
    }

    fn recovery_code(&mut self, index: usize) {
        if self.home_status(index) != "open" {
            return;
        }
        let made = self.devices[index].host.execute(request(serde_json::json!({
            "kind": "create_recovery_code", "password": format!("device {index} password"),
        })));
        if let Ok(Reply::RecoveryCode { recovery_code }) = made {
            self.devices[index].recovery = Some(recovery_code.to_string());
            let reply = list(&self.devices[index].host);
            self.protection(index, &reply);
        }
    }

    /// The process dies with every Tor client of its vaults, and the person
    /// opens the home again in a new one.
    fn restart(&mut self, index: usize) {
        for node in nodes(index) {
            self.network.kill(node);
        }
        let device = &self.devices[index];
        let restarts = device.restarts + 1;
        let parts = Parts {
            home: device.home.path(),
            launcher: &device.launcher,
            disk: &device.disk,
            clock: &device.clock,
            keys: &device.keys,
        };
        let host = self.host(index, parts, restarts);
        let device = &mut self.devices[index];
        drop(std::mem::replace(&mut device.host, host));
        device.restarts = restarts;
        if device.state != HomeState::Erased {
            device.state = HomeState::Locked;
        }
        self.settle_tasks();
        self.open(index);
    }

    fn kill_network(&self, index: usize, vault: usize) {
        if let Some(place) = self.devices[index].place(vault) {
            self.network.kill(node(index, place));
        }
    }

    fn refuse_host(&self, index: usize) {
        for node in nodes(index) {
            self.network.refuse(Launches::On(node));
        }
    }

    fn damage_files(&mut self, index: usize) {
        self.lock(index);
        if self.devices[index].state != HomeState::Locked {
            return;
        }
        // A device whose password opens no home yet has nothing to damage.
        let _ = vor_test_fixtures::faults::damage_file_state(
            &self.devices[index].home.path().join(".vor"),
            &password(index),
        );
    }

    /// The database of every shared vault in device `index`'s home.
    fn vault_databases(&self, index: usize) -> Vec<PathBuf> {
        std::fs::read_dir(self.devices[index].home.path().join(".vor"))
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .flat_map(|entry| {
                SharedSlot::all()
                    .map(move |slot| entry.path().join(vor_vault::layout::shared_database(slot)))
            })
            .filter(|database| database.is_file())
            .collect()
    }

    /// Note a crossing when `invitation`, into world vault `vault`, shares
    /// a vault, device, address or Noise key with an invitation into
    /// another vault, or names another vault or owner device than an
    /// earlier invitation into its own.
    fn record_invitation(&mut self, vault: usize, invitation: &str) {
        let Ok(invitation) = vor_crypto::pairing::Invitation::decode(invitation) else {
            self.crossed
                .get_or_insert(Violation::InvitationCrossed { vault });
            return;
        };
        let owner = invitation.committer();
        let crossed = self.vaults.iter().enumerate().any(|(other, world)| {
            world.invitations.iter().any(|known| {
                let theirs = known.committer();
                if other == vault {
                    known.group() != invitation.group() || theirs.device() != owner.device()
                } else {
                    known.group() == invitation.group()
                        || theirs.device() == owner.device()
                        || theirs.address() == owner.address()
                        || theirs.noise() == owner.noise()
                }
            })
        });
        if crossed {
            self.crossed
                .get_or_insert(Violation::InvitationCrossed { vault });
        }
        if let Some(world) = self.vaults.get_mut(vault) {
            world.invitations.push(invitation);
        }
    }

    /// A fresh invitation into world vault `vault` from its owner, while
    /// the owner's copy of it is online.
    fn invite(&mut self, vault: usize) -> Option<String> {
        let owner = self.vaults.get(vault)?.owner;
        let shared = self.named(
            owner,
            vault,
            serde_json::json!({"kind": "share", "access": "read_write"}),
        );
        let Some(Ok(Reply::Invitation { invitation, .. })) = shared else {
            return None;
        };
        let invitation = invitation.to_string();
        self.record_invitation(vault, &invitation);
        Some(invitation)
    }

    /// A new device joins world vault `vault`.
    fn join(&mut self, vault: usize) {
        if self.devices.len() >= MOST_DEVICES {
            return;
        }
        let Some(invitation) = self.invite(vault) else {
            return;
        };
        let index = self.add_device();
        self.devices[index]
            .host
            .execute(request(serde_json::json!({
                "kind": "create", "password": format!("device {index} password"),
            })))
            .expect("a new home");
        self.devices[index]
            .host
            .execute(request(serde_json::json!({
                "kind": "join", "invitation": invitation,
            })))
            .expect("a joining vault");
        self.devices[index].held.push(Held::joined(vault));
    }

    /// Device `index`, whose home is open, joins world vault `vault` as
    /// well: at the next place of its home, or, once the home holds the
    /// most shared vaults, refused plainly with nothing added.
    fn join_another(&mut self, index: usize, vault: usize) {
        let device = &self.devices[index];
        if device.state != HomeState::Open
            || device.place(vault).is_some()
            || self.home_status(index) != "open"
        {
            return;
        }
        let Some(invitation) = self.invite(vault) else {
            return;
        };
        let device = &self.devices[index];
        let before = device.held.len();
        let joined = device.host.execute(request(serde_json::json!({
            "kind": "join", "invitation": invitation,
        })));
        let after = shared_count(&list(&device.host));
        if self.added_within_bound(index, before, after, joined.map(drop)) {
            self.devices[index].held.push(Held::joined(vault));
        }
    }

    /// Whether a request to add a shared vault to device `index`'s home,
    /// which held `before` and lists `after` since, added one; noting a
    /// broken bound: a full home must refuse in its own words and add
    /// nothing, and one below the bound adds one vault or none.
    fn added_within_bound(
        &mut self,
        index: usize,
        before: usize,
        after: usize,
        added: Result<(), vor_app::AppError>,
    ) -> bool {
        let full = before == usize::from(MAX_SHARED_VAULTS);
        match added {
            Ok(()) if !full && after == before + 1 => true,
            Err(error) if full && after == before && error.to_string() == cap_refusal() => false,
            Err(_) if !full && after == before => false,
            _ => {
                self.crossed
                    .get_or_insert(Violation::CapBroken { device: index });
                false
            }
        }
    }

    /// Device `index` starts a new shared vault, which it owns: offline, at
    /// the next place of its home.
    fn create_shared(&mut self, index: usize) {
        if self.devices[index].state != HomeState::Open || self.home_status(index) != "open" {
            return;
        }
        let device = &self.devices[index];
        let before = device.held.len();
        let started = device
            .host
            .execute(request(serde_json::json!({"kind": "create_shared"})));
        let after = shared_count(&list(&device.host));
        if self.added_within_bound(index, before, after, started.map(drop)) {
            let vault = self.vaults.len();
            self.vaults.push(WorldVault {
                owner: index,
                invitations: Vec::new(),
            });
            self.devices[index].held.push(Held::started(vault));
        }
    }

    /// Device `index` starts shared vaults until its home holds the most
    /// one home keeps, then asks for one more.
    fn fill_home(&mut self, index: usize) {
        for _ in self.devices[index].held.len()..=usize::from(MAX_SHARED_VAULTS) {
            self.create_shared(index);
        }
    }

    /// The owner of world vault `vault` removes device `index` from it,
    /// while nobody else is removed from it or erased with it.
    fn remove(&mut self, index: usize, vault: usize) {
        let Some(owner) = self.vaults.get(vault).map(|world| world.owner) else {
            return;
        };
        let (Some(place), Some(owner_place)) = (
            self.devices[index].place(vault),
            self.devices[owner].place(vault),
        ) else {
            return;
        };
        let gone = |device: &Device| {
            device.held.iter().any(|held| {
                held.vault == vault
                    && (held.standing == Standing::Removed || device.state == HomeState::Erased)
            })
        };
        if index == owner
            || self.devices.iter().any(gone)
            || self.vault_status(index, vault) != "unlocked"
        {
            return;
        }
        let Ok(reply) = self.devices[index].host.execute(request(
            serde_json::json!({"kind": "members", "shared": place}),
        )) else {
            return;
        };
        let local = serde_json::to_value(reply).expect("a reply")["membership"]["local"].clone();
        let Some(Ok(requested)) = self.named(
            owner,
            vault,
            serde_json::json!({"kind": "request_removal", "device": local}),
        ) else {
            return;
        };
        let requested = serde_json::to_value(requested).expect("a reply");
        let Some(pending) = requested["membership"]["pending"]
            .as_array()
            .and_then(|pending| pending.iter().find(|removal| removal["device"] == local))
        else {
            return;
        };
        let host = &self.devices[owner].host;
        let approved = host
            .execute(request(serde_json::json!({
                "kind": "approve_removal", "shared": owner_place, "request": pending["request"],
            })))
            .and_then(|reply| approval::approve_shown(&host.host, reply, &password_text(owner)));
        if approved.is_ok() {
            self.devices[index].held[usize::from(place)].standing = Standing::Removed;
        }
    }

    fn fail_services(&self, index: usize) {
        for node in nodes(index) {
            for address in self.network.hosted_by(node) {
                self.network.fail_service(address);
            }
        }
    }

    /// The devices still in world vault `vault` whose person keeps its home.
    fn members(&self, vault: usize) -> Vec<usize> {
        (0..self.devices.len())
            .filter(|index| self.devices[*index].member_of(vault))
            .collect()
    }

    /// `text` typed where device `index` asks for its password.
    fn opens(&self, index: usize, text: vor_keys::Password) -> Result<Reply, vor_app::AppError> {
        self.devices[index]
            .host
            .execute(Request::Session(vor_app::SessionRequest::Open {
                password: text,
            }))
    }

    /// The person forgets the home on this device, with its password, once
    /// the owner of each vault it holds removed it, which it is never told,
    /// and the person took each offline. A device that owns a vault keeps
    /// its home, since every other device joins that vault through it.
    fn forget(&mut self, index: usize) {
        if self.devices[index].state != HomeState::Open
            || self.vaults.iter().any(|world| world.owner == index)
        {
            return;
        }
        for place in 0..self.devices[index].held.len() {
            let vault = self.devices[index].held[place].vault;
            if self.devices[index].held[place].standing == Standing::Member {
                self.remove(index, vault);
            }
            if self.devices[index].held[place].standing != Standing::Removed {
                return;
            }
            self.go_offline(index, vault);
        }
        if self.devices[index]
            .host
            .execute(request(serde_json::json!({
                "kind": "forget_home", "password": format!("device {index} password"),
            })))
            .is_ok()
        {
            self.devices[index].state = HomeState::Erased;
        }
    }

    /// Whether every header left in device `index`'s Vor folder is zeros,
    /// as an erasure leaves one before it removes it.
    fn headers_destroyed(&self, index: usize) -> bool {
        std::fs::read_dir(self.devices[index].home.path().join(".vor"))
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .flat_map(|entry| ["0", "1"].map(|name| entry.path().join(name)))
            .filter_map(|header| std::fs::read(header).ok())
            .all(|bytes| bytes.iter().all(|byte| *byte == 0))
    }

    /// Whether every member of every vault lists it unlocked and synced,
    /// and holds what its owner holds.
    fn settled(&self) -> bool {
        (0..self.vaults.len()).all(|vault| {
            let members = self.members(vault);
            members.iter().all(|index| {
                let listed = self.part_of(*index, vault);
                listed["status"] == "unlocked"
                    && (listed["sync"]["kind"] == "synced"
                        || (members.len() == 1 && listed["sync"]["kind"] == "no_peers"))
                    && self.agrees(vault, self.vaults[vault].owner, *index)
            })
        })
    }

    /// The first member, of any vault, whose network is not ready, or else
    /// the first that does not hold what its vault's owner holds.
    fn straggler(&self) -> Violation {
        let members: Vec<(usize, usize)> = (0..self.vaults.len())
            .flat_map(|vault| {
                self.members(vault)
                    .into_iter()
                    .map(move |index| (vault, index))
            })
            .collect();
        if let Some(&(_, device)) = members
            .iter()
            .find(|(vault, index)| !self.ready(*index, *vault))
        {
            return Violation::NetworkDown { device };
        }
        let device = members
            .iter()
            .find(|(vault, index)| !self.agrees(*vault, self.vaults[*vault].owner, *index))
            .map_or(0, |(_, index)| *index);
        Violation::Unsettled { device }
    }

    /// Heal every fault, open every home, and press Sync on every member of
    /// every vault until each holds what the others wrote.
    fn settle(&mut self) -> Result<(), Violation> {
        self.network.heal_all();
        for device in &self.devices {
            device.launcher.release.send_replace(true);
            device.disk.full.store(false, Ordering::SeqCst);
        }
        for index in 0..self.devices.len() {
            let vaults: Vec<usize> = (0..self.vaults.len())
                .filter(|vault| self.devices[index].member_of(*vault))
                .collect();
            if vaults.is_empty() {
                continue;
            }
            // The person finds one of the home's keys.
            if let Some(&key) = self.devices[index].enrolled.first() {
                self.plug(index, key);
            }
            self.open(index);
            for vault in vaults {
                self.go_online(index, vault);
            }
        }
        vor_sim::World::check(self)?;
        let mut waited = Duration::ZERO;
        while !self.settled() {
            if waited >= SETTLE {
                return Err(self.straggler());
            }
            for vault in 0..self.vaults.len() {
                for index in self.members(vault) {
                    self.sync(index, vault);
                }
            }
            self.advance(Duration::from_secs(60));
            waited += Duration::from_secs(60);
        }
        self.advance(ADDRESS_SETTLE + PUBLICATION * 2);
        for index in 0..self.devices.len() {
            let folder = self.devices[index].home.path().join(".vor");
            if self.devices[index].state == HomeState::Erased
                && std::fs::read_dir(folder).is_ok_and(|mut entries| entries.next().is_some())
            {
                return Err(Violation::ErasedReadable { device: index });
            }
        }
        for vault in 0..self.vaults.len() {
            let members = self.members(vault);
            // A member alone in the vault hosts no member address.
            let address = if members.len() == 1 {
                "alone"
            } else {
                "reachable"
            };
            for index in members {
                if self.connectivity(index, vault)
                    != serde_json::json!({"kind": "ready", "address": address})
                {
                    return Err(Violation::StatusStuck { device: index });
                }
            }
        }
        Ok(())
    }

    /// Whether devices `a` and `b` list the same entries of world vault
    /// `vault` but the ones either erased from itself and lists no newer
    /// version of.
    fn agrees(&self, vault: usize, a: usize, b: usize) -> bool {
        let without = |index: usize, other: usize| -> BTreeSet<String> {
            let gone: BTreeSet<String> = self.devices[other]
                .erased
                .difference(&self.entries(other, vault))
                .cloned()
                .collect();
            self.entries(index, vault)
                .difference(&gone)
                .cloned()
                .collect()
        };
        without(a, b) == without(b, a)
    }

    /// Every password the private vault and each shared vault device
    /// `index` is a member of lists reveals.
    fn passwords_readable(&self, index: usize, listed: &serde_json::Value) -> bool {
        let host = &self.devices[index].host;
        let readable = |vault: serde_json::Value, entries: &serde_json::Value| {
            entries
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|row| row["versions"].as_array().into_iter().flatten())
                .filter(|version| version["kind"] == "value")
                .all(|version| {
                    matches!(
                        host.execute(request(serde_json::json!({
                            "kind": "entry", "vault": vault.clone(), "revision": version["revision"],
                        }))),
                        Ok(Reply::Entry { .. })
                    )
                })
        };
        self.devices[index].places().all(|(place, held)| {
            let shared = part(listed, place);
            held.standing == Standing::Removed
                || shared["status"] != "unlocked"
                || readable(serde_json::json!({"shared": place}), &shared["entries"])
        }) && readable(serde_json::json!("private"), &listed["private"]["entries"])
    }

    /// Whether every shared vault `listed` of device `index` lists only
    /// entries saved in it.
    fn entries_stay(
        index: usize,
        held: &Held,
        listed: &serde_json::Value,
    ) -> Result<(), Violation> {
        if keys(&listed["entries"])
            .iter()
            .all(|key| saved_in(key) == Some(held.vault))
        {
            Ok(())
        } else {
            Err(Violation::EntryLeaked {
                device: index,
                vault: held.vault,
            })
        }
    }

    /// Whether no device key is this device in two vaults, and no vault
    /// lists as its member a device of another.
    fn devices_apart(&self, listings: &[serde_json::Value]) -> Result<(), Violation> {
        let mut vault_of: BTreeMap<String, usize> = BTreeMap::new();
        for (index, device) in self.devices.iter().enumerate() {
            for (place, held) in device.places() {
                let Some(this) = part(&listings[index], place)["this_device"]
                    .as_str()
                    .map(str::to_owned)
                else {
                    continue;
                };
                if vault_of
                    .insert(this, held.vault)
                    .is_some_and(|vault| vault != held.vault)
                {
                    return Err(Violation::DeviceShared { device: index });
                }
            }
        }
        for (index, device) in self.devices.iter().enumerate() {
            for (place, held) in device.places() {
                let listed = part(&listings[index], place);
                let crossed = listed["member_devices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                    .any(|member| {
                        vault_of
                            .get(member)
                            .is_some_and(|vault| *vault != held.vault)
                    });
                if crossed {
                    return Err(Violation::MemberLeaked { device: index });
                }
            }
        }
        Ok(())
    }

    /// Whether no address is hosted for two vaults, and each invitation's
    /// address only by its own vault's network on its owner's device.
    fn addresses_apart(&self) -> Result<(), Violation> {
        let mut vault_of = BTreeMap::new();
        for (index, device) in self.devices.iter().enumerate() {
            for (place, held) in device.places() {
                for address in self.network.hosted_by(node(index, place)) {
                    if vault_of
                        .insert(address, held.vault)
                        .is_some_and(|vault| vault != held.vault)
                    {
                        return Err(Violation::AddressShared { device: index });
                    }
                }
            }
        }
        for (vault, world) in self.vaults.iter().enumerate() {
            let home = self.devices[world.owner]
                .place(vault)
                .map(|place| node(world.owner, place));
            for invitation in &world.invitations {
                let address = invitation.committer().address();
                for index in 0..self.devices.len() {
                    if nodes(index).any(|node| {
                        Some(node) != home && self.network.hosted_by(node).contains(&address)
                    }) {
                        return Err(Violation::AddressShared { device: index });
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether the open home of device `index`, listed as `listed`, keeps
    /// each of its shared vaults as the person left it.
    fn open_vaults_hold(&self, index: usize, listed: &serde_json::Value) -> Result<(), Violation> {
        let device = &self.devices[index];
        if listed["status"] == "open" && !self.passwords_readable(index, listed) {
            return Err(Violation::PasswordUnreadable { device: index });
        }
        for (place, held) in device.places() {
            let shared = part(listed, place);
            if held.standing == Standing::Member {
                self.notices_and_erasures(index, &shared)?;
                Self::entries_stay(index, held, &shared)?;
            }
            let hosting = !self.network.hosted_by(node(index, place)).is_empty();
            if held.wanted == Wanted::Offline
                && (hosting
                    || device.launcher.awake(place)
                    || shared["connectivity"]["kind"] != "offline")
            {
                return Err(Violation::OfflineButOnline { device: index });
            }
        }
        Ok(())
    }

    fn act(&mut self, action: &Action) -> Result<(), Violation> {
        let target = action.device().and_then(|device| self.device(device));
        match (action, target) {
            (Action::Advance { seconds }, _) => {
                self.advance(Duration::from_secs(u64::from(*seconds)));
            }
            (Action::Write { vault, .. }, Some(index)) => self.write(index, usize::from(*vault)),
            (Action::WritePrivate { .. }, Some(index)) => self.write_private(index),
            (Action::CopyToShared { vault, .. }, Some(index)) => {
                self.copy_to_shared(index, usize::from(*vault));
            }
            (Action::CopyToPrivate { vault, .. }, Some(index)) => {
                self.copy_to_private(index, usize::from(*vault));
            }
            (Action::ShareFile { vault, .. }, Some(index)) => {
                self.share_file(index, usize::from(*vault));
            }
            (Action::Sync { vault, .. }, Some(index)) => self.sync(index, usize::from(*vault)),
            (Action::Lock { .. }, Some(index)) => self.lock(index),
            (Action::Open { .. }, Some(index)) => self.open(index),
            (Action::GoOnline { vault, .. }, Some(index)) => {
                self.go_online(index, usize::from(*vault));
            }
            (Action::GoOffline { vault, .. }, Some(index)) => {
                self.go_offline(index, usize::from(*vault));
            }
            (Action::SetOnlineOnOpen { vault, enabled, .. }, Some(index)) => {
                self.set_online_on_open(index, usize::from(*vault), *enabled);
            }
            (Action::Hold { .. }, Some(index)) => {
                self.devices[index].launcher.release.send_replace(false);
            }
            (Action::Release { .. }, Some(index)) => {
                self.devices[index].launcher.release.send_replace(true);
            }
            (Action::KillNetwork { vault, .. }, Some(index)) => {
                self.kill_network(index, usize::from(*vault));
            }
            (Action::RefuseHost { .. }, Some(index)) => self.refuse_host(index),
            (Action::FailService { .. }, Some(index)) => self.fail_services(index),
            (Action::FullDisk { .. }, Some(index)) => {
                self.devices[index].disk.full.store(true, Ordering::SeqCst);
            }
            (Action::DamageFiles { .. }, Some(index)) => self.damage_files(index),
            (Action::Restart { .. }, Some(index)) => self.restart(index),
            (Action::Remove { vault, .. }, Some(index)) => self.remove(index, usize::from(*vault)),
            (Action::Forget { .. }, Some(index)) => self.forget(index),
            (Action::Join { vault }, _) => self.join(usize::from(*vault)),
            (Action::JoinAnother { vault, .. }, Some(index)) => {
                self.join_another(index, usize::from(*vault));
            }
            (Action::CreateShared { .. }, Some(index)) => self.create_shared(index),
            (Action::FillHome { .. }, Some(index)) => self.fill_home(index),
            (Action::Delete { vault, .. }, Some(index)) => self.delete(index, usize::from(*vault)),
            (Action::Erase { vault, .. }, Some(index)) => self.erase(index, usize::from(*vault)),
            (Action::KeepHistory { vault, .. }, Some(index)) => {
                self.keep_history(index, usize::from(*vault));
            }
            (Action::AddKey { key, .. }, Some(index)) => self.add_key(index, *key),
            (Action::RemoveKey { .. }, Some(index)) => self.remove_key(index),
            (Action::RecoveryCode { .. }, Some(index)) => self.recovery_code(index),
            (Action::PlugKey { key, .. }, Some(index)) => self.plug(index, *key),
            (Action::Settle, _) => {
                self.settle_tasks();
                self.settle()?;
            }
            // An action on a device that has not joined yet does nothing.
            (_, None) => {}
        }
        Ok(())
    }
}

impl Action {
    /// The device an action is about, if any.
    fn device(&self) -> Option<u8> {
        match *self {
            Self::Write { device, .. }
            | Self::WritePrivate { device }
            | Self::CopyToShared { device, .. }
            | Self::CopyToPrivate { device, .. }
            | Self::ShareFile { device, .. }
            | Self::Sync { device, .. }
            | Self::Lock { device }
            | Self::Open { device }
            | Self::GoOnline { device, .. }
            | Self::GoOffline { device, .. }
            | Self::SetOnlineOnOpen { device, .. }
            | Self::Hold { device }
            | Self::Release { device }
            | Self::KillNetwork { device, .. }
            | Self::RefuseHost { device }
            | Self::FailService { device }
            | Self::FullDisk { device }
            | Self::DamageFiles { device }
            | Self::Restart { device }
            | Self::Remove { device, .. }
            | Self::Forget { device }
            | Self::JoinAnother { device, .. }
            | Self::CreateShared { device }
            | Self::FillHome { device }
            | Self::AddKey { device, .. }
            | Self::RemoveKey { device }
            | Self::RecoveryCode { device }
            | Self::PlugKey { device, .. }
            | Self::Delete { device, .. }
            | Self::Erase { device, .. }
            | Self::KeepHistory { device, .. } => Some(device),
            Self::Advance { .. } | Self::Join { .. } | Self::Settle => None,
        }
    }
}

impl vor_sim::World for Sim {
    type Action = Action;
    type Violation = Violation;

    fn step(&mut self, action: &Action) -> Result<(), Violation> {
        self.act(action)?;
        self.settle_tasks();
        Ok(())
    }

    fn check(&self) -> Result<(), Violation> {
        if let Some(device) = self.refused {
            return Err(Violation::OpenRefused { device });
        }
        if let Some(device) = self.wrong_factor {
            return Err(Violation::WrongFactorRule { device });
        }
        if let Some(found) = [&self.erasure, &self.notice, &self.crossed]
            .into_iter()
            .flatten()
            .next()
        {
            return Err(found.clone());
        }
        let listings: Vec<serde_json::Value> = self
            .devices
            .iter()
            .map(|device| list(&device.host))
            .collect();
        for (index, device) in self.devices.iter().enumerate() {
            let listed = &listings[index];
            if !self.launched_only_shared(index) {
                return Err(Violation::PrivateNetwork { device: index });
            }
            if self.private_leaked(index, listed) {
                return Err(Violation::PrivateLeaked { device: index });
            }
            match device.state {
                HomeState::Open => self.open_vaults_hold(index, listed)?,
                HomeState::Locked | HomeState::Erased => {
                    let hosting = nodes(index).any(|node| !self.network.hosted_by(node).is_empty());
                    if hosting || device.launcher.any_awake() || listed["status"] == "open" {
                        return Err(Violation::LockedButOnline { device: index });
                    }
                    if device.state == HomeState::Erased && !self.headers_destroyed(index) {
                        return Err(Violation::ErasedReadable { device: index });
                    }
                }
            }
        }
        self.devices_apart(&listings)?;
        self.addresses_apart()
    }

    fn observe(&self) -> StateDigest {
        let mut hash = Sha256::new();
        hash.update(b"vor-app.app-world.v2\0");
        for (index, device) in self.devices.iter().enumerate() {
            let reply = list(&device.host);
            hash.update((index as u64).to_le_bytes());
            hash.update(device.clock.now().as_secs().to_le_bytes());
            hash.update(reply["status"].to_string().as_bytes());
            hash.update([0]);
            for shared in reply["shared"].as_array().into_iter().flatten() {
                for field in ["shared", "status", "connectivity", "sync", "file_hosting"] {
                    hash.update(shared[field].to_string().as_bytes());
                    hash.update([0]);
                }
                for name in keys(&shared["entries"]) {
                    hash.update(name.as_bytes());
                    hash.update([0]);
                }
                hash.update([2]);
            }
            hash.update([1]);
            for name in keys(&reply["private"]["entries"]) {
                hash.update(name.as_bytes());
                hash.update([0]);
            }
        }
        for address in self.network.hosted() {
            hash.update(address.to_string().as_bytes());
        }
        StateDigest::new(hash.finalize().into())
    }
}

fn draw(rng: &mut rand_chacha::ChaCha20Rng) -> Action {
    let device = rng
        .random_range(0..u8::try_from(MOST_DEVICES).expect("the simulated roster fits in a byte"));
    let vault = rng.random_range(0..NAMED_VAULTS);
    match rng.random_range(0..128) {
        0..=12 => Action::Advance {
            seconds: rng.random_range(1..120),
        },
        13..=14 => Action::GoOffline { device, vault },
        15..=16 => Action::GoOnline { device, vault },
        17 => Action::SetOnlineOnOpen {
            device,
            vault,
            enabled: rng.random(),
        },
        18..=29 => Action::Write { device, vault },
        30..=35 => Action::ShareFile { device, vault },
        36..=51 | 86 => Action::Sync { device, vault },
        52..=56 => Action::Lock { device },
        57..=62 => Action::Open { device },
        63..=66 => Action::Hold { device },
        67..=70 => Action::Release { device },
        71..=74 => Action::KillNetwork { device, vault },
        75..=77 => Action::RefuseHost { device },
        78..=80 => Action::FailService { device },
        81..=84 => Action::FullDisk { device },
        85 => Action::DamageFiles { device },
        87..=90 => Action::Restart { device },
        91..=93 => Action::Remove { device, vault },
        94..=99 => Action::Join { vault },
        100..=101 => Action::AddKey {
            device,
            key: rng.random_range(0..2),
        },
        102 => Action::RemoveKey { device },
        103 => Action::RecoveryCode { device },
        104..=105 => Action::PlugKey {
            device,
            key: rng.random_range(0..4),
        },
        106..=107 => Action::WritePrivate { device },
        108..=109 => Action::CopyToShared { device, vault },
        110..=111 => Action::CopyToPrivate { device, vault },
        112..=113 => Action::Forget { device },
        114..=115 => Action::Delete { device, vault },
        116..=117 => Action::Erase { device, vault },
        118..=119 => Action::KeepHistory { device, vault },
        120..=123 => Action::JoinAnother { device, vault },
        124..=126 => Action::CreateShared { device },
        _ => Action::FillHome { device },
    }
}

fn schedule(seed: Seed, length: usize) -> Vec<Action> {
    let mut actions = seed.generate(length, draw);
    actions.push(Action::Settle);
    actions
}

const SEEDS: u64 = 8;
const STEPS: usize = 30;

fn regressions() -> Regressions {
    Regressions::new(
        WORLD,
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/regressions"),
    )
    .expect("a valid world name")
}

/// `VOR_SIM_LOG` takes a tracing filter, such as `vor_network=info`.
fn log() {
    if let Ok(filter) = std::env::var("VOR_SIM_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_test_writer()
            .try_init();
    }
}

#[test]
fn seeded_app_world_keeps_its_properties_under_faults() {
    log();
    if let Err(error) = regressions().explore(SEEDS, |seed| schedule(seed, STEPS), &Sim::new) {
        panic!("{error}");
    }
}

#[test]
fn committed_regressions_replay() {
    log();
    if let Err(error) = regressions().replay_committed(&Sim::new) {
        panic!("{error}");
    }
}

/// Run `actions` from `seed` and return how it ended.
fn scenario(seed: u64, actions: &[Action]) -> Result<(), Violation> {
    let trace = run(Seed(seed), actions, &Sim::new);
    replay(&trace, &Sim::new).expect("trace replays exactly");
    trace
        .map(drop)
        .map_err(|failing| failing.violation().clone())
}

/// Step `action` on `sim`, checking after it.
fn step(sim: &mut Sim, action: &Action) {
    use vor_sim::World;
    sim.step(action)
        .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
    sim.check()
        .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
}

/// Step `actions` from `seed`, checking after each, and say whether the
/// person erased device `index`'s home.
fn erased_after(seed: u64, actions: &[Action], index: usize) -> bool {
    let mut sim = Sim::new(Seed(seed));
    for action in actions {
        step(&mut sim, action);
    }
    sim.devices[index].state == HomeState::Erased
}

/// A member's person forgets the home on that device: the home is erased,
/// and after a restart its password still finds nothing while the others
/// settle.
#[test]
fn a_forgotten_home_never_opens_again_after_a_restart() {
    let actions = [
        Action::Write {
            device: 0,
            vault: 0,
        },
        Action::Write {
            device: 1,
            vault: 1,
        },
        Action::Sync {
            device: 1,
            vault: 0,
        },
        Action::Advance { seconds: 60 },
        Action::Forget { device: 1 },
        Action::Restart { device: 1 },
        Action::Open { device: 1 },
        Action::Write {
            device: 0,
            vault: 1,
        },
        Action::Join { vault: 0 },
        Action::Advance { seconds: 30 },
        Action::Sync {
            device: 2,
            vault: 0,
        },
        Action::Settle,
    ];
    assert!(erased_after(0xa920, &actions, 1));
    assert_eq!(scenario(0xa920, &actions), Ok(()));
}

/// A joined member's person forgets the home on that device: its folder
/// goes, its password finds nothing, and the others settle.
#[test]
fn forgetting_a_home_erases_it_and_the_others_settle() {
    let actions = [
        Action::Join { vault: 0 },
        Action::Advance { seconds: 30 },
        Action::Sync {
            device: 2,
            vault: 0,
        },
        Action::Advance { seconds: 120 },
        Action::Write {
            device: 2,
            vault: 0,
        },
        Action::Forget { device: 2 },
        Action::Open { device: 2 },
        Action::Write {
            device: 1,
            vault: 0,
        },
        Action::Settle,
    ];
    assert!(erased_after(0xa921, &actions, 2));
    assert_eq!(scenario(0xa921, &actions), Ok(()));
}

/// A home's private vault stays on its device while the shared vaults
/// sync: each founder keeps private entries, copies one across into each
/// shared vault and one back to keep, locks and opens again, and a new
/// device joins; no network is ever the private vault's, and only the
/// copies reach the other members.
#[test]
fn private_entries_stay_home_while_copies_cross_and_the_shared_vault_syncs() {
    let actions = [
        Action::WritePrivate { device: 0 },
        Action::WritePrivate { device: 1 },
        Action::Write {
            device: 1,
            vault: 0,
        },
        Action::CopyToShared {
            device: 0,
            vault: 0,
        },
        Action::CopyToShared {
            device: 0,
            vault: 1,
        },
        Action::Sync {
            device: 1,
            vault: 0,
        },
        Action::Sync {
            device: 1,
            vault: 1,
        },
        Action::Advance { seconds: 60 },
        Action::CopyToPrivate {
            device: 1,
            vault: 1,
        },
        Action::Lock { device: 0 },
        Action::Open { device: 0 },
        Action::WritePrivate { device: 0 },
        Action::Join { vault: 0 },
        Action::Advance { seconds: 30 },
        Action::Sync {
            device: 2,
            vault: 0,
        },
        Action::Advance { seconds: 120 },
        Action::CopyToPrivate {
            device: 2,
            vault: 0,
        },
        Action::Settle,
    ];
    assert_eq!(scenario(0xa910, &actions), Ok(()));
}

/// The person's everyday flow over the app's own commands: both founders
/// write, the owner shares a file, a third device joins, and everyone
/// presses Sync.
#[test]
fn members_write_share_join_and_sync_through_the_app() {
    let actions = [
        Action::Write {
            device: 0,
            vault: 0,
        },
        Action::Write {
            device: 1,
            vault: 0,
        },
        Action::ShareFile {
            device: 0,
            vault: 0,
        },
        Action::Sync {
            device: 1,
            vault: 0,
        },
        Action::Advance { seconds: 60 },
        Action::Join { vault: 0 },
        Action::Advance { seconds: 30 },
        Action::Sync {
            device: 2,
            vault: 0,
        },
        Action::Advance { seconds: 120 },
        Action::Write {
            device: 2,
            vault: 0,
        },
        Action::Settle,
    ];
    assert_eq!(scenario(0xa900, &actions), Ok(()));
}

/// Security keys through the app: one key waits and the password alone
/// still opens; a second key turns on password + key, so opening takes a
/// key of the home; an unknown key or none needs the recovery code; and a
/// key comes off only while a second way in stays.
#[test]
fn security_keys_and_the_recovery_code_open_through_the_app() {
    let actions = [
        Action::AddKey { device: 1, key: 0 },
        Action::Lock { device: 1 },
        Action::Open { device: 1 },
        Action::AddKey { device: 1, key: 1 },
        Action::Lock { device: 1 },
        Action::PlugKey { device: 1, key: 2 },
        Action::Open { device: 1 },
        Action::PlugKey { device: 1, key: 1 },
        Action::Open { device: 1 },
        Action::RemoveKey { device: 1 },
        Action::RecoveryCode { device: 1 },
        Action::RemoveKey { device: 1 },
        Action::Lock { device: 1 },
        Action::PlugKey { device: 1, key: 3 },
        Action::Open { device: 1 },
        Action::Write {
            device: 1,
            vault: 1,
        },
        Action::Settle,
    ];
    assert_eq!(scenario(0xa901, &actions), Ok(()));
}

/// Going offline and online, interleaved with writes, Sync and lock: an
/// offline vault runs no network and hosts nothing while it reads and
/// writes, a Sync pressed offline starts nothing, a vault whose setting is
/// off opens offline, and every member settles once all go online.
#[test]
fn going_offline_and_online_between_syncs_and_locks_settles() {
    let actions = [
        Action::Write {
            device: 1,
            vault: 0,
        },
        Action::GoOffline {
            device: 1,
            vault: 0,
        },
        Action::Sync {
            device: 1,
            vault: 0,
        },
        Action::Write {
            device: 1,
            vault: 0,
        },
        Action::Advance { seconds: 60 },
        Action::Sync {
            device: 0,
            vault: 0,
        },
        Action::GoOffline {
            device: 0,
            vault: 0,
        },
        Action::GoOnline {
            device: 1,
            vault: 0,
        },
        Action::Sync {
            device: 1,
            vault: 0,
        },
        Action::Advance { seconds: 30 },
        Action::Lock { device: 1 },
        Action::Open { device: 1 },
        Action::SetOnlineOnOpen {
            device: 1,
            vault: 0,
            enabled: false,
        },
        Action::Lock { device: 1 },
        Action::Open { device: 1 },
        Action::Write {
            device: 1,
            vault: 0,
        },
        Action::Advance { seconds: 120 },
        Action::GoOnline {
            device: 0,
            vault: 0,
        },
        Action::Settle,
    ];
    assert_eq!(scenario(0xa9b0, &actions), Ok(()));
    let mut sim = Sim::new(Seed(0xa9b1));
    sim.go_offline(1, 0);
    let reply = sim.devices[1]
        .host
        .execute(request(serde_json::json!({"kind": "sync", "shared": 0})))
        .map(|reply| serde_json::to_value(reply).expect("a reply"));
    assert_eq!(
        reply.ok(),
        Some(serde_json::json!({"kind": "offline", "action": "sync"}))
    );
    sim.advance(Duration::from_secs(60));
    assert_eq!(
        sim.part_of(1, 0)["sync"],
        serde_json::json!({"kind": "idle"})
    );
}

/// A launch that completes after the person locked, or after they locked
/// and opened again, never attaches to the locked home or the reopened one
/// under the old lease.
#[test]
fn a_launch_completing_after_lock_or_reopen_never_attaches() {
    for actions in [
        vec![
            Action::Hold { device: 1 },
            Action::KillNetwork {
                device: 1,
                vault: 0,
            },
            Action::KillNetwork {
                device: 1,
                vault: 1,
            },
            Action::Advance { seconds: 30 },
            Action::Lock { device: 1 },
            Action::Release { device: 1 },
            Action::Advance { seconds: 30 },
            Action::Settle,
        ],
        vec![
            Action::Hold { device: 1 },
            Action::Lock { device: 1 },
            Action::Open { device: 1 },
            Action::Lock { device: 1 },
            Action::Release { device: 1 },
            Action::Advance { seconds: 30 },
            Action::Open { device: 1 },
            Action::Write {
                device: 1,
                vault: 0,
            },
            Action::Settle,
        ],
    ] {
        assert_eq!(scenario(0xa910, &actions), Ok(()));
    }
}

/// A full disk under the file layer fails the file share plainly, and every
/// password stays readable and syncs.
#[test]
fn a_full_disk_fails_file_work_and_leaves_passwords_readable() {
    let actions = [
        Action::Write {
            device: 1,
            vault: 0,
        },
        Action::FullDisk { device: 1 },
        Action::ShareFile {
            device: 1,
            vault: 0,
        },
        Action::Advance { seconds: 10 },
        Action::Write {
            device: 1,
            vault: 0,
        },
        Action::Sync {
            device: 0,
            vault: 0,
        },
        Action::Advance { seconds: 60 },
        Action::Settle,
    ];
    assert_eq!(scenario(0xa920, &actions), Ok(()));
    let mut sim = Sim::new(Seed(0xa921));
    sim.devices[1].disk.full.store(true, Ordering::SeqCst);
    sim.share_file(1, 0);
    sim.advance(Duration::from_secs(10));
    let jobs = sim.part_of(1, 0)["file_jobs"].clone();
    assert_eq!(jobs[0]["status"]["kind"], "failed", "{jobs}");
}

/// A damaged file store keeps the person out of nothing but files: the
/// home opens and every password reads.
#[test]
fn a_damaged_file_store_still_opens_the_vault_and_its_passwords() {
    let actions = [
        Action::Write {
            device: 1,
            vault: 0,
        },
        Action::DamageFiles { device: 1 },
        Action::Open { device: 1 },
    ];
    assert_eq!(scenario(0xa930, &actions), Ok(()));
}

/// A new address spreads for a while before Tor reports it published: the
/// status says so meanwhile, then reads reachable without another command.
#[test]
fn a_slowly_published_address_reads_publishing_then_reachable() {
    let mut sim = Sim::new(Seed(0xa960));
    sim.restart(1);
    sim.advance(Duration::from_secs(5));
    assert_eq!(
        sim.connectivity(1, 0),
        serde_json::json!({"kind": "ready", "address": "publishing"})
    );
    sim.advance(PUBLICATION);
    assert_eq!(
        sim.connectivity(1, 0),
        serde_json::json!({"kind": "ready", "address": "reachable"})
    );
}

/// A device whose current service never becomes reachable, because its host
/// refuses every launch, is told so plainly: the status never claims its
/// address is spreading or moving.
#[test]
fn a_service_that_never_starts_is_not_reported_as_publishing() {
    let mut sim = Sim::new(Seed(0xa970));
    sim.refuse_host(1);
    sim.restart(1);
    for _ in 0..60 {
        sim.sync(1, 0);
        sim.advance(Duration::from_secs(60));
    }
    let connectivity = sim.connectivity(1, 0);
    assert_eq!(connectivity["kind"], "ready", "{connectivity}");
    assert!(
        !["publishing", "moving", "reachable"]
            .contains(&connectivity["address"].as_str().unwrap_or_default()),
        "after an hour of refused launches the status reads {connectivity}"
    );
}

/// A device whose published service fails, with no membership change, is
/// never told it is moving to a new address.
#[test]
fn a_failed_service_is_not_reported_as_moving() {
    let mut sim = Sim::new(Seed(0xa980));
    sim.advance(PUBLICATION * 2);
    assert_eq!(
        sim.connectivity(1, 0),
        serde_json::json!({"kind": "ready", "address": "reachable"})
    );
    sim.refuse_host(1);
    sim.fail_services(1);
    sim.advance(Duration::from_secs(5));
    let connectivity = sim.connectivity(1, 0);
    assert_ne!(connectivity["address"], "moving", "{connectivity}");
}

/// A selected member is unanswered while the connection waits; when the
/// only other member never answers, the goal ends unreached. Being offline
/// never earns a synced result.
#[test]
fn a_member_that_stops_answering_is_listed_with_its_waiting_time() {
    let mut sim = Sim::new(Seed(0xa990));
    sim.write(0, 0);
    sim.network
        .cut(vor_onion::Links::between(node(0, 0), node(1, 0)));
    sim.sync(1, 0);
    sim.until(
        |sim| {
            let sync = sim.part_of(1, 0)["sync"].clone();
            sync["kind"] == "running"
                && sync["members"].as_array().is_some_and(|members| {
                    members.iter().any(|member| {
                        member["state"] == "unanswered"
                            && member["seconds"]
                                .as_u64()
                                .is_some_and(|seconds| seconds >= 1)
                    })
                })
        },
        "the selected peer shows how long it has not answered",
    );
    for _ in 0..=(300
        + vor_vault::pacing::Pace::of(vor_crypto::MAX_MEMBERS)
            .longest()
            .as_secs())
    {
        sim.advance(Duration::from_secs(1));
        let sync = sim.part_of(1, 0)["sync"].clone();
        assert_ne!(sync["kind"], "synced", "{sync}");
        if sync["kind"] == "unreached" {
            return;
        }
    }
    panic!("the unanswered Sync did not end within its bound");
}

/// Locking drops every vault's file layer with its store key: once Lock
/// returns, nothing writes any shared vault's database, which holds its
/// file state.
#[test]
fn nothing_writes_the_file_store_after_lock_returns() {
    let mut sim = Sim::new(Seed(0xa9a0));
    sim.write(1, 0);
    sim.share_file(1, 0);
    sim.share_file(1, 1);
    sim.advance(Duration::from_secs(10));
    sim.lock(1);
    let databases = sim.vault_databases(1);
    assert_eq!(databases.len(), FOUNDED_VAULTS);
    let read = || {
        databases
            .iter()
            .map(|database| std::fs::read(database).expect("a vault database"))
            .collect::<Vec<_>>()
    };
    let locked = read();
    sim.settle_tasks();
    sim.advance(Duration::from_secs(10));
    assert!(read() == locked, "a file store changed after Lock returned");
}

/// A deletion is a notice on the other member and never on the device
/// that deleted it; keeping its history clears it there, erasing this
/// device's copy of another entry leaves it gone after a restart and every
/// later Sync, and the members settle around the erasure.
#[test]
fn a_deletion_is_a_notice_elsewhere_until_its_history_is_kept_or_erased() {
    let mut sim = Sim::new(Seed(0xa920));
    let notices = |sim: &Sim, index: usize| -> Vec<serde_json::Value> {
        sim.rows(index, 0)
            .into_iter()
            .filter(|row| !row["notice"].is_null())
            .collect()
    };
    for action in [
        Action::Write {
            device: 0,
            vault: 0,
        },
        Action::Write {
            device: 0,
            vault: 0,
        },
        Action::Sync {
            device: 1,
            vault: 0,
        },
        Action::Advance { seconds: 60 },
        Action::Delete {
            device: 0,
            vault: 0,
        },
        Action::Sync {
            device: 1,
            vault: 0,
        },
        Action::Advance { seconds: 60 },
    ] {
        step(&mut sim, &action);
    }
    assert!(
        notices(&sim, 0).is_empty(),
        "a device's own deletion is a notice"
    );
    let [notice] = &notices(&sim, 1)[..] else {
        panic!("no deletion notice on the other member");
    };
    assert_eq!(notice["key"], "device-0-v0-0");
    assert_eq!(notice["notice"]["by"], sim.part_of(0, 0)["this_device"]);
    step(
        &mut sim,
        &Action::KeepHistory {
            device: 1,
            vault: 0,
        },
    );
    assert!(notices(&sim, 1).is_empty());
    for action in [
        Action::Erase {
            device: 1,
            vault: 0,
        },
        Action::Restart { device: 1 },
        Action::Sync {
            device: 1,
            vault: 0,
        },
        Action::Advance { seconds: 60 },
        Action::Sync {
            device: 1,
            vault: 0,
        },
        Action::Advance { seconds: 60 },
    ] {
        step(&mut sim, &action);
    }
    assert!(!sim.entries(1, 0).contains("device-0-v0-0"));
    assert!(sim.entries(0, 0).contains("device-0-v0-0"));
    step(&mut sim, &Action::Settle);
}

#[test]
fn a_private_backup_recovers_shared_access_through_normal_catchup_but_not_after_removal() {
    let mut sim = Sim::new(Seed(0x00ba_c001));
    let execute = |sim: &Sim, index: usize, value| {
        serde_json::to_value(sim.devices[index].host.execute(request(value)).unwrap()).unwrap()
    };
    sim.write(0, 0);
    sim.write_private(1);
    sim.sync(1, 0);
    sim.until(
        |sim| sim.entries(1, 0).contains("device-0-v0-0"),
        "initial shared entry",
    );
    let output = tempfile::tempdir().unwrap();
    let saved = execute(
        &sim,
        1,
        serde_json::json!({
            "kind":"backup", "password":"device 1 password", "scope":{"include_vault_access": 0},
            "directory":output.path(), "name":"private.vor"
        }),
    );
    assert_eq!(saved["status"]["kind"], "saved", "{saved}");
    let source = saved["status"]["path"].clone();
    sim.lock(1);
    // Another addition advances MLS and leaves the old catch-up address usable.
    sim.join(0);
    sim.until(
        |sim| {
            sim.sync(2, 0);
            sim.vault_status(2, 0) == "unlocked"
        },
        "later addition",
    );
    sim.write(0, 0);
    let restore = |sim: &mut Sim| {
        let restored = sim.add_device();
        let reply = execute(
            sim,
            restored,
            serde_json::json!({
                "kind":"restore_backup", "password":"device 1 password", "source":source
            }),
        );
        let shared = part(&reply, 0);
        assert_eq!(shared["status"], "unlocked", "{reply}");
        assert_eq!(shared["connectivity"]["kind"], "offline");
        assert_eq!(
            shared_count(&reply),
            1,
            "only vault 0's access is in the archive"
        );
        sim.devices[restored].held.push(Held::started(0));
        assert!(
            sim.entries(restored, 0).is_empty(),
            "no shared data in the archive"
        );
        assert!(sim.private_entries(restored).contains("device-1-private-0"));
        execute(
            sim,
            restored,
            serde_json::json!({"kind":"set_bridges", "shared": 0, "bridges":"", "programs":""}),
        );
        sim.go_online(restored, 0);
        sim.sync(restored, 0);
        restored
    };
    let restored = restore(&mut sim);
    // Catching up from the archive's epoch can take more than one goal, so
    // the person presses Sync again until it has.
    sim.until(
        |sim| {
            sim.sync(restored, 0);
            sim.entries(restored, 0).contains("device-0-v0-1")
        },
        "restored member catches up through the old epoch",
    );
    assert!(sim.entries(restored, 0).contains("device-0-v0-0"));
    sim.remove(restored, 0);
    assert_eq!(sim.devices[restored].held[0].standing, Standing::Removed);
    // Stop its normal client before it can learn the removal. Restore the old
    // archive again; the owner's authorization, not client goodwill, denies it.
    execute(&sim, restored, serde_json::json!({"kind":"lock"}));
    sim.write(0, 0);
    let stale = restore(&mut sim);
    for _ in 0..4 {
        sim.advance(Duration::from_secs(60));
        assert!(
            sim.entries(stale, 0).is_empty(),
            "removed credentials obtained shared data"
        );
        assert!(sim.private_entries(stale).contains("device-1-private-0"));
    }
}

/// A network request naming one shared vault reaches that vault alone:
/// going offline stops its network only, going online starts its network
/// only, each vault runs on a network node of its own, and seeded Syncs and
/// switches of either vault leave the other's network and Sync as they were.
#[test]
fn a_network_request_reaches_only_the_vault_it_names() {
    let mut sim = Sim::new(Seed(0xa9c0));
    sim.advance(PUBLICATION * 2);
    for place in 0..2 {
        assert!(
            !sim.network.hosted_by(node(0, place)).is_empty(),
            "each vault runs a network of its own"
        );
    }
    sim.go_offline(0, 1);
    assert_eq!(sim.connectivity(0, 1)["kind"], "offline");
    assert_eq!(sim.connectivity(0, 0)["kind"], "ready");
    assert!(sim.network.hosted_by(node(0, 1)).is_empty());
    assert!(!sim.network.hosted_by(node(0, 0)).is_empty());
    let launched = sim.devices[0].launcher.launched.lock().unwrap().len();
    sim.go_online(0, 1);
    sim.settle_tasks();
    assert!(sim.devices[0].launcher.launched.lock().unwrap()[launched..]
        .iter()
        .all(|folder| place_of(folder) == Some(1)));
    assert_eq!(sim.connectivity(0, 0)["kind"], "ready");
    {
        use vor_sim::World;
        assert_eq!(sim.check(), Ok(()));
    }
    let actions = [
        Action::GoOffline {
            device: 0,
            vault: 1,
        },
        Action::Write {
            device: 0,
            vault: 0,
        },
        Action::Sync {
            device: 1,
            vault: 0,
        },
        Action::Advance { seconds: 60 },
        Action::GoOffline {
            device: 1,
            vault: 0,
        },
        Action::Sync {
            device: 1,
            vault: 1,
        },
        Action::Write {
            device: 1,
            vault: 1,
        },
        Action::GoOnline {
            device: 0,
            vault: 1,
        },
        Action::Advance { seconds: 60 },
        Action::GoOnline {
            device: 1,
            vault: 0,
        },
        Action::Settle,
    ];
    assert_eq!(scenario(0xa9c0, &actions), Ok(()));
}

/// The shared vaults of one home share no device, address, key or entry: a
/// device that joins one of the owner's two vaults holds that vault's
/// entries alone, knows the owner's device in that vault alone, and the
/// invitations into the two vaults name different vaults, devices,
/// addresses and Noise keys, each hosted by its own vault's network.
#[test]
fn two_shared_vaults_of_one_home_share_no_device_address_key_or_entry() {
    let mut sim = Sim::new(Seed(0xa9c1));
    for action in [
        Action::Write {
            device: 0,
            vault: 0,
        },
        Action::Write {
            device: 0,
            vault: 1,
        },
        Action::Join { vault: 1 },
        Action::Advance { seconds: 30 },
        Action::Sync {
            device: 2,
            vault: 1,
        },
        Action::Advance { seconds: 120 },
        Action::Write {
            device: 2,
            vault: 1,
        },
        Action::Sync {
            device: 2,
            vault: 1,
        },
        Action::Advance { seconds: 60 },
    ] {
        step(&mut sim, &action);
    }
    assert_eq!(
        sim.devices[2].place(1),
        Some(0),
        "a joined vault takes the next place"
    );
    assert!(sim.entries(2, 1).contains("device-0-v1-1"));
    assert!(sim.entries(2, 1).iter().all(|key| saved_in(key) == Some(1)));
    let owned = [
        sim.part_of(0, 0)["this_device"].clone(),
        sim.part_of(0, 1)["this_device"].clone(),
    ];
    assert_ne!(owned[0], owned[1]);
    let members = sim.part_of(2, 1)["member_devices"].clone();
    let members = members.as_array().unwrap();
    assert!(members.contains(&owned[1]));
    assert!(
        !members.contains(&owned[0]),
        "a member never learns the owner's device in another vault"
    );
    let [first, second] = [0, 1].map(|vault| &sim.vaults[vault].invitations[0]);
    assert_ne!(first.group(), second.group());
    assert_ne!(first.committer().device(), second.committer().device());
    assert_ne!(first.committer().address(), second.committer().address());
    assert_ne!(first.committer().noise(), second.committer().noise());
    step(&mut sim, &Action::Settle);
}

/// Locking the home ends every shared vault's network, and opening it again
/// starts none whose setting is off.
#[test]
fn locking_the_home_ends_both_networks() {
    let mut sim = Sim::new(Seed(0xa9c2));
    sim.advance(PUBLICATION * 2);
    for vault in 0..FOUNDED_VAULTS {
        sim.set_online_on_open(0, vault, false);
    }
    for place in 0..2 {
        assert!(!sim.network.hosted_by(node(0, place)).is_empty());
    }
    sim.lock(0);
    let locked = list(&sim.devices[0].host);
    assert_eq!(locked["status"], "locked");
    assert!(locked.get("shared").is_none());
    for place in 0..2 {
        assert!(
            sim.network.hosted_by(node(0, place)).is_empty(),
            "place {place} still hosts"
        );
    }
    assert!(!sim.devices[0].launcher.any_awake());
    sim.open(0);
    for vault in 0..FOUNDED_VAULTS {
        assert_eq!(sim.connectivity(0, vault)["kind"], "offline");
    }
    sim.advance(Duration::from_secs(60));
    for place in 0..2 {
        assert!(sim.network.hosted_by(node(0, place)).is_empty());
    }
    let actions = [
        Action::SetOnlineOnOpen {
            device: 0,
            vault: 0,
            enabled: false,
        },
        Action::SetOnlineOnOpen {
            device: 0,
            vault: 1,
            enabled: false,
        },
        Action::Lock { device: 0 },
        Action::Advance { seconds: 30 },
        Action::Open { device: 0 },
        Action::Advance { seconds: 60 },
        Action::Lock { device: 1 },
        Action::Open { device: 1 },
        Action::GoOnline {
            device: 0,
            vault: 1,
        },
        Action::Settle,
    ];
    assert_eq!(scenario(0xa9c2, &actions), Ok(()));
}

/// A home holding the most shared vaults refuses another, started or
/// joined, in plain words, and adds nothing; it still locks and opens with
/// every vault it holds.
#[test]
fn a_home_refuses_a_ninth_shared_vault() {
    let mut sim = Sim::new(Seed(0xa9c3));
    for action in [
        Action::CreateShared { device: 0 },
        Action::GoOnline {
            device: 0,
            vault: 2,
        },
        Action::FillHome { device: 1 },
        Action::Advance { seconds: 60 },
        Action::JoinAnother {
            device: 1,
            vault: 2,
        },
        Action::Lock { device: 1 },
        Action::Open { device: 1 },
    ] {
        step(&mut sim, &action);
    }
    let most = usize::from(MAX_SHARED_VAULTS);
    assert_eq!(sim.devices[1].held.len(), most);
    assert_eq!(shared_count(&list(&sim.devices[1].host)), most);
    assert_eq!(sim.devices[1].place(2), None);
    let refused = sim.devices[1]
        .host
        .execute(request(serde_json::json!({"kind": "create_shared"})));
    assert_eq!(
        refused.err().map(|error| error.to_string()),
        Some(cap_refusal())
    );
    assert_eq!(shared_count(&list(&sim.devices[1].host)), most);
}
