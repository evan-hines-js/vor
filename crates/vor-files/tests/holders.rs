//! Every holder serves the same records: the sharer, a member that helps
//! share what it downloaded, and the vault's blind mailbox, on the one
//! simulated network, over real vaults whose versions carry their files'
//! signed metadata. Each device's file layer asks its own vault for the
//! roster, the one current-entry check and its role, as the app does.
use rand::SeedableRng;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use vor_core::vault::{EntryContent, EntryPath, MemberAccess};
use vor_crypto::onion::Discovery;
use vor_files::{
    agent::{AgentError, FileAgent, FindDownloads, Offer, Relay},
    cancel::Cancel,
    payload::{holdings_path, FileName, SharedDescriptor, UnboundDescriptor},
    record::{FileSize, Layout, CHUNK_BYTES},
    store::{role_of, Role, Route, VaultView, ViewError},
    test_utils,
    transfer::{BlindFile, Credential, Durability, SystemDisk},
};
use vor_ids::{DeviceKey, GroupId, OnionAddress};
use vor_onion::{Links, MockNetwork, OnionHostPort, Ports, Reconnect, StallRule, Traffic};
use vor_vault::{generation::GenerationWatch, Switch, Vault};

const GROUP: GroupId = GroupId::from_bytes([23; 32]);
/// A holder's whole answer to a request, admitting it or saying it does
/// not serve the file: both are this long.
const ADMITTED: u64 = vor_files::transfer::ADMITTED_BYTES as u64;

/// Whether `answered` bytes are only answers that the holder does not
/// serve the file: whole answers, none followed by the record digests and
/// records an admission sends.
fn only_absent(answered: u64) -> bool {
    answered.is_multiple_of(ADMITTED)
}
const STALL: StallRule = StallRule::new(Duration::from_secs(5));

/// The devices of the vault, by their network node.
const SHARER: usize = 0;
const RECIPIENT: usize = 1;
const MAILBOX: usize = 2;
const HELPER: usize = 3;
const READER: usize = 4;

fn node(device: usize) -> u64 {
    10 + device as u64
}

fn hosted_key(device: usize) -> vor_crypto::onion::HostedKey {
    vor_test_fixtures::hosted_key(u8::try_from(30 + device).unwrap())
}

/// One device's real vault, as its file layer asks it: the roster, the
/// current-entry check, its level and its "Help share" setting, where each
/// member serves, and seeded entropy.
struct Live {
    vault: Arc<Mutex<Vault>>,
    help: AtomicBool,
    places: BTreeMap<DeviceKey, OnionAddress>,
    rng: Mutex<rand_chacha::ChaCha20Rng>,
}

impl Live {
    fn help(&self) -> Switch {
        Switch::from(self.help.load(Ordering::SeqCst))
    }
}

#[async_trait::async_trait]
impl VaultView for Live {
    async fn member(&self, device: DeviceKey) -> Result<(), ViewError> {
        let vault = self.vault.lock().unwrap();
        if vault.access()?.is_member(device) {
            Ok(())
        } else {
            Err(ViewError::NotMember)
        }
    }
    async fn member_tag(
        &self,
        message: &[u8],
    ) -> Result<
        (
            vor_crypto::addresses::GenerationId,
            vor_crypto::addresses::MemberTag,
        ),
        ViewError,
    > {
        let vault = self.vault.lock().unwrap();
        Ok(vault.access()?.member_tag(vor_files::PURPOSE, message)?)
    }
    async fn verify_member_tag(
        &self,
        generation: vor_crypto::addresses::GenerationId,
        message: &[u8],
        tag: &vor_crypto::addresses::MemberTag,
    ) -> Result<GenerationWatch, ViewError> {
        let vault = self.vault.lock().unwrap();
        vault
            .access()?
            .verify_member_tag(vor_files::PURPOSE, generation, message, tag)
            .map_err(|_| ViewError::Tag)
    }
    async fn carries_current(
        &self,
        file: &vor_files::payload::FileObject,
    ) -> Result<bool, ViewError> {
        let vault = self.vault.lock().unwrap();
        Ok(vor_files::transfer::carries_current(
            &vault.access()?,
            file,
        )?)
    }
    async fn role(&self) -> Result<Role, ViewError> {
        let level = self.vault.lock().unwrap().access()?.level()?;
        Ok(role_of(level, self.help()))
    }
    async fn route_to(&self, device: DeviceKey) -> Result<Route, ViewError> {
        self.member(device).await?;
        Ok(Route {
            address: *self.places.get(&device).ok_or(ViewError::NoAddress)?,
            discovery: vor_test_fixtures::caller(),
        })
    }
    async fn entropy(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, ViewError> {
        use rand::Rng;
        let mut bytes = zeroize::Zeroizing::new([0; 32]);
        self.rng.lock().unwrap().fill_bytes(&mut bytes[..]);
        Ok(bytes)
    }
}

/// One device: its vault, its file layer, the private store its downloads
/// land in, and its hosting.
struct Holder {
    live: Arc<Live>,
    agent: Arc<FileAgent>,
    private: Arc<test_utils::DownloadStore>,
    state: PathBuf,
    service: Option<vor_onion::Hosted>,
}

impl Holder {
    /// The file layer's state in this device's vault: its own copies and
    /// the ones it holds.
    fn home(&self) -> vor_vault::extension::ExtensionHome {
        vor_test_fixtures::extension_home(&self.state, 3)
    }

    /// The private vault its downloads are stored in.
    fn private_home(&self) -> vor_vault::extension::ExtensionHome {
        vor_test_fixtures::extension_home(&self.state.join("private"), 4)
    }

    fn id(&self) -> DeviceKey {
        self.live.vault.lock().unwrap().device_id().unwrap()
    }
}

/// A vault of five devices: the sharer (its owner), a member that
/// downloads, the mailbox, a member that may help share, and a member that
/// only reads, each hosting its file port on its own node.
struct World {
    home: vor_test_fixtures::TemporaryStorageDir,
    network: Arc<MockNetwork>,
    devices: Vec<Holder>,
    stop: CancellationToken,
    data: Vec<u8>,
    name: EntryPath,
}

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(2311, label, &vor_test_fixtures::clock())
}

impl World {
    fn new() -> Self {
        let home = vor_test_fixtures::vault_directory();
        let mut owner =
            vor_test_fixtures::owner_vault(&home.path().join("0.db"), GROUP, provider("sharer"));
        let mut vaults = vec![];
        for (index, access) in [
            (RECIPIENT, MemberAccess::ReadWrite),
            (MAILBOX, MemberAccess::Mailbox),
            (HELPER, MemberAccess::ReadWrite),
            (READER, MemberAccess::ReadOnly),
        ] {
            vaults.push(vor_test_fixtures::join_vault(
                &mut owner,
                access,
                &home.path().join(format!("{index}.db")),
                provider(&format!("member-{index}")),
                provider(&format!("member-{index}-open")),
            ));
        }
        vaults.insert(0, owner);
        let mut world = Self {
            home,
            network: MockNetwork::new(),
            devices: Vec::new(),
            stop: CancellationToken::new(),
            data: (0..4 * CHUNK_BYTES + 77)
                .map(|at| u8::try_from(at % 251).expect("remainder fits one byte"))
                .collect(),
            name: vor_test_fixtures::clock::path("Story/Ledger"),
        };
        sync_all(&mut vaults);
        let places: BTreeMap<DeviceKey, OnionAddress> = vaults
            .iter()
            .enumerate()
            .map(|(index, vault)| (vault.device_id().unwrap(), hosted_key(index).address()))
            .collect();
        for (index, vault) in vaults.into_iter().enumerate() {
            let state = world.home.path().join(format!("state-{index}"));
            let live = Arc::new(Live {
                vault: Arc::new(Mutex::new(vault)),
                help: AtomicBool::new(false),
                places: places.clone(),
                rng: Mutex::new(rand_chacha::ChaCha20Rng::seed_from_u64(index as u64)),
            });
            let (agent, private) = {
                let mut vault = live.vault.lock().unwrap();
                let agent = FileAgent::open(
                    &vor_test_fixtures::extension_home(&state, 3),
                    &vault.access().unwrap(),
                    live.clone(),
                    Arc::new(SystemDisk),
                )
                .unwrap();
                vault.observe(Some(agent.observer(Arc::new(|| {}))));
                let private = Arc::new(
                    test_utils::DownloadStore::open(
                        &vor_test_fixtures::extension_home(&state.join("private"), 4),
                        vault.device_id().unwrap(),
                        live.clone(),
                        Arc::new(SystemDisk),
                    )
                    .unwrap(),
                );
                agent.set_download_target(private.clone());
                (Arc::new(agent), private)
            };
            world.devices.push(Holder {
                live,
                agent,
                private,
                state,
                service: None,
            });
        }
        for index in 0..world.devices.len() {
            world.host(index);
        }
        world
    }

    /// Every device's vault syncs with the owner's, twice.
    fn sync(&self) {
        for _ in 0..2 {
            for index in 1..self.devices.len() {
                let mut owner = self.devices[SHARER].live.vault.lock().unwrap();
                let mut member = self.devices[index].live.vault.lock().unwrap();
                vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
            }
        }
    }

    /// Host `device`'s file port on its own node until the world stops.
    fn host(&mut self, device: usize) {
        let service = self
            .network
            .host_port(node(device))
            .host(&hosted_key(device), Ports::SyncAndFiles, &Discovery::Open)
            .unwrap();
        let files = service.files().unwrap();
        let (agent, stop) = (self.devices[device].agent.clone(), self.stop.clone());
        tokio::spawn(async move {
            agent
                .host(files, STALL, 4.try_into().unwrap(), stop)
                .await
                .unwrap();
        });
        self.devices[device].service = Some(service);
    }

    /// `device` goes offline: its service and every connection to it end.
    fn offline(&mut self, device: usize) {
        self.devices[device].service = None;
        self.network.kill(node(device));
    }

    /// The sharer shares the world's file as the entry `name`, through its
    /// file layer, so the version carries the file's signed metadata, and
    /// every device syncs it.
    fn share(&self) -> UnboundDescriptor {
        let sharer = &self.devices[SHARER];
        let copy = {
            let vault = sharer.live.vault.lock().unwrap();
            vor_files::store::NewCopy::draw(&vault.access().unwrap()).unwrap()
        };
        let pending = sharer
            .agent
            .share(
                &mut &self.data[..],
                Offer::new(
                    FileName::new("ledger.ods".into()).unwrap(),
                    FileSize::new(self.data.len() as u64).unwrap(),
                ),
                copy,
                &Cancel::default(),
                &|_| {},
            )
            .unwrap();
        let descriptor = UnboundDescriptor::clone(&pending);
        sharer
            .agent
            .publish(
                &mut sharer.live.vault.lock().unwrap(),
                &self.name,
                &BTreeSet::new(),
                vec![pending],
                &test_utils::attached,
                None,
            )
            .unwrap();
        self.sync();
        descriptor
    }

    /// `device`'s descriptor of the file, bound to its sharer.
    fn shared(&self, device: usize, descriptor: &UnboundDescriptor) -> SharedDescriptor {
        let vault = self.devices[device].live.vault.lock().unwrap();
        let access = vault.access().unwrap();
        let revision = access
            .directory()
            .unwrap()
            .into_iter()
            .find(|row| *row.name() == self.name)
            .unwrap()
            .revisions()
            .into_iter()
            .next()
            .unwrap();
        self.devices[device]
            .agent
            .shared_version(&access, revision, descriptor.id())
            .unwrap()
            .descriptor
    }

    /// The mailbox fetches every file current versions carry from its
    /// sharer, blind, as its reconcile finds them.
    async fn relay(&self) {
        let mailbox = &self.devices[MAILBOX];
        let relays: Vec<Relay> = {
            let vault = mailbox.live.vault.lock().unwrap();
            mailbox.agent.relays(&vault.access().unwrap()).unwrap()
        };
        assert!(!relays.is_empty(), "the mailbox finds the file to hold");
        for relay in &relays {
            mailbox
                .agent
                .relay(
                    self.network.dial_port(node(MAILBOX)).as_ref(),
                    relay,
                    Reconnect::new(STALL),
                    &Cancel::default(),
                )
                .await
                .unwrap();
        }
    }

    /// `device`'s download of the file, from the holders its vault knows of,
    /// in the order its own reconcile would dial them, for at most ten
    /// minutes.
    async fn download(
        &self,
        device: usize,
        descriptor: &UnboundDescriptor,
    ) -> Result<Durability, AgentError> {
        let shared = self.shared(device, descriptor);
        let job = {
            let vault = self.devices[device].live.vault.lock().unwrap();
            self.devices[device]
                .agent
                .download_job(&vault.access().unwrap(), &self.name, &shared)
                .unwrap()
        };
        self.download_from(device, &job.credential, &job.sources)
            .await
    }

    async fn download_from(
        &self,
        device: usize,
        credential: &Credential,
        sources: &vor_files::agent::Sources,
    ) -> Result<Durability, AgentError> {
        let cancel = Cancel::default();
        let later = async {
            tokio::time::sleep(Duration::from_secs(600)).await;
            cancel.cancel();
        };
        let port = self.network.dial_port(node(device));
        tokio::join!(
            self.devices[device].agent.download(
                port.as_ref(),
                credential,
                sources,
                Reconnect::new(STALL),
                &cancel,
                &|_| {},
            ),
            later
        )
        .0
    }

    /// The plaintext `device` stored, saved to a folder of its own.
    fn saved(&self, device: usize, descriptor: &UnboundDescriptor) -> Vec<u8> {
        let folder = self.home.path().join(format!("saved-{device}"));
        std::fs::create_dir_all(&folder).unwrap();
        let names = test_utils::journal_names({
            let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(7);
            move || {
                use rand::RngExt;
                rng.random()
            }
        });
        let saved = self.devices[device]
            .private
            .save(descriptor, &folder, &names, &Cancel::default(), &|_| {})
            .unwrap();
        std::fs::read(saved.path()).unwrap()
    }

    /// The bytes `holder` answered `device`'s downloads with.
    fn answered(&self, holder: usize, device: usize) -> u64 {
        self.network
            .answered(node(holder), node(device), Traffic::Files)
    }

    fn reconcile(&self, device: usize) {
        let holder = &self.devices[device];
        let vault = holder.live.vault.lock().unwrap();
        holder
            .agent
            .reconcile(
                &vault,
                FindDownloads::Requested {
                    running: &BTreeSet::new(),
                },
                holder.live.help(),
            )
            .unwrap();
    }

    fn announce(&self, device: usize) -> Option<vor_core::vault::RevisionId> {
        let holder = &self.devices[device];
        holder
            .agent
            .announce(&mut holder.live.vault.lock().unwrap(), holder.live.help())
            .unwrap()
    }

    /// The devices `device`'s vault names as holding `descriptor`'s file
    /// besides its sharer and the mailbox.
    fn sources(&self, device: usize, descriptor: &UnboundDescriptor) -> Vec<DeviceKey> {
        let shared = self.shared(device, descriptor);
        let vault = self.devices[device].live.vault.lock().unwrap();
        self.devices[device]
            .agent
            .download_job(&vault.access().unwrap(), &self.name, &shared)
            .unwrap()
            .sources
            .devices()
            .to_vec()
    }

    /// The file current versions carry as the mailbox reads them beside
    /// their seals, with the sharer's signature.
    fn carried(&self) -> vor_core::vault::ObjectRef {
        let vault = self.devices[MAILBOX].live.vault.lock().unwrap();
        let carried = vault.access().unwrap().current_objects().unwrap();
        let [carried] = carried.into_iter().collect::<Vec<_>>()[..] else {
            panic!("one file is current")
        };
        carried
    }

    /// `device` writes a text entry `name` whose version names `objects` as
    /// its files, which its content does not hold; every device syncs with
    /// the owner, and `device` with the mailbox, which keeps every version
    /// sealed.
    fn forge(
        &self,
        device: usize,
        name: &str,
        objects: vor_core::vault::Objects,
    ) -> vor_core::vault::RevisionId {
        let holder = &self.devices[device];
        let revision = {
            let mut vault = holder.live.vault.lock().unwrap();
            vault.observe(Some(test_utils::forging(objects)));
            let revision = vault
                .write(
                    &vor_test_fixtures::clock::path(name),
                    EntryContent::Value(
                        vor_core::vault::EntryValue::new(br#"{"fields":[{"name":"Notes","kind":"secret","value":"no file"}],"files":[]}"#.to_vec())
                            .unwrap(),
                    ),
                    &BTreeSet::new(),
                )
                .unwrap();
            vault.observe(Some(holder.agent.observer(Arc::new(|| {}))));
            revision
        };
        self.sync();
        let mut forger = holder.live.vault.lock().unwrap();
        let mut mailbox = self.devices[MAILBOX].live.vault.lock().unwrap();
        vor_test_fixtures::sync(&mut forger, &mut mailbox).unwrap();
        revision
    }

    /// Whether `device`'s vault stores `revision`.
    fn stores(&self, device: usize, revision: vor_core::vault::RevisionId) -> bool {
        let vault = self.devices[device].live.vault.lock().unwrap();
        vault
            .access()
            .unwrap()
            .directory()
            .unwrap()
            .into_iter()
            .any(|row| row.revisions().contains(&revision))
    }

    /// The relays the mailbox's reconcile finds.
    fn relays(&self) -> Vec<Relay> {
        let mailbox = &self.devices[MAILBOX];
        let vault = mailbox.live.vault.lock().unwrap();
        mailbox.agent.relays(&vault.access().unwrap()).unwrap()
    }

    /// The sharer deletes the world's entry, and every device syncs.
    fn delete(&self) {
        {
            let mut owner = self.devices[SHARER].live.vault.lock().unwrap();
            let current = owner
                .access()
                .unwrap()
                .directory()
                .unwrap()
                .into_iter()
                .find(|row| *row.name() == self.name)
                .unwrap()
                .revisions();
            owner
                .write(&self.name, EntryContent::Tombstone, &current)
                .unwrap();
        }
        self.sync();
    }

    /// `device`'s signed download of the file, from its own descriptor.
    fn credential(&self, device: usize, descriptor: &UnboundDescriptor) -> Credential {
        let shared = self.shared(device, descriptor);
        let vault = self.devices[device].live.vault.lock().unwrap();
        Credential::draw(&vault.access().unwrap(), &shared).unwrap()
    }
}

/// Every member syncs with the owner, twice, so each holds what the others
/// wrote.
fn sync_all(vaults: &mut [Vault]) {
    let (owner, members) = vaults.split_first_mut().unwrap();
    for _ in 0..2 {
        for member in members.iter_mut() {
            vor_test_fixtures::sync(member, owner).unwrap();
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Every file under `root` holding a slice of any chunk of `data`.
fn holding(root: &Path, data: &[u8]) -> Vec<PathBuf> {
    let needles: Vec<&[u8]> = data.chunks(CHUNK_BYTES).map(|chunk| &chunk[..32]).collect();
    let mut found = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if needles.iter().any(|needle| {
                std::fs::read(&path)
                    .unwrap()
                    .windows(needle.len())
                    .any(|window| window == *needle)
            }) {
                found.push(path);
            }
        }
    }
    found
}

/// The mailbox fetches the file from its sharer as it syncs, blind, and
/// serves it once the sharer is offline: a member downloads the exact file
/// from the mailbox alone, and the mailbox's storage holds no byte of it in
/// the clear.
#[tokio::test(start_paused = true)]
async fn the_mailbox_serves_a_file_while_its_sharer_is_offline() {
    let mut world = World::new();
    let descriptor = world.share();
    world.relay().await;
    assert!(world.devices[MAILBOX].agent.holds(descriptor.id()).unwrap());
    world.offline(SHARER);
    let sources = world.sources(RECIPIENT, &descriptor);
    assert_eq!(
        sources.first(),
        Some(&world.devices[MAILBOX].id()),
        "the mailbox is dialed first"
    );
    assert_eq!(
        world.download(RECIPIENT, &descriptor).await.unwrap(),
        Durability::Durable
    );
    assert_eq!(world.saved(RECIPIENT, &descriptor), world.data);
    assert!(world.answered(MAILBOX, RECIPIENT) > 0);
    assert_eq!(world.answered(SHARER, RECIPIENT), 0);
    assert_eq!(
        holding(&world.devices[MAILBOX].state, &world.data),
        Vec::<PathBuf>::new(),
        "the mailbox reads nothing it holds"
    );
}

/// A download cut short by one holder resumes at the next record from the
/// next holder: the mailbox stops answering partway, and the sharer sends
/// only the records still missing.
#[tokio::test(start_paused = true)]
async fn a_download_resumes_from_whichever_holder_answers() {
    use vor_files::record::WIRE_RECORD_BYTES;
    let world = World::new();
    let descriptor = world.share();
    world.relay().await;
    let header = vor_files::transfer::ADMITTED_BYTES;
    world.network.cut_after(
        Links::from(node(MAILBOX)).to(node(RECIPIENT)).files(),
        header + 2 * WIRE_RECORD_BYTES,
    );
    assert_eq!(
        world.download(RECIPIENT, &descriptor).await.unwrap(),
        Durability::Durable
    );
    assert_eq!(world.saved(RECIPIENT, &descriptor), world.data);
    let records = Layout::new(descriptor.file().size()).records().get();
    let from_sharer = world.answered(SHARER, RECIPIENT);
    assert!(world.answered(MAILBOX, RECIPIENT) >= (header + 2 * WIRE_RECORD_BYTES) as u64);
    assert!(from_sharer > 0);
    assert!(
        from_sharer <= (header as u64) + (records - 2) * WIRE_RECORD_BYTES as u64,
        "the sharer sent only what the mailbox had not"
    );
}

/// A mailbox that withholds the file, or serves bytes that are not its
/// records, costs only that attempt: the commitment its sharer signed
/// catches the first wrong record, and the next holder serves the exact
/// file.
#[tokio::test(start_paused = true)]
async fn a_lying_mailbox_is_caught_by_the_descriptor_and_costs_only_availability() {
    let world = World::new();
    let descriptor = world.share();
    // Withholding: the mailbox holds nothing yet and answers so.
    assert_eq!(
        world.download(RECIPIENT, &descriptor).await.unwrap(),
        Durability::Durable
    );
    assert_eq!(world.saved(RECIPIENT, &descriptor), world.data);
    assert_eq!(
        world.answered(MAILBOX, RECIPIENT),
        ADMITTED,
        "one answer: not held"
    );
    // Wrong bytes: the mailbox's copy is garbage of the right length.
    world.relay().await;
    let home = world.devices[MAILBOX].home();
    for (object, bytes) in test_utils::stored_copies(&home) {
        for index in 0..bytes.len() / vor_files::record::RECORD_BYTES {
            test_utils::replace_record(
                &home,
                object,
                index as u64,
                &vec![0x5a; vor_files::record::RECORD_BYTES],
            );
        }
    }
    let helper = HELPER;
    assert_eq!(
        world.download(helper, &descriptor).await.unwrap(),
        Durability::Durable
    );
    assert_eq!(world.saved(helper, &descriptor), world.data);
    assert!(
        world.answered(MAILBOX, helper) > 1,
        "the mailbox served its bytes"
    );
    assert!(
        world.answered(SHARER, helper) > 0,
        "the sharer served the file"
    );
}

/// A member that helps share serves what it downloaded and says so in its
/// holdings entry; a holdings entry whose file no current version carries
/// any more, or whose member was removed, names no holder and serves
/// nothing.
#[tokio::test(start_paused = true)]
async fn a_stale_holdings_entry_serves_nothing() {
    let mut world = World::new();
    let descriptor = world.share();
    world.devices[HELPER]
        .live
        .help
        .store(true, Ordering::SeqCst);
    world.download(HELPER, &descriptor).await.unwrap();
    assert!(world.devices[HELPER].agent.holds(descriptor.id()).unwrap());
    assert!(world.announce(HELPER).is_some());
    assert_eq!(
        world.announce(HELPER),
        None,
        "an unchanged entry is not written again"
    );
    world.sync();
    let helper = world.devices[HELPER].id();
    assert!(world.sources(RECIPIENT, &descriptor).contains(&helper));
    // The helper serves the file with its sharer and the mailbox offline.
    world.offline(SHARER);
    world.offline(MAILBOX);
    assert_eq!(
        world.download(RECIPIENT, &descriptor).await.unwrap(),
        Durability::Durable
    );
    assert!(world.answered(HELPER, RECIPIENT) > 0);
    // Removed: the helper's entry names nobody to the vault's members.
    {
        let mut owner = world.devices[SHARER].live.vault.lock().unwrap();
        vor_test_fixtures::remove(&mut owner, helper);
    }
    for index in [RECIPIENT, READER] {
        let mut owner = world.devices[SHARER].live.vault.lock().unwrap();
        let mut member = world.devices[index].live.vault.lock().unwrap();
        vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    }
    assert!(!world.sources(READER, &descriptor).contains(&helper));
}

/// A holdings entry for a file no current version carries serves nothing:
/// once the entry is deleted, the helper answers that it does not serve the
/// file, drops its copy as it reconciles, and deletes its holdings entry.
#[tokio::test(start_paused = true)]
async fn a_holding_of_a_file_no_longer_current_serves_nothing() {
    let world = World::new();
    let descriptor = world.share();
    world.devices[HELPER]
        .live
        .help
        .store(true, Ordering::SeqCst);
    world.download(HELPER, &descriptor).await.unwrap();
    assert!(world.announce(HELPER).is_some());
    world.sync();
    let helper = world.devices[HELPER].id();
    let credential = {
        let shared = world.shared(RECIPIENT, &descriptor);
        let vault = world.devices[RECIPIENT].live.vault.lock().unwrap();
        Credential::draw(&vault.access().unwrap(), &shared).unwrap()
    };
    // The sharer deletes the entry, and every device syncs the deletion.
    {
        let mut owner = world.devices[SHARER].live.vault.lock().unwrap();
        let current = owner
            .access()
            .unwrap()
            .directory()
            .unwrap()
            .into_iter()
            .find(|row| *row.name() == world.name)
            .unwrap()
            .revisions();
        owner
            .write(&world.name, EntryContent::Tombstone, &current)
            .unwrap();
    }
    world.sync();
    let waited = tokio::time::timeout(
        Duration::from_secs(60),
        world.download_from(RECIPIENT, &credential, &test_utils::sources(&[helper])),
    )
    .await;
    assert!(
        waited.is_err(),
        "the helper serves nothing, so the download waits"
    );
    assert!(
        only_absent(world.answered(HELPER, RECIPIENT)),
        "the helper answered only that it does not serve the file"
    );
    world.reconcile(HELPER);
    assert!(!world.devices[HELPER].agent.holds(descriptor.id()).unwrap());
    assert!(
        world.announce(HELPER).is_some(),
        "the holdings entry is deleted"
    );
    let vault = world.devices[HELPER].live.vault.lock().unwrap();
    let access = vault.access().unwrap();
    let entry = access
        .directory()
        .unwrap()
        .into_iter()
        .find(|row| *row.name() == holdings_path(helper).unwrap())
        .unwrap();
    for revision in entry.revisions() {
        assert!(access.reveal(revision).unwrap().content().value().is_none());
    }
}

/// A member with "Help share files I've downloaded" off serves nothing it
/// downloaded, and keeps no holdings entry; turning it off after helping
/// stops serving at once, before any reconcile.
#[tokio::test(start_paused = true)]
async fn a_member_with_help_share_off_serves_nothing() {
    let world = World::new();
    let descriptor = world.share();
    world.download(HELPER, &descriptor).await.unwrap();
    assert!(!world.devices[HELPER].agent.holds(descriptor.id()).unwrap());
    assert_eq!(world.announce(HELPER), None);
    let helper = world.devices[HELPER].id();
    let only_helper = test_utils::sources(&[helper]);
    let credential = {
        let shared = world.shared(RECIPIENT, &descriptor);
        let vault = world.devices[RECIPIENT].live.vault.lock().unwrap();
        Credential::draw(&vault.access().unwrap(), &shared).unwrap()
    };
    let waited = tokio::time::timeout(
        Duration::from_secs(60),
        world.download_from(RECIPIENT, &credential, &only_helper),
    )
    .await;
    assert!(waited.is_err(), "the helper serves nothing");
    // Helping, then not: the copy it held stops being served at once.
    world.devices[HELPER]
        .live
        .help
        .store(true, Ordering::SeqCst);
    world.download(HELPER, &descriptor).await.unwrap();
    assert!(world.devices[HELPER].agent.holds(descriptor.id()).unwrap());
    world.devices[HELPER]
        .live
        .help
        .store(false, Ordering::SeqCst);
    let before = world.answered(HELPER, RECIPIENT);
    let waited = tokio::time::timeout(
        Duration::from_secs(60),
        world.download_from(RECIPIENT, &credential, &only_helper),
    )
    .await;
    assert!(waited.is_err(), "the helper stopped serving");
    assert!(only_absent(world.answered(HELPER, RECIPIENT) - before));
    world.reconcile(HELPER);
    assert!(!world.devices[HELPER].agent.holds(descriptor.id()).unwrap());
}

/// A member that only reads never serves, whatever its setting says: it
/// holds nothing it downloads, writes no holdings entry, and answers every
/// request that it does not serve the file.
#[tokio::test(start_paused = true)]
async fn a_read_only_member_never_serves() {
    let world = World::new();
    let descriptor = world.share();
    world.devices[READER]
        .live
        .help
        .store(true, Ordering::SeqCst);
    world.download(READER, &descriptor).await.unwrap();
    assert_eq!(world.saved(READER, &descriptor), world.data);
    assert!(!world.devices[READER].agent.holds(descriptor.id()).unwrap());
    assert_eq!(world.announce(READER), None);
    let reader = world.devices[READER].id();
    let credential = {
        let shared = world.shared(RECIPIENT, &descriptor);
        let vault = world.devices[RECIPIENT].live.vault.lock().unwrap();
        Credential::draw(&vault.access().unwrap(), &shared).unwrap()
    };
    let waited = tokio::time::timeout(
        Duration::from_secs(60),
        world.download_from(RECIPIENT, &credential, &test_utils::sources(&[reader])),
    )
    .await;
    assert!(waited.is_err(), "the reader serves nothing");
    assert!(only_absent(world.answered(READER, RECIPIENT)));
    assert!(!world.sources(RECIPIENT, &descriptor).contains(&reader));
}

/// The mailbox fetches only what it can hold blind, and no file of a
/// device that left: a relay is signed by the mailbox and carries the
/// file's id, sharer and size from the signed metadata alone.
#[tokio::test(start_paused = true)]
async fn the_mailbox_relays_from_the_signed_metadata_alone() {
    let world = World::new();
    let descriptor = world.share();
    let relays = {
        let vault = world.devices[MAILBOX].live.vault.lock().unwrap();
        world.devices[MAILBOX]
            .agent
            .relays(&vault.access().unwrap())
            .unwrap()
    };
    assert_eq!(relays.len(), 1);
    let file: &BlindFile = relays[0].credential.file();
    assert_eq!(
        *file.object(),
        descriptor.object(),
        "the mailbox knows the file only by its signed metadata"
    );
    assert_eq!(relays[0].sources.devices(), &[world.devices[SHARER].id()]);
    // A member's file layer relays nothing.
    let vault = world.devices[RECIPIENT].live.vault.lock().unwrap();
    assert!(world.devices[RECIPIENT]
        .agent
        .relays(&vault.access().unwrap())
        .unwrap()
        .is_empty());
}

/// After the sharer deletes its file, a writer that saw the file's id
/// writes a version naming it with facts the sharer did not sign. Every
/// reader refuses the version, the mailbox keeps it sealed and fetches
/// nothing for it, and no holder serves the file again. A version naming
/// the sharer's exact signed facts with no descriptor in its content is
/// refused by every reader too.
#[tokio::test(start_paused = true)]
async fn facts_a_writer_attached_without_its_content_are_refused_and_never_served() {
    let world = World::new();
    let descriptor = world.share();
    let genuine = world.carried();
    let credential = world.credential(RECIPIENT, &descriptor);
    world.delete();
    let altered = world.forge(
        RECIPIENT,
        "Story/Altered",
        vor_core::vault::Objects::new([test_utils::recounted(&genuine, 18)]).unwrap(),
    );
    for reader in [SHARER, HELPER, READER] {
        assert!(
            !world.stores(reader, altered),
            "reader {reader} refuses facts the content does not carry"
        );
    }
    assert_eq!(
        world.carried(),
        test_utils::recounted(&genuine, 18),
        "the mailbox keeps the version sealed, with the facts it names"
    );
    assert!(
        world.relays().is_empty(),
        "facts the sharer did not sign name no file to the mailbox"
    );
    let waited = tokio::time::timeout(
        Duration::from_secs(60),
        world.download_from(
            RECIPIENT,
            &credential,
            &test_utils::sources(&[world.devices[SHARER].id()]),
        ),
    )
    .await;
    assert!(waited.is_err(), "the sharer serves nothing");
    assert!(only_absent(world.answered(SHARER, RECIPIENT)));
    let recarried = world.forge(
        RECIPIENT,
        "Story/Recarried",
        vor_core::vault::Objects::new([genuine]).unwrap(),
    );
    for reader in [SHARER, HELPER, READER] {
        assert!(
            !world.stores(reader, recarried),
            "reader {reader} refuses a file the content does not hold"
        );
    }
    let waited = tokio::time::timeout(
        Duration::from_secs(60),
        world.download_from(
            RECIPIENT,
            &credential,
            &test_utils::sources(&[world.devices[SHARER].id()]),
        ),
    )
    .await;
    assert!(waited.is_err(), "the sharer still serves nothing");
    assert!(only_absent(world.answered(SHARER, RECIPIENT)));
}

/// A writer's version naming the shared file with another count of
/// stored records, under the sharer's signature over the real count,
/// names nothing to the mailbox: it fetches the whole file from the facts
/// the sharer signed, and serves it whole with the sharer offline.
#[tokio::test(start_paused = true)]
async fn a_forged_record_count_cannot_change_the_mailboxs_copy() {
    let mut world = World::new();
    let descriptor = world.share();
    let genuine = world.carried();
    world.forge(
        RECIPIENT,
        "Story/Shorter",
        vor_core::vault::Objects::new([test_utils::recounted(&genuine, 18)]).unwrap(),
    );
    let relays = world.relays();
    let [relay] = &relays[..] else {
        panic!("one file to fetch, not {}", relays.len())
    };
    assert_eq!(*relay.credential.file().object(), descriptor.object());
    world.relay().await;
    assert!(world.devices[MAILBOX].agent.holds(descriptor.id()).unwrap());
    world.offline(SHARER);
    assert_eq!(
        world
            .download_from(
                HELPER,
                &world.credential(HELPER, &descriptor),
                &test_utils::sources(&[world.devices[MAILBOX].id()]),
            )
            .await
            .unwrap(),
        Durability::Durable
    );
    assert_eq!(world.saved(HELPER, &descriptor), world.data);
}

/// A member that helps share, holding the file's key, serves a substitute
/// third record that authenticates under that key. The recipient catches
/// it at that record, keeps the two before it, and never asks that member
/// again for this download: the sharer serves the rest, and when the
/// sharer's first answer is cut short the download resumes from the sharer
/// again.
#[tokio::test(start_paused = true)]
async fn a_substitute_record_is_caught_at_that_record_and_its_holder_is_skipped() {
    use vor_files::record::{RecordIndex, WIRE_RECORD_BYTES};
    let world = World::new();
    let descriptor = world.share();
    world.devices[HELPER]
        .live
        .help
        .store(true, Ordering::SeqCst);
    world.download(HELPER, &descriptor).await.unwrap();
    assert!(world.devices[HELPER].agent.holds(descriptor.id()).unwrap());
    let layout = Layout::new(descriptor.file().size());
    let slot = layout.slot(RecordIndex::new(2).unwrap()).unwrap();
    let substitute = vec![0xab; slot.length()];
    let sealed = descriptor
        .key()
        .seal(slot.chunk(&substitute).unwrap())
        .unwrap();
    let home = world.devices[HELPER].home();
    let [(held, _)] = &test_utils::stored_copies(&home)[..] else {
        panic!("the helper holds one copy")
    };
    test_utils::replace_record(&home, *held, 2, sealed.as_bytes());
    let header = vor_files::transfer::ADMITTED_BYTES;
    world.network.break_after(
        Links::from(node(SHARER)).to(node(RECIPIENT)).files(),
        header + WIRE_RECORD_BYTES,
    );
    let (helper, sharer) = (world.devices[HELPER].id(), world.devices[SHARER].id());
    assert_eq!(
        world
            .download_from(
                RECIPIENT,
                &world.credential(RECIPIENT, &descriptor),
                &test_utils::sources(&[helper, sharer]),
            )
            .await
            .unwrap(),
        Durability::Durable
    );
    assert_eq!(world.saved(RECIPIENT, &descriptor), world.data);
    assert_eq!(
        world
            .network
            .opened(node(RECIPIENT), node(HELPER), Traffic::Files),
        1,
        "the helper that sent a substitute record is asked once"
    );
    assert_eq!(
        world
            .network
            .opened(node(RECIPIENT), node(SHARER), Traffic::Files),
        2,
        "the download resumed from the sharer, twice"
    );
    let records = layout.records().get();
    assert!(
        world.answered(SHARER, RECIPIENT)
            <= 2 * header as u64 + (records - 2) * WIRE_RECORD_BYTES as u64,
        "the two records before the substitute were kept"
    );
}

/// The sharer shares the file, `device` downloads it with "Help share" off,
/// its private copy is stored as the entry write that stores a download
/// does, and one bit of that copy's second record flips on disk. Returns
/// the file and the copy's damaged bytes.
async fn damaged_stored_copy(world: &World, device: usize) -> (UnboundDescriptor, Vec<u8>) {
    use vor_files::record::RECORD_BYTES;
    let descriptor = world.share();
    world.download(device, &descriptor).await.unwrap();
    world.devices[device]
        .private
        .store_received(&descriptor)
        .unwrap();
    let home = world.devices[device].private_home();
    let [(copy, bytes)] = &test_utils::stored_copies(&home)[..] else {
        panic!("one private copy")
    };
    let mut record = bytes[RECORD_BYTES..2 * RECORD_BYTES].to_vec();
    record[7] ^= 1;
    test_utils::replace_record(&home, *copy, 1, &record);
    let [(_, damaged)] = &test_utils::stored_copies(&home)[..] else {
        panic!("one private copy")
    };
    (descriptor, damaged.clone())
}

/// The stored bytes of `device`'s one private copy.
fn private_copy(world: &World, device: usize) -> Vec<u8> {
    let [(_, bytes)] = &test_utils::stored_copies(&world.devices[device].private_home())[..] else {
        panic!("one private copy")
    };
    bytes.clone()
}

/// Turning "Help share" on fetches a stored file again into the copy the
/// member holds to serve alone: its stored private copy, damaged or not, is
/// never opened to write, so nothing shortens or rewrites it.
#[tokio::test(start_paused = true)]
async fn a_refetch_to_help_share_leaves_the_stored_private_copy_as_it_is() {
    let world = World::new();
    let (descriptor, damaged) = damaged_stored_copy(&world, HELPER).await;
    world.devices[HELPER]
        .live
        .help
        .store(true, Ordering::SeqCst);
    assert_eq!(
        world.download(HELPER, &descriptor).await.unwrap(),
        Durability::Durable
    );
    assert!(world.devices[HELPER].agent.holds(descriptor.id()).unwrap());
    assert_eq!(
        private_copy(&world, HELPER),
        damaged,
        "the stored private copy is left exactly as it was"
    );
}

/// A stored private copy that no longer reads back whole is reported as
/// damaged when a download opens it, and kept exactly as it is: it is never
/// shortened to the records before the damage.
#[tokio::test(start_paused = true)]
async fn a_damaged_stored_copy_is_reported_and_kept_as_it_is() {
    use vor_files::incoming::DownloadTarget;
    let world = World::new();
    let (descriptor, damaged) = damaged_stored_copy(&world, HELPER).await;
    let opened = world.devices[HELPER]
        .private
        .begin(&descriptor, &Cancel::default())
        .await;
    assert!(
        matches!(
            opened,
            Err(AgentError::Transfer(
                vor_files::transfer::TransferError::CorruptCopy
            ))
        ),
        "{:?}",
        opened.err()
    );
    assert_eq!(
        private_copy(&world, HELPER),
        damaged,
        "the damaged copy is kept as it is"
    );
}
