//! Share, host, receive into encrypted storage, and save a copy, through the
//! same ports the app uses for Tor, on the one simulated network.
mod common;

use common::{address, devices, devices_in, fresh, Device, Roster};
use rand::SeedableRng;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use vor_crypto::onion::Discovery;
use vor_files::{
    agent::{AgentError, FileAgent as RawAgent, Offer},
    cancel::Cancel,
    objects::RecordOperation,
    payload::{FileName, UnboundDescriptor},
    record::{FileSize, Layout, CHUNK_BYTES},
    store::{Indexed, Receipt},
    test_utils::{self, FaultDisk, Faults, Operation},
    transfer::{Credential, Disk, Durability, SystemDisk, REQUEST_BYTES},
};
use vor_ids::DeviceKey;
use vor_onion::DialPort;
use vor_onion::{
    Links, MockNetwork, OnionHostPort, Ports, Reconnect, ServicePort, StallRule, Traffic,
};

/// The network node of the sharing device, which serves at [`address`].
const SHARER: u64 = 9;
/// The network node of the recipient device.
const RECIPIENT: u64 = 2;
/// The network node of a member the file was not shared with.
const OTHER: u64 = 3;

/// Host the sharer's onion service at [`address`] on `network`, and serve
/// `sharer`'s files there until `stop`. Dropping the service withdraws it.
fn serve(
    network: &Arc<MockNetwork>,
    sharer: impl Into<Arc<TestAgent>>,
    stop: &CancellationToken,
) -> (vor_onion::Hosted, tokio::task::JoinHandle<()>) {
    let sharer = sharer.into();
    let service = network
        .host_port(SHARER)
        .host(
            &vor_test_fixtures::hosted_key(9),
            Ports::SyncAndFiles,
            &Discovery::Open,
        )
        .unwrap();
    let files = service.files().unwrap();
    let stop = stop.clone();
    let hosting = tokio::spawn(async move {
        sharer
            .host(files, STALL, 2.try_into().unwrap(), stop)
            .await
            .unwrap();
    });
    (service, hosting)
}

/// The sharer's answers to the recipient's downloads.
fn answers() -> Links {
    Links::from(SHARER).to(RECIPIENT).files()
}

/// Close every download connection and remove every fault.
fn clear(network: &MockNetwork) {
    network.sever(Links::between(SHARER, RECIPIENT).files());
    network.heal_all();
}

struct TestAgent {
    shared: RawAgent,
    private: Arc<test_utils::DownloadStore>,
}
impl std::ops::Deref for TestAgent {
    type Target = RawAgent;
    fn deref(&self) -> &RawAgent {
        &self.shared
    }
}
impl TestAgent {
    fn received(&self, descriptor: &UnboundDescriptor) -> Result<Option<Receipt>, AgentError> {
        let receipt = self.shared.received(descriptor)?;
        if matches!(receipt, Some(Receipt::Partial | Receipt::Stored)) {
            self.private.validate(descriptor)?;
        }
        Ok(receipt)
    }
    fn is_stored(&self, descriptor: &UnboundDescriptor) -> Result<bool, AgentError> {
        Ok(self.shared.is_stored(descriptor)?
            || self.received(descriptor)? == Some(Receipt::Stored))
    }
    fn save_copy(
        &self,
        descriptor: &UnboundDescriptor,
        directory: &Path,
        names: &vor_files::store::JournalNames,
        cancel: &Cancel,
        report: vor_files::progress::Report<'_>,
    ) -> Result<vor_files::transfer::Published, AgentError> {
        if self.shared.is_stored(descriptor)? {
            self.shared
                .save_copy(descriptor, directory, names, cancel, report)
        } else if self.received(descriptor)? == Some(Receipt::Stored) {
            self.private
                .save(descriptor, directory, names, cancel, report)
        } else {
            Err(AgentError::NoLocalCopy)
        }
    }
}
fn agent_with(device: &Device, roster: Arc<Roster>, dir: &Path, disk: Arc<dyn Disk>) -> TestAgent {
    let shared = RawAgent::open(
        &vor_test_fixtures::extension_home(dir, 3),
        &device.access(),
        roster.clone(),
        disk.clone(),
    )
    .unwrap();
    let private = Arc::new(
        test_utils::DownloadStore::open(
            &vor_test_fixtures::extension_home(&dir.join("private"), 4),
            device.id(),
            roster,
            disk,
        )
        .unwrap(),
    );
    shared.set_download_target(private.clone());
    TestAgent { shared, private }
}

fn agent_on(
    device: &Device,
    members: &BTreeSet<DeviceKey>,
    dir: &Path,
    disk: Arc<dyn Disk>,
) -> TestAgent {
    agent_with(device, Roster::new(members), dir, disk)
}

fn agent(device: &Device, members: &BTreeSet<DeviceKey>, dir: &Path) -> TestAgent {
    agent_on(device, members, dir, Arc::new(SystemDisk))
}

/// Every object, published or staged, whose records the shared vault of
/// the agent at `dir` holds: the copies it shared and holds.
fn stored_in(dir: &Path) -> Vec<Vec<u8>> {
    test_utils::stored_objects(&vor_test_fixtures::extension_home(dir, 3))
}

/// Every object whose records the private vault of the agent at `dir`
/// holds: the copies it downloaded.
fn received_in(dir: &Path) -> Vec<Vec<u8>> {
    test_utils::stored_objects(&vor_test_fixtures::extension_home(&dir.join("private"), 4))
}

/// Write `descriptor`, signed by `device`, as the value of `key` in
/// `device`'s vault, as a share that was interrupted after its entry write
/// committed left it.
fn write_entry(device: &mut Device, key: &str, descriptor: &UnboundDescriptor) {
    let value =
        test_utils::attached(&[test_utils::signed(&device.access(), descriptor).unwrap()]).unwrap();
    device
        .vault
        .write(
            &vor_test_fixtures::clock::path(key),
            vor_core::vault::EntryContent::Value(value),
            &BTreeSet::new(),
        )
        .unwrap();
}

const STALL: StallRule = StallRule::new(Duration::from_secs(5));

/// The temporary names a saved copy tries, from a fixed seed.
fn names() -> vor_files::store::JournalNames {
    seeded_names(17)
}

fn seeded_names(seed: u64) -> vor_files::store::JournalNames {
    use rand::RngExt;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(seed);
    test_utils::journal_names(|| rng.random())
}

fn policy() -> Reconnect {
    Reconnect::new(STALL)
}

fn offer(name: &str, size: usize) -> Offer {
    Offer::new(
        FileName::new(name.into()).unwrap(),
        FileSize::new(size as u64).unwrap(),
    )
}

/// The devices a download in these tests dials: its sharer, at `address()`.
fn from_sharer(credential: &Credential) -> vor_files::agent::Sources {
    test_utils::sources(&[credential.descriptor().from()])
}

/// A download that a person cancels after ten minutes, if it is still trying.
async fn for_ten_minutes(
    agent: &TestAgent,
    egress: &dyn DialPort,
    credential: &Credential,
) -> Result<Durability, AgentError> {
    let cancel = Cancel::default();
    let later = async {
        tokio::time::sleep(Duration::from_secs(600)).await;
        cancel.cancel();
    };
    let sources = from_sharer(credential);
    tokio::join!(
        agent.download(egress, credential, &sources, policy(), &cancel, &|_| {}),
        later
    )
    .0
}

fn entries(directory: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_shared_file_reaches_a_member_with_its_own_credential() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(3);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let (sharer_device, recipient_device) = (&members[0], &members[1]);
    let sharer = agent(sharer_device, &ids, &home.path().join("sharer"));
    let recipient = agent(recipient_device, &ids, &home.path().join("recipient"));
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    let data: Vec<u8> = (0..200_000)
        .map(|i| u8::try_from(i % 253).expect("remainder fits one byte"))
        .collect();
    let descriptor = sharer
        .share(
            &mut &data[..],
            offer("photo.jpg", data.len()),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(5)),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    test_utils::commit_share(&sharer, &descriptor).unwrap();
    assert!(matches!(
        sharer.request(&descriptor),
        Err(AgentError::OwnFile)
    ));
    let network = MockNetwork::new();
    let stop = CancellationToken::new();
    let (_service, hosting) = serve(&network, sharer, &stop);
    let egress = network.dial_port(RECIPIENT);
    let cancel = Cancel::default();
    let credential =
        vor_files::test_utils::credential(&recipient_device.access(), &descriptor).unwrap();
    assert_eq!(recipient.received(&descriptor).unwrap(), None);
    assert!(!recipient.is_stored(&descriptor).unwrap());
    let absent = recipient.stored_generation().unwrap();
    assert_eq!(recipient.stored_generation().unwrap(), absent);
    let stored = recipient
        .download(
            egress.as_ref(),
            &credential,
            &from_sharer(&credential),
            policy(),
            &cancel,
            &|_| {},
        )
        .await
        .unwrap();
    assert_eq!(stored, Durability::Durable);
    assert_eq!(
        recipient.received(&descriptor).unwrap(),
        Some(Receipt::Stored)
    );
    assert!(recipient.is_stored(&descriptor).unwrap());
    assert_ne!(
        recipient.stored_generation().unwrap(),
        absent,
        "a finished download left the stored generation as it was"
    );
    let saved = recipient
        .save_copy(&descriptor, &chosen, &names(), &cancel, &|_| {})
        .unwrap();
    assert_eq!(std::fs::read(saved.path()).unwrap(), data);
    let fresh = agent(recipient_device, &ids, &home.path().join("fresh"));
    assert!(
        matches!(
            for_ten_minutes(&fresh, egress.as_ref(), &credential).await,
            Ok(Durability::Durable)
        ),
        "a member downloads again whenever it asks"
    );
    stop.cancel();
    hosting.await.unwrap();
}

/// Collects every progress report of one job as (done, total).
#[derive(Default)]
struct Reports(std::sync::Mutex<Vec<(u64, u64)>>);
impl Reports {
    fn report(&self) -> impl Fn(vor_files::progress::Progress) + Sync + '_ {
        |progress| {
            self.0
                .lock()
                .unwrap()
                .push((progress.done(), progress.total()));
        }
    }
    /// The same, for a download: only its progress steps.
    fn download(&self) -> impl Fn(vor_files::agent::DownloadStep) + Sync + '_ {
        let report = self.report();
        move |step| {
            if let vor_files::agent::DownloadStep::Downloading(progress) = step {
                report(progress);
            }
        }
    }
    fn take(&self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

/// Encrypting a file in, downloading it, and saving a copy each report the
/// bytes of stored records done after every record, from the start and
/// through the padding, so the bar moves to its end.
#[tokio::test(start_paused = true)]
async fn every_file_job_reports_its_progress_after_each_record() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(2);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let sharer = agent(&members[0], &ids, &home.path().join("sharer"));
    let recipient = agent(&members[1], &ids, &home.path().join("recipient"));
    let data: Vec<u8> = (0..200_000)
        .map(|i| u8::try_from(i % 251).expect("remainder fits one byte"))
        .collect();
    let record = vor_files::record::RECORD_BYTES as u64;
    let total = 16 * record;
    let expected: Vec<(u64, u64)> = (0..=16).map(|done| (done * record, total)).collect();
    let reports = Reports::default();
    let descriptor = sharer
        .share(
            &mut &data[..],
            offer("photo.jpg", data.len()),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(5)),
            &Cancel::default(),
            &reports.report(),
        )
        .unwrap();
    assert_eq!(reports.take(), expected, "encrypting in");
    test_utils::commit_share(&sharer, &descriptor).unwrap();
    let network = MockNetwork::new();
    let stop = CancellationToken::new();
    let (_service, hosting) = serve(&network, sharer, &stop);
    let credential = vor_files::test_utils::credential(&members[1].access(), &descriptor).unwrap();
    recipient
        .download(
            network.dial_port(RECIPIENT).as_ref(),
            &credential,
            &from_sharer(&credential),
            policy(),
            &Cancel::default(),
            &reports.download(),
        )
        .await
        .unwrap();
    assert_eq!(reports.take(), expected, "downloading");
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    recipient
        .save_copy(
            &descriptor,
            &chosen,
            &names(),
            &Cancel::default(),
            &reports.report(),
        )
        .unwrap();
    assert_eq!(reports.take(), expected, "saving a copy");
    stop.cancel();
    hosting.await.unwrap();
}

/// File state records whether each stored version is a file as the version
/// is stored, and when it opens for versions stored while it was closed, so
/// telling files from values never reads a value again.
#[test]
fn stored_versions_are_recorded_as_files_or_values() {
    let home = vor_test_fixtures::vault_directory();
    let mut members = devices(2);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let state = home.path().join("sharer");
    let sharer = agent(&members[0], &ids, &state);
    members[0]
        .vault
        .observe(Some(sharer.observer(Arc::new(|| {}))));
    let descriptor = sharer
        .share(
            &mut &b"minutes"[..],
            offer("minutes.txt", 7),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(41)),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    let value = |bytes: &[u8]| Some(vor_core::vault::EntryValue::new(bytes.to_vec()).unwrap());
    let signed = test_utils::signed(&members[0].access(), &descriptor).unwrap();
    let vault = &mut members[0].vault;
    let file = vault
        .write(
            &vor_test_fixtures::clock::path("Work/Minutes"),
            vor_test_fixtures::clock::content(Some(
                test_utils::attached(std::slice::from_ref(&signed)).unwrap(),
            )),
            &BTreeSet::new(),
        )
        .unwrap();
    let note = vault
        .write(
            &vor_test_fixtures::clock::path("Work/Note"),
            vor_test_fixtures::clock::content(value(b"\"hello\"")),
            &BTreeSet::new(),
        )
        .unwrap();
    let damaged = vault
        .write(
            &vor_test_fixtures::clock::path("Work/Odd"),
            vor_test_fixtures::clock::content(value(br#"{"type":"vor"}"#)),
            &BTreeSet::new(),
        )
        .unwrap();
    let indexed = |agent: &TestAgent, device: &Device, revision| {
        agent
            .indexed(&device.access(), revision)
            .unwrap()
            .map(Indexed::into_descriptors)
    };
    assert_eq!(indexed(&sharer, &members[0], file), Some(vec![signed]));
    assert_eq!(indexed(&sharer, &members[0], note), Some(vec![]));
    assert_eq!(
        indexed(&sharer, &members[0], damaged),
        Some(vec![]),
        "a damaged file value is no file"
    );

    members[0].vault.observe(None);
    drop(sharer);
    let later = members[0]
        .vault
        .write(
            &vor_test_fixtures::clock::path("Work/Later"),
            vor_test_fixtures::clock::content(value(b"1")),
            &BTreeSet::new(),
        )
        .unwrap();
    let replaced = members[0]
        .vault
        .write(
            &vor_test_fixtures::clock::path("Work/Note"),
            vor_test_fixtures::clock::content(value(b"2")),
            &[note].into(),
        )
        .unwrap();
    let sharer = agent(&members[0], &ids, &state);
    assert_eq!(
        indexed(&sharer, &members[0], later),
        Some(vec![]),
        "recorded when file state opens"
    );
    assert_eq!(indexed(&sharer, &members[0], replaced), Some(vec![]));
    assert_eq!(
        indexed(&sharer, &members[0], note),
        None,
        "a version no longer current is forgotten"
    );
}

/// A file shared before a member joined is served to that member, with its
/// entry left as it was by every reconcile: serving follows the roster.
#[tokio::test(start_paused = true)]
async fn a_new_member_is_served_a_file_shared_before_it_joined_and_reconcile_writes_nothing() {
    let home = Arc::new(vor_test_fixtures::vault_directory());
    let mut members = devices_in(&home, 3);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let sharer = agent(&members[0], &ids, &home.path().join("sharer"));
    let descriptor = sharer
        .share(
            &mut &b"agenda"[..],
            offer("agenda.txt", 6),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(42)),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    members[0]
        .vault
        .observe(Some(sharer.observer(Arc::new(|| {}))));
    write_entry(&mut members[0], "Work/Agenda", &descriptor);
    test_utils::commit_share(&sharer, &descriptor).unwrap();
    let revisions = |device: &Device| -> Vec<_> {
        device
            .access()
            .directory()
            .unwrap()
            .into_iter()
            .flat_map(|row| row.revisions())
            .collect()
    };
    let written = revisions(&members[0]);
    sharer
        .reconcile(
            &members[0].vault,
            vor_files::agent::FindDownloads::Requested {
                running: &BTreeSet::new(),
            },
            vor_vault::Switch::Off,
        )
        .unwrap();
    assert_eq!(revisions(&members[0]), written, "the entry stays as it was");
    let network = MockNetwork::new();
    let stop = CancellationToken::new();
    let _serving = serve(&network, sharer, &stop);
    let newcomer = agent(&members[2], &ids, &home.path().join("newcomer"));
    let credential = vor_files::test_utils::credential(&members[2].access(), &descriptor).unwrap();
    let result = for_ten_minutes(&newcomer, network.dial_port(OTHER).as_ref(), &credential).await;
    assert!(
        matches!(result, Ok(Durability::Durable)),
        "the new member downloads the file: {result:?}"
    );
    stop.cancel();
}

/// Commit a removal in the vault behind `view`, which tags and checks
/// downloads: its address generation moves on, and a view that has not
/// applied the same removal tags in the generation it left.
fn commit_a_removal(view: &Roster) {
    let mut vaults = view.vaults.lock().unwrap();
    let departing = vaults[1].id();
    vor_test_fixtures::remove(&mut vaults[0].vault, departing);
}

/// A sharer's file version in a conflict is served like any other current
/// version: after a removal, exactly the remaining members download it, and
/// the conflict stays for a person to review.
#[tokio::test(start_paused = true)]
async fn a_removal_ends_the_removed_members_downloads_of_a_conflicted_file_version() {
    let home = Arc::new(vor_test_fixtures::vault_directory());
    let mut members = devices_in(&home, 3);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let removed = members[2].id();
    let view = Roster::new(&ids);
    let sharer = agent_with(
        &members[0],
        view.clone(),
        &home.path().join("sharer"),
        Arc::new(SystemDisk),
    );
    members[0]
        .vault
        .observe(Some(sharer.observer(Arc::new(|| {}))));
    let descriptor = sharer
        .share(
            &mut &b"minutes"[..],
            offer("minutes.txt", 7),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(43)),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    write_entry(&mut members[0], "Work/Minutes", &descriptor);
    test_utils::commit_share(&sharer, &descriptor).unwrap();
    let key = vor_test_fixtures::clock::path("Work/Minutes");
    members[1]
        .vault
        .write(
            &key,
            vor_core::vault::EntryContent::Value(
                vor_core::vault::EntryValue::new(b"our own minutes".to_vec()).unwrap(),
            ),
            &BTreeSet::new(),
        )
        .unwrap();
    let [owner, member, _] = &mut members[..] else {
        panic!("three devices")
    };
    vor_test_fixtures::sync(&mut member.vault, &mut owner.vault).unwrap();
    vor_test_fixtures::remove(&mut owner.vault, removed);
    view.members.write().unwrap().remove(&removed);
    commit_a_removal(&view);
    reconcile(&sharer, &members[0].vault);
    let row = members[0]
        .access()
        .directory()
        .unwrap()
        .into_iter()
        .find(|row| *row.name() == key)
        .unwrap();
    assert_eq!(
        row.selection(),
        vor_core::vault::Selection::Conflict,
        "serving never resolves a conflict"
    );
    let network = MockNetwork::new();
    let stop = CancellationToken::new();
    let _serving = serve(&network, sharer, &stop);
    let gone = agent(&members[2], &ids, &home.path().join("removed"));
    let credential = vor_files::test_utils::credential(&members[2].access(), &descriptor).unwrap();
    let result = for_ten_minutes(&gone, network.dial_port(OTHER).as_ref(), &credential).await;
    assert!(
        matches!(result, Err(AgentError::Canceled)),
        "a removed member is served nothing, so it waits until canceled: {result:?}"
    );
    assert!(!gone.is_stored(&descriptor).unwrap());
    let remaining: BTreeSet<_> = ids.iter().copied().filter(|id| *id != removed).collect();
    let applied = Roster::new(&remaining);
    commit_a_removal(&applied);
    let staying = agent_with(
        &members[1],
        applied,
        &home.path().join("kept"),
        Arc::new(SystemDisk),
    );
    let credential = vor_files::test_utils::credential(&members[1].access(), &descriptor).unwrap();
    let result =
        for_ten_minutes(&staying, network.dial_port(RECIPIENT).as_ref(), &credential).await;
    assert!(
        matches!(result, Ok(Durability::Durable)),
        "a remaining member downloads a conflicted version: {result:?}"
    );
    stop.cancel();
}

#[test]
fn the_sharer_saves_a_copy_of_its_own_committed_file_any_number_of_times() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(2);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let sharer = agent(&members[0], &ids, &home.path().join("sharer"));
    let recipient = agent(&members[1], &ids, &home.path().join("recipient"));
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    let data: Vec<u8> = (0..150_000)
        .map(|i| u8::try_from(i % 251).expect("remainder fits one byte"))
        .collect();
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(6);
    let cancel = Cancel::default();
    let descriptor = sharer
        .share(
            &mut &data[..],
            offer("notes.txt", data.len()),
            fresh(&mut rng),
            &cancel,
            &|_| {},
        )
        .unwrap();
    assert!(
        matches!(
            sharer.save_copy(&descriptor, &chosen, &names(), &cancel, &|_| {}),
            Err(AgentError::NoLocalCopy)
        ),
        "a copy whose entry has not committed is nobody's file yet"
    );
    let uncommitted = sharer.stored_generation().unwrap();
    test_utils::commit_share(&sharer, &descriptor).unwrap();

    assert!(sharer.is_stored(&descriptor).unwrap());
    assert_ne!(sharer.stored_generation().unwrap(), uncommitted);
    let first = sharer
        .save_copy(&descriptor, &chosen, &names(), &cancel, &|_| {})
        .unwrap();
    assert_eq!(
        (first.path().to_owned(), first.durability()),
        (chosen.join("notes.txt"), Durability::Durable)
    );
    assert_eq!(std::fs::read(first.path()).unwrap(), data);
    let second = sharer
        .save_copy(&descriptor, &chosen, &names(), &cancel, &|_| {})
        .unwrap();
    assert_eq!(
        second.path(),
        chosen.join("notes (1).txt"),
        "an existing file is never replaced"
    );
    assert_eq!(std::fs::read(second.path()).unwrap(), data);
    assert_eq!(entries(&chosen).len(), 2, "a save writes exactly its copy");

    assert!(matches!(
        recipient.save_copy(&descriptor, &chosen, &names(), &cancel, &|_| {}),
        Err(AgentError::NoLocalCopy)
    ));
    let other = sharer
        .share(
            &mut &data[..],
            offer("other.txt", data.len()),
            fresh(&mut rng),
            &cancel,
            &|_| {},
        )
        .unwrap();
    let mislabeled = vor_files::test_utils::descriptor(
        descriptor.from(),
        other.id(),
        other.key().clone(),
        descriptor.file().clone(),
    );
    test_utils::commit_share(&sharer, &other).unwrap();
    assert!(
        sharer
            .save_copy(&mislabeled, &chosen, &names(), &cancel, &|_| {})
            .is_err(),
        "a payload naming one copy with another file's facts chosen nothing"
    );
}

const DRAFT: &str = "Work/Draft";

/// The owner, `members[0]`, shares a short draft as the entry [`DRAFT`],
/// committed as publishing it does: its file agent, which records every
/// version its vault stores, the file, and the entry's signed value. Every
/// other member reads the files each version carries, as the file layer
/// does.
fn share_draft(
    members: &mut [Device],
    home: &Path,
) -> (TestAgent, UnboundDescriptor, vor_core::vault::EntryValue) {
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let sharer = agent(&members[0], &ids, &home.join("sharer"));
    members[0]
        .vault
        .observe(Some(sharer.observer(Arc::new(|| {}))));
    for member in &mut members[1..] {
        member.vault.observe(Some(test_utils::reading_files()));
    }
    let descriptor = sharer
        .share(
            &mut &b"draft"[..],
            offer("draft.txt", 5),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(45)),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    write_entry(&mut members[0], DRAFT, &descriptor);
    test_utils::commit_share(&sharer, &descriptor).unwrap();
    let signed = test_utils::signed(&members[0].access(), &descriptor).unwrap();
    let value = test_utils::attached(std::slice::from_ref(&signed)).unwrap();
    (sharer, UnboundDescriptor::clone(&descriptor), value)
}

/// The current versions of `key` that `device` holds.
fn current(device: &Device, key: &str) -> BTreeSet<vor_core::vault::RevisionId> {
    let key = vor_test_fixtures::clock::path(key);
    device
        .access()
        .directory()
        .unwrap()
        .into_iter()
        .find(|row| *row.name() == key)
        .map(|row| row.revisions())
        .unwrap_or_default()
}

fn reconcile(sharer: &TestAgent, vault: &vor_vault::Vault) {
    sharer
        .reconcile(
            vault,
            vor_files::agent::FindDownloads::Requested {
                running: &BTreeSet::new(),
            },
            vor_vault::Switch::Off,
        )
        .unwrap();
}

/// `device`'s download of `descriptor` from `sharer`, served until it ends.
async fn download_from(
    sharer: TestAgent,
    device: &Device,
    members: &BTreeSet<DeviceKey>,
    descriptor: &UnboundDescriptor,
    state: &Path,
) -> Result<Durability, AgentError> {
    let network = MockNetwork::new();
    let stop = CancellationToken::new();
    let _serving = serve(&network, sharer, &stop);
    let recipient = agent(device, members, state);
    let credential = vor_files::test_utils::credential(&device.access(), descriptor).unwrap();
    let result = for_ten_minutes(&recipient, network.dial_port(OTHER).as_ref(), &credential).await;
    stop.cancel();
    result
}

/// One entry attaches two files, published together. Another member edits
/// the entry's text, carrying both signed attachments as they are: each is
/// still the sharer's same file, served to every member and downloaded on
/// its own.
#[tokio::test(start_paused = true)]
async fn a_members_text_edit_carries_every_attachment_and_each_is_still_served() {
    let home = Arc::new(vor_test_fixtures::vault_directory());
    let mut members = devices_in(&home, 3);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let sharer = agent(&members[0], &ids, &home.path().join("sharer"));
    members[0]
        .vault
        .observe(Some(sharer.observer(Arc::new(|| {}))));
    let mut pending = Vec::new();
    for (seed, (name, bytes)) in [
        (51, ("minutes.txt", &b"minutes"[..])),
        (52, ("budget.csv", b"1,2,3")),
    ] {
        pending.push(
            sharer
                .share(
                    &mut &bytes[..],
                    offer(name, bytes.len()),
                    fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(seed)),
                    &Cancel::default(),
                    &|_| {},
                )
                .unwrap(),
        );
    }
    let descriptors: Vec<UnboundDescriptor> = pending
        .iter()
        .map(|share| UnboundDescriptor::clone(share))
        .collect();
    let key = vor_test_fixtures::clock::path("Work/Meeting");
    let published = sharer
        .publish(
            &mut members[0].vault,
            &key,
            &BTreeSet::new(),
            pending,
            &test_utils::attached,
            None,
        )
        .unwrap();
    // The member's file layer reads the files each version carries, so the
    // member keeps the published version and its edit carries both files.
    members[1].vault.observe(Some(test_utils::reading_files()));
    let [owner, member, other] = &mut members[..] else {
        panic!("three devices")
    };
    vor_test_fixtures::sync(&mut member.vault, &mut owner.vault).unwrap();
    // The member's edit: new text, the same two signed attachments.
    let held: serde_json::Value = serde_json::from_slice(
        member
            .access()
            .reveal(published)
            .unwrap()
            .content()
            .value()
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let mut edited = held.clone();
    edited["notes"] = "moved to Thursday".into();
    let edit = member
        .vault
        .write(
            &key,
            vor_test_fixtures::clock::content(Some(
                vor_core::vault::EntryValue::new(serde_json::to_vec(&edited).unwrap()).unwrap(),
            )),
            &[published].into(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut member.vault, &mut owner.vault).unwrap();
    assert_eq!(current(owner, "Work/Meeting"), [edit].into());
    assert_eq!(edited["file"], held["file"]);
    assert_eq!(edited["file 2"], held["file 2"]);
    reconcile(&sharer, &owner.vault);
    let network = MockNetwork::new();
    let stop = CancellationToken::new();
    let _serving = serve(&network, sharer, &stop);
    let recipient = agent(other, &ids, &home.path().join("other"));
    for descriptor in &descriptors {
        let credential = test_utils::credential(&other.access(), descriptor).unwrap();
        let result =
            for_ten_minutes(&recipient, network.dial_port(OTHER).as_ref(), &credential).await;
        assert!(
            matches!(result, Ok(Durability::Durable)),
            "{} is served: {result:?}",
            descriptor.file().name().as_str()
        );
    }
    stop.cancel();
}

/// A member resolving a conflict by keeping the sharer's file version
/// keeps the file shared: its resolution replaces the sharer's version
/// along with the version concurrent with it.
#[tokio::test(start_paused = true)]
async fn a_file_a_member_keeps_in_a_conflict_is_still_served() {
    let home = Arc::new(vor_test_fixtures::vault_directory());
    let mut members = devices_in(&home, 3);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let (sharer, descriptor, _) = share_draft(&mut members, home.path());
    let [owner, member, other] = &mut members[..] else {
        panic!("three devices")
    };
    let key = vor_test_fixtures::clock::path(DRAFT);
    let [kept] = current(owner, DRAFT).into_iter().collect::<Vec<_>>()[..] else {
        panic!("one version")
    };
    member
        .vault
        .write(
            &key,
            vor_test_fixtures::clock::content(Some(
                vor_core::vault::EntryValue::new(br#"{"note":"mine"}"#.to_vec()).unwrap(),
            )),
            &BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut other.vault, &mut owner.vault).unwrap();
    vor_test_fixtures::sync(&mut other.vault, &mut member.vault).unwrap();
    let conflict = current(other, DRAFT);
    assert_eq!(conflict.len(), 2, "the two versions conflict");
    other.vault.resolve(&key, kept, &conflict).unwrap();
    vor_test_fixtures::sync(&mut other.vault, &mut owner.vault).unwrap();
    assert!(
        !current(owner, DRAFT).contains(&kept),
        "the resolution replaced the sharer's version"
    );
    reconcile(&sharer, &owner.vault);
    let result = download_from(
        sharer,
        member,
        &ids,
        &descriptor,
        &home.path().join("member"),
    )
    .await;
    assert!(
        matches!(result, Ok(Durability::Durable)),
        "a kept file is served: {result:?}"
    );
}

/// The sharer writing its own file back after it stopped sharing it
/// shares it again.
#[tokio::test(start_paused = true)]
async fn a_file_its_sharer_writes_back_itself_is_served_again() {
    let home = Arc::new(vor_test_fixtures::vault_directory());
    let mut members = devices_in(&home, 3);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let (sharer, descriptor, value) = share_draft(&mut members, home.path());
    let [owner, member, other] = &mut members[..] else {
        panic!("three devices")
    };
    vor_test_fixtures::sync(&mut member.vault, &mut owner.vault).unwrap();
    let key = vor_test_fixtures::clock::path(DRAFT);
    member
        .vault
        .write(
            &key,
            vor_test_fixtures::clock::content(None),
            &current(member, DRAFT),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut member.vault, &mut owner.vault).unwrap();
    reconcile(&sharer, &owner.vault);
    let deleted = current(owner, DRAFT);
    owner
        .vault
        .write(
            &key,
            vor_test_fixtures::clock::content(Some(value)),
            &deleted,
        )
        .unwrap();
    reconcile(&sharer, &owner.vault);
    let result = download_from(sharer, other, &ids, &descriptor, &home.path().join("other")).await;
    assert!(
        matches!(result, Ok(Durability::Durable)),
        "the sharer's own version shares its file: {result:?}"
    );
}

/// The shared file, hosted, and the recipient device's signed download.
struct Hosted {
    home: vor_test_fixtures::TemporaryStorageDir,
    members: Vec<Device>,
    /// The sharing device's view of the vault.
    sharer: Arc<Roster>,
    network: Arc<MockNetwork>,
    /// The sharer's onion service, served while it is held.
    _service: vor_onion::Hosted,
    /// The recipient's downloads into the network.
    egress: Arc<dyn DialPort>,
    stop: CancellationToken,
    credential: Credential,
    data: Vec<u8>,
}

impl Hosted {
    fn new() -> Self {
        Self::sharing_from(Arc::new(SystemDisk))
    }

    /// As `new`, with the sharer's file state on `disk`.
    fn sharing_from(disk: Arc<dyn Disk>) -> Self {
        let home = vor_test_fixtures::vault_directory();
        let mut members = devices(2);
        let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
        let view = Roster::new(&ids);
        let sharer = agent_with(&members[0], view.clone(), &home.path().join("sharer"), disk);
        let data: Vec<u8> = (0..5 * CHUNK_BYTES + 9)
            .map(|i| u8::try_from(i % 249).expect("remainder fits one byte"))
            .collect();
        let descriptor = sharer
            .share(
                &mut &data[..],
                offer("ledger.ods", data.len()),
                fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(9)),
                &Cancel::default(),
                &|_| {},
            )
            .unwrap();
        test_utils::commit_share(&sharer, &descriptor).unwrap();
        let network = MockNetwork::new();
        let stop = CancellationToken::new();
        let (service, _) = serve(&network, sharer, &stop);
        let egress = network.dial_port(RECIPIENT);
        let credential =
            vor_files::test_utils::credential(&members[1].access(), &descriptor).unwrap();
        // The recipient keeps the version that shares the file, as Sync
        // brings it, so its download is no orphan.
        write_entry(&mut members[1], "Shared/ledger", credential.descriptor());
        std::fs::create_dir_all(home.path().join("chosen")).unwrap();
        Self {
            home,
            members,
            sharer: view,
            network,
            _service: service,
            egress,
            stop,
            credential,
            data,
        }
    }

    /// Every byte the sharer has answered the recipient's downloads with.
    fn answered(&self) -> usize {
        usize::try_from(
            self.network
                .answered(SHARER, RECIPIENT, vor_onion::Traffic::Files),
        )
        .unwrap()
    }

    /// From now on the sharer's answers stop after `bytes` more, and every
    /// later connection carries nothing back, until the faults are cleared.
    fn stop_answers_after(&self, bytes: usize) {
        self.clear_faults();
        self.network.cut_after(answers(), bytes);
    }

    fn clear_faults(&self) {
        clear(&self.network);
    }

    fn state(&self, name: &str) -> PathBuf {
        self.home.path().join(name)
    }

    /// Where a person chosen copies.
    fn saves(&self) -> PathBuf {
        self.home.path().join("chosen")
    }

    fn recipient(&self, state: &str, disk: Arc<dyn Disk>) -> TestAgent {
        let ids = self.members.iter().map(Device::id).collect();
        agent_on(&self.members[1], &ids, &self.state(state), disk)
    }

    async fn download(
        &self,
        recipient: &TestAgent,
        egress: &dyn DialPort,
    ) -> Result<Durability, AgentError> {
        recipient
            .download(
                egress,
                &self.credential,
                &from_sharer(&self.credential),
                policy(),
                &Cancel::default(),
                &|_| {},
            )
            .await
    }

    /// The file a recipient stores, as a saved copy reads it.
    fn saved(&self, recipient: &TestAgent) -> Vec<u8> {
        let saved = recipient
            .save_copy(
                self.credential.descriptor(),
                &self.saves(),
                &names(),
                &Cancel::default(),
                &|_| {},
            )
            .unwrap();
        let bytes = std::fs::read(saved.path()).unwrap();
        std::fs::remove_file(saved.path()).unwrap();
        bytes
    }

    /// Delete the recipient's encrypted copy of the file.
    fn forget_download(&self, state: &str) {
        let home = vor_test_fixtures::extension_home(&self.state(state).join("private"), 4);
        assert_eq!(
            test_utils::stored_copies(&home).len(),
            1,
            "one stored download"
        );
        test_utils::forget_copies(&home);
    }

    fn receipt(&self, recipient: &TestAgent) -> Option<Receipt> {
        recipient.received(self.credential.descriptor()).unwrap()
    }
}

impl Drop for Hosted {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn injected() -> std::io::Error {
    std::io::Error::other("injected fault")
}

/// The system disk with faults switched on per operation, and every file
/// it created, in order.
#[derive(Default)]
struct Faulty {
    sync_file: AtomicBool,
    place: AtomicBool,
    sync_directory: AtomicBool,
    read_records: AtomicBool,
    write_records: AtomicBool,
    entry: AtomicBool,
    list_records: AtomicBool,
    remove: AtomicBool,
    created: std::sync::Mutex<Vec<PathBuf>>,
}
impl Faulty {
    fn heal(&self) {
        for fault in [
            &self.sync_file,
            &self.place,
            &self.sync_directory,
            &self.read_records,
            &self.write_records,
            &self.entry,
            &self.list_records,
            &self.remove,
        ] {
            fault.store(false, Ordering::SeqCst);
        }
    }
    fn check(fault: &AtomicBool) -> std::io::Result<()> {
        if fault.load(Ordering::SeqCst) {
            return Err(injected());
        }
        Ok(())
    }
    /// The name of every file created so far.
    fn created_names(&self) -> Vec<String> {
        self.created
            .lock()
            .unwrap()
            .iter()
            .map(|path| path.file_name().unwrap().to_str().unwrap().to_owned())
            .collect()
    }
}
impl Faults for Faulty {
    fn before(&self, operation: Operation<'_>) -> std::io::Result<()> {
        let fault = match operation {
            Operation::Create(path) => {
                self.created.lock().unwrap().push(path.to_owned());
                return Ok(());
            }
            Operation::OpenSource(_) | Operation::Available(_) => {
                return Ok(());
            }
            Operation::Records(RecordOperation::Read) => &self.read_records,
            Operation::Records(RecordOperation::Write) => &self.write_records,
            Operation::Records(RecordOperation::List) => &self.list_records,
            Operation::Entry(_) => &self.entry,
            Operation::Remove(_) | Operation::Records(RecordOperation::Remove) => &self.remove,
            Operation::SyncFile => &self.sync_file,
            Operation::Place(_) => &self.place,
            Operation::SyncDirectory(_) => &self.sync_directory,
        };
        Self::check(fault)
    }
}

/// A download whose records cannot be committed keeps none of them and is
/// not stored; the next attempt, once the disk recovers, finishes it. A
/// commit of records is whole or nothing, so nothing is kept that a crash
/// could lose.
#[tokio::test(start_paused = true)]
async fn a_download_whose_records_cannot_be_committed_is_finished_by_the_next_attempt() {
    let hosted = Hosted::new();
    let disk = Arc::new(FaultDisk::new(Faulty::default()));
    disk.write_records.store(true, Ordering::SeqCst);
    let recipient = hosted.recipient("recipient", disk.clone());
    assert!(hosted
        .download(&recipient, hosted.egress.as_ref())
        .await
        .is_err());
    assert_eq!(hosted.receipt(&recipient), Some(Receipt::Partial));
    assert_eq!(
        received_in(&hosted.state("recipient")),
        Vec::<Vec<u8>>::new(),
        "no record was committed"
    );
    disk.heal();
    assert_eq!(
        hosted
            .download(&recipient, hosted.egress.as_ref())
            .await
            .unwrap(),
        Durability::Durable
    );
    assert_eq!(hosted.saved(&recipient), hosted.data);
    assert_eq!(hosted.receipt(&recipient), Some(Receipt::Stored));
}

#[test]
fn a_copy_that_cannot_be_placed_leaves_nothing_behind() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(1);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let disk = Arc::new(FaultDisk::new(Faulty::default()));
    let sharer = agent_on(&members[0], &ids, &home.path().join("sharer"), disk.clone());
    let data = vec![9u8; 3 * CHUNK_BYTES];
    let cancel = Cancel::default();
    let descriptor = sharer
        .share(
            &mut &data[..],
            offer("plans.pdf", data.len()),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(12)),
            &cancel,
            &|_| {},
        )
        .unwrap();
    test_utils::commit_share(&sharer, &descriptor).unwrap();
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    for fault in [&disk.read_records, &disk.sync_file, &disk.place] {
        fault.store(true, Ordering::SeqCst);
        assert!(sharer
            .save_copy(&descriptor, &chosen, &names(), &cancel, &|_| {})
            .is_err());
        assert_eq!(entries(&chosen), Vec::<PathBuf>::new());
        assert_eq!(
            test_utils::journaled(&sharer).unwrap(),
            Vec::<PathBuf>::new(),
            "nothing is left to clean up"
        );
        disk.heal();
    }
    disk.sync_directory.store(true, Ordering::SeqCst);
    let saved = sharer
        .save_copy(&descriptor, &chosen, &names(), &cancel, &|_| {})
        .unwrap();
    assert_eq!(
        (saved.path().to_owned(), saved.durability()),
        (chosen.join("plans.pdf"), Durability::Unconfirmed)
    );
    assert_eq!(std::fs::read(saved.path()).unwrap(), data);
}

/// A temporary file whose absence the disk cannot confirm keeps its journal
/// entry, and the next opening of file state clears it.
#[test]
fn a_temporary_path_the_disk_cannot_check_stays_journaled_until_file_state_opens_again() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(1);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let state = home.path().join("sharer");
    let (descriptor, _) = shared_at(&state, &members, 3 * CHUNK_BYTES, 36);
    let disk = Arc::new(FaultDisk::new(Faulty::default()));
    let sharer = agent_on(&members[0], &ids, &state, disk.clone());
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    disk.place.store(true, Ordering::SeqCst);
    disk.entry.store(true, Ordering::SeqCst);
    assert!(sharer
        .save_copy(&descriptor, &chosen, &names(), &Cancel::default(), &|_| {})
        .is_err());
    assert_eq!(
        entries(&chosen),
        Vec::<PathBuf>::new(),
        "no plaintext is left"
    );
    let [journaled] = &test_utils::journaled(&sharer).unwrap()[..] else {
        panic!("the temporary path stays journaled")
    };
    assert!(journaled
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(temporary));
    drop(sharer);
    disk.heal();
    let reopened = agent_on(&members[0], &ids, &state, disk);
    assert_eq!(
        test_utils::journaled(&reopened).unwrap(),
        Vec::<PathBuf>::new()
    );
    assert_eq!(entries(&chosen), Vec::<PathBuf>::new());
}

/// A crash left a journaled temporary file of plaintext in the chosen
/// folder. While the disk cannot look at that folder, file state still
/// opens and keeps the file journaled; once it can, opening deletes it.
#[test]
fn a_journaled_file_in_a_folder_the_disk_cannot_check_is_deleted_once_it_can() {
    let members = devices(1);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let home = vor_test_fixtures::vault_directory();
    let state = home.path().join("sharer");
    let (descriptor, _) = shared_at(&state, &members, 3 * CHUNK_BYTES + 5, 38);
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    // The crash comes after the temporary file is created, before its
    // first record is written.
    let crashing = Crashing::new(
        2,
        vec![state.clone(), chosen.clone()],
        home.path().join("image"),
    );
    let sharer = agent_on(&members[0], &ids, &state, crashing.clone());
    sharer
        .save_copy(&descriptor, &chosen, &names(), &Cancel::default(), &|_| {})
        .unwrap();
    drop(sharer);
    assert!(!crashing.finished());
    crashing.restore();
    let [left] = &entries(&chosen)[..] else {
        panic!("the crash left its temporary file")
    };
    let disk = Arc::new(FaultDisk::new(Faulty::default()));
    disk.entry.store(true, Ordering::SeqCst);
    let reopened = agent_on(&members[0], &ids, &state, disk.clone());
    assert_eq!(
        test_utils::journaled(&reopened).unwrap(),
        vec![left.clone()]
    );
    assert_eq!(entries(&chosen), vec![left.clone()]);
    drop(reopened);
    disk.heal();
    let reopened = agent_on(&members[0], &ids, &state, disk);
    assert_eq!(
        test_utils::journaled(&reopened).unwrap(),
        Vec::<PathBuf>::new()
    );
    assert_eq!(entries(&chosen), Vec::<PathBuf>::new());
}

/// File state that cannot list or remove the records a crash left that no
/// row owns does not open, and keeps everything for the next opening, which
/// removes them.
#[test]
fn file_state_that_cannot_clean_up_after_a_crash_opens_only_once_it_can() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(1);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let state = home.path().join("sharer");
    let (descriptor, _) = shared_at(&state, &members, CHUNK_BYTES, 37);
    let stray = [0x5c_u8; 32];
    vor_test_fixtures::extension_home(&state, 3)
        .raw_for_test()
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO ext_files_record_bytes(id, bytes) VALUES (999999, zeroblob(65552));
             INSERT INTO ext_files_records(object, idx, record)
                 VALUES (x'{}', 0, 999999);",
            "5c".repeat(32)
        ))
        .unwrap();
    let disk = Arc::new(FaultDisk::new(Faulty::default()));
    for fault in [&disk.list_records, &disk.remove] {
        fault.store(true, Ordering::SeqCst);
        assert!(RawAgent::open(
            &vor_test_fixtures::extension_home(&state, 3),
            &members[0].access(),
            Roster::new(&ids),
            disk.clone(),
        )
        .is_err());
        assert!(
            stored_in(&state).contains(&stray.to_vec()),
            "the stray records wait for the next opening"
        );
        disk.heal();
    }
    let sharer = agent_on(&members[0], &ids, &state, disk);
    assert!(!stored_in(&state).contains(&stray.to_vec()));
    assert!(
        sharer.is_stored(&descriptor).unwrap(),
        "the shared copy stays"
    );
}

/// The sharing device opens its stored copy before it answers: one it
/// cannot read sends nothing, and the download, which never gives up,
/// finishes once the copy can be read.
#[tokio::test(start_paused = true)]
async fn a_sharer_that_cannot_read_its_copy_sends_nothing_and_the_download_finishes_once_it_can() {
    let disk = Arc::new(FaultDisk::new(Faulty::default()));
    let hosted = Hosted::sharing_from(disk.clone());
    disk.read_records.store(true, Ordering::SeqCst);
    let recipient = hosted.recipient("recipient", Arc::new(SystemDisk));
    assert!(matches!(
        for_ten_minutes(&recipient, hosted.egress.as_ref(), &hosted.credential).await,
        Err(AgentError::Canceled)
    ));
    assert_eq!(hosted.answered(), 0, "nothing was sent");
    assert_eq!(hosted.receipt(&recipient), Some(Receipt::Partial));
    disk.heal();
    assert_eq!(
        hosted
            .download(&recipient, hosted.egress.as_ref())
            .await
            .unwrap(),
        Durability::Durable
    );
    assert_eq!(hosted.saved(&recipient), hosted.data);
}

/// A stored download whose copy the disk cannot open is not fetched again;
/// it reads whole once the disk recovers.
#[tokio::test(start_paused = true)]
async fn a_stored_download_the_disk_cannot_read_is_kept_and_reads_once_it_can() {
    let hosted = Hosted::new();
    let disk = Arc::new(FaultDisk::new(Faulty::default()));
    let recipient = hosted.recipient("recipient", disk.clone());
    assert_eq!(
        hosted
            .download(&recipient, hosted.egress.as_ref())
            .await
            .unwrap(),
        Durability::Durable
    );
    assert_eq!(hosted.receipt(&recipient), Some(Receipt::Stored));
    let before = hosted.answered();
    disk.read_records.store(true, Ordering::SeqCst);
    assert!(hosted
        .download(&recipient, hosted.egress.as_ref())
        .await
        .is_err());
    disk.heal();
    assert_eq!(hosted.answered(), before, "nothing was fetched");
    assert_eq!(hosted.receipt(&recipient), Some(Receipt::Stored));
    assert_eq!(
        hosted
            .download(&recipient, hosted.egress.as_ref())
            .await
            .unwrap(),
        Durability::Durable
    );
    assert_eq!(hosted.answered(), before, "the stored copy was whole");
    assert_eq!(hosted.saved(&recipient), hosted.data);
}

/// The temporary name a saved copy writes under comes from the entropy it
/// is given, so a seed replays it, as it replays a share's stage names.
#[test]
fn a_seed_replays_the_temporary_name_a_saved_copy_writes_under() {
    let run = |seed: u64| -> Vec<String> {
        let home = vor_test_fixtures::vault_directory();
        let members = devices(1);
        let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
        let disk = Arc::new(FaultDisk::new(Faulty::default()));
        let sharer = agent_on(&members[0], &ids, &home.path().join("sharer"), disk.clone());
        let data = vec![4u8; CHUNK_BYTES + 3];
        let descriptor = sharer
            .share(
                &mut &data[..],
                offer("plans.pdf", data.len()),
                fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(seed)),
                &Cancel::default(),
                &|_| {},
            )
            .unwrap();
        test_utils::commit_share(&sharer, &descriptor).unwrap();
        let chosen = home.path().join("chosen");
        std::fs::create_dir_all(&chosen).unwrap();
        sharer
            .save_copy(
                &descriptor,
                &chosen,
                &seeded_names(seed),
                &Cancel::default(),
                &|_| {},
            )
            .unwrap();
        disk.created_names()
    };
    let names = run(41);
    assert_eq!(
        names.len(),
        1,
        "the saved copy's temporary file; the share's records go into the database"
    );
    assert!(names.iter().map(String::as_str).all(temporary));
    assert_eq!(run(41), names, "the same seed writes under the same names");
    assert_ne!(run(42), names);
}

/// What a holder sends of a download before its first record: one byte
/// admitting the request, and its keys, whatever the file.
fn header(_: &UnboundDescriptor) -> usize {
    vor_files::transfer::ADMITTED_BYTES
}

fn copy_tree(from: &Path, to: &Path) {
    vor_fs::create_storage_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let target = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_tree(&path, &target);
        } else {
            std::fs::copy(&path, &target).unwrap();
        }
    }
}

/// A recipient that loses its file state downloads the file again from
/// its holder, and the copy it saved stays where the person put it.
#[tokio::test(start_paused = true)]
async fn a_recipient_that_loses_its_state_downloads_again_and_keeps_its_saved_copy() {
    let hosted = Hosted::new();
    let recipient = hosted.recipient("recipient", Arc::new(SystemDisk));
    hosted
        .download(&recipient, hosted.egress.as_ref())
        .await
        .unwrap();
    let saved = recipient
        .save_copy(
            hosted.credential.descriptor(),
            &hosted.saves(),
            &names(),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    drop(recipient);
    std::fs::remove_dir_all(hosted.state("recipient")).unwrap();
    let restored = hosted.recipient("recipient", Arc::new(SystemDisk));
    assert!(matches!(
        for_ten_minutes(&restored, hosted.egress.as_ref(), &hosted.credential).await,
        Ok(Durability::Durable)
    ));
    assert_eq!(entries(&hosted.saves()), vec![saved.path().to_owned()]);
    assert_eq!(std::fs::read(saved.path()).unwrap(), hosted.data);
}

/// A stored download whose copy is gone downloads again whenever it is
/// started.
#[tokio::test(start_paused = true)]
async fn a_stored_download_whose_copy_is_gone_downloads_again() {
    let hosted = Hosted::new();
    let recipient = hosted.recipient("recipient", Arc::new(SystemDisk));
    hosted
        .download(&recipient, hosted.egress.as_ref())
        .await
        .unwrap();
    for _ in 0..2 {
        hosted.forget_download("recipient");
        assert_eq!(
            hosted
                .download(&recipient, hosted.egress.as_ref())
                .await
                .unwrap(),
            Durability::Durable
        );
        assert_eq!(hosted.saved(&recipient), hosted.data);
    }
}

/// Free space that reports each check, and holds the check numbered `hold`
/// until released.
struct Gated {
    checks: AtomicUsize,
    hold: usize,
    reached: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}
impl Faults for Gated {
    fn before(&self, operation: Operation<'_>) -> std::io::Result<()> {
        if matches!(operation, Operation::Available(_))
            && self.checks.fetch_add(1, Ordering::SeqCst) + 1 == self.hold
        {
            self.reached.send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
        }
        Ok(())
    }
}

#[test]
fn once_cancel_returns_a_save_writes_and_places_nothing_more() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(1);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let (reached, reaching) = std::sync::mpsc::channel();
    let (releasing, release) = std::sync::mpsc::channel();
    // Check 1 is before the copy starts; each record's write checks again.
    let disk = Arc::new(FaultDisk::new(Gated {
        checks: AtomicUsize::new(0),
        hold: 1,
        reached,
        release: std::sync::Mutex::new(release),
    }));
    let sharer = Arc::new(agent_on(
        &members[0],
        &ids,
        &home.path().join("sharer"),
        disk.clone(),
    ));
    let data = vec![4u8; 10 * CHUNK_BYTES];
    let cancel = Cancel::default();
    let descriptor = sharer
        .share(
            &mut &data[..],
            offer("big.bin", data.len()),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(2)),
            &cancel,
            &|_| {},
        )
        .unwrap();
    test_utils::commit_share(&sharer, &descriptor).unwrap();
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    let saving = std::thread::spawn({
        let (sharer, chosen, cancel) = (sharer.clone(), chosen.clone(), cancel.clone());
        move || sharer.save_copy(&descriptor, &chosen, &names(), &cancel, &|_| {})
    });
    reaching.recv().unwrap();
    cancel.cancel();
    releasing.send(()).unwrap();
    assert!(matches!(saving.join().unwrap(), Err(AgentError::Canceled)));
    assert_eq!(
        disk.checks.load(Ordering::SeqCst),
        1,
        "a record was written after Cancel returned"
    );
    assert_eq!(
        entries(&chosen),
        Vec::<PathBuf>::new(),
        "nothing is placed and the unfinished copy is gone"
    );
}

#[test]
fn cancel_returns_only_after_the_step_in_progress_and_no_step_starts_after() {
    let cancel = Cancel::default();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (started, starting) = std::sync::mpsc::channel();
    let (releasing, release) = std::sync::mpsc::channel::<()>();
    let step = std::thread::spawn({
        let (cancel, log) = (cancel.clone(), log.clone());
        move || {
            cancel.proceed(|| {
                started.send(()).unwrap();
                release.recv().unwrap();
                log.lock().unwrap().push("step finished");
            })
        }
    });
    starting.recv().unwrap();
    let canceling = std::thread::spawn({
        let (cancel, log) = (cancel.clone(), log.clone());
        move || {
            cancel.cancel();
            log.lock().unwrap().push("cancel returned");
        }
    });
    releasing.send(()).unwrap();
    canceling.join().unwrap();
    assert_eq!(step.join().unwrap(), Some(()));
    assert_eq!(*log.lock().unwrap(), ["step finished", "cancel returned"]);
    assert_eq!(cancel.proceed(|| ()), None, "no step starts once canceled");
}

/// Input that cancels its job once the first chunk has been read.
struct Canceling<'a>(&'a [u8], &'a Cancel);
impl std::io::Read for Canceling<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.0.read(buffer)?;
        self.1.cancel();
        Ok(read)
    }
}

#[test]
fn a_canceled_import_keeps_nothing() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(1);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let state = home.path().join("sharer");
    let sharer = agent(&members[0], &ids, &state);
    let cancel = Cancel::default();
    let data = vec![1u8; 8 * CHUNK_BYTES];
    let imported = sharer.share(
        &mut Canceling(&data, &cancel),
        offer("big.bin", data.len()),
        fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(3)),
        &cancel,
        &|_| {},
    );
    assert!(matches!(imported, Err(AgentError::Canceled)));
    assert_eq!(stored_in(&state), Vec::<Vec<u8>>::new());
}

#[tokio::test(start_paused = true)]
async fn opening_commits_copies_whose_entry_committed_and_deletes_the_rest() {
    let home = vor_test_fixtures::vault_directory();
    let mut members = devices(2);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let state = home.path().join("sharer");
    let sharer = agent(&members[0], &ids, &state);
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(4);
    let cancel = Cancel::default();
    // Interrupted after the entry write committed, and before.
    let written = sharer
        .share(
            &mut &b"written"[..],
            offer("written.txt", 7),
            fresh(&mut rng),
            &cancel,
            &|_| {},
        )
        .unwrap();
    let unwritten = sharer
        .share(
            &mut &b"unwritten"[..],
            offer("unwritten.txt", 9),
            fresh(&mut rng),
            &cancel,
            &|_| {},
        )
        .unwrap();
    // An import cut short: a stage with a committed batch of records.
    vor_test_fixtures::extension_home(&state, 3)
        .raw_for_test()
        .unwrap()
        .execute_batch(
            "INSERT INTO ext_files_record_bytes(id, bytes) VALUES (999999, zeroblob(65552));
             INSERT INTO ext_files_records(object, idx, record)
                 VALUES (x'0123456789abcdef0123456789abcdef', 0, 999999);",
        )
        .unwrap();
    assert_eq!(stored_in(&state).len(), 3);
    drop(sharer);
    write_entry(&mut members[0], "Work/written", &written);
    let sharer = agent(&members[0], &ids, &state);
    assert_eq!(
        stored_in(&state).len(),
        1,
        "only the committed copy is kept"
    );
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    assert!(sharer
        .save_copy(&written, &chosen, &names(), &cancel, &|_| {})
        .is_ok());
    assert!(matches!(
        sharer.save_copy(&unwritten, &chosen, &names(), &cancel, &|_| {}),
        Err(AgentError::NoLocalCopy)
    ));
    let network = MockNetwork::new();
    let stop = CancellationToken::new();
    let _serving = serve(&network, sharer, &stop);
    let recipient = agent(&members[1], &ids, &home.path().join("recipient"));
    let elsewhere = vor_test_fixtures::vault_directory();
    let credential = vor_files::test_utils::credential(&members[1].access(), &written).unwrap();
    recipient
        .download(
            network.dial_port(RECIPIENT).as_ref(),
            &credential,
            &from_sharer(&credential),
            policy(),
            &cancel,
            &|_| {},
        )
        .await
        .unwrap();
    let received = recipient
        .save_copy(&written, elsewhere.path(), &names(), &cancel, &|_| {})
        .unwrap();
    assert_eq!(
        std::fs::read(received.path()).unwrap(),
        b"written",
        "the settled copy is served"
    );
    stop.cancel();
}

/// Heal the sharer's answers once `bytes` of them have crossed and the
/// recipient has had one stall window to notice they stopped.
async fn heal_after_one_stall(network: &MockNetwork, bytes: u64) {
    while network.answered(SHARER, RECIPIENT, vor_onion::Traffic::Files) < bytes {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(STALL.window() + Duration::from_millis(500)).await;
    network.heal(answers());
}

#[tokio::test(start_paused = true)]
async fn a_download_waits_through_an_unreachable_and_a_stalled_sharer_then_finishes() {
    use vor_files::record::WIRE_RECORD_BYTES;
    const STALLED_AT: usize = 100_000;
    let home = vor_test_fixtures::vault_directory();
    let members = devices(2);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let sharer = agent(&members[0], &ids, &home.path().join("sharer"));
    let recipient = agent(&members[1], &ids, &home.path().join("recipient"));
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    let data: Vec<u8> = (0..400_000)
        .map(|i| u8::try_from(i % 241).expect("remainder fits one byte"))
        .collect();
    let descriptor = sharer
        .share(
            &mut &data[..],
            offer("film.mkv", data.len()),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(9)),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    test_utils::commit_share(&sharer, &descriptor).unwrap();
    // Unreachable until its descriptor publishes, then its first answer stops
    // mid-file.
    let network = MockNetwork::builder()
        .publication(Duration::from_secs(60))
        .build();
    let stop = CancellationToken::new();
    let (_service, hosting) = serve(&network, sharer, &stop);
    network.cut_after(answers(), STALLED_AT);
    let credential = vor_files::test_utils::credential(&members[1].access(), &descriptor).unwrap();
    let (egress, cancel) = (network.dial_port(RECIPIENT), Cancel::default());
    let started = tokio::time::Instant::now();
    let sources = from_sharer(&credential);
    let (downloaded, ()) = tokio::join!(
        recipient.download(
            egress.as_ref(),
            &credential,
            &sources,
            policy(),
            &cancel,
            &|_| {}
        ),
        heal_after_one_stall(&network, STALLED_AT as u64),
    );
    downloaded.unwrap();
    assert!(
        started.elapsed() >= Duration::from_secs(60),
        "it waited out the unreachable sharer"
    );
    let saved = recipient
        .save_copy(&descriptor, &chosen, &names(), &Cancel::default(), &|_| {})
        .unwrap();
    assert_eq!(std::fs::read(saved.path()).unwrap(), data);
    assert_eq!(
        network.opened(RECIPIENT, SHARER, Traffic::Files),
        2,
        "one resume after the stall"
    );
    let total = usize::try_from(Layout::new(descriptor.file().size()).records().get())
        .expect("fixture record count fits usize");
    let kept = (STALLED_AT - header(&descriptor)) / WIRE_RECORD_BYTES;
    assert_eq!(
        usize::try_from(network.answered(SHARER, RECIPIENT, vor_onion::Traffic::Files)).unwrap(),
        STALLED_AT + header(&descriptor) + (total - kept) * WIRE_RECORD_BYTES,
        "the resume fetched only the records the stall cut off"
    );
    stop.cancel();
    hosting.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_device_removed_from_the_vault_stops_downloading() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(2);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let sharer = agent(&members[0], &ids, &home.path().join("sharer"));
    let roster = Roster::new(&ids);
    let recipient = agent_with(
        &members[1],
        roster.clone(),
        &home.path().join("recipient"),
        Arc::new(SystemDisk),
    );
    let descriptor = sharer
        .share(
            &mut &[7u8; 64][..],
            offer("a.txt", 64),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(10)),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    test_utils::commit_share(&sharer, &descriptor).unwrap();
    // Nobody hosts the sharer's address: it is offline.
    let offline = MockNetwork::new().dial_port(RECIPIENT);
    let credential = vor_files::test_utils::credential(&members[1].access(), &descriptor).unwrap();
    let removal = async {
        tokio::time::sleep(Duration::from_secs(300)).await;
        roster.members.write().unwrap().remove(&members[1].id());
    };
    let cancel = Cancel::default();
    let sources = from_sharer(&credential);
    let (result, ()) = tokio::join!(
        recipient.download(
            offline.as_ref(),
            &credential,
            &sources,
            policy(),
            &cancel,
            &|_| {}
        ),
        removal
    );
    assert!(matches!(result, Err(AgentError::Revoked)), "{result:?}");
}

#[tokio::test(start_paused = true)]
async fn a_caller_dripping_its_request_loses_its_slot_after_one_window() {
    let hosted = Hosted::new();
    let mut caller = hosted
        .network
        .dial_port(OTHER)
        .open(
            address(),
            ServicePort::Files,
            vor_onion::ClientDiscovery::Restricted(&vor_test_fixtures::caller()),
        )
        .await
        .unwrap();
    let started = tokio::time::Instant::now();
    let closed = async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for _ in 0..REQUEST_BYTES {
            if caller.write_all(&[0]).await.is_err() {
                return;
            }
            tokio::time::sleep(STALL.window() / 3).await;
            let mut probe = [0u8; 1];
            if let Ok(Ok(0)) = tokio::time::timeout(Duration::ZERO, caller.read(&mut probe)).await {
                return;
            }
        }
    };
    closed.await;
    assert!(
        started.elapsed() < STALL.window() * 2,
        "the slot was held for {:?}",
        started.elapsed()
    );
}

/// Every file under `root` holding any of `needles`, which are distinctive
/// slices of a file's content or its name.
fn holding(root: &Path, needles: &[&[u8]]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            if needles
                .iter()
                .any(|needle| bytes.windows(needle.len()).any(|window| window == *needle))
            {
                found.push(path);
            }
        }
    }
    found
}

/// Slices of every chunk of `data`, and `name`.
fn plaintext<'a>(data: &'a [u8], name: &'a str) -> Vec<&'a [u8]> {
    let mut needles: Vec<&[u8]> = data
        .chunks(CHUNK_BYTES)
        .map(|chunk| &chunk[..chunk.len().min(32)])
        .collect();
    needles.push(name.as_bytes());
    needles
}

#[tokio::test(start_paused = true)]
async fn a_completed_download_leaves_no_plaintext_on_disk_until_a_copy_is_saved() {
    let hosted = Hosted::new();
    let recipient = hosted.recipient("recipient", Arc::new(SystemDisk));
    hosted
        .download(&recipient, hosted.egress.as_ref())
        .await
        .unwrap();
    let needles = plaintext(&hosted.data, "ledger.ods");
    assert_eq!(holding(hosted.home.path(), &needles), Vec::<PathBuf>::new());
    drop(recipient);
    assert_eq!(
        holding(hosted.home.path(), &needles),
        Vec::<PathBuf>::new(),
        "nothing readable once the vault locks"
    );
    let recipient = hosted.recipient("recipient", Arc::new(SystemDisk));
    let saved = recipient
        .save_copy(
            hosted.credential.descriptor(),
            &hosted.saves(),
            &names(),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    assert_eq!(
        (saved.path().to_owned(), saved.durability()),
        (hosted.saves().join("ledger.ods"), Durability::Durable)
    );
    assert_eq!(std::fs::read(saved.path()).unwrap(), hosted.data);
    assert_eq!(
        holding(hosted.home.path(), &needles),
        vec![saved.path().to_owned()],
        "the saved copy is the only plaintext"
    );
}

/// A saved copy carries the system's mark of a file from elsewhere, so
/// Gatekeeper or `SmartScreen` and Protected View check it when it opens.
#[cfg(any(target_os = "macos", windows))]
#[tokio::test(start_paused = true)]
async fn a_saved_copy_carries_the_systems_mark_of_a_file_from_elsewhere() {
    let hosted = Hosted::new();
    let recipient = hosted.recipient("recipient", Arc::new(SystemDisk));
    hosted
        .download(&recipient, hosted.egress.as_ref())
        .await
        .unwrap();
    let saved = recipient
        .save_copy(
            hosted.credential.descriptor(),
            &hosted.saves(),
            &names(),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    #[cfg(target_os = "macos")]
    {
        let read = std::process::Command::new("/usr/bin/xattr")
            .args(["-p", "com.apple.quarantine"])
            .arg(saved.path())
            .output()
            .unwrap();
        assert!(read.status.success(), "no quarantine attribute");
        let value = String::from_utf8(read.stdout).unwrap();
        assert!(value.starts_with("0081;"), "{value}");
        assert!(value.trim_end().ends_with(";Vor;"), "{value}");
    }
    #[cfg(windows)]
    {
        let mut stream = saved.path().as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        assert_eq!(
            std::fs::read_to_string(std::path::Path::new(&stream)).unwrap(),
            "[ZoneTransfer]\r\nZoneId=3\r\n"
        );
    }
}

/// A download the app closes during resumes after the restart from its
/// encrypted partial copy, at the last batch of records it committed: the
/// records after it are fetched again.
#[tokio::test(start_paused = true)]
async fn a_download_resumes_after_restart_from_its_encrypted_partial_copy() {
    use vor_files::record::WIRE_RECORD_BYTES;
    let hosted = Hosted::new();
    let recipient = hosted.recipient("recipient", Arc::new(SystemDisk));
    hosted.stop_answers_after(header(hosted.credential.descriptor()) + 3 * WIRE_RECORD_BYTES + 100);
    let cancel = Cancel::default();
    let stalled = async {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let found = holding(
            hosted.home.path(),
            &plaintext(&hosted.data[..3 * CHUNK_BYTES], "ledger.ods"),
        );
        cancel.cancel();
        found
    };
    let sources = from_sharer(&hosted.credential);
    let (result, found) = tokio::join!(
        recipient.download(
            hosted.egress.as_ref(),
            &hosted.credential,
            &sources,
            policy(),
            &cancel,
            &|_| {}
        ),
        stalled
    );
    assert!(matches!(result, Err(AgentError::Canceled)), "{result:?}");
    assert_eq!(
        found,
        Vec::<PathBuf>::new(),
        "the partial copy is encrypted"
    );
    assert_eq!(hosted.receipt(&recipient), Some(Receipt::Partial));
    // The app closes and opens again.
    drop(recipient);
    let restarted = hosted.recipient("recipient", Arc::new(SystemDisk));
    hosted.clear_faults();
    let before = hosted.answered();
    hosted
        .download(&restarted, hosted.egress.as_ref())
        .await
        .unwrap();
    let total = usize::try_from(
        Layout::new(hosted.credential.descriptor().file().size())
            .records()
            .get(),
    )
    .expect("fixture record count fits usize");
    let committed = 3 / vor_files::objects::BATCH_RECORDS * vor_files::objects::BATCH_RECORDS;
    assert_eq!(
        hosted.answered() - before,
        header(hosted.credential.descriptor()) + (total - committed) * WIRE_RECORD_BYTES,
        "only the records after the last committed batch were fetched"
    );
    assert_eq!(
        holding(hosted.home.path(), &plaintext(&hosted.data, "ledger.ods")),
        Vec::<PathBuf>::new()
    );
    assert_eq!(hosted.saved(&restarted), hosted.data);
}

#[tokio::test(start_paused = true)]
async fn seeded_interruptions_and_restarts_always_finish_encrypted_with_the_exact_file() {
    use rand::RngExt;
    use vor_files::record::WIRE_RECORD_BYTES;
    for seed in 0..8u64 {
        let hosted = Hosted::new();
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(seed);
        let total = usize::try_from(
            Layout::new(hosted.credential.descriptor().file().size())
                .records()
                .get(),
        )
        .expect("fixture record count fits usize");
        let needles = plaintext(&hosted.data, "ledger.ods");
        for restart in 0..rng.random_range(1..4) {
            // Each run of the app gets answers that stop after a seeded
            // number of bytes, and nothing more until Cancel.
            let recipient = hosted.recipient("recipient", Arc::new(SystemDisk));
            let left = rng.random_range(
                0..header(hosted.credential.descriptor()) + total * WIRE_RECORD_BYTES,
            );
            hosted.stop_answers_after(left);
            let result =
                for_ten_minutes(&recipient, hosted.egress.as_ref(), &hosted.credential).await;
            assert_eq!(
                holding(hosted.home.path(), &needles),
                Vec::<PathBuf>::new(),
                "seed {seed}, restart {restart}"
            );
            match result {
                Err(AgentError::Canceled) => assert_eq!(
                    hosted.receipt(&recipient),
                    Some(Receipt::Partial),
                    "seed {seed}"
                ),
                // A resumed stream may carry everything that was missing.
                Ok(Durability::Durable) => break,
                other => panic!("seed {seed}, restart {restart}: {other:?}"),
            }
        }
        let recipient = hosted.recipient("recipient", Arc::new(SystemDisk));
        hosted.clear_faults();
        assert_eq!(
            hosted
                .download(&recipient, hosted.egress.as_ref())
                .await
                .unwrap(),
            Durability::Durable,
            "seed {seed}"
        );
        assert_eq!(
            holding(hosted.home.path(), &needles),
            Vec::<PathBuf>::new(),
            "seed {seed}"
        );
        assert_eq!(hosted.saved(&recipient), hosted.data, "seed {seed}");
    }
}

/// Input of `left` bytes that reports each read and holds every read from
/// number `hold` on until it is released once.
struct HeldInput {
    left: u64,
    reads: Arc<AtomicUsize>,
    hold: usize,
    reached: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}
impl std::io::Read for HeldInput {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.reads.fetch_add(1, Ordering::SeqCst) + 1 >= self.hold {
            let _ = self.reached.send(());
            let _ = self.release.recv();
        }
        let count = buffer
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        buffer[..count].fill(7);
        self.left -= count as u64;
        Ok(count)
    }
}

/// Held input, the reads it took, the signal that a read is held, and the
/// release for each held read.
fn held_input(
    len: u64,
    hold: usize,
) -> (
    HeldInput,
    Arc<AtomicUsize>,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (reached, reaching) = std::sync::mpsc::channel();
    let (releasing, release) = std::sync::mpsc::channel();
    let reads = Arc::new(AtomicUsize::new(0));
    (
        HeldInput {
            left: len,
            reads: reads.clone(),
            hold,
            reached,
            release,
        },
        reads,
        reaching,
        releasing,
    )
}

#[test]
fn file_state_answers_and_cancel_returns_while_an_import_is_held_mid_file() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(2);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let state = home.path().join("sharer");
    let sharer = Arc::new(agent(&members[0], &ids, &state));
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(31);
    let existing = sharer
        .share(
            &mut &b"earlier"[..],
            offer("earlier.txt", 7),
            fresh(&mut rng),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    test_utils::commit_share(&sharer, &existing).unwrap();
    let size = 1_000 * CHUNK_BYTES;
    let (input, reads, reaching, releasing) = held_input(size as u64, 3);
    let cancel = Cancel::default();
    let importing = std::thread::spawn({
        let (sharer, cancel, copy) = (sharer.clone(), cancel.clone(), fresh(&mut rng));
        move || {
            let mut input = input;
            sharer.share(&mut input, offer("huge.bin", size), copy, &cancel, &|_| {})
        }
    });
    reaching.recv().unwrap();
    // The import is held inside a read; every short file-state step answers.
    assert!(sharer.is_stored(&existing).unwrap());
    test_utils::commit_share(&sharer, &existing).unwrap();
    cancel.cancel();
    releasing.send(()).unwrap();
    assert!(matches!(
        importing.join().unwrap(),
        Err(AgentError::Canceled)
    ));
    assert_eq!(
        reads.load(Ordering::SeqCst),
        3,
        "the import read nothing after Cancel"
    );
    assert_eq!(
        stored_in(&state).len(),
        1,
        "only the earlier copy is stored"
    );
}

#[test]
fn an_import_that_cannot_be_flushed_or_placed_is_never_recorded() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(1);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let disk = Arc::new(FaultDisk::new(Faulty::default()));
    let state = home.path().join("sharer");
    let sharer = agent_on(&members[0], &ids, &state, disk.clone());
    let data = vec![5u8; 2 * CHUNK_BYTES];
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(32);
    disk.write_records.store(true, Ordering::SeqCst);
    let outcome = sharer.share(
        &mut &data[..],
        offer("notes.txt", data.len()),
        fresh(&mut rng),
        &Cancel::default(),
        &|_| {},
    );
    assert!(
        outcome.is_err(),
        "a copy that may not survive a crash is not shared"
    );
    assert_eq!(stored_in(&state), Vec::<Vec<u8>>::new());
    disk.heal();
    let descriptor = sharer
        .share(
            &mut &data[..],
            offer("notes.txt", data.len()),
            fresh(&mut rng),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    test_utils::commit_share(&sharer, &descriptor).unwrap();
    assert!(sharer.is_stored(&descriptor).unwrap());
}

/// The system disk, holding each flush of a file until released once.
struct HeldFlush {
    reached: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}
impl HeldFlush {
    fn new() -> (
        Arc<FaultDisk<Self>>,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (reached, reaching) = std::sync::mpsc::channel();
        let (releasing, release) = std::sync::mpsc::channel();
        (
            Arc::new(FaultDisk::new(Self {
                reached,
                release: std::sync::Mutex::new(release),
            })),
            reaching,
            releasing,
        )
    }
}
impl Faults for HeldFlush {
    fn before(&self, operation: Operation<'_>) -> std::io::Result<()> {
        if matches!(
            operation,
            Operation::SyncFile | Operation::Records(RecordOperation::Write)
        ) {
            let _ = self.reached.send(());
            let _ = self.release.lock().unwrap().recv();
        }
        Ok(())
    }
}

/// One committed shared file of `size` bytes in a sharer's state at `state`.
fn shared_at(
    state: &Path,
    members: &[Device],
    size: usize,
    seed: u64,
) -> (UnboundDescriptor, Vec<u8>) {
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let data: Vec<u8> = (0..size)
        .map(|i| u8::try_from(i % 253).expect("remainder fits one byte"))
        .collect();
    let sharer = agent(&members[0], &ids, state);
    let descriptor = sharer
        .share(
            &mut &data[..],
            offer("plans.pdf", data.len()),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(seed)),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    test_utils::commit_share(&sharer, &descriptor).unwrap();
    (descriptor.clone(), data)
}

#[test]
fn cancel_returns_while_a_saved_copy_is_being_flushed_and_nothing_is_placed() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(1);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let state = home.path().join("sharer");
    let (descriptor, _) = shared_at(&state, &members, 4 * CHUNK_BYTES, 33);
    let (disk, reaching, releasing) = HeldFlush::new();
    let sharer = Arc::new(agent_on(&members[0], &ids, &state, disk));
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    std::fs::write(chosen.join("mine.txt"), b"a person's own file").unwrap();
    let cancel = Cancel::default();
    let saving = std::thread::spawn({
        let (sharer, chosen, cancel) = (sharer.clone(), chosen.clone(), cancel.clone());
        move || sharer.save_copy(&descriptor, &chosen, &names(), &cancel, &|_| {})
    });
    reaching.recv().unwrap();
    cancel.cancel();
    releasing.send(()).unwrap();
    assert!(matches!(saving.join().unwrap(), Err(AgentError::Canceled)));
    assert_eq!(
        entries(&chosen),
        vec![chosen.join("mine.txt")],
        "nothing is placed and the unfinished copy is gone"
    );
}

#[tokio::test(start_paused = true)]
async fn cancel_returns_while_a_finished_download_is_being_flushed_and_it_is_not_recorded_stored() {
    let hosted = Hosted::new();
    let (disk, reaching, releasing) = HeldFlush::new();
    let recipient = hosted.recipient("recipient", disk);
    let cancel = Cancel::default();
    let canceling = std::thread::spawn({
        let cancel = cancel.clone();
        move || {
            reaching.recv().unwrap();
            cancel.cancel();
            releasing.send(()).unwrap();
        }
    });
    let downloaded = recipient
        .download(
            hosted.egress.as_ref(),
            &hosted.credential,
            &from_sharer(&hosted.credential),
            policy(),
            &cancel,
            &|_| {},
        )
        .await;
    canceling.join().unwrap();
    assert!(matches!(downloaded, Err(AgentError::Canceled)));
    assert_eq!(
        hosted.receipt(&recipient),
        Some(Receipt::Partial),
        "its records stay stored, encrypted, to resume"
    );
}

/// The system disk, copying `roots` aside just before its call numbered
/// `at`, as a power loss at that moment would leave them.
struct Crashing {
    calls: AtomicUsize,
    at: usize,
    roots: Vec<PathBuf>,
    image: PathBuf,
}
impl Crashing {
    fn new(at: usize, roots: Vec<PathBuf>, image: PathBuf) -> Arc<FaultDisk<Self>> {
        Arc::new(FaultDisk::new(Self {
            calls: AtomicUsize::new(0),
            at,
            roots,
            image,
        }))
    }
    fn point(&self) {
        if self.calls.fetch_add(1, Ordering::SeqCst) == self.at {
            for (index, root) in self.roots.iter().enumerate() {
                copy_tree(root, &self.image.join(index.to_string()));
            }
        }
    }
    /// Whether the work finished before the crash point was reached.
    fn finished(&self) -> bool {
        self.calls.load(Ordering::SeqCst) <= self.at
    }
    /// Put every root back as the crash left it. A crash point after the
    /// last call leaves every root as it is.
    fn restore(&self) {
        if self.finished() {
            return;
        }
        for (index, root) in self.roots.iter().enumerate() {
            std::fs::remove_dir_all(root).unwrap();
            copy_tree(&self.image.join(index.to_string()), root);
        }
    }
}
impl Faults for Crashing {
    fn before(&self, operation: Operation<'_>) -> std::io::Result<()> {
        match operation {
            Operation::Available(_)
            | Operation::Create(_)
            | Operation::Records(RecordOperation::Write | RecordOperation::Remove)
            | Operation::SyncFile
            | Operation::Place(_)
            | Operation::SyncDirectory(_) => self.point(),
            Operation::OpenSource(_)
            | Operation::Records(RecordOperation::Read | RecordOperation::List)
            | Operation::Entry(_)
            | Operation::Remove(_) => {}
        }
        Ok(())
    }
}

/// Every file under `root`, at any depth.
fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for path in entries(root) {
        if path.is_dir() {
            found.extend(files_under(&path));
        } else {
            found.push(path);
        }
    }
    found.sort();
    found
}

#[test]
fn an_import_cut_off_at_any_step_leaves_no_copy_without_data_and_no_untracked_file() {
    let mut members = devices(1);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let data = vec![8u8; 3 * CHUNK_BYTES + 5];
    let mut at = 0;
    loop {
        let home = vor_test_fixtures::vault_directory();
        let state = home.path().join("sharer");
        vor_fs::create_storage_dir_all(&state).unwrap();
        let disk = Crashing::new(at, vec![state.clone()], home.path().join("image"));
        let sharer = agent_on(&members[0], &ids, &state, disk.clone());
        let descriptor = sharer
            .share(
                &mut &data[..],
                offer("plans.pdf", data.len()),
                fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(34)),
                &Cancel::default(),
                &|_| {},
            )
            .unwrap();
        drop(sharer);
        disk.restore();
        write_entry(&mut members[0], &format!("Work/plans {at}"), &descriptor);
        let sharer = agent(&members[0], &ids, &state);
        let blobs = stored_in(&state);
        if disk.finished() {
            assert_eq!(
                blobs.len(),
                1,
                "the finished import is committed once its entry is"
            );
            let chosen = home.path().join("chosen");
            std::fs::create_dir_all(&chosen).unwrap();
            let saved = sharer
                .save_copy(&descriptor, &chosen, &names(), &Cancel::default(), &|_| {})
                .unwrap();
            assert_eq!(std::fs::read(saved.path()).unwrap(), data);
            break;
        }
        assert_eq!(
            blobs,
            Vec::<Vec<u8>>::new(),
            "crash before call {at}: nothing untracked is left"
        );
        assert!(
            !sharer.is_stored(&descriptor).unwrap(),
            "crash before call {at}: no copy was recorded"
        );
        at += 1;
    }
    assert!(
        at >= 2,
        "the import commits its records and publishes them through the database"
    );
}

#[test]
fn a_saved_copy_cut_off_at_any_step_leaves_no_plaintext_behind_and_the_folder_otherwise_untouched()
{
    let members = devices(1);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let mut at = 0;
    loop {
        let home = vor_test_fixtures::vault_directory();
        let state = home.path().join("sharer");
        let (descriptor, data) = shared_at(&state, &members, 3 * CHUNK_BYTES + 5, 35);
        let chosen = home.path().join("chosen");
        std::fs::create_dir_all(&chosen).unwrap();
        std::fs::write(chosen.join("mine.txt"), b"a person's own file").unwrap();
        std::fs::write(
            chosen.join("0123456789abcdef0123456789abcdef"),
            b"also the person's",
        )
        .unwrap();
        let disk = Crashing::new(
            at,
            vec![state.clone(), chosen.clone()],
            home.path().join("image"),
        );
        let sharer = agent_on(&members[0], &ids, &state, disk.clone());
        sharer
            .save_copy(&descriptor, &chosen, &names(), &Cancel::default(), &|_| {})
            .unwrap();
        drop(sharer);
        disk.restore();
        drop(agent(&members[0], &ids, &state));
        let left = files_under(&chosen);
        // A crash after the rename keeps the finished copy.
        let placed = left.contains(&chosen.join("plans.pdf"));
        let mut expected = vec![
            chosen.join("0123456789abcdef0123456789abcdef"),
            chosen.join("mine.txt"),
        ];
        if placed {
            expected.push(chosen.join("plans.pdf"));
            assert_eq!(
                std::fs::read(chosen.join("plans.pdf")).unwrap(),
                data,
                "crash before call {at}"
            );
        }
        expected.sort();
        assert_eq!(
            left, expected,
            "crash before call {at}: only the person's files and a finished copy remain"
        );
        assert_eq!(
            std::fs::read(chosen.join("mine.txt")).unwrap(),
            b"a person's own file"
        );
        assert_eq!(
            std::fs::read(chosen.join("0123456789abcdef0123456789abcdef")).unwrap(),
            b"also the person's"
        );
        if disk.finished() {
            assert!(placed);
            break;
        }
        at += 1;
    }
}

#[tokio::test(start_paused = true)]
async fn a_download_cut_off_at_any_step_resumes_and_never_records_a_copy_without_data() {
    let hosted = Hosted::new();
    let mut at = 0;
    loop {
        let name = format!("recipient {at}");
        let state = hosted.state(&name);
        vor_fs::create_storage_dir_all(&state).unwrap();
        let disk = Crashing::new(
            at,
            vec![state.clone()],
            hosted.state(&format!("image {at}")),
        );
        let recipient = hosted.recipient(&name, disk.clone());
        hosted
            .download(&recipient, hosted.egress.as_ref())
            .await
            .unwrap();
        drop(recipient);
        disk.restore();
        let recipient = hosted.recipient(&name, Arc::new(SystemDisk));
        let receipt = hosted.receipt(&recipient);
        let received = received_in(&state);
        match receipt {
            None => assert_eq!(
                received,
                Vec::<Vec<u8>>::new(),
                "crash before call {at}: nothing untracked"
            ),
            Some(Receipt::Partial) => assert!(received.len() <= 1, "crash before call {at}"),
            Some(Receipt::Stored) => {
                assert_eq!(
                    received.len(),
                    1,
                    "crash before call {at}: a stored copy has its data"
                );
            }
        }
        assert_eq!(
            hosted
                .download(&recipient, hosted.egress.as_ref())
                .await
                .unwrap(),
            Durability::Durable,
            "crash before call {at}"
        );
        assert_eq!(
            hosted.saved(&recipient),
            hosted.data,
            "crash before call {at}"
        );
        if disk.finished() {
            break;
        }
        at += 1;
    }
}

/// `genuine` with its file id and sharer, describing another file.
fn forged(genuine: &UnboundDescriptor) -> UnboundDescriptor {
    let facts = vor_files::payload::FileFacts::new(
        FileName::new("other.bin".into()).unwrap(),
        FileSize::new(genuine.file().size().get() + 1).unwrap(),
        vor_files::payload::FileDigest::new([0xee; 32]),
        genuine.file().records(),
    );
    vor_files::test_utils::descriptor(genuine.from(), genuine.id(), genuine.key().clone(), facts)
}

#[tokio::test(start_paused = true)]
async fn an_entry_forging_a_received_files_id_is_not_stored_here_and_disturbs_nothing() {
    let hosted = Hosted::new();
    let recipient = hosted.recipient("recipient", Arc::new(SystemDisk));
    hosted
        .download(&recipient, hosted.egress.as_ref())
        .await
        .unwrap();
    let forged = forged(hosted.credential.descriptor());
    assert!(
        matches!(recipient.is_stored(&forged), Err(AgentError::Conflicting)),
        "the forged entry's file is not stored here"
    );
    assert!(matches!(
        recipient.received(&forged),
        Err(AgentError::Conflicting)
    ));
    let credential =
        vor_files::test_utils::credential(&hosted.members[1].access(), &forged).unwrap();
    let refused = recipient
        .download(
            hosted.egress.as_ref(),
            &credential,
            &from_sharer(&credential),
            policy(),
            &Cancel::default(),
            &|_| {},
        )
        .await;
    assert!(
        matches!(refused, Err(AgentError::Conflicting)),
        "{refused:?}"
    );
    assert_eq!(
        hosted.receipt(&recipient),
        Some(Receipt::Stored),
        "the genuine download is untouched"
    );
    assert_eq!(hosted.saved(&recipient), hosted.data);
}

#[test]
fn an_entry_forging_a_shared_files_id_is_not_stored_here_and_disturbs_nothing() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(2);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let state = home.path().join("sharer");
    let (genuine, data) = shared_at(&state, &members, 2 * CHUNK_BYTES, 36);
    let sharer = agent(&members[0], &ids, &state);
    let forged = forged(&genuine);
    assert!(matches!(
        sharer.is_stored(&forged),
        Err(AgentError::Conflicting)
    ));
    assert!(
        test_utils::commit_share(&sharer, &forged).is_err(),
        "nothing is committed for it"
    );
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    assert!(matches!(
        sharer.save_copy(&forged, &chosen, &names(), &Cancel::default(), &|_| {}),
        Err(AgentError::Conflicting)
    ));
    let saved = sharer
        .save_copy(&genuine, &chosen, &names(), &Cancel::default(), &|_| {})
        .unwrap();
    assert_eq!(std::fs::read(saved.path()).unwrap(), data);
}

/// A recipient on its own roster whose download stopped partway: the
/// sharer's answers ended after three of its records.
async fn partly_received(hosted: &Hosted) -> (TestAgent, Arc<Roster>) {
    use vor_files::record::WIRE_RECORD_BYTES;
    let ids = hosted.members.iter().map(Device::id).collect();
    let roster = Roster::new(&ids);
    let recipient = agent_with(
        &hosted.members[1],
        roster.clone(),
        &hosted.state("recipient"),
        Arc::new(SystemDisk),
    );
    hosted.stop_answers_after(header(hosted.credential.descriptor()) + 3 * WIRE_RECORD_BYTES + 100);
    assert!(matches!(
        for_ten_minutes(&recipient, hosted.egress.as_ref(), &hosted.credential).await,
        Err(AgentError::Canceled)
    ));
    hosted.clear_faults();
    assert_eq!(hosted.receipt(&recipient), Some(Receipt::Partial));
    (recipient, roster)
}

/// A partial download whose file no current version carries any more is
/// served by nobody: it keeps its encrypted records and waits.
#[tokio::test(start_paused = true)]
async fn a_partial_download_of_a_file_no_longer_current_keeps_its_records_and_waits() {
    let hosted = Hosted::new();
    let (recipient, _) = partly_received(&hosted).await;
    *hosted.sharer.current.write().unwrap() = Some(std::collections::BTreeSet::new());
    let before = hosted.answered();
    assert!(matches!(
        for_ten_minutes(&recipient, hosted.egress.as_ref(), &hosted.credential).await,
        Err(AgentError::Canceled)
    ));
    assert_eq!(
        (hosted.answered() - before) % vor_files::transfer::ADMITTED_BYTES,
        0,
        "the sharer only said it does not serve the file, in whole answers"
    );
    assert_eq!(hosted.receipt(&recipient), Some(Receipt::Partial));
    assert_eq!(
        received_in(&hosted.state("recipient")),
        Vec::<Vec<u8>>::new(),
        "no record arrived"
    );
}

/// The system disk, where another program takes the first name a saved
/// copy's temporary file would use.
#[derive(Default)]
struct Raced {
    taken: std::sync::Mutex<Option<PathBuf>>,
}
impl Faults for Raced {
    fn before(&self, operation: Operation<'_>) -> std::io::Result<()> {
        if let Operation::Create(path) = operation {
            let mut taken = self.taken.lock().unwrap();
            if taken.is_none() {
                std::fs::write(path, b"another program's file").unwrap();
                *taken = Some(path.to_owned());
            }
        }
        Ok(())
    }
}

#[test]
fn a_temporary_name_another_program_took_is_never_deleted() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(1);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let state = home.path().join("sharer");
    let (descriptor, data) = shared_at(&state, &members, CHUNK_BYTES, 37);
    let disk = Arc::new(FaultDisk::new(Raced::default()));
    let sharer = agent_on(&members[0], &ids, &state, disk.clone());
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    let saved = sharer
        .save_copy(&descriptor, &chosen, &names(), &Cancel::default(), &|_| {})
        .unwrap();
    assert_eq!(std::fs::read(saved.path()).unwrap(), data);
    drop(sharer);
    drop(agent(&members[0], &ids, &state));
    let taken = disk.taken.lock().unwrap().clone().unwrap();
    assert_eq!(
        std::fs::read(&taken).unwrap(),
        b"another program's file",
        "recovery deleted a file Vor did not create"
    );
}

#[test]
fn a_published_copy_survives_a_failed_commit_for_recovery() {
    let home = Arc::new(vor_test_fixtures::vault_directory());
    let mut members = devices_in(&home, 2);
    let ids = members.iter().map(Device::id).collect();
    let directory = home.path().join("sharer");
    let sharer = agent(&members[0], &ids, &directory);
    let pending = sharer
        .share(
            &mut &b"agenda"[..],
            offer("agenda.txt", 6),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(42)),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    let descriptor = (**pending).clone();
    let conn = vor_test_fixtures::extension_home(&directory, 3)
        .raw_for_test()
        .unwrap();
    let fault = vor_test_fixtures::faults::FaultPoint::FileCommit;
    fault.arm(&conn).unwrap();
    assert!(matches!(
        sharer.publish(
            &mut members[0].vault,
            &vor_test_fixtures::clock::path("Work/Agenda"),
            &BTreeSet::new(),
            vec![pending],
            &test_utils::attached,
            None,
        ),
        Err(vor_files::agent::PublishError::Unserved { .. })
    ));
    // The failed commit transaction committed nothing of the file layer:
    // the copy is still the pending import the share made.
    let rows = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
    assert_eq!(rows("SELECT count(*) FROM ext_files_imports"), 1);
    assert_eq!(rows("SELECT count(*) FROM ext_files_shared_files"), 0);
    fault.disarm(&conn).unwrap();
    drop(conn);
    drop(sharer);
    let reopened = agent(&members[0], &ids, &directory);
    assert!(
        reopened.is_stored(&descriptor).unwrap(),
        "the published value retains its encrypted copy, committed as file state opens"
    );
}

/// A temporary file name Vor writes: its random token alone, 32 lowercase
/// hex digits, with nothing that names Vor or the file it becomes.
fn temporary(name: &str) -> bool {
    name.len() == 32
        && name
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[tokio::test(start_paused = true)]
async fn a_private_only_copy_cannot_be_served_even_with_its_id() {
    let home = vor_test_fixtures::vault_directory();
    let members = devices(2);
    let ids = members.iter().map(Device::id).collect();
    let private = agent(&members[0], &ids, &home.path().join("private-only"));
    let shared = agent(&members[0], &ids, &home.path().join("shared"));
    let recipient = agent(&members[1], &ids, &home.path().join("recipient"));
    let file = private
        .share(
            &mut &b"private-only-marker"[..],
            offer("private.txt", 19),
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(818)),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    test_utils::commit_share(&private, &file).unwrap();
    let credential = test_utils::credential(&members[1].access(), &file).unwrap();
    let network = MockNetwork::new();
    let stop = CancellationToken::new();
    let (_service, hosting) = serve(&network, shared, &stop);
    assert!(for_ten_minutes(
        &recipient,
        network.dial_port(RECIPIENT).as_ref(),
        &credential
    )
    .await
    .is_err());
    assert!(!recipient.is_stored(&file).unwrap());
    assert!(private.is_stored(&file).unwrap());
    stop.cancel();
    hosting.await.unwrap();
}
