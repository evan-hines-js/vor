//! Bundles between two homes on two computers: pairing, entry copies with
//! their files, and a courier between them that delays, loses, duplicates,
//! reorders and changes what it carries, down to the records of a file.
//! Every bundle either arrives whole and applies once, or applies nothing:
//! a changed head is refused as it is taken in, and a changed, lost,
//! repeated, moved or cut record stops its copy before the entry is
//! written.
use rand::RngExt;
use std::collections::{BTreeMap, BTreeSet};
use vor_app::{AppError, Application, Request};
use vor_bundle::BundleError;
use vor_files::record::{CHUNK_BYTES, RECORD_BYTES};

fn request(value: &serde_json::Value) -> Request {
    vor_app::refusal::decode_value(value).unwrap()
}

/// One computer and its home.
struct Desk {
    dir: tempfile::TempDir,
    app: Application,
}

impl Desk {
    fn new(seed: u64, label: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut app = Application::new(
            dir.path().join("home"),
            vor_test_fixtures::provider(seed, label, &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        app.run(request(
            &serde_json::json!({"kind": "create", "password": label}),
        ))
        .unwrap();
        Self { dir, app }
    }

    fn run(&mut self, value: &serde_json::Value) -> serde_json::Value {
        serde_json::to_value(self.app.run(request(value)).unwrap()).unwrap()
    }

    fn try_run(&mut self, value: &serde_json::Value) -> Result<serde_json::Value, AppError> {
        self.app
            .run(request(value))
            .map(|reply| serde_json::to_value(reply).unwrap())
    }

    /// The bytes of the outbox bundle `bundle`, as saved on a drive.
    fn carry(&mut self, bundle: &str) -> Vec<u8> {
        let drive = self.dir.path().join("drive");
        std::fs::create_dir_all(&drive).unwrap();
        let saved = self.run(&serde_json::json!({
            "kind": "save_bundle", "bundle": bundle, "directory": drive,
        }));
        std::fs::read(saved["path"].as_str().unwrap()).unwrap()
    }

    /// Take in `bytes` as a bundle file a drive brought.
    fn receive(&mut self, bytes: &[u8], name: &str) -> Result<serde_json::Value, AppError> {
        let arrived = self.dir.path().join("arrived");
        std::fs::create_dir_all(&arrived).unwrap();
        let path = arrived.join(name);
        std::fs::write(&path, bytes).unwrap();
        self.try_run(&serde_json::json!({"kind": "receive_bundle", "from": {"file": path}}))
    }

    fn bundles(&mut self) -> serde_json::Value {
        self.run(&serde_json::json!({"kind": "bundles"}))
    }

    fn computers(&mut self) -> Vec<serde_json::Value> {
        self.run(&serde_json::json!({"kind": "computers"}))["computers"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn private_keys(&mut self) -> Vec<String> {
        self.run(&serde_json::json!({"kind": "list"}))["private"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["key"].as_str().unwrap().to_owned())
            .collect()
    }

    fn revision(&mut self, key: &str) -> String {
        self.run(&serde_json::json!({"kind": "list"}))["private"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == key)
            .map(|entry| {
                entry["versions"][0]["revision"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .unwrap()
    }

    /// The final status of file job `job` of `vault`.
    fn finished(
        &mut self,
        vault: &serde_json::Value,
        job: &serde_json::Value,
    ) -> serde_json::Value {
        loop {
            let status = self.run(&serde_json::json!({
                "kind": "file_job_status", "vault": vault, "job": job,
            }))["status"]
                .clone();
            if !["starting", "running"].contains(&status["kind"].as_str().unwrap()) {
                return status;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Save the private entry `key` with `value` and `bytes` as its file
    /// `name`.
    fn attach(&mut self, key: &str, value: &serde_json::Value, name: &str, bytes: &[u8]) {
        let folder = tempfile::tempdir_in(self.dir.path()).unwrap().keep();
        let source = folder.join(name);
        std::fs::write(&source, bytes).unwrap();
        let job = self.run(&serde_json::json!({
            "kind": "set_value", "vault": "private", "key": key,
            "value": vor_test_fixtures::entry::from_flat(value),
            "attach": [{"field": "file", "source": source}], "expected": [],
        }))["job"]
            .clone();
        assert_eq!(
            self.finished(&serde_json::json!("private"), &job)["kind"],
            "shared"
        );
    }

    /// The bytes of the file of the private entry `key`, as a saved copy
    /// reads them.
    fn file_of(&mut self, key: &str) -> Vec<u8> {
        let listed = self.run(&serde_json::json!({"kind": "list"}));
        let version = listed["private"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == key)
            .map(|entry| entry["versions"][0].clone())
            .unwrap();
        let file = &version["files"][0];
        let folder = tempfile::tempdir_in(self.dir.path()).unwrap().keep();
        let job = self.run(&serde_json::json!({
            "kind": "save_copy", "vault": "private", "revision": version["revision"],
            "file": file["id"], "directory": folder,
        }))["job"]
            .clone();
        assert_eq!(
            self.finished(&serde_json::json!("private"), &job)["kind"],
            "saved"
        );
        std::fs::read(folder.join(file["name"].as_str().unwrap())).unwrap()
    }

    fn reveal(&mut self, key: &str, field: &str) -> String {
        let revision = self.revision(key);
        self.run(&serde_json::json!({
            "kind": "reveal", "vault": "private", "revision": revision, "field": field,
        }))["value"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

/// The only bundle of `kind` in `list` (an inbox or an outbox).
fn only(list: &serde_json::Value, side: &str) -> String {
    let rows = list[side].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{side}: {rows:?}");
    rows[0]["bundle"].as_str().unwrap().to_owned()
}

/// Pair `a` with `b` by carrying the offer and its answer on a drive, then
/// mark the code compared on both: the same code shows on both screens.
fn pair(a: &mut Desk, b: &mut Desk) {
    let offered = a.run(&serde_json::json!({"kind": "pair_computer"}));
    let offer_id = only(&offered, "outbox");
    let offer = a.carry(&offer_id);
    let received = b.receive(&offer, "offer").unwrap();
    let applied =
        b.run(&serde_json::json!({"kind": "apply_bundle", "bundle": only(&received, "inbox")}));
    let on_b = applied["computers"][0].clone();
    assert_eq!(on_b["status"], "comparing");
    let answer_id = only(&b.bundles(), "outbox");
    let answer = b.carry(&answer_id);
    a.run(&serde_json::json!({"kind": "discard_bundle", "bundle": offer_id}));
    b.run(&serde_json::json!({"kind": "discard_bundle", "bundle": answer_id}));
    let received = a.receive(&answer, "answer").unwrap();
    a.run(&serde_json::json!({"kind": "apply_bundle", "bundle": only(&received, "inbox")}));
    let on_a = a.computers()[0].clone();
    assert_eq!(on_a["code"], on_b["code"], "both screens show one code");
    a.run(
        &serde_json::json!({"kind": "mark_paired", "computer": on_a["computer"], "name": "desk b"}),
    );
    b.run(
        &serde_json::json!({"kind": "mark_paired", "computer": on_b["computer"], "name": "desk a"}),
    );
    assert_eq!(a.computers()[0]["status"], "paired");
    assert_eq!(b.computers()[0]["status"], "paired");
}

#[test]
fn two_homes_pair_by_comparing_one_code_and_a_duplicated_pairing_applies_once() {
    let mut a = Desk::new(31, "desk a");
    let mut b = Desk::new(32, "desk b");
    let offered = a.run(&serde_json::json!({"kind": "pair_computer"}));
    let offer = a.carry(&only(&offered, "outbox"));
    let received = b.receive(&offer, "offer").unwrap();
    let id = only(&received, "inbox");
    b.run(&serde_json::json!({"kind": "apply_bundle", "bundle": id}));
    assert!(matches!(
        b.receive(&offer, "offer again"),
        Err(AppError::BundleApplied)
    ));
    assert_eq!(b.computers().len(), 1);
    assert!(matches!(
        a.receive(&offer, "own offer"),
        Err(AppError::Bundle(BundleError::OwnBundle))
    ));
}

/// An entry copy from a computer that is not paired, or whose code was not
/// compared, is refused; once compared, it applies.
#[test]
fn an_entry_copy_needs_a_compared_pairing() {
    let mut a = Desk::new(41, "desk a");
    let mut b = Desk::new(42, "desk b");
    let mut c = Desk::new(43, "desk c");
    pair(&mut a, &mut b);
    a.run(&serde_json::json!({
        "kind": "set_value", "vault": "private", "key": "Wifi",
        "value": vor_test_fixtures::entry::secret([("password", serde_json::json!("hunter2"))]), "expected": [],
    }));
    let revision = a.revision("Wifi");
    let computer = a.computers()[0]["computer"].clone();
    let sent = a.run(&serde_json::json!({
        "kind": "send_entry", "vault": "private", "revision": revision, "computer": computer,
    }));
    let bytes = a.carry(&only(&sent, "outbox"));
    assert!(
        matches!(
            c.receive(&bytes, "for b"),
            Err(AppError::Bundle(BundleError::NotForThisHome))
        ),
        "a bundle sealed to another home"
    );
    let received = b.receive(&bytes, "copy").unwrap();
    let row = &received["inbox"][0];
    assert_eq!(row["kind"], "entry_copy");
    assert_eq!(row["meaning"], "A copy of “Wifi”, from desk a.");
    b.run(&serde_json::json!({
        "kind": "apply_bundle", "bundle": row["bundle"],
        "into": {"vault": "private", "key": "From A/Wifi", "expected": []},
    }));
    assert_eq!(b.reveal("From A/Wifi", "password"), "hunter2");
    let on_b = b.computers()[0]["computer"].clone();
    b.run(&serde_json::json!({"kind": "unpair", "computer": on_b}));
    let again = a.run(&serde_json::json!({
        "kind": "send_entry", "vault": "private", "revision": revision, "computer": computer,
    }));
    let newest = again["outbox"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["bundle"].as_str().unwrap().to_owned())
        .find(|bundle| *bundle != only(&sent, "outbox"))
        .unwrap();
    let bytes = a.carry(&newest);
    assert!(matches!(
        b.receive(&bytes, "after unpairing"),
        Err(AppError::Bundle(BundleError::UnknownSender))
    ));
}

/// The file a test note carries: `records` records of its own pattern,
/// the last one partly filled.
fn note_file(note: usize, records: usize) -> Vec<u8> {
    let length = (records - 1) * CHUNK_BYTES + 100 + note;
    let note = u8::try_from(note).expect("fixture note indices fit in a byte");
    (0..length)
        .map(|at| {
            let record =
                u8::try_from(at / CHUNK_BYTES).expect("fixture record indices fit in a byte");
            let offset = u8::try_from(at % 251).expect("a remainder below 251 fits in a byte");
            (record ^ offset).wrapping_add(note)
        })
        .collect()
}

/// The records a test note's bundle carries, at its end.
const NOTE_RECORDS: usize = 3;

/// What the courier did to one copy of a bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Whole,
    /// One bit changed anywhere.
    Flipped,
    /// Cut short anywhere, the middle of a file included.
    Cut,
    /// One of the file's records lost.
    RecordLost,
    /// One of the file's records repeated.
    RecordRepeated,
    /// Two of the file's records swapped.
    RecordsMoved,
}

/// What the courier does with one bundle it carries.
struct Parcel {
    due: u64,
    order: u64,
    bundle: usize,
    bytes: Vec<u8>,
    fault: Fault,
}

/// `bytes` with `fault`, the file's records being the last `NOTE_RECORDS`
/// of them.
fn faulted(rng: &mut impl RngExt, bytes: &[u8], fault: Fault) -> Vec<u8> {
    let start = bytes.len() - NOTE_RECORDS * RECORD_BYTES;
    let laid = |order: &[usize]| {
        let mut laid = bytes[..start].to_vec();
        for index in order {
            let at = start + index * RECORD_BYTES;
            laid.extend_from_slice(&bytes[at..at + RECORD_BYTES]);
        }
        laid
    };
    let mut order: Vec<usize> = (0..NOTE_RECORDS).collect();
    match fault {
        Fault::Whole => bytes.to_vec(),
        Fault::Flipped => {
            let mut changed = bytes.to_vec();
            let at = rng.random_range(0..changed.len());
            changed[at] ^= 1 << rng.random_range(0..8);
            changed
        }
        Fault::Cut => bytes[..rng.random_range(0..bytes.len())].to_vec(),
        Fault::RecordLost => {
            order.remove(rng.random_range(0..NOTE_RECORDS));
            laid(&order)
        }
        Fault::RecordRepeated => {
            let index = rng.random_range(0..NOTE_RECORDS);
            order.insert(index, index);
            laid(&order)
        }
        Fault::RecordsMoved => {
            let index = rng.random_range(0..NOTE_RECORDS - 1);
            order.swap(index, index + 1);
            laid(&order)
        }
    }
}

/// A seeded courier: each bundle is lost, or arrives once or twice, each
/// copy after its own delay and some changed, all in the order of their
/// arrival rather than their sending.
fn courier(seed: u64, bundles: &[Vec<u8>]) -> Vec<Parcel> {
    let mut rng = vor_sim::Seed(seed).stream("courier");
    let faults = [
        Fault::Flipped,
        Fault::Cut,
        Fault::RecordLost,
        Fault::RecordRepeated,
        Fault::RecordsMoved,
    ];
    let mut parcels = Vec::new();
    for (bundle, bytes) in bundles.iter().enumerate() {
        if rng.random_range(0..5) == 0 {
            continue;
        }
        let copies = if rng.random_range(0..4) == 0 { 2 } else { 1 };
        for _ in 0..copies {
            let fault = if rng.random_range(0..2) == 0 {
                faults[rng.random_range(0..faults.len())]
            } else {
                Fault::Whole
            };
            parcels.push(Parcel {
                due: rng.random_range(0..10),
                order: rng.random_range(0..u64::MAX),
                bundle,
                bytes: faulted(&mut rng, bytes, fault),
                fault,
            });
        }
    }
    parcels.sort_by_key(|parcel| (parcel.due, parcel.order));
    parcels
}

/// What `b` holds of the courier's bundles: the bundle each id is, the
/// bundle and the fault of each waiting in its inbox, and how many times
/// each bundle applied.
#[derive(Default)]
struct Arrivals {
    known: BTreeMap<String, usize>,
    waiting: BTreeMap<String, (usize, Fault)>,
    applied: BTreeMap<usize, usize>,
}

#[test]
fn a_courier_that_delays_loses_duplicates_reorders_and_tampers_applies_each_copy_once() {
    for seed in [7, 8] {
        let mut a = Desk::new(seed * 10 + 1, "desk a");
        let mut b = Desk::new(seed * 10 + 2, "desk b");
        pair(&mut a, &mut b);
        let computer = a.computers()[0]["computer"].clone();
        let mut sent = Vec::new();
        for note in 0..6 {
            let key = format!("Note {note}");
            a.attach(
                &key,
                &serde_json::json!({"password": format!("secret {note}")}),
                &format!("note-{note}.bin"),
                &note_file(note, NOTE_RECORDS),
            );
            let revision = a.revision(&key);
            let before: BTreeSet<String> = a.bundles()["outbox"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["bundle"].as_str().unwrap().to_owned())
                .collect();
            let after = a.run(&serde_json::json!({
                "kind": "send_entry", "vault": "private", "revision": revision, "computer": computer,
            }));
            let id = after["outbox"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["bundle"].as_str().unwrap().to_owned())
                .find(|bundle| !before.contains(bundle))
                .unwrap();
            sent.push(a.carry(&id));
        }
        let mut arrivals = Arrivals::default();
        let mut rng = vor_sim::Seed(seed).stream("applying");
        for parcel in courier(seed, &sent) {
            take_in(seed, &mut b, &parcel, &mut arrivals);
            if rng.random_range(0..2) == 0 {
                apply(seed, &mut b, &mut arrivals);
            }
        }
        apply(seed, &mut b, &mut arrivals);
        // The person carries every bundle again, whole, as a drive brought
        // back would: each one already in is refused as applied, and each
        // one the courier lost or changed applies now.
        for (bundle, bytes) in sent.iter().enumerate() {
            let parcel = Parcel {
                due: 0,
                order: 0,
                bundle,
                bytes: bytes.clone(),
                fault: Fault::Whole,
            };
            take_in(seed, &mut b, &parcel, &mut arrivals);
            apply(seed, &mut b, &mut arrivals);
        }
        assert!(
            arrivals.applied.values().all(|count| *count == 1)
                && arrivals.applied.len() == sent.len(),
            "seed {seed}: {:?}",
            arrivals.applied
        );
        let copies: Vec<String> = b
            .private_keys()
            .into_iter()
            .filter(|key| key.starts_with("From A/"))
            .collect();
        assert_eq!(copies.len(), sent.len(), "seed {seed}: {copies:?}");
        for note in 0..sent.len() {
            let key = format!("From A/Note {note}");
            assert_eq!(b.reveal(&key, "password"), format!("secret {note}"));
            assert_eq!(
                b.file_of(&key),
                note_file(note, NOTE_RECORDS),
                "seed {seed}"
            );
        }
    }
}

/// `b` takes in what `parcel` brought: a whole one waits in the inbox
/// unless it was applied already, and one refused was changed. A change to
/// a file's records passes here and stops the copy as it applies.
fn take_in(seed: u64, b: &mut Desk, parcel: &Parcel, arrivals: &mut Arrivals) {
    match b.receive(
        &parcel.bytes,
        &format!("{}-{}-{:?}", parcel.bundle, parcel.order, parcel.fault),
    ) {
        Ok(reply) => {
            // The inbox keeps one row per bundle, read from the copy taken
            // in last.
            for row in reply["inbox"].as_array().unwrap() {
                let id = row["bundle"].as_str().unwrap().to_owned();
                let bundle = *arrivals.known.entry(id.clone()).or_insert(parcel.bundle);
                if bundle == parcel.bundle {
                    arrivals.waiting.insert(id, (bundle, parcel.fault));
                }
            }
        }
        Err(AppError::BundleApplied) => {
            assert!(
                arrivals.applied.contains_key(&parcel.bundle),
                "seed {seed}: refused as applied before it was"
            );
        }
        Err(error) => assert!(
            parcel.fault != Fault::Whole,
            "seed {seed}: a whole bundle was refused: {error}"
        ),
    }
}

/// `b` applies every bundle waiting in its inbox, each copy as its own key.
/// One the courier changed applies nothing; a whole one applies.
fn apply(seed: u64, b: &mut Desk, arrivals: &mut Arrivals) {
    for (id, (bundle, fault)) in std::mem::take(&mut arrivals.waiting) {
        let key = format!("From A/Note {bundle}");
        let applied = b
            .try_run(&serde_json::json!({
                "kind": "apply_bundle", "bundle": id,
                "into": {"vault": "private", "key": key, "expected": []},
            }))
            .map(|reply| {
                b.finished(&serde_json::json!("private"), &reply["job"])["kind"] == "shared"
            });
        let whole = matches!(applied, Ok(true));
        assert_eq!(
            whole,
            fault == Fault::Whole,
            "seed {seed}: a {fault:?} bundle applied: {applied:?}"
        );
        if whole {
            *arrivals.applied.entry(bundle).or_default() += 1;
        } else {
            assert!(
                !b.private_keys().contains(&key),
                "seed {seed}: a {fault:?} bundle wrote its entry"
            );
        }
    }
}

/// A bundle cut short in the middle of its file is taken in, since its
/// head is whole, and applies nothing; the whole bundle applies after it.
#[test]
fn a_bundle_cut_in_the_middle_of_a_file_applies_nothing_until_it_arrives_whole() {
    let mut a = Desk::new(51, "desk a");
    let mut b = Desk::new(52, "desk b");
    pair(&mut a, &mut b);
    let original = note_file(0, NOTE_RECORDS);
    a.attach("Report", &serde_json::json!({}), "report.bin", &original);
    let revision = a.revision("Report");
    let computer = a.computers()[0]["computer"].clone();
    let sent = a.run(&serde_json::json!({
        "kind": "send_entry", "vault": "private", "revision": revision, "computer": computer,
    }));
    let bytes = a.carry(&only(&sent, "outbox"));
    let cut = &bytes[..bytes.len() - RECORD_BYTES - RECORD_BYTES / 2];
    let received = b.receive(cut, "cut").unwrap();
    let into = serde_json::json!({"vault": "private", "key": "From A/Report", "expected": []});
    let job = b.run(&serde_json::json!({
        "kind": "apply_bundle", "bundle": only(&received, "inbox"), "into": into,
    }))["job"]
        .clone();
    assert_eq!(
        b.finished(&serde_json::json!("private"), &job)["kind"],
        "failed"
    );
    assert!(!b.private_keys().contains(&"From A/Report".to_owned()));
    let received = b.receive(&bytes, "whole").unwrap();
    let job = b.run(&serde_json::json!({
        "kind": "apply_bundle", "bundle": only(&received, "inbox"), "into": into,
    }))["job"]
        .clone();
    assert_eq!(
        b.finished(&serde_json::json!("private"), &job)["kind"],
        "shared"
    );
    assert_eq!(b.file_of("From A/Report"), original);
}

/// A copy on one computer streams a file of many records from one vault's
/// encrypted storage into the other's, and back, whole. Nothing bounds it
/// but the disk: no step holds the file whole.
#[cfg(feature = "networked")]
#[test]
fn a_copy_streams_a_file_of_many_records_between_vaults() {
    let mut desk = Desk::new(61, "desk");
    desk.run(&serde_json::json!({"kind": "create_shared"}));
    let original = note_file(3, 9);
    desk.attach("Report", &serde_json::json!({}), "report.bin", &original);
    let revision = desk.revision("Report");
    let job = desk.run(&serde_json::json!({
        "kind": "copy_entry", "from": "private", "to": {"shared": 0}, "revision": revision,
        "key": "Report", "expected": [],
    }))["job"]
        .clone();
    assert_eq!(
        desk.finished(&serde_json::json!({"shared": 0}), &job)["kind"],
        "shared"
    );
    let listed = desk.run(&serde_json::json!({"kind": "list"}));
    let shared = listed["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["key"] == "Report")
        .map(|entry| entry["versions"][0]["revision"].clone())
        .unwrap();
    let job = desk.run(&serde_json::json!({
        "kind": "copy_entry", "from": {"shared": 0}, "to": "private", "revision": shared,
        "key": "Report copy", "expected": [],
    }))["job"]
        .clone();
    assert_eq!(
        desk.finished(&serde_json::json!("private"), &job)["kind"],
        "shared"
    );
    assert_eq!(desk.file_of("Report copy"), original);
}
