//! A file shared through the application API reaches its recipient over the
//! file transport when the recipient presses Download, or after each pull
//! once it turned on automatic downloads, using the same ports as Tor in
//! production, and stays encrypted in Vor's storage until a person saves a
//! copy.
#[path = "support/approval.rs"]
mod approval;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use vor_onion::{Links, MockNetwork, Traffic};
mod online;
mod support;

use vor_app::{native_host::NativeHost, Reply, Request, VaultReply};

/// Each device's own clock. Every clock advances with each simulated sleep,
/// so time passes as the runtime's does; a test can also move one device's
/// clock on its own. Each test runs on its own thread with its own clocks,
/// so one test moving time far ahead leaves the others alone.
struct Clocks {
    /// Simulated seconds slept so far, where a new device's clock starts.
    elapsed: u64,
    by_seed: std::collections::BTreeMap<u64, Arc<vor_sim::Clock>>,
}

thread_local! {
    static CLOCKS: std::cell::RefCell<Clocks> = const { std::cell::RefCell::new(Clocks {
        elapsed: 0,
        by_seed: std::collections::BTreeMap::new(),
    }) };
}

/// The clock of the device whose provider was made from `seed`.
fn clock_of(seed: u64) -> Arc<vor_sim::Clock> {
    CLOCKS.with(|clocks| clocks.borrow().by_seed[&seed].clone())
}

fn provider(seed: u64) -> vor_crypto::Provider {
    let clock = CLOCKS.with(|clocks| {
        let mut clocks = clocks.borrow_mut();
        let clock = Arc::new(vor_sim::Clock::new(
            vor_core::UnixSeconds::new(vor_test_fixtures::BASE_TIME + clocks.elapsed).unwrap(),
        ));
        clocks.by_seed.insert(seed, clock.clone());
        clock
    });
    vor_test_fixtures::provider(seed, "files", &clock)
}

fn sleep(runtime: &tokio::runtime::Runtime, seconds: u64) {
    runtime.block_on(async { tokio::time::sleep(Duration::from_secs(seconds)).await });
    CLOCKS.with(|clocks| {
        let mut clocks = clocks.borrow_mut();
        clocks.elapsed += seconds;
        for clock in clocks.by_seed.values() {
            assert!(
                clock.advance(Duration::from_secs(seconds)),
                "test clock overflow"
            );
        }
    });
}

/// The network node of the group device at `index`, also its provider seed.
const fn node(index: usize) -> u64 {
    index as u64 + 1
}

/// The owner's node in a group.
const OWNER: u64 = node(0);

/// The sharing device's answers to `downloader`'s downloads.
fn answers(sharer: u64, downloader: u64) -> Links {
    Links::from(sharer).to(downloader).files()
}

fn list(app: &mut NativeHost) -> serde_json::Value {
    serde_json::to_value(
        app.execute(Request::Read(vor_app::ReadRequest::List {
            since: vor_app::Since::new(),
        }))
        .unwrap(),
    )
    .unwrap()
}

fn wait(
    runtime: &tokio::runtime::Runtime,
    app: &mut NativeHost,
    done: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    wait_with_budget(runtime, app, 120, done)
}

fn wait_with_budget(
    runtime: &tokio::runtime::Runtime,
    app: &mut NativeHost,
    seconds: u64,
    done: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    for _ in 0..seconds {
        let _ = app.execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::Sync {
                shared: vor_app::SharedRef::FIRST,
            },
        ))));
        sleep(runtime, 1);
        let reply = list(app);
        if done(&reply) {
            return reply;
        }
    }
    panic!("condition not reached: {}", list(app));
}

/// Like `wait`, while `app` makes no outbound connection: only work already
/// running moves on.
fn settle(
    runtime: &tokio::runtime::Runtime,
    app: &mut NativeHost,
    done: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    for _ in 0..120 {
        sleep(runtime, 1);
        let reply = list(app);
        if done(&reply) {
            return reply;
        }
    }
    panic!("condition not reached: {}", list(app));
}

/// An owner and one joined member, both online for vault sync and files.
struct Pair {
    runtime: tokio::runtime::Runtime,
    owner: NativeHost,
    joiner: NativeHost,
    home_a: tempfile::TempDir,
    home_b: tempfile::TempDir,
}

fn pair() -> Pair {
    let Group {
        runtime,
        mut apps,
        mut homes,
    } = group(&MockNetwork::new(), 2);
    let joiner = apps.pop().unwrap();
    let owner = apps.pop().unwrap();
    let home_b = homes.pop().unwrap();
    let home_a = homes.pop().unwrap();
    Pair {
        runtime,
        owner,
        joiner,
        home_a,
        home_b,
    }
}

/// An owner and its joined members, all online for vault sync and files.
struct Group {
    runtime: tokio::runtime::Runtime,
    apps: Vec<NativeHost>,
    homes: Vec<tempfile::TempDir>,
}

/// An owner and `devices - 1` members on `network`, the device at `index`
/// dialing, hosting and downloading as network node [`node`]`(index)`.
fn group(network: &Arc<MockNetwork>, devices: usize) -> Group {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    let home = tempfile::tempdir().unwrap();
    let owner = NativeHost::new(
        home.path().to_owned(),
        runtime.handle().clone(),
        Arc::new(support::Launcher::new(network, OWNER)),
        provider(OWNER),
    );
    owner
        .execute(Request::Change(Box::new(vor_app::ChangeRequest::Home(
            vor_app::HomeChange::Create {
                password: vor_keys::Password::new("owner password".into()).unwrap(),
                place: vor_vault::location::Place::ThisComputer,
            },
        ))))
        .unwrap();
    owner
        .execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::CreateShared {
                tor: vor_onion::bridges::TorEntry::Direct,
            },
        ))))
        .unwrap();
    online::online(&runtime, &owner);
    let mut group = Group {
        runtime,
        apps: vec![owner],
        homes: vec![home],
    };
    for _ in 1..devices {
        group.join(network);
    }
    group
}

impl Group {
    /// A new member invited by the owner, online once admitted, as network
    /// node [`node`] of its place in the group.
    fn join(&mut self, network: &Arc<MockNetwork>) {
        let node = node(self.apps.len());
        let home = tempfile::tempdir().unwrap();
        let mut app = NativeHost::new(
            home.path().to_owned(),
            self.runtime.handle().clone(),
            Arc::new(support::Launcher::new(network, node)),
            provider(node),
        );
        let Reply::Invitation { invitation, .. } = self.apps[0]
            .execute(Request::Change(Box::new(
                vor_app::ChangeRequest::Membership(vor_app::MembershipChange::Share {
                    shared: vor_app::SharedRef::FIRST,
                    access: vor_core::vault::MemberAccess::ReadWrite,
                }),
            )))
            .unwrap()
        else {
            panic!("missing invitation")
        };
        app.execute(Request::Change(Box::new(vor_app::ChangeRequest::Home(
            vor_app::HomeChange::Create {
                password: vor_keys::Password::new("joiner password".into()).unwrap(),
                place: vor_vault::location::Place::ThisComputer,
            },
        ))))
        .unwrap();
        app.execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind":"join", "invitation":invitation,
            }))
            .unwrap(),
        )
        .unwrap();
        online::online(&self.runtime, &app);
        assert_eq!(
            list(&mut app)["shared"][0]["file_hosting"],
            "offline",
            "a joining device has no file state yet"
        );
        app.execute(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::Sync {
                shared: vor_app::SharedRef::FIRST,
            },
        ))
        .unwrap();
        for _ in 0..120 {
            if approval::compare_and_approve(
                &self.apps[0],
                vor_app::SharedRef::FIRST,
                &app,
                "owner password",
            ) {
                break;
            }
            sleep(&self.runtime, 1);
        }
        let admitted = wait(&self.runtime, &mut app, |reply| {
            reply["shared"][0]["status"] == "unlocked"
        });
        assert_eq!(
            admitted["shared"][0]["file_hosting"], "serving",
            "admission starts the attached file layer"
        );
        self.apps.push(app);
        self.homes.push(home);
    }
}

/// Idle until `sharer` has answered `downloader`'s downloads with at least
/// `bytes`: a download held mid-stream once it reaches its hold.
fn held_at(
    runtime: &tokio::runtime::Runtime,
    network: &MockNetwork,
    sharer: u64,
    downloader: u64,
    bytes: usize,
) {
    let delivered = || network.answered(sharer, downloader, Traffic::Files);
    for _ in 0..60 {
        if delivered() >= bytes as u64 {
            break;
        }
        idle(runtime, 1);
    }
    assert_eq!(delivered(), bytes as u64, "the download is held mid-stream");
}

/// The one file `revision`'s version holds, as `download` and `save_copy`
/// name it.
fn file_id(app: &NativeHost, revision: &serde_json::Value) -> serde_json::Value {
    let listed = serde_json::to_value(
        app.execute(vor_app::ReadRequest::List {
            since: vor_app::Since::new(),
        })
        .unwrap(),
    )
    .unwrap();
    listed["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|row| row["versions"].as_array().unwrap().clone())
        .find(|version| version["revision"] == *revision)
        .map(|version| version["files"][0]["id"].clone())
        .expect("a version holding a file")
}

fn idle(runtime: &tokio::runtime::Runtime, seconds: u64) {
    sleep(runtime, seconds);
}

fn set_file(app: &mut NativeHost, key: &str, source: &std::path::Path) -> serde_json::Value {
    let Reply::FileJob { job, .. } = app
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind":"set_value", "vault": {"shared": 0}, "key": key, "value": vor_test_fixtures::entry::secret_text(&[]), "attach": [{"field": "file", "source": source}], "expected":[],
            }))
            .unwrap(),
        )
        .unwrap()
    else {
        panic!("file job")
    };
    serde_json::json!(job)
}

fn shared(job: &serde_json::Value) -> impl Fn(&serde_json::Value) -> bool + '_ {
    move |reply| {
        reply["shared"][0]["file_jobs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|j| j["job"] == *job && j["status"]["kind"] == "shared")
    }
}

fn receiving(reply: &serde_json::Value) -> usize {
    reply["shared"][0]["file_jobs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|j| j["direction"] == "receiving")
        .count()
}

/// Every file under `root` holding a 32-byte slice of any chunk of
/// `content`, or `name`.
fn holding_plaintext(
    root: &std::path::Path,
    content: &[u8],
    name: &str,
) -> Vec<std::path::PathBuf> {
    let mut needles: Vec<&[u8]> = content
        .chunks(64 * 1024)
        .map(|chunk| &chunk[..chunk.len().min(32)])
        .collect();
    needles.push(name.as_bytes());
    let mut found = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if std::fs::read(&path).is_ok_and(|bytes| {
                needles
                    .iter()
                    .any(|needle| bytes.windows(needle.len()).any(|w| w == *needle))
            }) {
                found.push(path);
            }
        }
    }
    found
}

/// Ask for an ordinary copy of the stored file in `revision` in `directory`.
fn save_copy(
    app: &mut NativeHost,
    revision: &str,
    directory: &std::path::Path,
) -> Result<serde_json::Value, vor_app::AppError> {
    let reply = list(app);
    let file = reply["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|row| row["versions"].as_array().unwrap())
        .find(|version| version["revision"] == revision)
        .unwrap()["files"][0]
        .clone();
    let (vault, revision, file_id) = if file["here"] == "private" {
        let private = reply["private"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|row| row["versions"].as_array().unwrap())
            .find(|version| version["files"][0]["name"] == file["name"])
            .unwrap();
        (
            serde_json::json!("private"),
            private["revision"].clone(),
            private["files"][0]["id"].clone(),
        )
    } else {
        (
            serde_json::json!({"shared": 0}),
            serde_json::json!(revision),
            file["id"].clone(),
        )
    };
    let Reply::FileJob { job, .. } = app.execute(serde_json::from_value::<vor_app::Request>(
        serde_json::json!({"kind":"save_copy", "vault":vault,"revision":revision,"file":file_id,"directory":directory})
    ).unwrap())? else { panic!("file job") };
    Ok(if vault == "private" {
        serde_json::json!({"private":job})
    } else {
        serde_json::json!(job)
    })
}

/// Turn on "Download shared files automatically" on `app`.
fn download_automatically(app: &mut NativeHost) {
    app.execute(
        serde_json::from_value::<vor_app::Request>(
            serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "auto_download", "on": true}),
        )
        .unwrap(),
    )
    .unwrap();
}

/// Press Download on the one version of `key`, once a pull brought it: the
/// download's job.
fn press_download(
    runtime: &tokio::runtime::Runtime,
    app: &mut NativeHost,
    key: &str,
) -> serde_json::Value {
    wait(runtime, app, |reply| {
        reply["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["key"] == key
                    && row["versions"][0]["files"]
                        .as_array()
                        .is_some_and(|files| !files.is_empty())
            })
    });
    let [version] = &versions(app, key)[..] else {
        panic!("one version")
    };
    let Reply::FileJob { job, .. } = app
        .execute(
            serde_json::from_value::<vor_app::Request>(
                serde_json::json!({"kind":"download", "shared": 0,"revision":version["revision"],"file":version["files"][0]["id"]}),
            )
            .unwrap(),
        )
        .unwrap()
    else {
        panic!("file job")
    };
    serde_json::json!(job)
}

/// The receiving job of `key` that `done` accepts, once one does.
fn receiving_job(
    runtime: &tokio::runtime::Runtime,
    app: &mut NativeHost,
    key: &str,
    done: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    settle(runtime, app, |reply| {
        reply["shared"][0]["file_jobs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|j| j["direction"] == "receiving" && j["name"] == key && done(&j["status"]))
    })
}

/// A Download pressed while the sharing device is away is kept: once the
/// sharer is back, the file downloads with no further press.
#[test]
fn a_requested_download_waits_for_the_sharer_and_finishes_without_another_press() {
    let Pair {
        runtime,
        mut owner,
        mut joiner,
        home_a,
        home_b: _home_b,
    } = pair();
    let source = home_a.path().join("later.bin");
    std::fs::write(&source, vec![6u8; 300_000]).unwrap();
    let job = set_file(&mut owner, "Work/Later", &source);
    wait(&runtime, &mut owner, shared(&job));
    wait(&runtime, &mut joiner, |reply| {
        reply["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["key"] == "Work/Later")
    });
    owner
        .execute(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    press_download(&runtime, &mut joiner, "Work/Later");
    idle(&runtime, 300);
    assert_eq!(
        versions(&mut joiner, "Work/Later")[0]["files"][0]["here"],
        "absent",
        "the sharer is away"
    );
    owner
        .execute(Request::Session(vor_app::SessionRequest::Open {
            password: vor_keys::Password::new("owner password".into()).unwrap(),
        }))
        .unwrap();
    online::online(&runtime, &owner);
    receiving_job(&runtime, &mut joiner, "Work/Later", |status| {
        status["kind"] == "downloaded"
    });
}

/// The sharing device locking mid-download only pauses it: once the sharer
/// unlocks and goes online again, the kept request resumes from its partial
/// copy with no press and no Sync.
#[test]
fn a_download_paused_by_the_sharer_locking_resumes_from_its_partial_copy_on_its_own() {
    use vor_files::record::WIRE_RECORD_BYTES;
    let network = MockNetwork::new();
    let joining = node(1);
    let held = vor_files::transfer::ADMITTED_BYTES + 2 * WIRE_RECORD_BYTES;
    network.cut_after(answers(OWNER, joining), held);
    let Group {
        runtime,
        mut apps,
        homes,
    } = group(&network, 2);
    let [owner, joiner] = &mut apps[..] else {
        panic!("two devices")
    };
    let source = homes[0].path().join("paused.bin");
    let content: Vec<u8> = (0..300_000u32).map(|i| (i % 241) as u8).collect();
    std::fs::write(&source, &content).unwrap();
    let job = set_file(owner, "Work/Paused", &source);
    wait(&runtime, owner, shared(&job));
    press_download(&runtime, joiner, "Work/Paused");
    held_at(&runtime, &network, OWNER, joining, held);
    owner
        .execute(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    // What the sharer sent before it locked never arrives.
    network.sever(Links::between(OWNER, joining).files());
    network.heal(answers(OWNER, joining));
    receiving_job(&runtime, joiner, "Work/Paused", |status| {
        status["kind"] == "unreachable"
    });
    idle(&runtime, 300);
    assert_eq!(
        versions(joiner, "Work/Paused")[0]["files"][0]["here"],
        "absent",
        "the sharer is away"
    );
    owner
        .execute(Request::Session(vor_app::SessionRequest::Open {
            password: vor_keys::Password::new("owner password".into()).unwrap(),
        }))
        .unwrap();
    online::online(&runtime, owner);
    receiving_job(&runtime, joiner, "Work/Paused", |status| {
        status["kind"] == "downloaded"
    });
    // Every stored record, padding included, is what starting over sends.
    let records = usize::try_from(
        vor_files::record::Layout::new(
            vor_files::record::FileSize::new(content.len() as u64).unwrap(),
        )
        .records()
        .get(),
    )
    .expect("the fixture's record count fits in memory");
    assert!(
        network.answered(OWNER, joining, Traffic::Files)
            < (held + records * WIRE_RECORD_BYTES) as u64,
        "the download resumed after its two stored records rather than starting over"
    );
    assert_eq!(
        holding_plaintext(homes[1].path(), &content, "paused.bin"),
        Vec::<std::path::PathBuf>::new()
    );
    let chosen = homes[1].path().join("chosen");
    std::fs::create_dir(&chosen).unwrap();
    let revision = versions(joiner, "Work/Paused")[0]["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    let saved = save_copy(joiner, &revision, &chosen).unwrap();
    assert_eq!(finished(&runtime, joiner, &saved)["kind"], "saved");
    assert_eq!(std::fs::read(chosen.join("paused.bin")).unwrap(), content);
}

/// A requested download is kept in the vault: after the recipient restarts
/// and unlocks again, it downloads once the sharer is back, with no
/// further press.
#[test]
fn a_requested_download_survives_a_restart_and_finishes_without_another_press() {
    let network = MockNetwork::new();
    let Group {
        runtime,
        mut apps,
        homes,
    } = group(&network, 2);
    let mut joiner = apps.pop().unwrap();
    let mut owner = apps.pop().unwrap();
    let source = homes[0].path().join("kept.bin");
    std::fs::write(&source, vec![9u8; 300_000]).unwrap();
    let job = set_file(&mut owner, "Work/Kept", &source);
    wait(&runtime, &mut owner, shared(&job));
    wait(&runtime, &mut joiner, |reply| {
        reply["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["key"] == "Work/Kept")
    });
    owner
        .execute(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    press_download(&runtime, &mut joiner, "Work/Kept");
    idle(&runtime, 5);
    joiner
        .execute(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    drop(joiner);
    let mut joiner = NativeHost::new(
        homes[1].path().to_owned(),
        runtime.handle().clone(),
        Arc::new(support::Launcher::new(&network, node(1))),
        provider(node(1)),
    );
    joiner
        .execute(Request::Session(vor_app::SessionRequest::Open {
            password: vor_keys::Password::new("joiner password".into()).unwrap(),
        }))
        .unwrap();
    online::online(&runtime, &joiner);
    owner
        .execute(Request::Session(vor_app::SessionRequest::Open {
            password: vor_keys::Password::new("owner password".into()).unwrap(),
        }))
        .unwrap();
    online::online(&runtime, &owner);
    receiving_job(&runtime, &mut joiner, "Work/Kept", |status| {
        status["kind"] == "downloaded"
    });
    assert_eq!(
        versions(&mut joiner, "Work/Kept")[0]["files"][0]["here"],
        "private"
    );
}

#[test]
fn conflicting_file_versions_are_not_downloaded_automatically() {
    let Pair {
        runtime,
        mut owner,
        mut joiner,
        home_a,
        home_b,
    } = pair();
    download_automatically(&mut owner);
    download_automatically(&mut joiner);
    let ours = home_a.path().join("ours.bin");
    let theirs = home_b.path().join("theirs.bin");
    std::fs::write(&ours, vec![1u8; 70_000]).unwrap();
    std::fs::write(&theirs, vec![2u8; 70_000]).unwrap();
    let mine = set_file(&mut owner, "Work/Contract", &ours);
    let other = set_file(&mut joiner, "Work/Contract", &theirs);
    // Neither pulls until both versions are stored, so each is written
    // against the empty key it was asked for.
    settle(&runtime, &mut owner, shared(&mine));
    settle(&runtime, &mut joiner, shared(&other));
    let in_conflict = |reply: &serde_json::Value| {
        reply["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["key"] == "Work/Contract" && r["versions"].as_array().unwrap().len() == 2)
    };
    wait(&runtime, &mut joiner, in_conflict);
    wait(&runtime, &mut owner, in_conflict);
    for app in [&mut owner, &mut joiner] {
        for _ in 0..5 {
            let _ = app.execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
                vor_app::NetworkChange::Sync {
                    shared: vor_app::SharedRef::FIRST,
                },
            ))));
            sleep(&runtime, 1);
        }
        assert_eq!(
            receiving(&list(app)),
            0,
            "no conflict sibling downloads on its own"
        );
    }
}

/// The owner shares `source` as Work/Quarterly report and waits until it
/// is shared.
fn share_report(
    runtime: &tokio::runtime::Runtime,
    owner: &mut NativeHost,
    source: &std::path::Path,
) {
    let Reply::FileJob { job, .. } = owner
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind":"set_value", "vault": {"shared": 0}, "key": "Work/Quarterly report", "value": vor_test_fixtures::entry::secret_text(&[]), "attach": [{"field": "file", "source": source}], "expected":[],
            }))
            .unwrap(),
        )
        .unwrap()
    else {
        panic!("file job")
    };
    wait(runtime, owner, |reply| {
        reply["shared"][0]["file_jobs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|j| j["job"] == serde_json::json!(job) && j["status"]["kind"] == "shared")
    });
}

/// Press Download on `revision`: the job it follows and its status.
fn download(app: &mut NativeHost, revision: &str) -> (serde_json::Value, serde_json::Value) {
    let Reply::FileJob {
        job,
        status: vor_app::FileJobStatus::Receiving(status),
    } = app
        .execute(
            serde_json::from_value::<vor_app::Request>(
                serde_json::json!({"kind":"download", "shared": 0,"revision":revision,"file":file_id(app, &serde_json::json!(revision))}),
            )
            .unwrap(),
        )
        .unwrap()
    else {
        panic!("a download job")
    };
    (
        serde_json::to_value(job).unwrap(),
        serde_json::to_value(status).unwrap(),
    )
}

/// The owner, as a non-recipient, never downloads its own share; asked
/// explicitly, it saves a copy of its own file into `home`.
fn owner_saves_its_own(
    runtime: &tokio::runtime::Runtime,
    owner: &mut NativeHost,
    home: &std::path::Path,
    revision: &str,
    content: &[u8],
) {
    // The owner, as a non-recipient, never downloads its own share.
    let owner_jobs = list(owner)["shared"][0]["file_jobs"].clone();
    assert!(owner_jobs
        .as_array()
        .unwrap()
        .iter()
        .all(|j| j["direction"] == "sharing"));
    assert!(
        owner
            .execute(
                serde_json::from_value::<vor_app::Request>(
                    serde_json::json!({"kind":"download", "shared": 0,"revision":revision,"file":file_id(owner, &serde_json::json!(revision))})
                )
                .unwrap()
            )
            .is_err(),
        "the owner's own file is already stored"
    );
    // Asked explicitly, the owner saves a copy of its own file the same way.
    let mine = home.join("mine");
    std::fs::create_dir(&mine).unwrap();
    let saved = save_copy(owner, revision, &mine).unwrap();
    assert_eq!(finished(runtime, owner, &saved)["kind"], "saved");
    assert_eq!(std::fs::read(mine.join("report.pdf")).unwrap(), content);
}

/// Saving a copy writes exactly the file into a folder chosen in `home`,
/// the only plaintext there.
fn saves_exactly_one_copy(
    runtime: &tokio::runtime::Runtime,
    joiner: &mut NativeHost,
    home: &std::path::Path,
    revision: &str,
    content: &[u8],
) {
    let chosen = home.join("chosen");
    std::fs::create_dir(&chosen).unwrap();
    let saved = save_copy(joiner, revision, &chosen).unwrap();
    let status = finished(runtime, joiner, &saved);
    let copy = chosen.join("report.pdf");
    assert_eq!(status, serde_json::json!({"kind":"saved","path":copy}));
    assert_eq!(std::fs::read(&copy).unwrap(), content);
    assert_eq!(entries_in(&chosen), vec![copy.clone()]);
    assert_eq!(
        holding_plaintext(home, content, "report.pdf"),
        vec![copy],
        "the saved copy is the only plaintext"
    );
}

#[test]
fn a_file_value_reaches_every_member_after_a_pull_and_is_never_revealed_as_text() {
    use vor_files::record::WIRE_RECORD_BYTES;
    let network = MockNetwork::new();
    // Holds the download mid-stream until the test lets it finish.
    network.cut_after(
        answers(OWNER, node(1)),
        vor_files::transfer::ADMITTED_BYTES + WIRE_RECORD_BYTES,
    );
    let Group {
        runtime,
        mut apps,
        mut homes,
    } = group(&network, 2);
    let mut joiner = apps.pop().unwrap();
    let mut owner = apps.pop().unwrap();
    let home_b = homes.pop().unwrap();
    let home_a = homes.pop().unwrap();
    let source = home_a.path().join("report.pdf");
    let content: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&source, &content).unwrap();
    share_report(&runtime, &mut owner, &source);
    // Pulls bring the entry; nothing downloads until Download is pressed.
    let arrived = wait(&runtime, &mut joiner, |reply| {
        reply["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["key"] == "Work/Quarterly report")
    });
    for _ in 0..5 {
        let _ = joiner.execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::Sync {
                shared: vor_app::SharedRef::FIRST,
            },
        ))));
        sleep(&runtime, 1);
    }
    assert_eq!(
        receiving(&list(&mut joiner)),
        0,
        "nothing downloads after a pull while automatic downloads are off"
    );
    let pending = arrived["shared"][0]["entries"][0]["versions"][0]["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    let (pressed, status) = download(&mut joiner, &pending);
    assert!(["starting", "queued", "running"].contains(&status["kind"].as_str().unwrap()));
    held_at(
        &runtime,
        &network,
        OWNER,
        node(1),
        vor_files::transfer::ADMITTED_BYTES + WIRE_RECORD_BYTES,
    );
    // Pressing Download again follows that same download rather than
    // spending the token twice.
    assert_eq!(download(&mut joiner, &pending).0, pressed);
    network.heal(answers(OWNER, node(1)));
    let reply = wait(&runtime, &mut joiner, |reply| {
        reply["shared"][0]["file_jobs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|j| j["direction"] == "receiving" && j["status"]["kind"] == "downloaded")
    });
    assert_eq!(
        holding_plaintext(home_b.path(), &content, "report.pdf"),
        Vec::<std::path::PathBuf>::new(),
        "a finished download stays encrypted in Vor's storage"
    );
    assert!(
        !home_b.path().join("Downloads").exists(),
        "nothing is written outside Vor's storage"
    );
    // Once received, Download names the same download and reports the
    // stored file at once, without asking any holder again.
    let (again, status) = download(&mut joiner, &pending);
    assert_eq!(again, pressed);
    assert_eq!(status, serde_json::json!({"kind":"downloaded"}));
    let revision = stored_report_revision(&reply, &device_of(&mut owner));
    assert!(
        joiner
            .execute(
                serde_json::from_value::<vor_app::Request>(
                    serde_json::json!({"kind":"reveal", "vault": {"shared": 0},"revision":revision, "field": "notes"})
                )
                .unwrap()
            )
            .is_err(),
        "a file payload's token and key are never revealed as text"
    );
    // Locked, the device holds nothing readable.
    joiner
        .execute(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    assert_eq!(
        holding_plaintext(home_b.path(), &content, "report.pdf"),
        Vec::<std::path::PathBuf>::new()
    );
    joiner
        .execute(Request::Session(vor_app::SessionRequest::Open {
            password: vor_keys::Password::new("joiner password".into()).unwrap(),
        }))
        .unwrap();
    saves_exactly_one_copy(&runtime, &mut joiner, home_b.path(), &revision, &content);
    owner_saves_its_own(&runtime, &mut owner, home_a.path(), &revision, &content);
    assert_eq!(list(&mut joiner)["shared"][0]["status"], "unlocked");
}

/// The revision of the stored report shared by `sharer`, whose version in
/// `reply` is a file with its whole summary.
fn stored_report_revision(reply: &serde_json::Value, sharer: &serde_json::Value) -> String {
    let row = reply["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == "Work/Quarterly report")
        .unwrap();
    assert_eq!(row["versions"][0]["kind"], "value");
    assert_eq!(
        row["versions"][0]["files"][0],
        serde_json::json!({
            "id":row["versions"][0]["files"][0]["id"],
            "name":"report.pdf",
            "size":300_000,
            "here":"private",
            "from":sharer
        })
    );
    row["versions"][0]["revision"].as_str().unwrap().to_owned()
}

fn device_of(app: &mut NativeHost) -> serde_json::Value {
    serde_json::to_value(
        app.execute(Request::Read(vor_app::ReadRequest::Members {
            shared: vor_app::SharedRef::FIRST,
        }))
        .unwrap(),
    )
    .unwrap()["membership"]["local"]
        .clone()
}

fn remove(owner: &mut NativeHost, device: &serde_json::Value) {
    let requested = serde_json::to_value(
        owner
            .execute(
                serde_json::from_value::<vor_app::Request>(
                    serde_json::json!({"kind":"request_removal", "shared": 0,"device":device}),
                )
                .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    let request = requested["membership"]["pending"][0]["request"].clone();
    let shown = owner
        .execute(
            serde_json::from_value::<vor_app::Request>(
                serde_json::json!({"kind":"approve_removal", "shared": 0,"request":request}),
            )
            .unwrap(),
        )
        .unwrap();
    approval::approve_shown(owner, shown, "owner password").unwrap();
}

/// The members reply of `app`'s first shared vault.
fn members_of(app: &NativeHost) -> serde_json::Value {
    serde_json::to_value(
        app.execute(Request::Read(vor_app::ReadRequest::Members {
            shared: vor_app::SharedRef::FIRST,
        }))
        .unwrap(),
    )
    .unwrap()
}
#[test]
fn a_removal_received_while_answering_a_pull_stops_the_removed_devices_transfer_without_any_command(
) {
    use vor_files::record::{CHUNK_BYTES, WIRE_RECORD_BYTES};
    let network = MockNetwork::new();
    let (sharing, removing) = (node(1), node(2));
    let held = vor_files::transfer::ADMITTED_BYTES + 2 * WIRE_RECORD_BYTES;
    network.cut_after(answers(sharing, removing), held);
    let Group {
        runtime,
        mut apps,
        homes,
    } = group(&network, 3);
    let [owner, sharer, removed] = &mut apps[..] else {
        panic!("three devices")
    };
    let everyone = |reply: &serde_json::Value| {
        reply["membership"]["members"].as_array().map(Vec::len) == Some(3)
    };
    for _ in 0..120 {
        let _ = sharer.execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::Sync {
                shared: vor_app::SharedRef::FIRST,
            },
        ))));
        idle(&runtime, 1);
        if everyone(&members_of(sharer)) {
            break;
        }
    }
    let source = homes[1].path().join("plans.bin");
    let size = 40 * CHUNK_BYTES;
    std::fs::write(&source, vec![7u8; size]).unwrap();
    let job = set_file(sharer, "Work/Plans", &source);
    // Sync is pulled: the entry reaches the owner, the removed device's only
    // route, when the owner pulls after the share commits.
    settle(&runtime, sharer, shared(&job));
    wait(&runtime, owner, |reply| {
        reply["shared"][0]["sync"]["kind"] == "synced"
            && reply["shared"][0]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["key"] == "Work/Plans")
    });
    press_download(&runtime, removed, "Work/Plans");
    held_at(&runtime, &network, sharing, removing, held);
    let device = device_of(removed);
    remove(owner, &device);
    // Only the owner acts: its pulls reach the sharer's responder, which is
    // given no command of its own from here on. Each pull waits out the
    // owner's pace window, at most 35 s.
    for _ in 0..3 {
        let _ = owner.execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::Sync {
                shared: vor_app::SharedRef::FIRST,
            },
        ))));
        idle(&runtime, 40);
    }
    // A reconnect may race propagation: the sharer cannot enforce a removal
    // it has not learned yet. Once the owner has delivered it, no further
    // connection may open at the old file endpoint.
    let opened_after_propagation = network.opened(removing, sharing, Traffic::Files);
    // Bytes in flight at the removal may still arrive, as on Tor; the
    // sharer itself sends at most a few more records.
    let before = network.sent(sharing, removing, Traffic::Files);
    network.heal(answers(sharing, removing));
    idle(&runtime, 120);
    let more = network.sent(sharing, removing, Traffic::Files) - before;
    assert!(
        more < 3 * WIRE_RECORD_BYTES as u64,
        "the transfer continued after removal: {more} more bytes sent"
    );
    // The sharer moved to an address the removed device cannot compute, so
    // no later connection of its reaches the sharer at all.
    assert_eq!(
        network.opened(removing, sharing, Traffic::Files),
        opened_after_propagation,
        "no connection opens after removal has propagated"
    );
    let roster = members_of(sharer);
    assert_eq!(roster["membership"]["members"].as_array().unwrap().len(), 2);
    assert!(
        roster["membership"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .all(|member| member["device"] != device),
        "the sharer learned the removal"
    );
    let reply = list(removed);
    assert!(
        reply["shared"][0]["file_jobs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|job| job["status"]["kind"] != "durable"),
        "the download never finished: {reply}"
    );
    assert!(
        !homes[2]
            .path()
            .join("Downloads")
            .join("Vor")
            .join("plans.bin")
            .exists(),
        "no file was placed"
    );
}

/// The one selected version of `key`, as `app` lists it.
fn only_revision(app: &mut NativeHost, key: &str) -> Option<String> {
    match &versions(app, key)[..] {
        [version] => version["revision"].as_str().map(str::to_owned),
        _ => None,
    }
}

/// A removal needs no command of the sharer's: after it, the sharer
/// answers no command, its entry stays as it was, and the remaining member
/// downloads the file.
#[test]
fn a_removal_keeps_the_sharers_files_served_without_a_command_of_its_own() {
    let Group {
        runtime,
        mut apps,
        homes,
    } = group(&MockNetwork::new(), 3);
    let [owner, member, removed] = &mut apps[..] else {
        panic!("three devices")
    };
    let source = homes[0].path().join("plan.txt");
    std::fs::write(&source, b"the plan").unwrap();
    let job = set_file(owner, "Work/Plan", &source);
    settle(&runtime, owner, shared(&job));
    let first = only_revision(owner, "Work/Plan").unwrap();
    for app in [&mut *member, &mut *removed] {
        wait(&runtime, app, |reply| {
            reply["shared"][0]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| {
                    row["key"] == "Work/Plan" && row["versions"][0]["revision"] == first.as_str()
                })
        });
    }
    let device = device_of(removed);
    remove(owner, &device);
    // From here on the owner runs no command; only the member pulls.
    let (job, _) = download(member, &first);
    // Catch-up can finish while a download rests its reconnect backoff.
    // Allow the ordinary sync budget plus one maximum reconnect pause;
    // the seeded first successful retry is at 127 simulated seconds.
    wait_with_budget(
        &runtime,
        member,
        120 + vor_onion::Reconnect::LONGEST_PAUSE.as_secs(),
        |reply| {
            reply["shared"][0]["file_jobs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|j| j["job"] == job && j["status"]["kind"] == "downloaded")
        },
    );
    assert_eq!(only_revision(member, "Work/Plan").unwrap(), first);
}

/// Every version of `key` `app` keeps, once it holds `key`.
fn history(app: &mut NativeHost, key: &str) -> Option<serde_json::Value> {
    let request = serde_json::from_value::<Request>(
        serde_json::json!({"kind": "history", "vault": {"shared": 0}, "key": key}),
    );
    app.execute(request.unwrap())
        .ok()
        .map(|reply| serde_json::to_value(reply).unwrap()["versions"].clone())
        .filter(|versions| !versions.as_array().unwrap().is_empty())
}

/// Like `wait`, until `key`'s history passes `done`.
fn wait_history(
    runtime: &tokio::runtime::Runtime,
    app: &mut NativeHost,
    key: &str,
    done: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    for _ in 0..120 {
        let _ = app.execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::Sync {
                shared: vor_app::SharedRef::FIRST,
            },
        ))));
        sleep(runtime, 1);
        if let Some(versions) = history(app, key).filter(|versions| done(versions)) {
            return versions;
        }
    }
    panic!("history not reached: {:?}", history(app, key));
}

/// A file version already replaced when a member first pulls it shows as a
/// file in that member's history, exactly as in the owner's.
#[test]
fn a_version_pulled_after_its_replacement_shows_the_same_kind_on_every_member() {
    let network = MockNetwork::new();
    let mut group = group(&network, 1);
    let source = group.homes[0].path().join("plan.txt");
    std::fs::write(&source, b"the plan").unwrap();
    let owner = &mut group.apps[0];
    let job = set_file(owner, "Work/Plan", &source);
    settle(&group.runtime, owner, shared(&job));
    let first = only_revision(owner, "Work/Plan").unwrap();
    owner
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind": "set_value", "vault": {"shared": 0}, "key": "Work/Plan", "value": vor_test_fixtures::entry::secret([("notes", serde_json::json!("plain notes"))]),
                "expected": [first],
            }))
            .unwrap(),
        )
        .unwrap();
    group.join(&network);
    let owners = history(&mut group.apps[0], "Work/Plan").unwrap();
    let kinds: Vec<_> = owners
        .as_array()
        .unwrap()
        .iter()
        .map(|version| version["kind"].clone())
        .collect();
    assert_eq!(kinds, ["value", "value"]);
    let runtime = &group.runtime;
    let members = wait_history(runtime, &mut group.apps[1], "Work/Plan", |versions| {
        versions.as_array().unwrap().len() == 2
    });
    assert_eq!(members, owners);
}

/// How `versions`, a history, shows its only version reached this device.
fn arrival(versions: &serde_json::Value) -> serde_json::Value {
    versions[0]["arrival"].clone()
}

/// A removed device's version that a member first pulls from the owner after
/// that removal shows in the member's history as arriving after it; the
/// owner, which pulled it while the device was a member, shows no label.
#[test]
fn a_removed_devices_version_first_pulled_after_its_removal_is_labeled() {
    let Group {
        runtime,
        mut apps,
        homes: _homes,
    } = group(&MockNetwork::new(), 3);
    let [owner, member, removed] = &mut apps[..] else {
        panic!("three devices")
    };
    // The member answers no pull while the removed device is a member.
    member
        .execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::GoOffline {
                shared: vor_app::SharedRef::FIRST,
            },
        ))))
        .unwrap();
    removed
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind": "set_value", "vault": {"shared": 0}, "key": "Notes/Old", "value": vor_test_fixtures::entry::secret([("notes", serde_json::json!("from before"))]), "expected": [],
            }))
            .unwrap(),
        )
        .unwrap();
    wait_history(&runtime, owner, "Notes/Old", |_| true);
    let device = device_of(removed);
    removed
        .execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::GoOffline {
                shared: vor_app::SharedRef::FIRST,
            },
        ))))
        .unwrap();
    remove(owner, &device);
    online::online(&runtime, member);
    let pulled = wait_history(&runtime, member, "Notes/Old", |_| true);
    assert_eq!(arrival(&pulled), "after_removal");
    assert_eq!(
        arrival(&history(owner, "Notes/Old").unwrap()),
        "while_member"
    );
}

/// With "Download shared files automatically" on, every file addressed to
/// this device downloads after a pull, taking turns; pressing Download
/// starts a waiting one at once.
#[test]
fn automatic_downloads_take_turns_and_an_explicit_download_starts_at_once() {
    use vor_files::record::WIRE_RECORD_BYTES;
    let network = MockNetwork::new();
    let joining = node(1);
    // Holds every download mid-stream until the test lets them finish.
    network.cut_after(
        answers(OWNER, joining),
        vor_files::transfer::ADMITTED_BYTES + WIRE_RECORD_BYTES,
    );
    let connections = || network.opened(joining, OWNER, Traffic::Files);
    let Group {
        runtime,
        mut apps,
        homes,
    } = group(&network, 2);
    let [owner, joiner] = &mut apps[..] else {
        panic!("two devices")
    };
    download_automatically(joiner);
    let names = ["one", "two", "three", "four", "five"];
    for name in names {
        let source = homes[0].path().join(format!("{name}.bin"));
        std::fs::write(&source, vec![3u8; 300_000]).unwrap();
        let job = set_file(owner, &format!("Files/{name}"), &source);
        wait(&runtime, owner, shared(&job));
    }
    let jobs = |reply: &serde_json::Value, kind: &str| -> Vec<serde_json::Value> {
        reply["shared"][0]["file_jobs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|j| j["status"]["kind"] == kind)
            .cloned()
            .collect()
    };
    wait(&runtime, joiner, |reply| receiving(reply) == names.len());
    idle(&runtime, 10);
    assert_eq!(
        connections(),
        3,
        "only three automatic downloads connect at once"
    );
    let reply = list(joiner);
    assert_eq!(jobs(&reply, "running").len(), 3);
    let queued = jobs(&reply, "queued");
    assert_eq!(queued.len(), 2, "the rest wait their turn: {reply}");
    let waiting = reply["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["key"] == queued[1]["name"])
        .unwrap();
    let revision = waiting["versions"][0]["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    let Reply::FileJob { job, .. } = joiner
        .execute(
            serde_json::from_value::<vor_app::Request>(
                serde_json::json!({"kind":"download", "shared": 0,"revision":revision,"file":file_id(joiner, &serde_json::json!(revision))}),
            )
            .unwrap(),
        )
        .unwrap()
    else {
        panic!("file job")
    };
    assert_eq!(
        serde_json::json!(job),
        queued[1]["job"],
        "pressing Download starts the waiting download"
    );
    idle(&runtime, 5);
    assert_eq!(
        connections(),
        4,
        "an explicit download does not wait for a turn"
    );
    assert_eq!(jobs(&list(joiner), "queued").len(), 1);
    network.heal(answers(OWNER, joining));
    let done = wait(&runtime, joiner, |reply| {
        jobs(reply, "downloaded").len() == names.len()
    });
    assert_eq!(
        connections(),
        names.len(),
        "each file downloaded once: {done}"
    );
    let chosen = homes[1].path().join("chosen");
    std::fs::create_dir(&chosen).unwrap();
    for name in names {
        let [version] = &versions(joiner, &format!("Files/{name}"))[..] else {
            panic!("one version")
        };
        assert_eq!(version["files"][0]["here"], "private");
        let saved = save_copy(joiner, version["revision"].as_str().unwrap(), &chosen).unwrap();
        assert_eq!(finished(&runtime, joiner, &saved)["kind"], "saved");
        assert_eq!(
            std::fs::read(chosen.join(format!("{name}.bin"))).unwrap(),
            vec![3u8; 300_000]
        );
    }
}

/// Automatic downloads share their turns as a work queue: one whose only
/// holder is away gives its turn to the next waiting download and asks
/// again later, so files from a holder that answers still arrive.
#[test]
fn an_automatic_download_whose_holder_is_away_gives_its_turn_to_the_next() {
    let network = MockNetwork::new();
    let joining = node(1);
    let away = node(2);
    let Group {
        runtime,
        mut apps,
        homes,
    } = group(&network, 3);
    let [owner, joiner, member] = &mut apps[..] else {
        panic!("three devices")
    };
    // The member's files never reach the joiner: every attempt stalls.
    network.cut(answers(away, joining));
    download_automatically(joiner);
    let held = |reply: &serde_json::Value, prefix: &str, kind: &str| {
        reply["shared"][0]["file_jobs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|j| {
                j["name"].as_str().unwrap().starts_with(prefix) && j["status"]["kind"] == kind
            })
            .count()
    };
    let stuck = vor_files::downloads::AUTOMATIC_DOWNLOADS;
    for index in 0..stuck {
        let source = homes[2].path().join(format!("away{index}.bin"));
        std::fs::write(&source, vec![5u8; 300_000]).unwrap();
        let job = set_file(member, &format!("Away/{index}"), &source);
        wait(&runtime, member, shared(&job));
    }
    wait(&runtime, joiner, |reply| receiving(reply) == stuck);
    for index in 0..2 {
        let source = homes[0].path().join(format!("here{index}.bin"));
        std::fs::write(&source, vec![6u8; 300_000]).unwrap();
        let job = set_file(owner, &format!("Here/{index}"), &source);
        wait(&runtime, owner, shared(&job));
    }
    let done = wait_with_budget(&runtime, joiner, 600, |reply| {
        held(reply, "Here/", "downloaded") == 2
    });
    assert_eq!(
        held(&done, "Away/", "downloaded"),
        0,
        "the away holder's files are still waiting: {done}"
    );
    network.heal(answers(away, joining));
    wait_with_budget(&runtime, joiner, 600, |reply| {
        held(reply, "Away/", "downloaded") == stuck
    });
}

fn job_status(app: &mut NativeHost, job: &serde_json::Value) -> serde_json::Value {
    let reply = list(app);
    let (jobs, id) = if let Some(id) = job.get("private") {
        (&reply["private"]["file_jobs"], id)
    } else {
        (&reply["shared"][0]["file_jobs"], job)
    };
    jobs.as_array()
        .unwrap()
        .iter()
        .find(|j| j["job"] == *id)
        .unwrap()["status"]
        .clone()
}

fn finished(
    runtime: &tokio::runtime::Runtime,
    app: &mut NativeHost,
    job: &serde_json::Value,
) -> serde_json::Value {
    loop {
        let status = job_status(app, job);
        if !["starting", "queued", "running", "paused"].contains(&status["kind"].as_str().unwrap())
        {
            return status;
        }
        sleep(runtime, 1);
        std::thread::yield_now();
    }
}

/// The final status of `job` on `apps[index]`, while every device syncs, so
/// each one reaches the others at their addresses after a roster change.
fn finished_syncing(
    runtime: &tokio::runtime::Runtime,
    apps: &mut [NativeHost],
    index: usize,
    job: &serde_json::Value,
) -> serde_json::Value {
    for _ in 0..120 {
        for app in apps.iter_mut() {
            let _ = app.execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
                vor_app::NetworkChange::Sync {
                    shared: vor_app::SharedRef::FIRST,
                },
            ))));
        }
        sleep(runtime, 1);
        let status = job_status(&mut apps[index], job);
        if !["starting", "queued", "running", "paused", "unreachable"]
            .contains(&status["kind"].as_str().unwrap())
        {
            return status;
        }
    }
    panic!(
        "{job} never finished: {}",
        job_status(&mut apps[index], job)
    );
}

fn versions(app: &mut NativeHost, key: &str) -> Vec<serde_json::Value> {
    list(app)["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["key"] == key)
        .map(|row| row["versions"].as_array().unwrap().clone())
        .unwrap_or_default()
}

fn cancel(app: &mut NativeHost, job: &serde_json::Value) {
    app.execute(
        serde_json::from_value::<vor_app::Request>(
            serde_json::json!({"kind":"cancel_file_job", "vault": {"shared": 0},"job":job}),
        )
        .unwrap(),
    )
    .unwrap();
}

fn entries_in(directory: &std::path::Path) -> Vec<std::path::PathBuf> {
    match std::fs::read_dir(directory) {
        Ok(entries) => entries.map(|entry| entry.unwrap().path()).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => vec![],
        Err(error) => panic!("{error}"),
    }
}

/// Every object whose encrypted records the file layer keeps in the vault
/// the owner's password opens in `home`.
fn owner_stored_objects(home: &std::path::Path) -> Vec<Vec<u8>> {
    vor_test_fixtures::faults::stored_objects(
        &home.join(".vor"),
        &vor_keys::Password::new("owner password".into()).unwrap(),
    )
}

/// Large enough that encrypting or decrypting it outlasts a command.
const LARGE: usize = 64 * 1024 * 1024;

/// Shares `first.txt` at `Work/Doc`, then tries a stale replacement with
/// `second.txt`, which the vault refuses.
fn refused_replacement(pair: &mut Pair) {
    let first = pair.home_a.path().join("first.txt");
    let second = pair.home_a.path().join("second.txt");
    std::fs::write(&first, b"the first file").unwrap();
    std::fs::write(&second, b"the replacement").unwrap();
    let job = set_file(&mut pair.owner, "Work/Doc", &first);
    wait(&pair.runtime, &mut pair.owner, shared(&job));
    // Saved against no revisions, the replacement is stale.
    let stale = set_file(&mut pair.owner, "Work/Doc", &second);
    assert_eq!(
        finished(&pair.runtime, &mut pair.owner, &stale)["kind"],
        "failed"
    );
    let [version] = &versions(&mut pair.owner, "Work/Doc")[..] else {
        panic!("one version")
    };
    assert_eq!(version["files"][0]["name"], "first.txt");
}

#[test]
fn a_refused_file_replacement_leaves_the_committed_file_saveable() {
    let mut pair = pair();
    refused_replacement(&mut pair);
    let Pair {
        runtime,
        mut owner,
        home_a,
        ..
    } = pair;
    let revision = versions(&mut owner, "Work/Doc")[0]["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        save_copy(&mut owner, &revision, &home_a.path().join("missing")).is_err(),
        "a copy goes only into an existing folder"
    );
    let saved = save_copy(&mut owner, &revision, home_a.path()).unwrap();
    let status = finished(&runtime, &mut owner, &saved);
    assert_eq!(
        status["kind"], "saved",
        "the committed file is still this device's copy: {status}"
    );
    assert_eq!(
        status["path"],
        serde_json::json!(home_a.path().join("first (1).txt")),
        "the original is never replaced"
    );
    assert_eq!(
        std::fs::read(home_a.path().join("first (1).txt")).unwrap(),
        b"the first file"
    );
}

#[test]
fn a_refused_file_replacement_is_never_regranted_into_the_entry() {
    let mut pair = pair();
    refused_replacement(&mut pair);
    let Pair {
        runtime,
        mut owner,
        mut joiner,
        home_b: _home_b,
        ..
    } = pair;
    let device = device_of(&mut joiner);
    remove(&mut owner, &device);
    for _ in 0..3 {
        list(&mut owner);
        sleep(&runtime, 1);
    }
    let [version] = &versions(&mut owner, "Work/Doc")[..] else {
        panic!("one version")
    };
    assert_eq!(
        version["files"][0]["name"], "first.txt",
        "the refused replacement was published"
    );
}

#[test]
fn a_canceled_share_commits_nothing() {
    let Pair {
        runtime,
        mut owner,
        home_a,
        ..
    } = pair();
    let source = home_a.path().join("large.bin");
    std::fs::write(&source, vec![5u8; LARGE]).unwrap();
    let job = set_file(&mut owner, "Work/Large", &source);
    cancel(&mut owner, &job);
    assert_eq!(finished(&runtime, &mut owner, &job)["kind"], "canceled");
    assert!(
        versions(&mut owner, "Work/Large").is_empty(),
        "a canceled share wrote its entry"
    );
}

#[test]
fn a_canceled_save_places_no_file() {
    let Pair {
        runtime,
        mut owner,
        home_a,
        ..
    } = pair();
    let source = home_a.path().join("large.bin");
    std::fs::write(&source, vec![6u8; LARGE]).unwrap();
    let job = set_file(&mut owner, "Work/Large", &source);
    wait(&runtime, &mut owner, shared(&job));
    let revision = versions(&mut owner, "Work/Large")[0]["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    let chosen = home_a.path().join("chosen");
    std::fs::create_dir(&chosen).unwrap();
    let saved = save_copy(&mut owner, &revision, &chosen).unwrap();
    cancel(&mut owner, &saved);
    assert_eq!(finished(&runtime, &mut owner, &saved)["kind"], "canceled");
    assert_eq!(entries_in(&chosen), Vec::<std::path::PathBuf>::new());
}

#[test]
fn lock_returns_only_after_every_file_job_has_stopped() {
    let Pair {
        runtime,
        mut owner,
        home_a,
        ..
    } = pair();
    let exported = home_a.path().join("exported.bin");
    let imported = home_a.path().join("imported.bin");
    std::fs::write(&exported, vec![7u8; LARGE]).unwrap();
    std::fs::write(&imported, vec![8u8; LARGE]).unwrap();
    let job = set_file(&mut owner, "Work/Exported", &exported);
    wait(&runtime, &mut owner, shared(&job));
    let revision = versions(&mut owner, "Work/Exported")[0]["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    let before = owner_stored_objects(home_a.path());
    let chosen = home_a.path().join("chosen");
    std::fs::create_dir(&chosen).unwrap();
    save_copy(&mut owner, &revision, &chosen).unwrap();
    set_file(&mut owner, "Work/Imported", &imported);
    owner
        .execute(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            entries_in(&chosen),
            Vec::<std::path::PathBuf>::new(),
            "a saved copy was written after Lock"
        );
        assert_eq!(
            owner_stored_objects(home_a.path()),
            before,
            "a share wrote after Lock"
        );
        sleep(&runtime, 1);
    }
    owner
        .execute(Request::Session(vor_app::SessionRequest::Open {
            password: vor_keys::Password::new("owner password".into()).unwrap(),
        }))
        .unwrap();
    assert!(
        versions(&mut owner, "Work/Imported").is_empty(),
        "a share committed after Lock"
    );
}

/// No clock ends a download. A recipient whose own clock runs a month on
/// keeps its partial download and finishes it.
#[test]
fn a_recipient_clock_a_month_on_neither_ends_nor_deletes_a_download() {
    use vor_files::record::WIRE_RECORD_BYTES;
    let network = MockNetwork::new();
    let joining = node(1);
    let held = vor_files::transfer::ADMITTED_BYTES + 2 * WIRE_RECORD_BYTES;
    network.cut_after(answers(OWNER, joining), held);
    let Group {
        runtime,
        mut apps,
        homes,
    } = group(&network, 2);
    let [owner, joiner] = &mut apps[..] else {
        panic!("two devices")
    };
    let source = homes[0].path().join("ledger.bin");
    let content = vec![4u8; 300_000];
    std::fs::write(&source, &content).unwrap();
    let job = set_file(owner, "Work/Ledger", &source);
    wait(&runtime, owner, shared(&job));
    press_download(&runtime, joiner, "Work/Ledger");
    held_at(&runtime, &network, OWNER, joining, held);
    // Only the joiner's clock moves a month on.
    assert!(clock_of(2).advance(Duration::from_hours(744)));
    joiner
        .execute(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    joiner
        .execute(Request::Session(vor_app::SessionRequest::Open {
            password: vor_keys::Password::new("joiner password".into()).unwrap(),
        }))
        .unwrap();
    online::online(&runtime, joiner);
    network.heal(answers(OWNER, joining));
    let [version] = &versions(joiner, "Work/Ledger")[..] else {
        panic!("one version")
    };
    let revision = version["revision"].as_str().unwrap().to_owned();
    let Reply::FileJob { job, .. } = joiner
        .execute(
            serde_json::from_value::<vor_app::Request>(
                serde_json::json!({"kind":"download", "shared": 0,"revision":revision,"file":file_id(joiner, &serde_json::json!(revision))}),
            )
            .unwrap(),
        )
        .unwrap()
    else {
        panic!("file job")
    };
    let status = finished(&runtime, joiner, &serde_json::json!(job));
    assert_eq!(status, serde_json::json!({"kind":"downloaded"}));
    let chosen = homes[1].path().join("chosen");
    std::fs::create_dir(&chosen).unwrap();
    let saved = save_copy(joiner, &revision, &chosen).unwrap();
    assert_eq!(finished(&runtime, joiner, &saved)["kind"], "saved");
    assert_eq!(std::fs::read(chosen.join("ledger.bin")).unwrap(), content);
}

/// Once Tor is up this device is online. Alone in its vault it hosts no
/// member address and says so; with members it says its address is still
/// publishing until others can reach it, and again while the new address a
/// membership change starts publishes. Each device says when it last
/// completed an exchange with anyone.
#[test]
fn connectivity_says_publishing_until_this_devices_address_is_reached() {
    let network = MockNetwork::builder()
        .publication(Duration::from_secs(30))
        .build();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    let home = tempfile::tempdir().unwrap();
    let mut alone = NativeHost::new(
        home.path().to_owned(),
        runtime.handle().clone(),
        Arc::new(support::Launcher::new(&network, 7)),
        provider(7),
    );
    alone
        .execute(Request::Change(Box::new(vor_app::ChangeRequest::Home(
            vor_app::HomeChange::Create {
                password: vor_keys::Password::new("alone password".into()).unwrap(),
                place: vor_vault::location::Place::ThisComputer,
            },
        ))))
        .unwrap();
    alone
        .execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::CreateShared {
                tor: vor_onion::bridges::TorEntry::Direct,
            },
        ))))
        .unwrap();
    online::online(&runtime, &alone);
    let by_itself = serde_json::json!({"kind": "ready", "address": "alone"});
    assert_eq!(list(&mut alone)["shared"][0]["connectivity"], by_itself);
    assert_eq!(
        list(&mut alone)["shared"][0]["last_reached"],
        serde_json::Value::Null
    );
    idle(&runtime, 35);
    assert_eq!(list(&mut alone)["shared"][0]["connectivity"], by_itself);
    assert!(network.hosted_by(7).is_empty());
    drop(alone);
    drop(runtime);

    let Group {
        runtime,
        mut apps,
        homes: _homes,
    } = group(&network, 3);
    let [owner, joiner, _] = &mut apps[..] else {
        panic!("three devices")
    };
    wait(&runtime, joiner, |reply| {
        reply["shared"][0]["sync"]["kind"] == "synced"
    });
    let reached = list(owner)["shared"][0]["last_reached"].clone();
    assert!(
        reached.is_u64(),
        "the owner exchanged with the joiner: {reached}"
    );
    assert!(list(joiner)["shared"][0]["last_reached"].is_u64());
    idle(&runtime, 31);
    let device = device_of(joiner);
    remove(owner, &device);
    idle(&runtime, 1);
    assert_eq!(
        list(owner)["shared"][0]["connectivity"],
        serde_json::json!({"kind": "ready", "address": "publishing"})
    );
    idle(&runtime, 31);
    assert_eq!(
        list(owner)["shared"][0]["connectivity"],
        serde_json::json!({"kind": "ready", "address": "reachable"})
    );
}

/// Every file under `directory`, with its bytes.
fn files_under(directory: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_under(&path));
        } else {
            found.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }
    found
}

/// After an invitation, a join, syncs and a removal, a locked vault's
/// directory holds no onion key store, no onion-service records, and no
/// address this device or any other hosted.
#[test]
fn a_locked_vault_directory_holds_no_onion_key_or_onion_state() {
    let network = MockNetwork::new();
    let Group {
        runtime,
        mut apps,
        homes,
    } = group(&network, 3);
    let mut hosted = network.hosted();
    let [owner, member, removed] = &mut apps[..] else {
        panic!("three devices")
    };
    let device = device_of(removed);
    remove(owner, &device);
    wait(&runtime, member, |reply| {
        reply["shared"][0]["sync"]["kind"] == "synced"
    });
    hosted.extend(network.hosted());
    for app in &mut apps {
        app.execute(Request::Session(vor_app::SessionRequest::Lock {}))
            .unwrap();
    }
    assert!(!hosted.is_empty());
    for home in &homes {
        for (path, bytes) in files_under(home.path()) {
            let name = path.to_string_lossy();
            assert!(
                !path
                    .components()
                    .any(|part| matches!(part.as_os_str().to_str(), Some("keystore" | "hss"))),
                "{name} is onion state"
            );
            for address in &hosted {
                let label = address.to_string();
                let label = label.trim_end_matches(".onion");
                assert!(!name.contains(label), "{name} names an address");
                assert!(
                    !bytes.windows(32).any(|window| window == address.key()),
                    "{name} holds an address key"
                );
                assert!(
                    !bytes
                        .windows(label.len())
                        .any(|window| window == label.as_bytes()),
                    "{name} names an address"
                );
            }
        }
    }
}

/// What a held share reports: a read of its input is held, or the command
/// under test returned.
#[derive(Debug, Eq, PartialEq)]
enum Event {
    Held,
    Returned,
}

/// A file chosen to share that reads as endless sevens, holding every read
/// from the third on until it is released once.
struct HeldInput {
    reads: Arc<std::sync::atomic::AtomicUsize>,
    events: std::sync::mpsc::Sender<Event>,
    release: std::sync::mpsc::Receiver<()>,
}
impl std::io::Read for HeldInput {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2 {
            let _ = self.events.send(Event::Held);
            let _ = self.release.recv();
        }
        buffer.fill(7);
        Ok(buffer.len())
    }
}

/// The system disk, except that the one file chosen to share is held input
/// of a size no import finishes during a test.
struct HeldSource(Mutex<Option<HeldInput>>);
impl vor_files::test_utils::Faults for HeldSource {
    fn open_source(&self, _: &std::path::Path) -> std::io::Result<vor_files::transfer::Source> {
        let input = self
            .0
            .lock()
            .unwrap()
            .take()
            .ok_or(std::io::ErrorKind::NotFound)?;
        Ok(vor_files::transfer::Source::new(
            Box::new(input),
            vor_files::record::FileSize::new(1 << 40).unwrap(),
        ))
    }
}

/// One owner device sharing a file whose import is held in its third read,
/// as a host shares the application between its command threads.
struct HeldShare {
    runtime: tokio::runtime::Runtime,
    _network: Arc<MockNetwork>,
    app: Arc<Mutex<NativeHost>>,
    home: tempfile::TempDir,
    job: serde_json::Value,
    reads: Arc<std::sync::atomic::AtomicUsize>,
    events: std::sync::mpsc::Receiver<Event>,
    returned: std::sync::mpsc::Sender<Event>,
    release: std::sync::mpsc::Sender<()>,
}

impl HeldShare {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async { tokio::time::pause() });
        let (returned, events) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::channel();
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let input = HeldInput {
            reads: reads.clone(),
            events: returned.clone(),
            release: held,
        };
        let network = MockNetwork::new();
        let home = tempfile::tempdir().unwrap();
        let mut app = NativeHost::new(
            home.path().to_owned(),
            runtime.handle().clone(),
            Arc::new(support::Launcher::new(&network, 1)),
            provider(1),
        )
        .with_disk(Arc::new(vor_files::test_utils::FaultDisk::new(HeldSource(
            Mutex::new(Some(input)),
        ))))
        .unwrap();
        app.execute(Request::Change(Box::new(vor_app::ChangeRequest::Home(
            vor_app::HomeChange::Create {
                password: vor_keys::Password::new("owner password".into()).unwrap(),
                place: vor_vault::location::Place::ThisComputer,
            },
        ))))
        .unwrap();
        app.execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::CreateShared {
                tor: vor_onion::bridges::TorEntry::Direct,
            },
        ))))
        .unwrap();
        let job = set_file(&mut app, "Work/Huge", &home.path().join("huge.bin"));
        assert_eq!(events.recv().unwrap(), Event::Held);
        Self {
            runtime,
            _network: network,
            app: Arc::new(Mutex::new(app)),
            home,
            job,
            reads,
            events,
            returned,
            release,
        }
    }

    /// Run `request` on a command thread of its own, reporting its return.
    fn command(
        &self,
        request: serde_json::Value,
    ) -> std::thread::JoinHandle<Result<Reply, vor_app::AppError>> {
        let (app, returned) = (self.app.clone(), self.returned.clone());
        std::thread::spawn(move || {
            let reply = app
                .lock()
                .unwrap()
                .execute(serde_json::from_value::<vor_app::Request>(request).unwrap());
            returned.send(Event::Returned).unwrap();
            reply
        })
    }

    /// Release held reads one at a time until the command returns.
    fn release_until_returned(&self) {
        self.release.send(()).unwrap();
        loop {
            match self.events.recv().unwrap() {
                Event::Held => self.release.send(()).unwrap(),
                Event::Returned => return,
            }
        }
    }

    /// Every object the vault's file layer keeps encrypted records of.
    fn blobs(&self) -> Vec<Vec<u8>> {
        owner_stored_objects(self.home.path())
    }
}

/// A directory refresh while the import is held returns at once, and shows
/// the share still running.
fn refresh_answers(held: &HeldShare) {
    let refresh = held.command(serde_json::json!({"kind":"list"}));
    assert_eq!(
        held.events.recv().unwrap(),
        Event::Returned,
        "the refresh waited for the import"
    );
    let Reply::Directory {
        vault: VaultReply::Open(open),
    } = refresh.join().unwrap().unwrap()
    else {
        panic!("open home")
    };
    let Some(vor_app::SharedReply {
        state: vor_app::SharedState::Unlocked(unlocked),
        ..
    }) = open.shared.first()
    else {
        panic!("unlocked shared vault")
    };
    let file_jobs = &unlocked.file_jobs;
    let jobs = serde_json::to_value(file_jobs).unwrap();
    assert_eq!(jobs[0]["job"], held.job);
    assert_eq!(jobs[0]["status"], held_progress());
    assert_eq!(
        held.reads.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "the import stayed held"
    );
}

/// The progress of the held import: the two records read before the hold.
/// The progress of the held import, in bytes of stored records: two
/// records in, of the 2^24 records a 1 TiB file is stored as.
fn held_progress() -> serde_json::Value {
    let record = vor_files::record::RECORD_BYTES as u64;
    serde_json::json!({"kind":"running", "done": 2 * record, "total": (1u64 << 24) * record})
}

/// A file being added is listed at its key, with its name and progress,
/// before its entry exists; only the finished encryption writes the entry.
#[test]
fn a_file_being_added_is_listed_at_its_key_before_its_entry_exists() {
    let held = HeldShare::new();
    let mut app = held.app.lock().unwrap();
    let reply = list(&mut app);
    assert_eq!(
        reply["shared"][0]["file_jobs"],
        serde_json::json!([{
            "job": held.job,
            "name": "Work/Huge",
            "file": "huge.bin",
            "direction": "sharing",
            "status": held_progress(),
        }])
    );
    assert!(
        versions(&mut app, "Work/Huge").is_empty(),
        "the entry was written before its file was encrypted"
    );
    cancel(&mut app, &held.job);
    held.release.send(()).unwrap();
}

#[test]
fn cancel_takes_effect_while_a_slow_import_is_held_and_the_directory_refreshes() {
    let held = HeldShare::new();
    refresh_answers(&held);
    let canceling = held.command(
        serde_json::json!({"kind":"cancel_file_job", "vault": {"shared": 0},"job":held.job}),
    );
    assert_eq!(
        held.events.recv().unwrap(),
        Event::Returned,
        "Cancel waited for the import"
    );
    canceling.join().unwrap().unwrap();
    held.release.send(()).unwrap();
    let mut app = held.app.lock().unwrap();
    assert_eq!(
        finished(&held.runtime, &mut app, &held.job)["kind"],
        "canceled"
    );
    assert_eq!(
        held.reads.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "the import read nothing after Cancel"
    );
    assert!(
        versions(&mut app, "Work/Huge").is_empty(),
        "a canceled share wrote its entry"
    );
    assert_eq!(
        held.blobs(),
        Vec::<Vec<u8>>::new(),
        "the canceled import left a file"
    );
}

#[test]
fn lock_returns_while_a_slow_import_runs_and_the_directory_refreshes() {
    let held = HeldShare::new();
    refresh_answers(&held);
    let locking = held.command(serde_json::json!({"kind":"lock"}));
    held.release_until_returned();
    locking.join().unwrap().unwrap();
    let mut app = held.app.lock().unwrap();
    assert_eq!(list(&mut app)["status"], "locked");
    assert_eq!(
        held.blobs(),
        Vec::<Vec<u8>>::new(),
        "the stopped import left a file"
    );
    app.execute(Request::Session(vor_app::SessionRequest::Open {
        password: vor_keys::Password::new("owner password".into()).unwrap(),
    }))
    .unwrap();
    assert!(
        versions(&mut app, "Work/Huge").is_empty(),
        "a share committed after Lock"
    );
}

/// Replace the file at `key` with `source`, on top of the versions `expected`.
fn replace_file(
    app: &mut NativeHost,
    key: &str,
    source: &std::path::Path,
    expected: &[&str],
) -> serde_json::Value {
    let Reply::FileJob { job, .. } = app
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind":"set_value", "vault": {"shared": 0}, "key": key, "value": vor_test_fixtures::entry::secret_text(&[]), "attach": [{"field": "file", "source": source}], "expected":expected,
            }))
            .unwrap(),
        )
        .unwrap()
    else {
        panic!("file job")
    };
    serde_json::json!(job)
}

/// A file one device shared, then replaced on top of the version every
/// device saw, reaches everyone as exactly one version: the replacement
/// supersedes the original, on the sharer and on the member, whichever of
/// them replaces it.
#[test]
fn a_file_replaced_on_top_of_the_version_everyone_saw_leaves_one_version() {
    for replacer_is_owner in [true, false] {
        let mut pair = pair();
        let first_source = pair.home_a.path().join("notes.txt");
        std::fs::write(&first_source, b"first").unwrap();
        let job = set_file(&mut pair.owner, "Work/Notes", &first_source);
        settle(&pair.runtime, &mut pair.owner, shared(&job));
        let first = only_revision(&mut pair.owner, "Work/Notes").unwrap();
        wait(&pair.runtime, &mut pair.joiner, |reply| {
            reply["shared"][0]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| {
                    row["key"] == "Work/Notes" && row["versions"][0]["revision"] == first.as_str()
                })
        });
        let (replacer, other, home) = if replacer_is_owner {
            (&mut pair.owner, &mut pair.joiner, &pair.home_a)
        } else {
            (&mut pair.joiner, &mut pair.owner, &pair.home_b)
        };
        let second_source = home.path().join("notes-2.txt");
        std::fs::write(&second_source, b"second").unwrap();
        let job = replace_file(replacer, "Work/Notes", &second_source, &[&first]);
        settle(&pair.runtime, replacer, shared(&job));
        let second = only_revision(replacer, "Work/Notes")
            .unwrap_or_else(|| panic!("replacer holds {:?}", versions(replacer, "Work/Notes")));
        assert_ne!(second, first);
        wait(&pair.runtime, other, |reply| {
            reply["shared"][0]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| {
                    row["key"] == "Work/Notes" && row["versions"][0]["revision"] == second.as_str()
                })
        });
        // Both sync again with nothing new: each still holds one version.
        for _ in 0..5 {
            let _ = pair
                .owner
                .execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
                    vor_app::NetworkChange::Sync {
                        shared: vor_app::SharedRef::FIRST,
                    },
                ))));
            let _ =
                pair.joiner
                    .execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
                        vor_app::NetworkChange::Sync {
                            shared: vor_app::SharedRef::FIRST,
                        },
                    ))));
            sleep(&pair.runtime, 10);
        }
        for (name, app) in [("owner", &mut pair.owner), ("joiner", &mut pair.joiner)] {
            assert_eq!(
                versions(app, "Work/Notes").len(),
                1,
                "replacer is owner: {replacer_is_owner}; {name} holds {:?}",
                versions(app, "Work/Notes")
            );
        }
    }
}

fn row(app: &mut NativeHost, key: &str) -> serde_json::Value {
    list(app)["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["key"] == key)
        .cloned()
        .unwrap()
}

/// Keep `selected` of the conflicting versions of `key`, naming every
/// revision the directory reports.
fn resolve(app: &mut NativeHost, key: &str, selected: &serde_json::Value) {
    let expected = row(app, key)["revisions"].clone();
    app.execute(
        serde_json::from_value::<vor_app::Request>(serde_json::json!({
            "kind":"resolve", "vault": {"shared": 0}, "key":key, "selected":selected, "expected":expected,
        }))
        .unwrap(),
    )
    .unwrap();
}

fn forget(app: &mut NativeHost, job: &serde_json::Value) {
    app.execute(
        serde_json::from_value::<vor_app::Request>(
            serde_json::json!({"kind":"forget_file_job", "vault": {"shared": 0},"job":job}),
        )
        .unwrap(),
    )
    .unwrap();
}

/// Two devices replace the same shared file concurrently, which is a
/// conflict of two file versions. Keeping either version on either device
/// leaves exactly one version everywhere once both have synced, and it
/// stays one: nothing writes the file again on top of a version the
/// resolution replaced.
#[test]
fn keeping_one_version_of_a_conflicting_file_settles_it_everywhere() {
    for (resolver_is_owner, keep_owners) in
        [(true, true), (true, false), (false, true), (false, false)]
    {
        let mut pair = pair();
        let first_source = pair.home_a.path().join("notes.txt");
        std::fs::write(&first_source, b"first").unwrap();
        let job = set_file(&mut pair.owner, "Work/Notes", &first_source);
        settle(&pair.runtime, &mut pair.owner, shared(&job));
        let first = only_revision(&mut pair.owner, "Work/Notes").unwrap();
        wait(&pair.runtime, &mut pair.joiner, |reply| {
            reply["shared"][0]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| {
                    row["key"] == "Work/Notes" && row["versions"][0]["revision"] == first.as_str()
                })
        });
        // Both replace it before either syncs again.
        let owners = pair.home_a.path().join("owners.txt");
        std::fs::write(&owners, b"owner's edit").unwrap();
        let joiners = pair.home_b.path().join("joiners.txt");
        std::fs::write(&joiners, b"joiner's edit").unwrap();
        let job = replace_file(&mut pair.owner, "Work/Notes", &owners, &[&first]);
        settle(&pair.runtime, &mut pair.owner, shared(&job));
        let job = replace_file(&mut pair.joiner, "Work/Notes", &joiners, &[&first]);
        settle(&pair.runtime, &mut pair.joiner, shared(&job));
        let owner_rev = only_revision(&mut pair.owner, "Work/Notes").unwrap();
        let joiner_rev = only_revision(&mut pair.joiner, "Work/Notes").unwrap();
        for app in [&mut pair.owner, &mut pair.joiner] {
            wait(&pair.runtime, app, |reply| {
                reply["shared"][0]["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| {
                        row["key"] == "Work/Notes" && row["versions"].as_array().unwrap().len() == 2
                    })
            });
        }
        let kept = if keep_owners { &owner_rev } else { &joiner_rev };
        let resolver = if resolver_is_owner {
            &mut pair.owner
        } else {
            &mut pair.joiner
        };
        resolve(resolver, "Work/Notes", &serde_json::json!(kept));
        for _ in 0..8 {
            let _ = pair
                .owner
                .execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
                    vor_app::NetworkChange::Sync {
                        shared: vor_app::SharedRef::FIRST,
                    },
                ))));
            let _ =
                pair.joiner
                    .execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
                        vor_app::NetworkChange::Sync {
                            shared: vor_app::SharedRef::FIRST,
                        },
                    ))));
            sleep(&pair.runtime, 10);
        }
        for (name, app) in [("owner", &mut pair.owner), ("joiner", &mut pair.joiner)] {
            assert_eq!(
                versions(app, "Work/Notes").len(),
                1,
                "resolver is owner: {resolver_is_owner}, kept owner's: {keep_owners}; \
                 {name} holds {:?}",
                versions(app, "Work/Notes")
            );
        }
    }
}

/// The owner and a member replace a shared file concurrently, and a third
/// member resolves the conflict by keeping the owner's file. The version the
/// third member wrote carries the owner's signed file, so every member other
/// than the owner downloads it, the resolver included.
#[test]
fn a_file_kept_by_a_third_members_resolution_stays_downloadable_for_everyone() {
    let Group {
        runtime,
        mut apps,
        homes,
    } = group(&MockNetwork::new(), 3);
    let first_source = homes[0].path().join("notes.txt");
    std::fs::write(&first_source, b"first").unwrap();
    let job = set_file(&mut apps[0], "Work/Notes", &first_source);
    settle(&runtime, &mut apps[0], shared(&job));
    let first = only_revision(&mut apps[0], "Work/Notes").unwrap();
    for app in &mut apps[1..] {
        wait(&runtime, app, |reply| {
            reply["shared"][0]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| {
                    row["key"] == "Work/Notes" && row["versions"][0]["revision"] == first.as_str()
                })
        });
    }
    let owners = homes[0].path().join("owners.txt");
    std::fs::write(&owners, b"owner's edit").unwrap();
    let members = homes[1].path().join("members.txt");
    std::fs::write(&members, b"member's edit").unwrap();
    let job = replace_file(&mut apps[0], "Work/Notes", &owners, &[&first]);
    settle(&runtime, &mut apps[0], shared(&job));
    let job = replace_file(&mut apps[1], "Work/Notes", &members, &[&first]);
    settle(&runtime, &mut apps[1], shared(&job));
    let owner_rev = only_revision(&mut apps[0], "Work/Notes").unwrap();
    wait(&runtime, &mut apps[2], in_conflict("Work/Notes"));
    resolve(&mut apps[2], "Work/Notes", &serde_json::json!(owner_rev));
    let resolved = only_revision(&mut apps[2], "Work/Notes").unwrap();
    assert_ne!(
        resolved, owner_rev,
        "the resolver wrote a version of its own"
    );
    for app in &mut apps {
        wait(&runtime, app, |reply| {
            reply["shared"][0]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| {
                    row["key"] == "Work/Notes"
                        && row["versions"].as_array().unwrap().len() == 1
                        && row["versions"][0]["revision"] == resolved.as_str()
                })
        });
    }
    for index in 1..apps.len() {
        let (job, _) = download(&mut apps[index], &resolved);
        assert_eq!(
            finished_syncing(&runtime, &mut apps, index, &job),
            serde_json::json!({"kind":"downloaded"}),
            "member {index} downloads the kept file"
        );
        let saved = homes[index].path().join("saved");
        std::fs::create_dir(&saved).unwrap();
        let app = &mut apps[index];
        let job = save_copy(app, &resolved, &saved).unwrap();
        assert_eq!(finished(&runtime, app, &job)["kind"], "saved");
        assert_eq!(
            std::fs::read(saved.join("owners.txt")).unwrap(),
            b"owner's edit"
        );
    }
}

/// A member admitted while a shared file's entry is in conflict downloads
/// both conflicting files: each is shared with every current member, with
/// no version rewritten to name the new member.
#[test]
fn a_member_admitted_during_an_open_conflict_downloads_the_conflicting_files() {
    let network = MockNetwork::new();
    let mut group = group(&network, 2);
    let ours = group.homes[0].path().join("ours.bin");
    let theirs = group.homes[1].path().join("theirs.bin");
    std::fs::write(&ours, vec![1u8; 70_000]).unwrap();
    std::fs::write(&theirs, vec![2u8; 70_000]).unwrap();
    let mine = set_file(&mut group.apps[0], "Work/Contract", &ours);
    let other = set_file(&mut group.apps[1], "Work/Contract", &theirs);
    // Neither pulls until both versions are stored, so each is written
    // against the empty key it was asked for.
    settle(&group.runtime, &mut group.apps[0], shared(&mine));
    settle(&group.runtime, &mut group.apps[1], shared(&other));
    for app in &mut group.apps {
        wait(&group.runtime, app, in_conflict("Work/Contract"));
    }
    let revisions: Vec<String> = versions(&mut group.apps[0], "Work/Contract")
        .iter()
        .map(|version| version["revision"].as_str().unwrap().to_owned())
        .collect();
    group.join(&network);
    let runtime = &group.runtime;
    wait(runtime, &mut group.apps[2], in_conflict("Work/Contract"));
    for revision in &revisions {
        let (job, _) = download(&mut group.apps[2], revision);
        assert_eq!(
            finished_syncing(runtime, &mut group.apps, 2, &job),
            serde_json::json!({"kind":"downloaded"}),
            "the new member downloads {revision}"
        );
    }
    assert_eq!(
        versions(&mut group.apps[2], "Work/Contract")
            .iter()
            .map(|version| version["revision"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        revisions,
        "the conflict stays as it was"
    );
}

/// A held download shared with `joiner` by the owner of a two-device group:
/// the group, and the job of the download the joiner asked for.
fn held_download(network: &Arc<MockNetwork>) -> (Group, serde_json::Value) {
    use vor_files::record::WIRE_RECORD_BYTES;
    let held = vor_files::transfer::ADMITTED_BYTES + WIRE_RECORD_BYTES;
    network.cut_after(answers(OWNER, node(1)), held);
    let mut group = group(network, 2);
    let source = group.homes[0].path().join("plan.bin");
    std::fs::write(&source, vec![5u8; 300_000]).unwrap();
    let job = set_file(&mut group.apps[0], "Work/Plan", &source);
    wait(&group.runtime, &mut group.apps[0], shared(&job));
    let job = press_download(&group.runtime, &mut group.apps[1], "Work/Plan");
    held_at(&group.runtime, network, OWNER, node(1), held);
    (group, job)
}

/// With automatic downloads on, forgetting a download that ended lets the
/// next pull start it again, under the same job: a download is named by the
/// file it receives.
#[test]
fn a_forgotten_download_starts_again_after_the_next_pull() {
    let network = MockNetwork::new();
    let (mut group, job) = held_download(&network);
    let joiner = &mut group.apps[1];
    cancel(joiner, &job);
    assert_eq!(finished(&group.runtime, joiner, &job)["kind"], "canceled");
    forget(joiner, &job);
    assert_eq!(receiving(&list(joiner)), 0);
    download_automatically(joiner);
    network.heal(answers(OWNER, node(1)));
    let reply = wait(&group.runtime, joiner, |reply| {
        reply["shared"][0]["file_jobs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|j| j["direction"] == "receiving" && j["status"]["kind"] == "downloaded")
    });
    assert_eq!(
        reply["shared"][0]["file_jobs"][0]["job"], job,
        "the same job: {reply}"
    );
}

/// Changing how this device enters Tor restarts its network; a download
/// running then waits, keeps its job, and finishes once the network is back.
#[test]
fn a_download_keeps_its_job_across_a_network_restart_and_finishes() {
    let network = MockNetwork::new();
    let (mut group, job) = held_download(&network);
    let joiner = &mut group.apps[1];
    joiner
        .execute(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::SetBridges {
                shared: vor_app::SharedRef::FIRST,
                tor: vor_onion::bridges::TorEntry::Direct,
            },
        ))))
        .unwrap();
    assert_eq!(
        receiving(&list(joiner)),
        1,
        "the download is still listed: {}",
        list(joiner)
    );
    network.heal(answers(OWNER, node(1)));
    online::online(&group.runtime, joiner);
    assert_eq!(
        finished(&group.runtime, joiner, &job),
        serde_json::json!({"kind":"downloaded"})
    );
    assert_eq!(receiving(&list(joiner)), 1, "{}", list(joiner));
}

fn agreed_by_two(key: &str) -> impl Fn(&serde_json::Value) -> bool + '_ {
    move |reply| {
        reply["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["key"] == key
                    && row["selection"]["kind"] == "agreed"
                    && row["selection"]["agreed_by"] == 2
                    && row["versions"].as_array().unwrap().len() == 1
                    && row["revisions"].as_array().unwrap().len() == 2
            })
    }
}

fn in_conflict(key: &str) -> impl Fn(&serde_json::Value) -> bool + '_ {
    move |reply| {
        reply["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["key"] == key
                    && row["selection"]["kind"] == "conflict"
                    && row["versions"].as_array().unwrap().len() == 2
            })
    }
}

/// Both devices keep the same version of a conflicting file at once. Each
/// then shows that file as one version that two devices saved, and the
/// recipient downloads it as the entry's selected file.
#[test]
fn two_devices_keeping_the_same_file_version_show_one_agreed_version() {
    let Pair {
        runtime,
        mut owner,
        mut joiner,
        home_a,
        home_b,
    } = pair();
    let ours = home_a.path().join("ours.bin");
    let theirs = home_b.path().join("theirs.bin");
    std::fs::write(&ours, vec![1u8; 70_000]).unwrap();
    std::fs::write(&theirs, vec![2u8; 70_000]).unwrap();
    let mine = set_file(&mut owner, "Work/Contract", &ours);
    let other = set_file(&mut joiner, "Work/Contract", &theirs);
    // Neither pulls until both versions are stored, so each is written
    // against the empty key it was asked for.
    settle(&runtime, &mut owner, shared(&mine));
    settle(&runtime, &mut joiner, shared(&other));
    wait(&runtime, &mut joiner, in_conflict("Work/Contract"));
    wait(&runtime, &mut owner, in_conflict("Work/Contract"));
    let kept = versions(&mut owner, "Work/Contract")
        .into_iter()
        .find(|version| version["files"][0]["name"] == "ours.bin")
        .unwrap()["revision"]
        .clone();
    resolve(&mut owner, "Work/Contract", &kept);
    resolve(&mut joiner, "Work/Contract", &kept);
    download_automatically(&mut joiner);
    for app in [&mut owner, &mut joiner] {
        let reply = wait(&runtime, app, agreed_by_two("Work/Contract"));
        let row = reply["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["key"] == "Work/Contract")
            .unwrap()
            .clone();
        assert_eq!(row["versions"][0]["kind"], "value");
        assert_eq!(row["versions"][0]["files"][0]["name"], "ours.bin");
        assert_eq!(row["selection"]["revision"], row["versions"][0]["revision"]);
    }
    wait(&runtime, &mut joiner, |reply| {
        reply["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["key"] == "Work/Contract" && row["versions"][0]["files"][0]["here"] == "private"
            })
    });
}

/// Both devices keep the same version of a conflicting value at once and
/// each shows it as one agreed version. Saving over it names every agreeing
/// revision; a save naming only the shown one is refused as stale.
#[test]
fn two_devices_keeping_the_same_value_show_one_agreed_version_and_a_save_names_both() {
    let Pair {
        runtime,
        mut owner,
        mut joiner,
        home_a: _home_a,
        home_b: _home_b,
    } = pair();
    let set_value = |app: &mut NativeHost, value: &str, expected: serde_json::Value| {
        app.execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind":"set_value", "vault": {"shared": 0}, "key":"Work/Wifi", "value":vor_test_fixtures::entry::secret([("notes", serde_json::json!(value))]), "expected":expected,
            }))
            .unwrap(),
        )
    };
    set_value(&mut owner, "ours", serde_json::json!([])).unwrap();
    set_value(&mut joiner, "theirs", serde_json::json!([])).unwrap();
    wait(&runtime, &mut joiner, in_conflict("Work/Wifi"));
    wait(&runtime, &mut owner, in_conflict("Work/Wifi"));
    let kept = versions(&mut joiner, "Work/Wifi")
        .into_iter()
        .find(|version| {
            let Reply::Field { value } = joiner
                .execute(
                    serde_json::from_value::<vor_app::Request>(
                        serde_json::json!({"kind":"reveal", "vault": {"shared": 0}, "revision":version["revision"], "field": "notes"}),
                    )
                    .unwrap(),
                )
                .unwrap()
            else {
                panic!("value")
            };
            value.as_str() == "theirs"
        })
        .unwrap()["revision"]
        .clone();
    resolve(&mut owner, "Work/Wifi", &kept);
    resolve(&mut joiner, "Work/Wifi", &kept);
    for app in [&mut owner, &mut joiner] {
        wait(&runtime, app, agreed_by_two("Work/Wifi"));
    }
    let agreed = row(&mut owner, "Work/Wifi");
    assert_eq!(agreed["versions"][0]["kind"], "value");
    let shown = agreed["selection"]["revision"].clone();
    assert!(
        set_value(&mut owner, "newer", serde_json::json!([shown])).is_err(),
        "a save naming only the shown version is stale"
    );
    set_value(&mut owner, "newer", agreed["revisions"].clone()).unwrap();
    let settled = row(&mut owner, "Work/Wifi");
    assert_eq!(settled["selection"]["kind"], "single");
    assert_eq!(settled["revisions"].as_array().unwrap().len(), 1);
}

/// After a share, automatic downloads and entries written on two devices,
/// every byte any device stored is encrypted, while unlocked and after
/// locking: the homes hold only Vor's encrypted stores and no value, key,
/// file name, file content or password in readable form, and every stored
/// copy lives inside a vault database.
#[test]
fn every_byte_a_device_stores_is_encrypted() {
    use vor_test_fixtures::at_rest::assert_encrypted_at_rest;
    const VALUE: &str = "marker plaintext value 91c2";
    const JOINER_VALUE: &str = "marker joiner value 3b6e";
    const NAME: &str = "marker-file-name-5d0e.txt";
    let Group {
        runtime,
        mut apps,
        homes,
    } = group(&MockNetwork::new(), 3);
    let outside = tempfile::tempdir().unwrap();
    let source = outside.path().join(NAME);
    let content: Vec<u8> = b"marker file content 0c4d "
        .iter()
        .copied()
        .cycle()
        .take(200_000)
        .collect();
    std::fs::write(&source, &content).unwrap();
    let write = |app: &mut NativeHost, key: &str, value: &str| {
        app.execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind": "set_value", "vault": {"shared": 0}, "key": key, "value": vor_test_fixtures::entry::secret([("notes", serde_json::json!(value))]), "expected": [],
            }))
            .unwrap(),
        )
        .unwrap();
    };
    let [owner, joiner, other] = &mut apps[..] else {
        panic!("three devices")
    };
    write(owner, "Marker/owner key 7f3a", VALUE);
    download_automatically(joiner);
    download_automatically(other);
    let job = set_file(owner, "Marker/file", &source);
    wait(&runtime, owner, shared(&job));
    for member in [&mut *joiner, other] {
        wait(&runtime, member, |reply| {
            reply["shared"][0]["file_jobs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|j| j["direction"] == "receiving" && j["status"]["kind"] == "downloaded")
        });
    }
    write(joiner, "Marker/joiner key 2a9f", JOINER_VALUE);
    wait(&runtime, owner, |reply| {
        reply["shared"][0]["entries"]
            .to_string()
            .contains("joiner key 2a9f")
    });
    let markers = [
        "owner key 7f3a",
        VALUE,
        "joiner key 2a9f",
        JOINER_VALUE,
        NAME,
        "marker file content",
        "owner password",
        "joiner password",
    ];
    let only_vor = |home: &tempfile::TempDir| {
        assert_eq!(
            entries_in(home.path()),
            vec![home.path().join(".vor")],
            "Vor keeps nothing outside its folder"
        );
    };
    for home in &homes {
        only_vor(home);
        drop(assert_encrypted_at_rest(home.path(), &markers));
    }
    for app in &mut apps {
        app.execute(Request::Session(vor_app::SessionRequest::Lock {}))
            .unwrap();
    }
    // Every stored copy lives inside a vault database: a home holds only
    // databases, journals, headers, records and locks.
    for home in &homes {
        only_vor(home);
        drop(assert_encrypted_at_rest(home.path(), &markers));
    }
}
