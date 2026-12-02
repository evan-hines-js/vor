//! One person's two computers: an offline one that keeps the root, the
//! private vault and the vault's authority key, and a networked one that
//! runs the shared vault. The existing home splits by the joining path: it
//! pairs with a new home, lets that home's device in, names it committer,
//! and keeps the vault's approvals while removing its own member device.
//! From then on approval requests and approvals cross between the two as
//! bundles carried on a drive, and on the networked side each approval
//! enters the vault as every authority record does.
//!
//! Each world is seeded: the courier between the two computers loses,
//! duplicates, reorders, changes and misdelivers what it carries. Every
//! bundle either applies once or changes nothing, and each approved join
//! admits its device once, past the invitation's open day and inside its
//! bound window.
mod online;
#[path = "split/policy_history.rs"]
mod policy_history;
mod support;
use rand::RngExt;
use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};
use vor_app::{native_host::NativeHost, AppError, ChangeRequest, ReadRequest, Request};
use vor_onion::MockNetwork;

/// One computer: its folder, its home's application, and the device number
/// its network answers to.
struct Desk {
    dir: tempfile::TempDir,
    host: NativeHost,
    /// The home's password, which this computer's person approves with.
    password: std::cell::RefCell<String>,
}

impl Desk {
    fn new(
        network: &Arc<MockNetwork>,
        runtime: &tokio::runtime::Runtime,
        clock: &Arc<vor_sim::Clock>,
        device: u64,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let host = NativeHost::new(
            dir.path().join("home"),
            runtime.handle().clone(),
            Arc::new(support::Launcher::new(network, device)),
            vor_test_fixtures::provider(900 + device, "application", clock),
        );
        Self {
            dir,
            host,
            password: std::cell::RefCell::new(String::new()),
        }
    }

    /// Run `request`; a plan it shows for approval, this computer's person
    /// approves in the secure window with the home's password.
    fn try_run(&self, request: serde_json::Value) -> Result<serde_json::Value, AppError> {
        let mut reply = self.command(request)?;
        // Opening carried history and approving its exact plan are separate
        // decisions: one proof, then explicit confirmation, as in the native desk.
        for _ in 0..2 {
            if reply["kind"] != "approval" {
                return Ok(reply);
            }
            let approve = if reply["approval"]["requirement"] == "confirm" {
                serde_json::json!({"kind": "confirm_approval", "plan": reply["approval"]["plan"]})
            } else {
                serde_json::json!({
                    "kind": "approve", "plan": reply["approval"]["plan"],
                    "password": *self.password.borrow(),
                })
            };
            reply = serde_json::to_value(
                self.host
                    .execute(serde_json::from_value::<Request>(approve).unwrap())?,
            )
            .unwrap();
        }
        assert_ne!(
            reply["kind"], "approval",
            "review must finish in at most two decisions"
        );
        Ok(reply)
    }

    /// One backend command, without the person's automatic approval helper.
    fn command(&self, request: serde_json::Value) -> Result<serde_json::Value, AppError> {
        Ok(serde_json::to_value(
            self.host
                .execute(serde_json::from_value::<Request>(request).unwrap())?,
        )
        .unwrap())
    }

    fn run(&self, request: serde_json::Value) -> serde_json::Value {
        let shown = request.to_string();
        self.try_run(request)
            .unwrap_or_else(|error| panic!("{shown}: {error}"))
    }

    fn create_home(&self, password: &str) {
        password.clone_into(&mut self.password.borrow_mut());
        self.host
            .execute(ChangeRequest::Home(vor_app::HomeChange::Create {
                password: vor_keys::Password::new(password.into()).unwrap(),
                place: vor_vault::location::Place::ThisComputer,
            }))
            .unwrap();
    }

    fn directory(&self) -> serde_json::Value {
        serde_json::to_value(
            self.host
                .execute(ReadRequest::List {
                    since: vor_app::Since::new(),
                })
                .unwrap(),
        )
        .unwrap()
    }

    fn membership(&self) -> serde_json::Value {
        self.run(serde_json::json!({"kind": "members", "shared": 0}))["membership"].clone()
    }

    fn members(&self) -> Vec<String> {
        self.membership()["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|member| member["device"].as_str().unwrap().to_owned())
            .collect()
    }

    fn local_device(&self) -> String {
        self.membership()["local"].as_str().unwrap().to_owned()
    }

    fn sync(&self) {
        let _ = self
            .host
            .execute(ChangeRequest::Network(vor_app::NetworkChange::Sync {
                shared: vor_app::SharedRef::FIRST,
            }));
    }

    fn bundles(&self) -> serde_json::Value {
        self.run(serde_json::json!({"kind": "bundles"}))
    }

    fn computer(&self) -> serde_json::Value {
        self.run(serde_json::json!({"kind": "computers"}))["computers"][0]["computer"].clone()
    }

    /// The bytes of the outbox bundle `bundle`, saved on a drive.
    fn carry(&self, bundle: &serde_json::Value) -> Vec<u8> {
        let drive = self.dir.path().join("drive");
        std::fs::create_dir_all(&drive).unwrap();
        let saved = self.run(serde_json::json!({
            "kind": "save_bundle", "bundle": bundle, "directory": drive,
        }));
        std::fs::read(saved["path"].as_str().unwrap()).unwrap()
    }

    /// Every outbox bundle, carried, then dropped from the outbox.
    fn carry_all(&self) -> Vec<Vec<u8>> {
        let rows = self.bundles()["outbox"].as_array().unwrap().clone();
        rows.iter()
            .map(|row| {
                let bytes = self.carry(&row["bundle"]);
                self.run(serde_json::json!({"kind": "discard_bundle", "bundle": row["bundle"]}));
                bytes
            })
            .collect()
    }

    /// Take in `bytes`, a bundle file a drive brought.
    fn receive(&self, bytes: &[u8], name: &str) -> Result<serde_json::Value, AppError> {
        let path = self.arrived(name);
        std::fs::write(&path, bytes).unwrap();
        self.try_run(serde_json::json!({"kind": "receive_bundle", "from": {"file": path}}))
    }

    fn arrived(&self, name: &str) -> PathBuf {
        let folder = self.dir.path().join("arrived");
        std::fs::create_dir_all(&folder).unwrap();
        folder.join(name)
    }
}

fn runtime() -> tokio::runtime::Runtime {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    runtime
}

fn wait(runtime: &tokio::runtime::Runtime) {
    runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
}

/// Sync `desk` once a second until `done`, for at most two minutes of
/// paused time.
fn syncing_until(runtime: &tokio::runtime::Runtime, desk: &Desk, mut done: impl FnMut() -> bool) {
    for _ in 0..120 {
        if done() {
            return;
        }
        desk.sync();
        wait(runtime);
    }
    assert!(done(), "it never happened");
}

/// The only row of `side` (an inbox or an outbox) of `list`.
fn only(list: &serde_json::Value, side: &str) -> serde_json::Value {
    let rows = list[side].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{side}: {rows:?}");
    rows[0].clone()
}

/// Pair `a` with `b` by carrying the offer and its answer on a drive, and
/// mark the code compared on both.
fn pair(a: &Desk, b: &Desk) {
    let offered = a.run(serde_json::json!({"kind": "pair_computer"}));
    let offer = only(&offered, "outbox")["bundle"].clone();
    let bytes = a.carry(&offer);
    a.run(serde_json::json!({"kind": "discard_bundle", "bundle": offer}));
    let received = b.receive(&bytes, "offer").unwrap();
    b.run(serde_json::json!({
        "kind": "apply_bundle", "bundle": only(&received, "inbox")["bundle"],
    }));
    let answer = b.carry_all();
    let received = a.receive(&answer[0], "answer").unwrap();
    a.run(serde_json::json!({
        "kind": "apply_bundle", "bundle": only(&received, "inbox")["bundle"],
    }));
    for (desk, name) in [(a, "networked desk"), (b, "offline desk")] {
        desk.run(serde_json::json!({
            "kind": "mark_paired", "computer": desk.computer(), "name": name,
        }));
    }
}

/// `joiner` makes a home and asks to join through `invitation`, online,
/// until it shows its join code.
fn ask_to_join(runtime: &tokio::runtime::Runtime, joiner: &Desk, invitation: &str) -> String {
    joiner.create_home("joiner password");
    joiner.run(serde_json::json!({"kind": "join", "invitation": invitation}));
    online::online(runtime, &joiner.host);
    joiner.sync();
    for _ in 0..120 {
        if let Some(code) = joiner.directory()["shared"][0]["join_code"].as_str() {
            return code.to_owned();
        }
        wait(runtime);
    }
    panic!("the joining device shows no join code");
}

fn invitation(desk: &Desk) -> String {
    desk.run(serde_json::json!({"kind": "share", "shared": 0, "access": "read_write"}))
        ["invitation"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Split `offline`, the existing home, from the vault it runs: the new home
/// `networked` joins, the authority names its device committer, and the
/// existing home keeps the approvals and removes its own member device,
/// whose removal approval crosses on a drive. The courier first brings a
/// changed copy and a copy for another home, which change nothing.
fn split(runtime: &tokio::runtime::Runtime, offline: &Desk, networked: &Desk, stranger: &Desk) {
    let invited = invitation(offline);
    let code = ask_to_join(runtime, networked, &invited);
    syncing_until(runtime, offline, || {
        let waiting = offline.membership()["invitations"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|open| open["held"]["code"].as_str().map(str::to_owned));
        waiting.is_some_and(|held| held == code)
    });
    let device = offline.membership()["invitations"][0]["held"]["device"].clone();
    offline.run(serde_json::json!({"kind": "mark_verified", "shared": 0, "device": device}));
    syncing_until(runtime, networked, || {
        networked.directory()["shared"][0]["status"] == "unlocked"
    });
    pair(offline, networked);

    let new_device = networked.local_device();
    offline.run(serde_json::json!({
        "kind": "name_committer", "shared": 0, "device": new_device,
    }));
    syncing_until(runtime, offline, || {
        offline.membership()["committer"] == new_device.as_str()
            && networked.membership()["committer"] == new_device.as_str()
    });

    let old_device = offline.local_device();
    let kept = offline.run(serde_json::json!({
        "kind": "keep_approvals", "shared": 0, "computer": offline.computer(),
    }));
    assert_eq!(
        only(&kept, "outbox")["meaning"],
        "Your approval to remove this computer's own device from shared vault 1, for networked desk."
    );
    assert!(matches!(
        offline.try_run(serde_json::json!({"kind": "go_online", "shared": 0})),
        Err(AppError::VaultMovedAway)
    ));
    let carried = offline.carry_all();
    let [removal] = &carried[..] else {
        panic!("one bundle carries the removal");
    };

    let mut changed = removal.clone();
    let at = changed.len() / 2;
    changed[at] ^= 0x10;
    assert!(networked.receive(&changed, "changed removal").is_err());
    assert!(matches!(
        stranger.receive(removal, "misdelivered removal"),
        Err(AppError::Bundle(vor_bundle::BundleError::NotForThisHome))
    ));
    assert!(networked.members().contains(&old_device));

    let received = networked.receive(removal, "removal").unwrap();
    let row = only(&received, "inbox");
    assert_eq!(row["kind"], "approval");
    assert_eq!(
        row["meaning"],
        "An approval to remove a device from shared vault 1, from offline desk."
    );
    networked.run(serde_json::json!({"kind": "apply_bundle", "bundle": row["bundle"]}));
    assert!(!networked.members().contains(&old_device));
    assert!(matches!(
        networked.receive(removal, "removal again"),
        Err(AppError::BundleApplied)
    ));
    let membership = networked.membership();
    assert_eq!(membership["committer"], new_device.as_str());
    assert_eq!(
        membership["authority"], false,
        "the authority key stays offline"
    );
    assert_eq!(membership["approvals_on"]["name"], "offline desk");
    assert_eq!(offline.membership()["authority"], true);
    let computers = offline.run(serde_json::json!({"kind": "computers"}));
    assert_eq!(computers["computers"][0]["kept"], serde_json::json!([0]));
}

/// What the seeded courier does to one bundle it carries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Whole,
    Changed,
    /// Brought to a home it was not sealed for.
    Misdelivered,
}

/// The courier's copies of `bundles`: each arrives whole at least once,
/// some twice, some changed or misdelivered first, all in a seeded order.
fn courier(rng: &mut impl RngExt, bundles: &[Vec<u8>]) -> Vec<(usize, Fault, Vec<u8>)> {
    let mut parcels = Vec::new();
    for (index, bytes) in bundles.iter().enumerate() {
        let copies = 1 + rng.random_range(0..2);
        for _ in 0..copies {
            parcels.push((index, Fault::Whole, bytes.clone()));
        }
        if rng.random_range(0..2) == 0 {
            let mut changed = bytes.clone();
            let at = rng.random_range(0..changed.len());
            changed[at] ^= 1 << rng.random_range(0..8);
            parcels.push((index, Fault::Changed, changed));
        }
        if rng.random_range(0..2) == 0 {
            parcels.push((index, Fault::Misdelivered, bytes.clone()));
        }
    }
    for at in (1..parcels.len()).rev() {
        parcels.swap(at, rng.random_range(0..=at));
    }
    parcels
}

/// Carry `bundles` to `to` through the seeded courier, applying each one
/// that comes in whole: each applies once, a repeat is refused as applied,
/// and a changed or misdelivered copy is refused before anything applies.
fn deliver(
    seed: u64,
    rng: &mut impl RngExt,
    bundles: &[Vec<u8>],
    to: &Desk,
    stranger: &Desk,
) -> BTreeMap<usize, serde_json::Value> {
    let mut applied: BTreeMap<usize, serde_json::Value> = BTreeMap::new();
    for (step, (index, fault, bytes)) in courier(rng, bundles).into_iter().enumerate() {
        let name = format!("{seed}-{step}-{index}-{fault:?}");
        match fault {
            Fault::Changed => assert!(to.receive(&bytes, &name).is_err(), "seed {seed}"),
            Fault::Misdelivered => assert!(
                matches!(
                    stranger.receive(&bytes, &name),
                    Err(AppError::Bundle(vor_bundle::BundleError::NotForThisHome))
                ),
                "seed {seed}"
            ),
            Fault::Whole => match to.receive(&bytes, &name) {
                Ok(reply) => {
                    let row = only(&reply, "inbox");
                    assert!(!applied.contains_key(&index), "seed {seed}: applied twice");
                    to.run(serde_json::json!({"kind": "apply_bundle", "bundle": row["bundle"]}));
                    applied.insert(index, row);
                }
                Err(AppError::BundleApplied) => {
                    assert!(
                        applied.contains_key(&index),
                        "seed {seed}: refused unapplied"
                    );
                }
                Err(error) => panic!("seed {seed}: a whole bundle was refused: {error}"),
            },
        }
    }
    assert_eq!(applied.len(), bundles.len(), "seed {seed}");
    applied
}

/// Split an existing home, then let two devices in through the networked
/// computer's invitations while the authority key stays offline. The
/// requests cross to the offline computer days after the invitations'
/// open day, each shows there with the join code it derives itself, and
/// the approvals that come back admit each device once.
#[test]
fn an_offline_home_approves_joins_for_the_vault_its_networked_home_runs() {
    for seed in [41, 42] {
        let runtime = runtime();
        let network = MockNetwork::new();
        let clock = vor_test_fixtures::clock();
        let offline = Desk::new(&network, &runtime, &clock, seed * 10 + 1);
        let networked = Desk::new(&network, &runtime, &clock, seed * 10 + 2);
        let stranger = Desk::new(&network, &runtime, &clock, seed * 10 + 3);
        stranger.create_home("stranger password");
        offline.create_home("offline password");
        offline
            .host
            .execute(ChangeRequest::Network(
                vor_app::NetworkChange::CreateShared {
                    tor: vor_onion::bridges::TorEntry::Direct,
                },
            ))
            .unwrap();
        online::online(&runtime, &offline.host);
        split(&runtime, &offline, &networked, &stranger);

        let joiners = [
            Desk::new(&network, &runtime, &clock, seed * 10 + 4),
            Desk::new(&network, &runtime, &clock, seed * 10 + 5),
        ];
        let mut codes = Vec::new();
        for joiner in &joiners {
            let invited = invitation(&networked);
            codes.push(ask_to_join(&runtime, joiner, &invited));
        }
        let waiting = |desk: &Desk| -> Vec<String> {
            desk.membership()["awaiting_elsewhere"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item["code"].as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        syncing_until(&runtime, &networked, || waiting(&networked).len() == 2);
        let mut shown = waiting(&networked);
        shown.sort();
        let mut expected = codes.clone();
        expected.sort();
        assert_eq!(shown, expected, "seed {seed}");
        // The networked computer holds no authority key, so the person's
        // mark there admits no one.
        let _ = networked.try_run(serde_json::json!({
            "kind": "mark_verified", "shared": 0,
            "device": networked.membership()["awaiting_elsewhere"][0]["device"],
        }));
        assert_eq!(networked.members().len(), 1, "seed {seed}");

        // The person comes back to the offline computer days later: past
        // the invitations' open day, inside their bound window.
        assert!(clock.advance(Duration::from_hours(72)));
        networked.run(serde_json::json!({"kind": "send_approval_requests", "shared": 0}));
        let again =
            networked.run(serde_json::json!({"kind": "send_approval_requests", "shared": 0}));
        assert_eq!(again["outbox"].as_array().unwrap().len(), 2, "seed {seed}");
        let requests = networked.carry_all();

        let mut rng = vor_sim::Seed(seed).stream("split courier");
        let asked = deliver(seed, &mut rng, &requests, &offline, &stranger);
        let mut seen: Vec<String> = asked
            .values()
            .map(|row| {
                assert_eq!(row["kind"], "approval_request", "seed {seed}");
                assert_eq!(row["from"]["name"], "networked desk", "seed {seed}");
                row["code"].as_str().unwrap().to_owned()
            })
            .collect();
        seen.sort();
        assert_eq!(
            seen, expected,
            "the offline computer derives each code itself"
        );
        let approvals = offline.carry_all();
        assert_eq!(approvals.len(), 2, "seed {seed}");

        deliver(seed, &mut rng, &approvals, &networked, &stranger);
        assert_eq!(networked.members().len(), 3, "seed {seed}");
        for joiner in &joiners {
            syncing_until(&runtime, joiner, || {
                joiner.directory()["shared"][0]["status"] == "unlocked"
            });
            assert_eq!(joiner.directory()["shared"][0]["status"], "unlocked");
        }
        assert!(waiting(&networked).is_empty(), "seed {seed}");
        assert_eq!(networked.membership()["authority"], false);
        for desk in [&offline, &networked, &stranger, &joiners[0], &joiners[1]] {
            desk.host.execute(vor_app::SessionRequest::Lock {}).unwrap();
        }
    }
}

/// The shared entries `desk` lists in its first shared vault.
fn shared_keys(desk: &Desk) -> Vec<String> {
    desk.directory()["shared"][0]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["key"].as_str().map(str::to_owned))
        .collect()
}

/// The split's last step removes the offline computer's own device, a
/// reader, which starts the vault's next data-key generation. The networked
/// device still writes afterwards, and a device admitted later reads what
/// it wrote: the approvals that change who reads carry the keys they owe.
#[test]
fn split_members_read_and_write_after_the_split() {
    let seed = 47;
    let runtime = runtime();
    let network = MockNetwork::new();
    let clock = vor_test_fixtures::clock();
    let offline = Desk::new(&network, &runtime, &clock, seed * 10 + 1);
    let networked = Desk::new(&network, &runtime, &clock, seed * 10 + 2);
    let stranger = Desk::new(&network, &runtime, &clock, seed * 10 + 3);
    stranger.create_home("stranger password");
    offline.create_home("offline password");
    offline
        .host
        .execute(ChangeRequest::Network(
            vor_app::NetworkChange::CreateShared {
                tor: vor_onion::bridges::TorEntry::Direct,
            },
        ))
        .unwrap();
    online::online(&runtime, &offline.host);
    split(&runtime, &offline, &networked, &stranger);

    networked.run(serde_json::json!({
        "kind": "set_value", "vault": {"shared": 0}, "key": "Sources/Ana",
        "value": {"fields": [{"name": "notes", "kind": "secret", "value": "after the split"}], "files": []}, "expected": [],
    }));
    assert_eq!(shared_keys(&networked), ["Sources/Ana"]);

    let joiner = Desk::new(&network, &runtime, &clock, seed * 10 + 4);
    let invited = invitation(&networked);
    ask_to_join(&runtime, &joiner, &invited);
    syncing_until(&runtime, &networked, || {
        networked.membership()["awaiting_elsewhere"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
    });
    networked.run(serde_json::json!({"kind": "send_approval_requests", "shared": 0}));
    let mut rng = vor_sim::Seed(seed).stream("split courier");
    let requests = networked.carry_all();
    deliver(seed, &mut rng, &requests, &offline, &stranger);
    let approvals = offline.carry_all();
    deliver(seed, &mut rng, &approvals, &networked, &stranger);
    syncing_until(&runtime, &joiner, || {
        shared_keys(&joiner) == ["Sources/Ana"]
    });
    for desk in [&offline, &networked, &stranger, &joiner] {
        desk.host.execute(vor_app::SessionRequest::Lock {}).unwrap();
    }
}

/// Open the carried history with proof, without confirming its proposed changes.
fn prepare_carried_review(desk: &Desk, bytes: &[u8]) -> serde_json::Value {
    let received = desk.receive(bytes, "review to cancel").unwrap();
    let opening = desk
        .command(serde_json::json!({
            "kind": "apply_bundle", "bundle": only(&received, "inbox")["bundle"],
        }))
        .unwrap();
    assert_eq!(opening["approval"]["requirement"], "authenticate");
    assert!(matches!(
        desk.command(serde_json::json!({
            "kind": "confirm_approval", "plan": opening["approval"]["plan"],
        })),
        Err(AppError::PlanChanged)
    ));
    let prepared = desk
        .command(serde_json::json!({
            "kind": "approve", "plan": opening["approval"]["plan"],
            "password": *desk.password.borrow(),
        }))
        .unwrap();
    assert_eq!(prepared["approval"]["requirement"], "confirm");
    prepared["approval"]["plan"].clone()
}

/// A carried review needs proof before confirmation, and cancellation leaves
/// no signed records. Return the cancelled digest to check replay after delivery.
fn cancel_carried_review(desk: &Desk, bytes: &[u8]) -> serde_json::Value {
    let plan = prepare_carried_review(desk, bytes);
    let hex = plan.as_str().unwrap();
    let wrong = format!(
        "{}{}",
        if hex.starts_with('0') { '1' } else { '0' },
        &hex[1..]
    );
    assert!(matches!(
        desk.command(serde_json::json!({"kind": "confirm_approval", "plan": wrong})),
        Err(AppError::PlanChanged)
    ));
    desk.command(serde_json::json!({"kind": "cancel_approval", "plan": wrong}))
        .unwrap();
    let still_shown = desk
        .command(serde_json::json!({"kind": "approval_plan", "plan": plan}))
        .unwrap();
    assert_eq!(still_shown["approval"]["requirement"], "confirm");
    assert!(matches!(
        desk.command(serde_json::json!({
            "kind": "approve", "plan": plan, "password": *desk.password.borrow(),
        })),
        Err(AppError::PlanChanged)
    ));
    assert!(desk.bundles()["outbox"].as_array().unwrap().is_empty());
    desk.command(serde_json::json!({"kind": "cancel_approval", "plan": plan}))
        .unwrap();
    assert!(matches!(
        desk.command(serde_json::json!({"kind": "confirm_approval", "plan": plan})),
        Err(AppError::PlanChanged)
    ));
    assert!(desk.bundles()["outbox"].as_array().unwrap().is_empty());
    plan
}

/// Removing a pairing disposes the review immediately. Re-pairing the same
/// homes cannot revive an authenticated decision from the old relationship.
fn unpair_carried_review(offline: &Desk, networked: &Desk, bytes: &[u8]) {
    let plan = prepare_carried_review(offline, bytes);
    offline.run(serde_json::json!({"kind": "unpair", "computer": offline.computer()}));
    assert!(matches!(
        offline.command(serde_json::json!({"kind": "approval_plan", "plan": plan})),
        Err(AppError::PlanChanged)
    ));
    assert!(offline.bundles()["outbox"].as_array().unwrap().is_empty());
    networked.run(serde_json::json!({"kind": "unpair", "computer": networked.computer()}));
    pair(offline, networked);
    assert!(matches!(
        offline.command(serde_json::json!({"kind": "confirm_approval", "plan": plan})),
        Err(AppError::PlanChanged)
    ));
    assert!(offline.bundles()["outbox"].as_array().unwrap().is_empty());
}

/// History created after the split is unknown to the offline owner. The
/// networked committer must carry enough authenticated evidence for that
/// owner to approve the due versions, then apply the signed prune records.
#[test]
fn an_offline_owner_approves_history_prunes_created_after_the_split() {
    let seed = 48;
    let runtime = runtime();
    let network = MockNetwork::new();
    let clock = vor_test_fixtures::clock();
    let offline = Desk::new(&network, &runtime, &clock, seed * 10 + 1);
    let networked = Desk::new(&network, &runtime, &clock, seed * 10 + 2);
    let stranger = Desk::new(&network, &runtime, &clock, seed * 10 + 3);
    stranger.create_home("stranger password");
    offline.create_home("offline password");
    offline
        .host
        .execute(ChangeRequest::Network(
            vor_app::NetworkChange::CreateShared {
                tor: vor_onion::bridges::TorEntry::Direct,
            },
        ))
        .unwrap();
    offline.run(serde_json::json!({
        "kind": "set_version_limit", "vault": {"shared": 0}, "limit": 1,
    }));
    online::online(&runtime, &offline.host);
    split(&runtime, &offline, &networked, &stranger);

    let mut expected = serde_json::json!([]);
    for text in ["one", "two", "three"] {
        networked.run(serde_json::json!({
            "kind": "set_value", "vault": {"shared": 0}, "key": "Bank",
            "value": vor_test_fixtures::entry::secret_text(&[("notes", text)]),
            "expected": expected,
        }));
        let listed = networked.directory();
        let revision = listed["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == "Bank")
            .unwrap()["versions"][0]["revision"]
            .clone();
        expected = serde_json::json!([revision]);
    }
    // With no other member left online, the hourly local sweep produces
    // the asks. Advance paused runtime time, not wall-clock time.
    runtime.block_on(tokio::time::advance(Duration::from_secs(3600)));
    syncing_until(&runtime, &networked, || {
        networked.directory()["shared"][0]["prunes_due"] == 2
    });
    networked.run(serde_json::json!({"kind": "send_approval_requests", "shared": 0}));
    let requests = networked.carry_all();
    assert!(
        !requests.is_empty(),
        "due history prunes must reach the offline owner"
    );
    let mut rng = vor_sim::Seed(seed).stream("split prune courier");
    assert_eq!(
        requests.len(),
        1,
        "one entry needs one carried prune review"
    );
    let cancelled = cancel_carried_review(&offline, &requests[0]);
    unpair_carried_review(&offline, &networked, &requests[0]);
    deliver(seed, &mut rng, &requests, &offline, &stranger);
    assert!(matches!(
        offline.command(serde_json::json!({"kind": "confirm_approval", "plan": cancelled})),
        Err(AppError::PlanChanged)
    ));
    let approvals = offline.carry_all();
    assert!(
        !approvals.is_empty(),
        "the approved plan must return signed prune records"
    );
    deliver(seed, &mut rng, &approvals, &networked, &stranger);
    assert_eq!(networked.directory()["shared"][0]["prunes_due"], 0);
    assert_eq!(shared_keys(&networked), ["Bank"]);
    for desk in [&offline, &networked, &stranger] {
        desk.host.execute(vor_app::SessionRequest::Lock {}).unwrap();
    }
}

/// On one computer nothing crosses: a home that holds the vault's
/// authority key and orders its changes sends no approval request, and
/// cannot leave the vault while its own device is the committer.
#[test]
fn a_home_holding_the_authority_key_sends_nothing_across() {
    let runtime = runtime();
    let network = MockNetwork::new();
    let clock = vor_test_fixtures::clock();
    let owner = Desk::new(&network, &runtime, &clock, 61);
    let other = Desk::new(&network, &runtime, &clock, 62);
    owner.create_home("owner password");
    owner
        .host
        .execute(ChangeRequest::Network(
            vor_app::NetworkChange::CreateShared {
                tor: vor_onion::bridges::TorEntry::Direct,
            },
        ))
        .unwrap();
    other.create_home("other password");
    pair(&owner, &other);
    assert!(matches!(
        owner.try_run(serde_json::json!({"kind": "send_approval_requests", "shared": 0})),
        Err(AppError::NoApprovalComputer)
    ));
    assert!(matches!(
        owner.try_run(serde_json::json!({
            "kind": "keep_approvals", "shared": 0, "computer": owner.computer(),
        })),
        Err(AppError::Vault(vor_vault::VaultError::CommitterStays))
    ));
    assert_eq!(owner.membership()["authority"], true);
    assert!(owner.membership().get("approvals_on").is_none());
    assert!(owner.bundles()["outbox"].as_array().unwrap().is_empty());
}
