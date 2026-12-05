//! Real sessions and authenticated exchanges beneath the overlay driver.
use super::*;
use crate::error::CommandPhase;
use std::sync::Mutex as StdMutex;
use vor_overlay::driver::{Host, Next};

#[derive(Clone)]
struct Device {
    session: Arc<StdMutex<Session>>,
    /// Whether this device's "Sync automatically" setting is on.
    automatic: bool,
}
impl Device {
    async fn with<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Session) -> T + Send + 'static,
    ) -> T {
        let session = self.session.clone();
        tokio::task::spawn_blocking(move || work(&mut session.lock().unwrap()))
            .await
            .unwrap()
    }
    fn allowed(&self, session: &Session) -> bool {
        self.automatic && session.is_ready() && session.background_allowed()
    }
    async fn entries(&self) -> usize {
        self.with(|session| {
            session
                .vault()
                .view()
                .member_for_command()
                .unwrap()
                .access()
                .unwrap()
                .directory()
                .unwrap()
                .len()
        })
        .await
    }
}
impl Host for Device {
    type Status = Status;
    fn finished(status: &Status) -> bool {
        matches!(status, Status::Done(_))
    }
    async fn next(&self) -> Option<Next<Status>> {
        let host = self.clone();
        self.with(move |session| {
            Some(match session.goal() {
                Goal::Live(goal) => Next::Live(goal),
                Goal::Settled if host.allowed(session) => Next::After(session.pull_wait()),
                Goal::Waiting | Goal::Settled => Next::Rest,
            })
        })
        .await
    }
    async fn start(&self) -> Option<()> {
        let host = self.clone();
        self.with(move |session| {
            if host.allowed(session) {
                session.sync(&session.clock.clone()).unwrap();
            }
            Some(())
        })
        .await
    }
}

fn devices(
    vaults: Vec<LocalVault>,
    network: &Arc<vor_onion::MockNetwork>,
    runtime: &tokio::runtime::Runtime,
) -> Vec<Device> {
    vaults
        .into_iter()
        .enumerate()
        .map(|(node, local)| {
            let mut session = Session::new(
                local,
                Arc::new(vor_files::transfer::SystemDisk),
                Arc::new(crate::blocking_pool::RuntimePool),
                runtime.handle().clone(),
            );
            session
                .go_online(
                    crate::network::NetworkRun::new(runtime.spawn(std::future::pending()), || {}),
                    tokio::sync::watch::channel(crate::ConnectingStep::Tor).1,
                )
                .unwrap();
            session
                .attach(
                    Network {
                        ports: crate::network::Launched {
                            dial: network.dial_port(node as u64),
                            host: network.host_port(node as u64),
                            relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default())
                                .1,
                        },
                        ended: crate::NetworkEnded::default(),
                    },
                    runtime.handle(),
                )
                .unwrap();
            Device {
                session: Arc::new(StdMutex::new(session)),
                automatic: node == 1,
            }
        })
        .collect()
}

/// A person's Sync ends with its goal and dials nothing after it, while a
/// member with Auto Sync on keeps pulling; after the person's next press
/// the device holds what that member discovered meanwhile.
#[test]
fn a_manual_sync_ends_and_a_later_press_holds_a_discovery_from_an_independent_conduit() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let dir = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let vaults = vor_test_fixtures::local_group(
        dir.path(),
        vor_test_fixtures::group(83),
        3,
        |node, stream| vor_test_fixtures::provider(8213, &format!("{node}-{stream}"), &clock),
    );
    let network = vor_onion::MockNetwork::new();
    // A can never reach C directly. B initially cannot reach C either.
    network.cut(vor_onion::Links::between(0, 2));
    network.cut(vor_onion::Links::between(1, 2));
    let devices = devices(vaults, &network, &runtime);
    let tasks: Vec<_> = devices
        .iter()
        .map(|device| {
            let wake = device.session.lock().unwrap().sync_changes();
            let device = device.clone();
            runtime.spawn(async move { vor_overlay::driver::run(&device, wake).await })
        })
        .collect();
    let opened = |from: u64| {
        (0..3)
            .map(|peer| network.opened(from, peer, vor_onion::Traffic::Sync))
            .sum::<usize>()
    };
    devices[0]
        .session
        .lock()
        .unwrap()
        .sync(runtime.handle())
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(300), async {
            while !devices[0]
                .with(|session| matches!(session.goal(), Goal::Settled))
                .await
            {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        })
        .await
        .expect("the first Sync ends");
        // The goal agreed with B, through A's own dial or through B's
        // Auto Sync pull, either of which goes both ways.
        let report = devices[0].with(|session| session.sync_report()).await;
        assert!(
            matches!(&report, SyncReport::Checked { members }
                if members.iter().any(|check| check.outcome == CheckOutcome::Matched)),
            "{report:?}"
        );
        assert_eq!(devices[0].entries().await, 0);
        assert_eq!(devices[1].entries().await, 0);
        let first = opened(0);
        // The change did not even exist at the first successful exchange.
        devices[2]
            .with(|session| {
                session
                    .vault()
                    .state()
                    .member_for_command()
                    .unwrap()
                    .write(
                        &vor_test_fixtures::clock::path("later"),
                        vor_core::vault::EntryContent::Value(
                            vor_core::vault::EntryValue::new(b"discovered later".to_vec()).unwrap(),
                        ),
                        &std::collections::BTreeSet::default(),
                    )
                    .unwrap();
            })
            .await;
        network.heal(vor_onion::Links::between(1, 2));
        // Auto Sync on B receives C's change.
        holds_entries(&devices[1], 1).await;
        assert!(network.opened(1, 2, vor_onion::Traffic::Sync) > 0);
        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        assert_eq!(opened(0), first, "the ended Sync dials nothing more");
        devices[0]
            .with(|session| session.sync(&session.clock.clone()).unwrap())
            .await;
        // The next press holds the change B discovered, whether B's own
        // pulls brought it first or the press does.
        holds_entries(&devices[0], 1).await;
        for peer in [0, 1] {
            assert_eq!(
                network.opened(2, peer, vor_onion::Traffic::Sync),
                0,
                "answer-only C never acquires outgoing intent from incoming requests"
            );
        }
        devices[0].with(Session::cancel_sync).await;
        for task in &tasks {
            task.abort();
        }
        for device in &devices {
            device.with(Session::go_offline).await;
        }
    });
    // Sessions use blocking locks on drop, outside the asynchronous runtime.
    drop(devices);
}

/// Wait until `device` holds `count` entries.
async fn holds_entries(device: &Device, count: usize) {
    while device.entries().await != count {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

/// UI member numbers come from the authenticated roster, not mock node IDs.
fn member_numbers(devices: &[Device]) -> std::collections::BTreeMap<u64, usize> {
    let roster = devices[0]
        .session
        .lock()
        .unwrap()
        .vault()
        .view()
        .member_for_command()
        .unwrap()
        .membership_view()
        .unwrap()
        .members;
    devices
        .iter()
        .enumerate()
        .skip(1)
        .map(|(node, device)| {
            let id = device
                .session
                .lock()
                .unwrap()
                .vault()
                .view()
                .member_for_command()
                .unwrap()
                .device_id()
                .unwrap();
            (
                node as u64,
                roster
                    .iter()
                    .position(|member| member.device == id)
                    .unwrap()
                    + 1,
            )
        })
        .collect()
}

#[test]
fn cancelling_between_selections_stops_the_second_attempt_despite_repeated_clicks() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let dir = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let vaults = vor_test_fixtures::local_group(
        dir.path(),
        vor_test_fixtures::group(84),
        3,
        |node, stream| vor_test_fixtures::provider(8214, &format!("{node}-{stream}"), &clock),
    );
    let network = vor_onion::MockNetwork::new();
    let mut devices = devices(vaults, &network, &runtime);
    for device in &mut devices {
        device.automatic = false;
    }
    let numbers = member_numbers(&devices);
    let root = devices[0].clone();
    let wake = root.session.lock().unwrap().sync_changes();
    let task = runtime.spawn(async move { vor_overlay::driver::run(&root, wake).await });
    devices[0]
        .session
        .lock()
        .unwrap()
        .sync(runtime.handle())
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                let first =
                    (1..=2).find(|peer| network.opened(0, *peer, vor_onion::Traffic::Sync) > 0);
                if let Some(first) = first {
                    let first_number = numbers[&first];
                    let second_selected = devices[0]
                        .with(move |session| {
                            matches!(session.sync_report(), SyncReport::Running { members, .. }
                            if members.iter().any(|member| member.member != first_number))
                        })
                        .await;
                    if second_selected {
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the first exchange completes and the second waits on pacing");
        let opened = || {
            (1..=2)
                .map(|peer| network.opened(0, peer, vor_onion::Traffic::Sync))
                .sum::<usize>()
        };
        assert_eq!(opened(), 1);
        // These are actual session commands while the second selection waits,
        // not synthetic mutations of the driver's intent.
        for _ in 0..8 {
            devices[0]
                .with(|session| session.sync(&session.clock.clone()).unwrap())
                .await;
        }
        assert_eq!(opened(), 1, "clicks join the paced live goal");
        devices[0].with(Session::cancel_sync).await;
        tokio::time::sleep(std::time::Duration::from_secs(70)).await;
        assert_eq!(
            opened(),
            1,
            "cancel ends the goal before its second attempt"
        );
        assert!(
            devices[0]
                .with(|session| matches!(session.goal(), Goal::Settled))
                .await
        );
        task.abort();
        for device in &devices {
            device.with(Session::go_offline).await;
        }
    });
    drop(devices);
}
