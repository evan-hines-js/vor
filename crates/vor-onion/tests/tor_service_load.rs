//! Measures an owner hosting the documented upper bound of onion services on
//! one Arti client: one current service, two previous services per lagging
//! member, and one per open invitation. It records process memory and CPU
//! time per phase, each service's time from launch to the adapter's reach
//! report and to a first successful dial, and how long a rotated current
//! address takes to become reachable.
//!
//! It contacts only the public Tor network, through two Arti clients in
//! this process (the owner and one dialer), with in-memory keystores and
//! synthetic bytes. Run it on demand:
//!
//! ```text
//! CARGO_INCREMENTAL=0 cargo test -p vor-onion --features tor --release \
//!     --test tor_service_load -- --ignored --nocapture
//! ```
//!
//! `VOR_LOAD_LAGGING` (default 5), `VOR_LOAD_INVITATIONS` (default 8),
//! `VOR_LOAD_ROTATIONS` (default 3) and `VOR_LOAD_IDLE_SECONDS` (default 60)
//! set the shape; the default hosts 19 services. Memory and CPU come from
//! `ps` for this process. The dialer bootstraps before the owner hosts
//! anything, so the hosting deltas exclude its bootstrap, though its
//! circuits to the owner's services count too.
#![cfg(feature = "tor")]

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vor_crypto::onion::{Discovery, DiscoverySecret, HostedKey};
use vor_onion::{
    bridges::TorEntry, real::tor_state_dir, Hosted, OnionHostPort, Ports, Reach, SyncDial,
    TorEgress,
};

/// Pause between failed dials, so a missing descriptor is retried promptly
/// without spinning.
const REDIAL: Duration = Duration::from_millis(500);

/// Resident memory in KiB and CPU seconds of this process.
#[derive(Clone, Copy)]
struct Usage {
    rss_kib: u32,
    cpu_seconds: f64,
}

/// `ps` CPU time: `[[dd-]hh:]mm:ss[.cc]`.
fn cpu_seconds(text: &str) -> f64 {
    let (days, clock) = text.split_once('-').map_or((0.0, text), |(days, clock)| {
        (days.parse::<f64>().unwrap(), clock)
    });
    clock.split(':').fold(0.0, |total, part| {
        total * 60.0 + part.parse::<f64>().unwrap()
    }) + days * 86_400.0
}

fn usage() -> Usage {
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=,time=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps");
    let text = String::from_utf8(output.stdout).unwrap();
    let mut fields = text.split_whitespace();
    Usage {
        rss_kib: fields.next().unwrap().parse().unwrap(),
        cpu_seconds: cpu_seconds(fields.next().unwrap()),
    }
}

fn report(phase: &str, since: Usage, wall: Duration) -> Usage {
    let now = usage();
    let cpu = now.cpu_seconds - since.cpu_seconds;
    println!(
        "phase {phase:<30} rss {:>7.1} MiB ({:>+7.1} MiB)  cpu {cpu:>7.2} s over {:>7.1} s wall ({:>5.1}% of one core)",
        f64::from(now.rss_kib) / 1024.0,
        (f64::from(now.rss_kib) - f64::from(since.rss_kib)) / 1024.0,
        wall.as_secs_f64(),
        100.0 * cpu / wall.as_secs_f64().max(f64::EPSILON),
    );
    now
}

fn bytes_under(root: &Path) -> u64 {
    let mut total = 0;
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                pending.push(entry.path());
            } else {
                total += metadata.len();
            }
        }
    }
    total
}

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Class {
    Current,
    Previous,
    Invitation,
}

/// One service as the owner's plan would host it.
struct Planned {
    class: Class,
    secret: HostedKey,
    ports: Ports,
    discovery: Discovery,
}

/// One service's first dial, measured from its launch.
struct Timing {
    class: Class,
    /// When a synthetic frame first crossed to it.
    dialed: Duration,
    attempts: u32,
}

/// What the adapter reports about one service: each value it took and
/// when, from launch. Observed in the background and read at checkpoints,
/// because Arti can take far longer to call a service running than a
/// dialer takes to reach it.
struct Reports {
    class: Class,
    seen: Arc<Mutex<Vec<(Duration, Reach)>>>,
}

impl Reports {
    fn observe(launched: Instant, class: Class, hosted: &Hosted) -> Self {
        let seen: Arc<Mutex<Vec<(Duration, Reach)>>> = Arc::default();
        let record = seen.clone();
        let mut reach = hosted.reach();
        tokio::spawn(async move {
            loop {
                let now = *reach.borrow_and_update();
                record.lock().unwrap().push((launched.elapsed(), now));
                if reach.changed().await.is_err() {
                    return;
                }
            }
        });
        Self { class, seen }
    }

    /// When the adapter first reported `wanted`, if it has.
    fn first(&self, wanted: Reach) -> Option<Duration> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .find(|(_, reach)| *reach == wanted)
            .map(|(at, _)| *at)
    }

    fn latest(&self) -> Option<Reach> {
        self.seen.lock().unwrap().last().map(|(_, reach)| *reach)
    }
}

/// Print what the adapter has reported for each service so far.
fn print_reports(label: &str, reports: &[Reports]) {
    println!("adapter reports {label}:");
    for report in reports {
        let at = |reach| {
            report.first(reach).map_or_else(
                || "never".to_owned(),
                |at| format!("{:.1} s", at.as_secs_f64()),
            )
        };
        println!(
            "  {:<10} now {:<18} reachable {}",
            format!("{:?}", report.class),
            format!("{:?}", report.latest()),
            at(Reach::Reachable),
        );
    }
    summarize(
        &format!("adapter reported reachable {label}"),
        reports
            .iter()
            .filter_map(|report| report.first(Reach::Reachable))
            .collect(),
    );
}

/// Dial `hosted` until a synthetic frame crosses to it, noting a service
/// that keeps refusing.
async fn dialed(dialer: &TorEgress, class: Class, hosted: &Hosted, key: &DiscoverySecret) -> u32 {
    let started = Instant::now();
    let mut attempts = 0;
    loop {
        attempts += 1;
        match dialer.sync(hosted.address(), key).await {
            Ok(stream) => {
                let incoming = hosted.accept().await.expect("accept");
                stream.send(b"synthetic load probe".to_vec()).await.unwrap();
                let (first, _) = incoming
                    .first_message(vor_onion::StallRule::default())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(first, b"synthetic load probe");
                return attempts;
            }
            Err(error) if attempts % 20 == 0 => println!(
                "  {class:?} still unreachable after {attempts} dials, {:.0} s: {error}",
                started.elapsed().as_secs_f64()
            ),
            Err(_) => {}
        }
        tokio::time::sleep(REDIAL).await;
    }
}

/// Time `hosted`, launched at `launched`, to its first dial.
async fn time(
    launched: Instant,
    class: Class,
    hosted: &Hosted,
    dialer: &TorEgress,
    key: &DiscoverySecret,
) -> Timing {
    let attempts = dialed(dialer, class, hosted, key).await;
    Timing {
        class,
        dialed: launched.elapsed(),
        attempts,
    }
}

fn host(owner: &TorEgress, planned: &Planned) -> Hosted {
    owner
        .host(&planned.secret, planned.ports, &planned.discovery)
        .expect("host")
}

fn current() -> Planned {
    Planned {
        class: Class::Current,
        secret: HostedKey::for_tests(&rand::random()),
        ports: Ports::SyncAndFiles,
        discovery: Discovery::Open,
    }
}

/// The owner's upper bound: previous services admit only `member`.
fn plan(lagging: u64, invitations: u64, member: &DiscoverySecret) -> Vec<Planned> {
    let mut planned = vec![current()];
    for _ in 0..2 * lagging {
        planned.push(Planned {
            class: Class::Previous,
            secret: HostedKey::for_tests(&rand::random()),
            ports: Ports::Sync,
            discovery: Discovery::Restricted([member.public()].into()),
        });
    }
    for _ in 0..invitations {
        planned.push(Planned {
            class: Class::Invitation,
            secret: HostedKey::for_tests(&rand::random()),
            ports: Ports::Sync,
            discovery: Discovery::Open,
        });
    }
    planned
}

fn summarize(label: &str, mut values: Vec<Duration>) {
    values.sort();
    let Some(last) = values.last() else {
        println!("{label:<34} n=0");
        return;
    };
    println!(
        "{label:<34} n={:<3} min {:>6.1} s  median {:>6.1} s  max {:>6.1} s",
        values.len(),
        values[0].as_secs_f64(),
        values[values.len() / 2].as_secs_f64(),
        last.as_secs_f64(),
    );
}

fn print(timing: &Timing) {
    println!(
        "  {:<10} dialed {:>6.1} s  attempts {}",
        format!("{:?}", timing.class),
        timing.dialed.as_secs_f64(),
        timing.attempts,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "bootstraps two Arti clients and publishes onion services on public Tor"]
async fn an_owner_hosting_its_upper_bound_of_services_stays_reachable() {
    let lagging = setting("VOR_LOAD_LAGGING", 5);
    let invitations = setting("VOR_LOAD_INVITATIONS", 8);
    let rotations = setting("VOR_LOAD_ROTATIONS", 3);
    let idle = Duration::from_secs(setting("VOR_LOAD_IDLE_SECONDS", 60));
    let member = DiscoverySecret::from_seed(&rand::random());
    let planned = plan(lagging, invitations, &member);
    let count = planned.len();
    println!(
        "hosting {count} services: 1 current, {} previous, {invitations} invitations",
        2 * lagging
    );

    let owner_dir = tempfile::tempdir().unwrap();
    let dialer_dir = tempfile::tempdir().unwrap();
    let owner_tor = tor_state_dir(owner_dir.path());
    let start = usage();
    let started = Instant::now();
    let clients = vor_onion::real::TorClients::default();
    let none = vor_onion::RelayChoices::default();
    let owner = clients
        .bootstrap(&owner_tor, &TorEntry::Direct, &none)
        .await
        .expect("owner bootstrap");
    let after_owner = report("owner bootstrap", start, started.elapsed());
    let started = Instant::now();
    let dialer = clients
        .bootstrap(&tor_state_dir(dialer_dir.path()), &TorEntry::Direct, &none)
        .await
        .expect("dialer bootstrap");
    let before_hosting = report("dialer bootstrap", after_owner, started.elapsed());

    let launched = Instant::now();
    let mut hosted: Vec<Hosted> = planned
        .iter()
        .map(|planned| host(&owner, planned))
        .collect();
    let mut reports: Vec<Reports> = planned
        .iter()
        .zip(&hosted)
        .map(|(planned, hosted)| Reports::observe(launched, planned.class, hosted))
        .collect();
    // Each service prints as it is first dialed, so a slow one shows early.
    let timings =
        futures::future::join_all(planned.iter().zip(&hosted).map(|(planned, hosted)| async {
            let timing = time(launched, planned.class, hosted, &dialer, &member).await;
            print(&timing);
            timing
        }))
        .await;
    let after_hosting = report(
        &format!("host {count} until all dialed"),
        before_hosting,
        launched.elapsed(),
    );
    summarize(
        "first dial (all)",
        timings.iter().map(|t| t.dialed).collect(),
    );
    for class in [Class::Current, Class::Previous, Class::Invitation] {
        summarize(
            &format!("first dial ({class:?})"),
            timings
                .iter()
                .filter(|t| t.class == class)
                .map(|t| t.dialed)
                .collect(),
        );
    }

    tokio::time::sleep(idle).await;
    let mut last = report(
        &format!("idle {count} for {}s", idle.as_secs()),
        after_hosting,
        idle,
    );
    print_reports("after idle", &reports);

    let mut rotated = Vec::new();
    for _ in 0..rotations {
        let next = current();
        let launched = Instant::now();
        let service = host(&owner, &next);
        reports.push(Reports::observe(launched, Class::Current, &service));
        let timing = time(launched, next.class, &service, &dialer, &member).await;
        last = report("rotate current", last, launched.elapsed());
        print(&timing);
        rotated.push(timing);
        // The new current replaces the old one, so the count stays at the
        // bound; the old service is withdrawn once both overlapped.
        hosted[0] = service;
    }
    summarize(
        "rotation first dial",
        rotated.iter().map(|t| t.dialed).collect(),
    );
    tokio::time::sleep(idle).await;
    report(
        &format!("idle after rotations {}s", idle.as_secs()),
        last,
        idle,
    );
    print_reports("at the end", &reports);
    println!(
        "owner service records on disk: {} bytes",
        bytes_under(&owner_tor.join("state").join("hss"))
    );
    assert_eq!(hosted.len(), count);
}
