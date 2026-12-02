//! How fast a large file moves into and out of Vor's encrypted storage,
//! through the same disk and paths a share and a saved copy take. Run by
//! hand: `cargo test -p vor-files --test import_throughput -- --ignored --nocapture`.
mod common;

use common::{devices, fresh, Device};
use rand::SeedableRng;
use std::{collections::BTreeSet, io::Write, sync::Arc, time::Instant};
use vor_files::{
    agent::FileAgent,
    cancel::Cancel,
    payload::FileName,
    record::FileSize,
    test_utils,
    transfer::{Disk, SystemDisk},
};

const MIB: u32 = 1024 * 1024;
const BYTES: u32 = 150 * MIB;

fn names() -> vor_files::store::JournalNames {
    use rand::RngExt;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(17);
    test_utils::journal_names(|| rng.random())
}

fn rate(elapsed: std::time::Duration) -> f64 {
    f64::from(BYTES / MIB) / elapsed.as_secs_f64()
}

#[test]
#[ignore = "throughput measurement, run by hand"]
fn a_150_mb_file_moves_in_and_out_at_a_measured_rate() {
    let home = tempfile::tempdir().unwrap();
    let source = home.path().join("large.bin");
    {
        let mut file = std::fs::File::create(&source).unwrap();
        let block: Vec<u8> = (0..MIB)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13).to_le_bytes()[0])
            .collect();
        for _ in 0..BYTES / MIB {
            file.write_all(&block).unwrap();
        }
        file.sync_all().unwrap();
    }
    let members = devices(2);
    let ids: BTreeSet<_> = members.iter().map(Device::id).collect();
    let agent = FileAgent::open(
        &vor_test_fixtures::extension_home(&home.path().join("files"), 3),
        &members[0].access(),
        common::Roster::new(&ids),
        Arc::new(SystemDisk),
    )
    .unwrap();
    let opened = SystemDisk.open_source(&source).unwrap();
    let offer = vor_files::agent::Offer::new(
        FileName::new("large.bin".into()).unwrap(),
        FileSize::new(u64::from(BYTES)).unwrap(),
    );
    let started = Instant::now();
    let descriptor = agent
        .share(
            &mut opened.into_reader(),
            offer,
            fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(9)),
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    let encrypted = started.elapsed();
    test_utils::commit_share(&agent, &descriptor).unwrap();
    let chosen = home.path().join("chosen");
    std::fs::create_dir_all(&chosen).unwrap();
    let started = Instant::now();
    agent
        .save_copy(&descriptor, &chosen, &names(), &Cancel::default(), &|_| {})
        .unwrap();
    let saved = started.elapsed();
    println!(
        "150 MiB: add to vault {encrypted:?} ({:.0} MiB/s), save a copy {saved:?} ({:.0} MiB/s)",
        rate(encrypted),
        rate(saved)
    );
}
