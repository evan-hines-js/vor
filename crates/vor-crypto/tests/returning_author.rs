//! A device the authority lets back in after its removal keeps the versions
//! it wrote in its earlier stay: every member accepts them from a relay,
//! one that joined after the device returned included. A version claiming
//! an epoch between its stays is refused by every member that held that
//! epoch.
use vor_core::vault::{Arrival, EntryVersion, MemberAccess};
use vor_core::EpochId;
use vor_crypto::{AuthorRefusal, GroupSession};
use vor_ids::GroupId;
use vor_test_fixtures::apply_commit;

const SEED: u64 = 3130;

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(SEED, label, &vor_test_fixtures::clock())
}

/// A tombstone of `name` that `session` signs, claiming `epoch` when one
/// is given and its own epoch otherwise.
fn tombstone(session: &GroupSession, name: &str, epoch: Option<EpochId>) -> EntryVersion {
    let signer = match epoch {
        Some(epoch) => session.entry_signer_at(epoch),
        None => session.entry_signer(),
    }
    .unwrap();
    let draft =
        vor_test_fixtures::clock::next(&signer, &vor_test_fixtures::clock::path(name), [], None)
            .unwrap();
    vor_test_fixtures::clock::seal(
        draft,
        vor_core::vault::EntryContent::Tombstone,
        vor_core::UnixSeconds::EPOCH,
    )
    .unwrap()
}

#[test]
fn a_returning_devices_first_stay_versions_stay_and_its_gap_is_refused() {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0xD5; 32]),
        2,
        SEED,
        &vor_test_fixtures::clock(),
    );
    let first = vor_test_fixtures::admit_session(
        &mut sessions,
        MemberAccess::ReadWrite,
        provider("returning"),
    );
    let device = first.device_id().unwrap();
    let written = tombstone(&first, "first stay", None);
    let removed = vor_test_fixtures::remove_member(&mut sessions[0], device).unwrap();
    apply_commit(&mut sessions[1], &removed).unwrap();
    let gap = sessions[0].epoch();
    let returned = vor_test_fixtures::admit_session(
        &mut sessions,
        MemberAccess::ReadWrite,
        provider("returning"),
    );
    assert_eq!(returned.device_id().unwrap(), device);
    assert!(returned.roster().admitted(device).unwrap() > gap);
    let later =
        vor_test_fixtures::admit_session(&mut sessions, MemberAccess::ReadWrite, provider("later"));
    let relay = sessions[0].device_id().unwrap();

    // The first stay's version reaches every member through a relay, the
    // one that joined after the device returned included.
    for session in sessions.iter().chain([&later]) {
        assert_eq!(
            session.authorize_author(written.sealed(), relay),
            Ok(Arrival::AfterRemoval)
        );
    }
    // What it writes in its current stay is its own.
    let now = tombstone(&returned, "second stay", None);
    for session in sessions.iter().chain([&later]) {
        assert_eq!(
            session.authorize_author(now.sealed(), device),
            Ok(Arrival::WhileMember)
        );
    }
    // A version claiming the epoch it was out of the vault is refused by
    // every member that held that epoch, from any relay.
    let between = tombstone(&returned, "between stays", Some(gap));
    for session in &sessions {
        for relay in [relay, device] {
            assert_eq!(
                session.authorize_author(between.sealed(), relay),
                Err(AuthorRefusal::NotAWriter)
            );
        }
    }
}
