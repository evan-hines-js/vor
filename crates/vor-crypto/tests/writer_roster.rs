//! The roster names current members only. A vault grants any number of
//! writers over its life and holds at most `MAX_MEMBERS` devices at once.
use vor_core::vault::MemberAccess;
use vor_crypto::{
    pairing::{DispatchWindow, JoinAttempt},
    CryptoError, GroupSession, MAX_MEMBERS,
};
use vor_ids::{DeviceKey, GroupId};

const CHURNED: usize = 300;

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(3110, label, &vor_test_fixtures::clock())
}

fn owner(group: u8) -> GroupSession {
    GroupSession::create(
        vor_test_fixtures::identity(
            GroupId::from_bytes([group; 32]),
            provider(&format!("owner-{group}")),
        ),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap()
}

/// The authority's add of a device drawing from `label`, through an
/// invitation and its verified request; the joiner never accepts.
fn add(owner: &mut GroupSession, label: &str) -> Result<DeviceKey, CryptoError> {
    added(owner, label).map(|(device, _)| device)
}

/// [`add`], with the sizes of the welcome and the commit it made.
fn added(
    owner: &mut GroupSession,
    label: &str,
) -> Result<(DeviceKey, (usize, usize)), CryptoError> {
    let invitation = owner
        .as_committer()?
        .create_invitation(vor_test_fixtures::onion_address(1))?;
    let attempt = JoinAttempt::from_invitation(
        &invitation,
        DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        provider(label),
    )?;
    let verified = owner.verify_access_request(attempt.request(), &invitation)?;
    let outcome = owner.as_committer_mut()?.add_access_request(
        &verified,
        &vor_test_fixtures::admission(&verified, MemberAccess::ReadWrite),
    )?;
    let sizes = (outcome.welcome().as_bytes().len(), outcome.commit().len());
    Ok((attempt.device_id(), sizes))
}

fn remove(owner: &mut GroupSession, device: DeviceKey) {
    vor_test_fixtures::remove_member(owner, device).unwrap();
}

#[test]
fn a_roster_grants_more_writers_over_its_life_than_one_clock_names() {
    let mut owner = owner(31);
    for index in 0..CHURNED {
        let device = add(&mut owner, &format!("writer-{index}"))
            .unwrap_or_else(|error| panic!("writer {index}: {error}"));
        remove(&mut owner, device);
    }
    let authority = owner.committer();
    let members: Vec<_> = owner.roster().devices().collect();
    assert_eq!(members, [authority]);
}

/// Each credential carries a 1184-byte ML-KEM key, and a full roster still
/// fits every bound: the welcome that hands the whole tree to the last
/// device, its commit, and the sealed session state, which reloads whole.
#[test]
fn a_roster_holds_a_bounded_number_of_devices_at_once() {
    let mut owner = owner(32);
    for index in 1..MAX_MEMBERS - 1 {
        add(&mut owner, &format!("member-{index}")).unwrap();
    }
    let (_, (welcome, commit)) = added(&mut owner, "last").unwrap();
    assert!(
        welcome <= vor_crypto::pairing::MAX_WELCOME_BYTES,
        "{welcome}"
    );
    assert!(commit <= vor_crypto::noise::MAX_FRAME_BYTES, "{commit}");
    assert!(welcome > (MAX_MEMBERS - 1) * vor_crypto::kem::ENCAPSULATION_KEY_BYTES);
    let sealed = owner
        .save_sealed(vor_test_fixtures::test_master_key())
        .unwrap();
    let reloaded = GroupSession::load(
        vor_test_fixtures::test_master_key(),
        &sealed,
        owner.provider().fresh_storage(),
    )
    .unwrap();
    assert_eq!(reloaded.roster().members().count(), MAX_MEMBERS);
    assert!(!owner.has_seat_for(0));
    assert!(matches!(
        add(&mut owner, "extra"),
        Err(CryptoError::InvalidPermissions)
    ));
}
