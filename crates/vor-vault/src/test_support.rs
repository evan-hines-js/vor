//! Admission for this crate's own tests, on the production path: the
//! owner's invitation, the joiner's access poll answered on the
//! invitation's service, and the grant's installation.
use crate::{local::LocalVault, Vault};
use std::path::Path;
use vor_crypto::{noise, pairing::JoinAttempt, Provider};

/// The test authority approves `asks` in `vault`, as its person does after
/// a fresh proof: the plan, signed with the test authority key, taken in.
pub(crate) fn approve_in(
    vault: &mut Vault,
    asks: &[crate::approve::Ask],
) -> Result<(), crate::VaultError> {
    let Some(plan) = vault.plan(asks)? else {
        return vault.act_now();
    };
    let signed = plan.sign(
        &vor_test_fixtures::authority(vault.group_id()),
        &vor_test_fixtures::provider(0xA990, "approval", &vor_test_fixtures::clock()),
    )?;
    vault.publish(&signed)
}

/// This person compared `device`'s join code: its waiting join is
/// approved, or with none waiting the code is marked verified.
pub(crate) fn verify_join(
    vault: &mut Vault,
    device: vor_ids::DeviceKey,
) -> Result<(), crate::VaultError> {
    let waiting = vault.unapproved_requests()?.iter().any(|(_, asked)| {
        matches!(asked, vor_crypto::approvals::Asked::Join { admission, .. } if admission.device == device)
    });
    if waiting {
        approve_in(vault, &[crate::approve::Ask::Join(device)])
    } else {
        vault.access_mut()?.mark_verified(device)
    }
}

/// A join attempt from a new invitation of `owner`.
pub(crate) fn invitation_attempt(owner: &mut Vault, provider: Provider) -> JoinAttempt {
    let invitation = owner
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        provider,
    )
    .unwrap()
}

/// The grant `owner` answers `attempt`'s access poll with.
pub(crate) fn grant(
    owner: &mut Vault,
    attempt: &JoinAttempt,
) -> vor_crypto::pairing::SignedAccessGrant {
    let (first, _) = noise::initiate(
        &noise::NoiseKey::from_secret(&attempt.random_array().unwrap()),
        attempt.coordinator().noise(),
        attempt.coordinator().responder(),
        &attempt.hello(),
        attempt.random_array().unwrap(),
    )
    .unwrap();
    let served = crate::plan::Served::Invitation(attempt.request().invitation().id());
    let Ok(crate::connection::Responded::Join { admission, .. }) =
        owner.respond(&first, served, vor_test_fixtures::unpaced_moment())
    else {
        panic!("an answerable join")
    };
    assert!(matches!(
        owner.answer_access(&admission, attempt.request()).unwrap(),
        crate::pairing::AccessPoll::AwaitingVerification
    ));
    assert_eq!(
        owner
            .access()
            .unwrap()
            .join_verification(attempt.device_id())
            .unwrap()
            .unwrap()
            .code,
        attempt.join_code()
    );
    verify_join(owner, attempt.device_id()).unwrap();
    let Ok(crate::pairing::AccessPoll::Granted(grant)) =
        owner.answer_access(&admission, attempt.request())
    else {
        panic!("an invitation admits")
    };
    *grant
}

/// A member admitted through `owner`'s invitation, its vault at
/// `path` opened again from `open`.
pub(crate) fn join(owner: &mut Vault, path: &Path, provider: Provider, open: Provider) -> Vault {
    let attempt = invitation_attempt(owner, provider);
    let grant = grant(owner, &attempt);
    let group = attempt.group_id();
    let key = vor_test_fixtures::test_master_key_arc;
    let mut local = LocalVault::from_join_attempt(path, key(), attempt).unwrap();
    let lease = local.join_lease().unwrap();
    local.install_access_for(&lease, &grant).unwrap();
    drop(local);
    Vault::open(path, group, key(), open).unwrap()
}
