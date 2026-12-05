//! The authority names the vault's committer. A member whose home holds the
//! authority key names itself in place of a lost committer, with a commit
//! of its own carrying that approval; every other member takes the commit
//! from it, and membership resumes: the lost device is removed, and new
//! devices join through the new committer. A member without the authority
//! key names no one, and the committer it replaced follows it.
use vor_core::vault::MemberAccess;
use vor_ids::GroupId;
use vor_vault::{Vault, VaultError};

const GROUP: GroupId = GroupId::from_bytes([0xC1; 32]);

/// Whether `vault`'s device holds the committer's role.
fn commits(vault: &Vault) -> bool {
    vault
        .access()
        .and_then(|grant| grant.open_invitations())
        .is_ok()
}

/// Member `slot` of a `vault_group` in `directory`, `vault`, opened again in
/// a home whose root derives the vault's authority key: the owner's home,
/// restored on that member's computer.
fn holding_authority(vault: Vault, directory: &std::path::Path, slot: usize, seed: u64) -> Vault {
    drop(vault);
    vor_test_fixtures::reopen_vault(
        &directory.join(format!("{slot}.db")),
        GROUP,
        seed,
        "holding-authority",
    )
}

fn members(vault: &Vault) -> Vec<vor_ids::DeviceKey> {
    vault
        .membership_view()
        .expect("a view")
        .members
        .into_iter()
        .map(|member| member.device)
        .collect()
}

#[test]
fn a_member_takes_the_role_of_a_lost_committer_and_membership_resumes() {
    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let mut vaults = vor_test_fixtures::vault_group(directory.path(), GROUP, 3, 9301, &clock);
    let mut follower = vaults.pop().unwrap();
    let next = vaults.pop().unwrap();
    let mut next = holding_authority(next, directory.path(), 1, 9301);
    // The committer's device is lost: it makes no commit again.
    let lost = vaults.pop().unwrap();
    let lost_device = lost.device_id().unwrap();
    drop(lost);
    let epoch = next.epoch();
    assert!(!commits(&next));

    let named = next.device_id().unwrap();
    vor_test_fixtures::approve_in(&mut next, &[vor_vault::approve::Ask::Committer(named)]).unwrap();
    assert!(commits(&next));
    assert_eq!(next.epoch(), epoch.next().unwrap());

    // The follower, behind, takes the commit from the member that serves
    // it, and checks it as every commit is checked.
    vor_test_fixtures::sync(&mut follower, &mut next).unwrap();
    assert_eq!(follower.epoch(), next.epoch());
    assert!(!commits(&follower));

    // The new committer removes the lost device, and the follower follows.
    vor_test_fixtures::remove(&mut next, lost_device);
    vor_test_fixtures::sync(&mut follower, &mut next).unwrap();
    assert_eq!(follower.epoch(), next.epoch());
    assert!(!members(&follower).contains(&lost_device));

    // A new device joins through the new committer's invitation.
    let joined = vor_test_fixtures::join_vault(
        &mut next,
        MemberAccess::ReadWrite,
        &directory.path().join("3.db"),
        vor_test_fixtures::provider(9301, "joiner", &clock),
        vor_test_fixtures::provider(9301, "joiner-open", &clock),
    );
    vor_test_fixtures::sync(&mut follower, &mut next).unwrap();
    assert_eq!(members(&follower), members(&next));
    assert!(members(&follower).contains(&joined.device_id().unwrap()));
}

/// A home whose root does not derive the vault's authority key signs
/// nothing for it: its plan to name its own device committer is refused,
/// and the device takes no role.
#[test]
fn a_member_without_the_authority_key_takes_no_role() {
    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let mut vaults = vor_test_fixtures::vault_group(directory.path(), GROUP, 2, 9303, &clock);
    let member = vaults.pop().unwrap();
    let epoch = member.epoch();
    let itself = member.device_id().unwrap();
    let plan = member
        .plan(&[vor_vault::approve::Ask::Committer(itself)])
        .unwrap()
        .expect("a plan naming the member");
    let other_home = vor_keys::MasterKey::for_test(b"another home", b"committer test").unwrap();
    let signer = vor_crypto::approvals::AuthoritySigner::derive(other_home.authority_root(), GROUP);
    assert!(matches!(
        plan.sign(&signer, &vor_test_fixtures::provider(9303, "other", &clock)),
        Err(VaultError::OwnerOnly(vor_vault::OwnerAction::Membership))
    ));
    assert_eq!(member.epoch(), epoch);
    assert!(!commits(&member));
}

/// The committer a member replaced while both were running follows its
/// replacement once they meet, and holds none of the committer's
/// operations from then on.
#[test]
fn a_replaced_committer_follows_its_replacement() {
    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let mut vaults = vor_test_fixtures::vault_group(directory.path(), GROUP, 2, 9302, &clock);
    let member = vaults.pop().unwrap();
    let mut member = holding_authority(member, directory.path(), 1, 9302);
    let mut owner = vaults.pop().unwrap();
    let named = member.device_id().unwrap();
    vor_test_fixtures::approve_in(&mut member, &[vor_vault::approve::Ask::Committer(named)])
        .unwrap();
    assert!(commits(&member));
    vor_test_fixtures::sync(&mut owner, &mut member).unwrap();
    assert_eq!(owner.epoch(), member.epoch());
    assert!(!commits(&owner));
    // The new committer is never removed; a removal of it waits for nobody.
    assert!(owner.request_removal(member.device_id().unwrap()).is_err());
}
