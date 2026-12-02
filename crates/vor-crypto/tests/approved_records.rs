//! A carried batch must not let a valid first record hide a later record
//! from another vault. Scope is established before the vault can apply it.
use vor_crypto::approvals::SettingsChange;
use vor_crypto::approved::{ApprovedRecords, SignedApproval};
use vor_crypto::{CryptoError, VersionLimit};
use vor_ids::GroupId;

#[test]
fn a_batch_cannot_mix_vaults_or_be_rebound_to_another_receiver() {
    let clock = vor_test_fixtures::clock();
    let group = GroupId::from_bytes([0x71; 32]);
    let other = GroupId::from_bytes([0x72; 32]);
    let local = vor_test_fixtures::create_n_member_group(group, 1, 711, &clock);
    let foreign = vor_test_fixtures::create_n_member_group(other, 1, 712, &clock);
    let authority = local[0].authority();
    let approval = |session| SignedApproval {
        approval: vor_test_fixtures::settings(
            session,
            SettingsChange::VersionLimit(VersionLimit::Unlimited),
        ),
        grants: Vec::new(),
    };
    assert!(matches!(
        ApprovedRecords::new(
            group,
            authority,
            vec![approval(&local[0]), approval(&foreign[0])],
            Vec::new(),
        ),
        Err(CryptoError::InvalidApproval)
    ));
    assert!(matches!(
        ApprovedRecords::new(group, authority, Vec::new(), Vec::new()),
        Err(CryptoError::InvalidApproval)
    ));
    // A valid first grant must not hide a later grant from another vault.
    let grant = |vault| {
        let signer = vor_test_fixtures::authority(vault);
        let device = vor_test_fixtures::clock::fixture_device(4);
        let secrets = vor_crypto::device::DeviceSecrets::derive(
            vor_test_fixtures::test_master_key(),
            vault,
            device,
        );
        vor_crypto::keys::KeyGrant::issue(
            &signer,
            &signer.first_keyring(),
            (device, &secrets.public()),
            &vor_crypto::keys::GrantEntropy {
                ephemeral: zeroize::Zeroizing::new([3; 32]),
                encapsulation: zeroize::Zeroizing::new(
                    [4; vor_crypto::kem::ENCAPSULATION_SEED_BYTES],
                ),
            },
        )
        .unwrap()
    };
    let mut mixed = approval(&local[0]);
    mixed.grants = vec![grant(group), grant(other)];
    assert!(matches!(
        ApprovedRecords::new(group, authority, vec![mixed], Vec::new()),
        Err(CryptoError::InvalidApproval)
    ));
    let records =
        ApprovedRecords::new(group, authority, vec![approval(&local[0])], Vec::new()).unwrap();
    records.require_scope(group, authority).unwrap();
    assert!(records.require_scope(other, authority).is_err());
    assert!(records
        .require_scope(group, foreign[0].authority())
        .is_err());
}

#[test]
fn a_prune_only_plan_is_valid_but_foreign_prunes_reject_the_whole_batch() {
    use vor_core::vault::{Ending, EntryId, PrunedVersion, RevisionId};

    let group = GroupId::from_bytes([0x73; 32]);
    let other = GroupId::from_bytes([0x74; 32]);
    let signer = vor_test_fixtures::authority(group);
    let prune = |vault| {
        vor_test_fixtures::authority(vault)
            .sign_prune(
                EntryId::from_bytes([5; 32]),
                vec![(
                    RevisionId::from_bytes([6; 32]),
                    PrunedVersion::new(
                        vor_test_fixtures::clock::fixture_device(4),
                        std::collections::BTreeMap::new(),
                        Ending::Replaced,
                    )
                    .unwrap(),
                )],
            )
            .unwrap()
    };
    let local = prune(group);
    let records = ApprovedRecords::new(group, signer.public(), Vec::new(), local.clone()).unwrap();
    assert!(records.approvals().is_empty());
    assert_eq!(records.prunes(), local);
    records.require_scope(group, signer.public()).unwrap();

    let mut mixed = local;
    mixed.extend(prune(other));
    assert!(matches!(
        ApprovedRecords::new(group, signer.public(), Vec::new(), mixed),
        Err(CryptoError::InvalidApproval)
    ));
}
