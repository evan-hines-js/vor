//! A member running a modified client: what it sends that no honest client
//! sends is refused, and the owner sees it beside that member as the reason
//! to consider removing it. Evidence removes no one.
use std::path::Path;
use vor_core::vault::{EntryContent, EntryValue, EntryVersion, RevisionId};
use vor_crypto::membership::{MembershipAction, MembershipRequest};
use vor_crypto::GroupSession;
use vor_ids::{DeviceKey, GroupId};
use vor_test_fixtures::link::{data_frame, End, Ends, Link};
use vor_vault::{
    evidence::{Evidence, Refusal},
    Vault,
};

const GROUP: GroupId = GroupId::from_bytes([22; 32]);

/// The owner's vault, and a writer's vault with the session it joined with,
/// admitted through the owner's durable path.
fn owner_and_writer(directory: &Path) -> (Vault, Vault, GroupSession) {
    let clock = vor_test_fixtures::clock();
    let provider = |label| vor_test_fixtures::provider(2201, label, &clock);
    let mut owner =
        vor_test_fixtures::owner_vault(&directory.join("owner.db"), GROUP, provider("owner"));
    let (writer, session) = vor_test_fixtures::joined_with_session(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &directory.join("writer.db"),
        provider("writer"),
        provider("writer-open"),
    );
    (owner, writer, session)
}

/// A copy of `session` to build forgeries with, leaving `session` as it is.
fn copy(session: &GroupSession) -> GroupSession {
    let key = vor_test_fixtures::test_master_key();
    GroupSession::load(
        key,
        &session.save_sealed(key).unwrap(),
        session.provider().fresh_storage(),
    )
    .unwrap()
}

/// `from` sends each encoded `Data` payload in its own connection to `to`.
/// Returns, for each, whether `to` kept the connection open. A payload that
/// does not decode ends the connection where `to`'s channel decodes it.
fn send(from: &mut Vault, to: &mut Vault, payloads: &[Vec<u8>]) -> Vec<bool> {
    payloads
        .iter()
        .map(|payload| {
            let mut link = Link::open(from, to).unwrap();
            link.inject_bytes(&mut Ends { a: from, b: to }, End::A, data_frame(payload))
                .is_ok()
        })
        .collect()
}

/// An entry payload carrying `version`.
fn entry(version: &EntryVersion) -> Vec<u8> {
    vor_test_fixtures::link::entry_payload(&version.sealed().encode())
}

/// Versions of `name` that `session`'s device signs at its first write
/// sequence, one for each of `values`.
fn equivocations(session: &GroupSession, name: &str, values: &[u8]) -> Vec<EntryVersion> {
    let signer = session.entry_signer().unwrap();
    values
        .iter()
        .map(|value| {
            let draft = vor_test_fixtures::clock::next(
                &signer,
                &vor_test_fixtures::clock::path(name),
                [],
                None,
            )
            .unwrap();
            vor_test_fixtures::clock::seal(
                draft,
                EntryContent::Value(EntryValue::new(vec![*value]).unwrap()),
                vor_core::time::UnixSeconds::EPOCH,
            )
            .unwrap()
        })
        .collect()
}

/// What the owner's membership view shows against `device`.
fn evidence(owner: &Vault, device: DeviceKey) -> Evidence {
    owner
        .membership_view()
        .unwrap()
        .members
        .into_iter()
        .find(|member| member.device == device)
        .expect("a current member")
        .evidence
}

fn refused(evidence: &Evidence, refusal: Refusal) -> u64 {
    evidence
        .refused(refusal)
        .map_or(0, std::num::NonZeroU64::get)
}

#[test]
fn refused_forgeries_are_shown_to_the_owner_and_remove_no_one() {
    let directory = vor_test_fixtures::vault_directory();
    let (mut owner, writer_vault, writer) = owner_and_writer(directory.path());
    let device = writer.device_id().unwrap();
    let owner_device = owner.device_id().unwrap();
    let junk = vec![0xFF; 16];
    let commit = borsh::to_vec(&(2u8, copy(&writer).member_commit(&[]).unwrap())).unwrap();
    let request = MembershipRequest::new(owner_device, MembershipAction::Remove(device));
    let impersonated = borsh::to_vec(&(1u8, borsh::to_vec(&request).unwrap())).unwrap();
    let [version] = &equivocations(&writer, "forged", &[1])[..] else {
        panic!("one version");
    };
    let mut forged = version.sealed().encode();
    *forged.last_mut().unwrap() ^= 1;
    let mut writer = writer_vault;
    assert_eq!(
        send(
            &mut writer,
            &mut owner,
            &[
                junk.clone(),
                commit,
                impersonated,
                junk,
                vor_test_fixtures::link::entry_payload(&forged)
            ]
        ),
        [false; 5]
    );

    let shown = evidence(&owner, device);
    // Junk and an entry under a signature its author did not make decode to
    // no frame inside the member's own channel.
    assert_eq!(refused(&shown, Refusal::Forged), 3);
    assert_eq!(refused(&shown, Refusal::MembershipChange), 1);
    assert_eq!(refused(&shown, Refusal::ForeignRequest), 1);
    assert!(evidence(&owner, owner_device).is_empty());
    assert!(owner.membership_view().unwrap().pending.is_empty());

    drop(owner);
    let owner = Vault::open(
        &directory.path().join("owner.db"),
        GROUP,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::provider(2201, "owner-restart", &vor_test_fixtures::clock()),
    )
    .unwrap();
    assert_eq!(evidence(&owner, device), shown);
}

#[test]
fn versions_at_one_write_sequence_are_a_conflict_and_only_the_cap_counts() {
    let directory = vor_test_fixtures::vault_directory();
    let (mut owner, writer_vault, writer) = owner_and_writer(directory.path());
    let device = writer.device_id().unwrap();
    let cap = vor_core::vault::MAX_AUTHOR_VERSIONS;
    let values: Vec<u8> = (0..u8::try_from(cap + 2).unwrap()).collect();
    let versions = equivocations(&writer, "disputed", &values);
    let sealed: Vec<_> = versions.iter().map(entry).collect();
    let mut writer = writer_vault;
    assert_eq!(
        send(&mut writer, &mut owner, &sealed[..cap]),
        vec![true; cap]
    );
    // Copies of one device reuse a sequence; that alone is no evidence.
    assert!(evidence(&owner, device).is_empty());
    let both: Vec<RevisionId> = versions[..cap].iter().map(EntryVersion::revision).collect();
    let row = owner
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .into_iter()
        .find(|row| row.name() == "disputed")
        .unwrap();
    assert_eq!(row.revisions(), both.iter().copied().collect());

    assert_eq!(send(&mut writer, &mut owner, &sealed[cap..]), [true; 2]);
    assert_eq!(refused(&evidence(&owner, device), Refusal::PastCap), 2);
    assert_eq!(owner.membership_view().unwrap().members.len(), 2);
}

#[test]
fn a_removed_members_evidence_leaves_with_it() {
    let directory = vor_test_fixtures::vault_directory();
    let (mut owner, writer_vault, writer) = owner_and_writer(directory.path());
    let device = writer.device_id().unwrap();
    let values: Vec<u8> =
        (0..u8::try_from(vor_core::vault::MAX_AUTHOR_VERSIONS + 1).unwrap()).collect();
    let versions = equivocations(&writer, "disputed", &values);
    let mut sealed: Vec<_> = versions.iter().map(entry).collect();
    sealed.push(vec![0xFF; 16]);
    let mut writer = writer_vault;
    send(&mut writer, &mut owner, &sealed);
    assert!(!evidence(&owner, device).is_empty());
    let removal = owner.request_removal(device).unwrap();
    vor_test_fixtures::approve_in(&mut owner, &[vor_vault::approve::Ask::Removal(removal)])
        .unwrap();
    let store = vor_test_fixtures::faults::raw_store(
        directory.path().join("owner.db"),
        vor_test_fixtures::test_master_key(),
        GROUP,
    )
    .unwrap();
    let rows: u64 = store
        .query_row("SELECT count(*) FROM refusals", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}
