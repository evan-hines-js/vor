//! Malicious authenticated writers must not make another device's entry uneditable.
use std::path::Path;
use vor_core::vault::{EntryValue, EntryVersion};
use vor_crypto::GroupSession;
use vor_ids::GroupId;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_test_fixtures::link::{data_frame, End, Ends, Link};
use vor_vault::{connection::PeerError, Vault};

/// `from` sends the frame plaintexts `frames` inside one connection to
/// `to`, as an authenticated peer may.
fn inject(from: &mut Vault, to: &mut Vault, frames: Vec<Vec<u8>>) -> Result<(), PeerError> {
    let mut link = Link::open(from, to)?;
    for frame in frames {
        link.inject_bytes(&mut Ends { a: from, b: to }, End::A, frame)?;
    }
    Ok(())
}

/// The `Data` frame plaintext carrying the entry version encoded as `entry`.
fn sealed(entry: &[u8]) -> Vec<u8> {
    data_frame(&vor_test_fixtures::link::entry_payload(entry))
}

/// The current session of the vault stored at `path`.
fn session_at(path: &Path, group: GroupId, label: &str) -> GroupSession {
    vor_test_fixtures::faults::stored_session(
        path,
        vor_test_fixtures::test_master_key(),
        group,
        vor_test_fixtures::provider(8203, label, &vor_test_fixtures::clock()),
    )
    .unwrap()
}

#[derive(Clone, Copy)]
enum Poison {
    ExhaustedOwner,
    NearlyExhaustedOwner,
    InventedParents,
}

fn attack(poison: Poison) {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("owner.db");
    let group = GroupId::from_bytes([83; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let provider =
        |label: &str| vor_test_fixtures::provider(8203, label, &vor_test_fixtures::clock());
    let mut owner = vor_test_fixtures::owner_vault(&path, group, provider("owner"));
    let (mut attacker_vault, attacker) = vor_test_fixtures::joined_with_session(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &directory.path().join("attacker.db"),
        provider("writer"),
        provider("writer-open"),
    );
    let attacker_id = attacker.device_id().unwrap();
    let revision = owner
        .write(
            &vor_test_fixtures::clock::path("secret"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![7]).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let entry = owner.access().unwrap().reveal(revision).unwrap();
    let mut forged = entry.sealed().encode();
    // Current encoding: entry format tag, scope, the parent count and
    // parents, then the author's key, grant and counter, and its claim
    // signature last. Preserve valid context and grants while forging the
    // parents and the counter.
    let claims = 1 + 96 + 2;
    match poison {
        Poison::ExhaustedOwner | Poison::NearlyExhaustedOwner => {
            let counter = claims + 32 + 64;
            assert_eq!(forged[counter..counter + 8], 1u64.to_le_bytes());
            forged[counter..counter + 8].copy_from_slice(
                &(if matches!(poison, Poison::ExhaustedOwner) {
                    vor_core::version::MAX_SEQUENCE
                } else {
                    vor_core::version::MAX_SEQUENCE - 1
                })
                .to_le_bytes(),
            );
        }
        Poison::InventedParents => {
            let mut invented = Vec::new();
            for index in 0..vor_core::version::MAX_PARENTS {
                let mut revision = [0; 32];
                revision[..8].copy_from_slice(&(index as u64).to_be_bytes());
                invented.extend(revision);
                invented.extend([7; 32]);
            }
            let count = u16::try_from(vor_core::version::MAX_PARENTS).unwrap();
            forged[claims - 2..claims].copy_from_slice(&count.to_le_bytes());
            forged.splice(claims..claims, invented);
        }
    }
    let frame = sealed(&forged);
    let rejected = inject(&mut attacker_vault, &mut owner, vec![frame]).is_err();
    vor_test_fixtures::remove(&mut owner, attacker_id);
    drop(owner);
    let mut owner = Vault::open(
        &path,
        group,
        key,
        vor_test_fixtures::provider(8203, "restart", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let current = owner
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .into_iter()
        .find(|row| row.name() == "secret")
        .unwrap();
    let expected = current.revisions();
    let written = owner.write(
        &vor_test_fixtures::clock::path("secret"),
        vor_core::vault::EntryContent::Value(EntryValue::new(vec![8]).unwrap()),
        &expected,
    );
    let editable = match written {
        Ok(revision) => owner
            .write(
                &vor_test_fixtures::clock::path("secret"),
                vor_core::vault::EntryContent::Tombstone,
                &[revision].into(),
            )
            .is_ok(),
        Err(_) => false,
    };
    assert!(
        rejected && editable,
        "forged causal claims accepted: {}; editable after removal/restart: {editable}",
        !rejected
    );
}

#[test]
fn a_writer_cannot_exhaust_another_writers_counter() {
    attack(Poison::ExhaustedOwner);
}
#[test]
fn rejecting_only_the_maximum_counter_cannot_hide_delayed_exhaustion() {
    attack(Poison::NearlyExhaustedOwner);
}
#[test]
fn invented_clock_identities_cannot_fill_entry_capacity() {
    attack(Poison::InventedParents);
}

/// Every revision `vault` shows for `name`.
fn revisions(vault: &Vault, name: &str) -> std::collections::BTreeSet<vor_core::vault::RevisionId> {
    vault
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .into_iter()
        .find(|row| row.name() == name)
        .map(|row| row.revisions())
        .unwrap_or_default()
}

/// Every revision `vault` shows for `secret`.
fn secret_revisions(vault: &Vault) -> std::collections::BTreeSet<vor_core::vault::RevisionId> {
    revisions(vault, "secret")
}

#[test]
fn a_resolution_is_atomic_and_resent_history_cannot_undo_it() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("owner.db");
    let group = GroupId::from_bytes([84; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let provider =
        |label: &str| vor_test_fixtures::provider(8203, label, &vor_test_fixtures::clock());
    let mut owner = vor_test_fixtures::owner_vault(&path, group, provider("repair-owner"));
    let peer_path = directory.path().join("peer.db");
    let mut peer = vor_test_fixtures::join_vault(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &peer_path,
        provider("repair-peer"),
        provider("repair-peer-open"),
    );
    let initial = owner
        .write(
            &vor_test_fixtures::clock::path("secret"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![7]).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut peer, &mut owner).unwrap();
    let previous = peer
        .write(
            &vor_test_fixtures::clock::path("secret"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![6]).unwrap()),
            &[initial].into(),
        )
        .unwrap();
    let old: EntryVersion = peer.access().unwrap().reveal(previous).unwrap();
    vor_test_fixtures::sync(&mut peer, &mut owner).unwrap();
    let expected = [previous].into();
    assert!(owner
        .resolve(
            &vor_test_fixtures::clock::path("secret"),
            previous,
            &[initial].into()
        )
        .is_err());
    let fault = raw_store(&path, &key, group).unwrap();
    FaultPoint::EntryInsert.arm(&fault).unwrap();
    assert!(owner
        .resolve(
            &vor_test_fixtures::clock::path("secret"),
            previous,
            &expected
        )
        .is_err());
    assert!(owner.access().unwrap().reveal(previous).is_ok());
    FaultPoint::EntryInsert.disarm(&fault).unwrap();
    drop(owner);
    let mut owner = vor_test_fixtures::reopen_vault(&path, group, 8203, "repair-restart");
    let repaired = owner
        .resolve(
            &vor_test_fixtures::clock::path("secret"),
            previous,
            &expected,
        )
        .unwrap();
    // A still-authorized disconnected peer can edit the version it held. The
    // resolution did not review that edit, so both remain a conflict
    // everywhere.
    let late = peer
        .write(
            &vor_test_fixtures::clock::path("secret"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![9]).unwrap()),
            &expected,
        )
        .unwrap();
    vor_test_fixtures::sync(&mut peer, &mut owner).unwrap();
    let conflict = [late, repaired].into();
    for vault in [&owner, &peer] {
        assert_eq!(secret_revisions(vault), conflict);
    }
    let edited = owner
        .write(
            &vor_test_fixtures::clock::path("secret"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![8]).unwrap()),
            &conflict,
        )
        .unwrap();
    let deleted = owner
        .write(
            &vor_test_fixtures::clock::path("secret"),
            vor_core::vault::EntryContent::Tombstone,
            &[edited].into(),
        )
        .unwrap();
    drop(owner);
    let mut owner = vor_test_fixtures::reopen_vault(&path, group, 8203, "repair-final-restart");
    // The peer resends the version the resolution superseded.
    let resent = sealed(&old.sealed().encode());
    inject(&mut peer, &mut owner, vec![resent]).unwrap();
    assert!(owner
        .access()
        .unwrap()
        .reveal(deleted)
        .unwrap()
        .content()
        .value()
        .is_none());
    // The superseded version stays in history beneath the deletion.
    assert!(owner.access().unwrap().reveal(previous).is_ok());
    assert_eq!(secret_revisions(&owner), [deleted].into());
}

#[test]
fn valid_signatures_under_a_foreign_authority_do_not_authorize_clock_claims() {
    let group = GroupId::from_bytes([85; 32]);
    let provider =
        |label: &str| vor_test_fixtures::provider(8203, label, &vor_test_fixtures::clock());
    let dir = vor_test_fixtures::vault_directory();
    let mut owner = vor_test_fixtures::owner_vault(
        &dir.path().join("owner.db"),
        group,
        provider("scope-owner"),
    );
    let (mut writer_vault, _writer) = vor_test_fixtures::joined_with_session(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &dir.path().join("writer.db"),
        provider("scope-writer"),
        provider("scope-writer-open"),
    );
    // A group of the same id under another home's root: its authority key
    // is not this vault's, however valid its signatures.
    let stranger = vor_keys::MasterKey::for_test(b"another home", b"root").unwrap();
    let foreign = GroupSession::create(
        vor_test_fixtures::identity(
            group,
            vor_test_fixtures::provider(8203, "foreign-authority", &vor_test_fixtures::clock()),
        ),
        stranger.authority_root(),
    )
    .unwrap();
    let entry = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            &foreign.entry_signer().unwrap(),
            &vor_test_fixtures::clock::path("secret"),
            [],
            None,
        )
        .unwrap(),
        vor_core::vault::EntryContent::Tombstone,
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    // The core codec verifies these signatures. The engine must additionally
    // bind the proved authority to this vault's actual membership authority.
    assert!(vor_core::vault::SealedVersion::decode(&entry.sealed().encode()).is_ok());
    let frame = sealed(&entry.sealed().encode());
    assert!(inject(&mut writer_vault, &mut owner, vec![frame]).is_err());
    assert!(owner.access().unwrap().directory().unwrap().is_empty());
}

/// Two colluding writers sign many throwaway versions of one key and publish
/// versions that each name a different share of them. The owner can still
/// resolve and delete that key.
#[test]
fn colluding_writers_cannot_freeze_a_key() {
    use std::collections::BTreeSet;
    use vor_core::version::WriteSequence;
    let directory = vor_test_fixtures::vault_directory();
    let group = GroupId::from_bytes([96; 32]);
    let provider =
        |label: &str| vor_test_fixtures::provider(8203, label, &vor_test_fixtures::clock());
    let mut owner = vor_test_fixtures::owner_vault(
        &directory.path().join("owner.db"),
        group,
        provider("collude-owner"),
    );
    let m_path = directory.path().join("m.db");
    let mut m = vor_test_fixtures::join_vault(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &m_path,
        provider("collude-m"),
        provider("collude-m-open"),
    );
    let (mut m2_vault, m2) = vor_test_fixtures::joined_with_session(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &directory.path().join("m2.db"),
        provider("collude-m2"),
        provider("collude-m2-open"),
    );
    // Both colluders hold the owner's epoch.
    vor_test_fixtures::sync(&mut m, &mut owner).unwrap();
    drop(m);
    let m = session_at(&m_path, group, "collude-m-session");
    let name = "Bank";
    let value = |text: &str| Some(EntryValue::new(text.as_bytes().to_vec()).unwrap());
    let honest = owner
        .write(
            &vor_test_fixtures::clock::path(name),
            vor_test_fixtures::clock::content(value("honest password")),
            &BTreeSet::new(),
        )
        .unwrap();
    let throwaway = |index: u64| {
        vor_test_fixtures::clock::seal(
            vor_test_fixtures::clock::next(
                &m.entry_signer().unwrap(),
                &vor_test_fixtures::clock::path(name),
                [],
                None,
            )
            .unwrap(),
            vor_test_fixtures::clock::content(value(&format!("throwaway {index}"))),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap()
    };
    let carrier = |range: std::ops::Range<u64>, sequence: u64, text: &str| {
        let observed = range.map(throwaway).collect::<Vec<_>>();
        vor_test_fixtures::clock::seal(
            vor_test_fixtures::clock::next(
                &m2.entry_signer().unwrap(),
                &vor_test_fixtures::clock::path(name),
                observed.iter(),
                WriteSequence::new(sequence - 1),
            )
            .unwrap(),
            vor_test_fixtures::clock::content(value(text)),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap()
    };
    let carriers = [
        carrier(0..254, 1, "attacker password A"),
        carrier(254..508, 2, "attacker password B"),
    ]
    .map(|entry| sealed(&entry.sealed().encode()));
    inject(&mut m2_vault, &mut owner, carriers.into()).unwrap();
    let shown = |owner: &Vault| revisions(owner, name);
    let conflict = shown(&owner);
    assert!(conflict.contains(&honest));
    let resolved = owner
        .resolve(&vor_test_fixtures::clock::path(name), honest, &conflict)
        .unwrap();
    assert_eq!(shown(&owner), [resolved].into());
    let deleted = owner
        .write(
            &vor_test_fixtures::clock::path(name),
            vor_core::vault::EntryContent::Tombstone,
            &[resolved].into(),
        )
        .unwrap();
    assert_eq!(shown(&owner), [deleted].into());
}
