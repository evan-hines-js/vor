//! A file value names its sharing device and carries that device's
//! signature over it, so any member's version can carry the file, as a
//! resolution keeping it does, and no member can name another device as the
//! sharer of a file it made up. The device it names must still be a member.
//! Every download path decodes through one check.
mod common;

use common::{devices, fresh, Device, Roster};
use rand::SeedableRng;
use vor_core::vault::EntryValue;
use vor_files::{
    cancel::Cancel,
    payload::{FileName, Held, SignedDescriptor, UnboundDescriptor},
    record::FileSize,
    store::StoreGate,
    transfer::{shared_file, CredentialError, SystemDisk},
};
use vor_ids::DeviceKey;

/// A file `from` imported to share.
fn descriptor(from: DeviceKey) -> UnboundDescriptor {
    let home = vor_test_fixtures::vault_directory();
    let gate = StoreGate::open(
        &vor_test_fixtures::extension_home(home.path(), 1),
        from,
        Roster::new(&[from].into()),
        std::sync::Arc::new(SystemDisk),
    )
    .unwrap();
    let content = b"quarterly figures".to_vec();
    let file = gate
        .import(
            &mut &content[..],
            vor_files::store::Import {
                name: FileName::new("figures.pdf".into()).unwrap(),
                size: FileSize::new(content.len() as u64).unwrap(),
                copy: fresh(&mut rand_chacha::ChaCha20Rng::seed_from_u64(5)),
            },
            &Cancel::default(),
            &|_| {},
        )
        .unwrap();
    vor_files::test_utils::shared_descriptor(from, &file)
}

/// `descriptor` signed by `signer`'s device, encoded as a file value.
fn signed_by(signer: &Device, descriptor: &UnboundDescriptor) -> Vec<u8> {
    vor_files::test_utils::signed(&signer.access(), descriptor)
        .unwrap()
        .encode()
        .unwrap()
}

/// `writer` writes a document attaching `descriptor` as the value of `key`,
/// and returns that entry as stored.
fn write(writer: &mut Device, key: &str, descriptor: &[u8]) -> vor_core::vault::EntryVersion {
    let file: serde_json::Value = serde_json::from_slice(descriptor).unwrap();
    let value = serde_json::to_vec(&serde_json::json!({
        "fields": [{"name": "Notes", "kind": "secret", "value": "see the file"}],
        "files": [{"name": "File", "file": file}],
    }))
    .unwrap();
    let revision = writer
        .vault
        .write(
            &vor_test_fixtures::clock::path(key),
            vor_core::vault::EntryContent::Value(EntryValue::new(value).unwrap()),
            &std::collections::BTreeSet::default(),
        )
        .unwrap();
    writer.access().reveal(revision).unwrap()
}

/// The file `entry` shares, bound to the device that signed it.
fn shared(
    access: &vor_vault::VaultAccess<'_>,
    entry: &vor_core::vault::EntryVersion,
) -> Result<vor_files::payload::SharedDescriptor, CredentialError> {
    let Held::Fields(found) = Held::of(entry.name(), entry.content().value().unwrap().as_bytes())
    else {
        panic!("a document")
    };
    let [signed] = &found[..] else {
        panic!("one attachment")
    };
    shared_file(access, signed.clone())
}

#[test]
fn a_file_another_member_writes_again_stays_its_sharers_file() {
    let mut vault = devices(3);
    let sharer = vault[2].id();
    let value = signed_by(&vault[2], &descriptor(sharer));
    let entry = write(&mut vault[1], "Kept", &value);
    assert_eq!(entry.author(), vault[1].id());
    let file = shared(&vault[0].access(), &entry).unwrap();
    assert_eq!(file.from(), sharer);
    assert_eq!(*file, descriptor(sharer));
}

#[test]
fn a_file_naming_a_sharer_that_did_not_sign_it_is_refused() {
    let mut vault = devices(3);
    let named = vault[2].id();
    let mut forgeries = Vec::new();
    // Signed by the member that writes it, naming another device.
    forgeries.push(signed_by(&vault[1], &descriptor(named)));
    // The named device's genuine signature, over other facts.
    let mut altered: serde_json::Value =
        serde_json::from_slice(&signed_by(&vault[2], &descriptor(named))).unwrap();
    altered["name"] = "invoice.pdf".into();
    forgeries.push(serde_json::to_vec(&altered).unwrap());
    let mut moved = altered.clone();
    moved["name"] = "figures.pdf".into();
    moved["key"] = hex::encode([9u8; 32]).into();
    forgeries.push(serde_json::to_vec(&moved).unwrap());
    for (index, forged) in forgeries.into_iter().enumerate() {
        let entry = write(&mut vault[1], &format!("Forged{index}"), &forged);
        let refusal = shared(&vault[0].access(), &entry).unwrap_err();
        assert!(
            matches!(refusal, CredentialError::NotSharer),
            "forgery {index}: {refusal:?}"
        );
        assert_eq!(
            refusal.to_string(),
            "This file is not signed by the device it names, so it cannot be downloaded."
        );
    }
    let mut unsigned: serde_json::Value =
        serde_json::from_slice(&signed_by(&vault[2], &descriptor(named))).unwrap();
    unsigned.as_object_mut().unwrap().remove("sig");
    assert!(SignedDescriptor::parse(&serde_json::to_vec(&unsigned).unwrap()).is_err());
}

#[test]
fn a_file_shared_by_a_removed_device_is_refused() {
    let mut vault = devices(3);
    let removed = vault[2].id();
    let value = signed_by(&vault[2], &descriptor(removed));
    let entry = write(&mut vault[2], "Departed", &value);
    vor_test_fixtures::remove(&mut vault[0].vault, removed);
    let refusal = shared(&vault[0].access(), &entry).unwrap_err();
    assert!(
        matches!(refusal, CredentialError::SharerRemoved),
        "{refusal:?}"
    );
    assert_eq!(
        refusal.to_string(),
        "The device that shared this file is no longer a member of this vault."
    );
}

/// When the vault removes a device, the file values it shared stay in the
/// vault, attributed to the device that shared them, which no longer serves
/// them, so nobody downloads them.
#[test]
fn a_removed_sharers_file_stays_with_its_removed_sharer() {
    let mut members = common::devices(3);
    let removed = members[2].id();
    let value = signed_by(&members[2], &descriptor(removed));
    write(&mut members[2], "Work/Plan", &value);
    let (owner, rest) = members.split_at_mut(1);
    vor_test_fixtures::sync(&mut rest[1].vault, &mut owner[0].vault).unwrap();
    vor_test_fixtures::remove(&mut members[0].vault, removed);

    let owner = &members[0];
    let access = owner.access();
    let adopted = access
        .directory()
        .unwrap()
        .into_iter()
        .find(|row| *row.name() == "Work/Plan")
        .unwrap()
        .revisions()
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(access.reveal(adopted).unwrap().author(), removed);
    let home = vor_test_fixtures::vault_directory();
    let ids: std::collections::BTreeSet<_> = [members[0].id(), members[1].id()].into();
    let agent = vor_files::agent::FileAgent::open(
        &vor_test_fixtures::extension_home(home.path(), 3),
        &access,
        common::Roster::new(&ids),
        std::sync::Arc::new(SystemDisk),
    )
    .unwrap();
    let indexed = agent.indexed(&access, adopted).unwrap().unwrap();
    let [signed] = indexed.descriptors() else {
        panic!("the removed sharer's version holds its file");
    };
    assert_eq!(signed.from(), removed);
    assert!(matches!(
        shared_file(&access, signed.clone()),
        Err(CredentialError::SharerRemoved)
    ));
}
