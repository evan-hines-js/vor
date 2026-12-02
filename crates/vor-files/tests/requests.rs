//! A download request names no device: it carries a member tag made in the
//! current address generation for one holder, so the holder learns only
//! that some current member asked. A removed device is refused with
//! anything it held, a tag made for another holder is refused, a replayed
//! request yields records only the genuine requester can unwrap, and a
//! holder that does not serve a file says so in an answer as long as an
//! admission.
mod common;
mod serving;

use common::{devices, Device, Roster};
use serving::{credential, tagged, Sharer, CONTENT};
use std::{collections::BTreeSet, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vor_files::{
    record::RecordIndex,
    test_utils,
    transfer::{Served, TransferError, ADMITTED_BYTES, REQUEST_BYTES},
};

/// Send raw request bytes and read everything the holder answers.
async fn raw(sharer: &Sharer, request: &[u8; REQUEST_BYTES]) -> (Served, Vec<u8>) {
    let (mut client, outcome) = sharer.serve();
    client.write_all(request).await.unwrap();
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    while let Ok(Ok(count)) =
        tokio::time::timeout(Duration::from_millis(500), client.read(&mut buffer)).await
    {
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    drop(client);
    (outcome.await.unwrap(), bytes)
}

fn first() -> RecordIndex {
    RecordIndex::new(0).unwrap()
}

/// The shared value names its sharer and the file's own key, which only a
/// vault's readers see: every version carrying it is sealed under the
/// vault's data key.
#[test]
fn the_shared_value_names_its_sharer_and_its_file_key() {
    let members = devices(2);
    let recipients: BTreeSet<_> = members.iter().map(Device::id).collect();
    let mut sharer = Sharer::new(Roster::new(&recipients));
    let descriptor = sharer.share();
    let signed = test_utils::signed(&members[0].access(), &descriptor).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&signed.encode().unwrap()).unwrap();
    let keys: BTreeSet<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        ["from", "id", "key", "name", "records", "sha256", "sig", "size", "type"].into()
    );
}

/// Commit, in the vault behind `roster`, the removal of its second device:
/// the holder's address generation moves past every tag made before.
fn remove_second(roster: &Roster) {
    let mut vaults = roster.vaults.lock().unwrap();
    let departing = vaults[1].id();
    vor_test_fixtures::remove(&mut vaults[0].vault, departing);
}

#[tokio::test]
async fn a_removed_device_cannot_download_with_anything_it_held() {
    let members = devices(2);
    let r = &members[1];
    let both: BTreeSet<_> = members.iter().map(Device::id).collect();
    let roster = Roster::new(&both);
    let mut sharer = Sharer::new(roster.clone());
    let before = sharer.share();
    let held_by_r = credential(r, &before);
    let held_tag = tagged(&r.access(), &held_by_r);
    remove_second(&roster);
    assert_eq!(
        sharer.download(&held_by_r, &held_tag).await.0,
        Served::Rejected,
        "removal revokes a tag made before it"
    );
    let fresh = credential(r, &before);
    assert_eq!(
        sharer
            .download(&fresh, &tagged(&r.access(), &fresh))
            .await
            .0,
        Served::Rejected,
        "a fresh tag of the removed device names the generation it left"
    );
    let current = credential(r, &before);
    let current_tag = tagged(&roster.vaults.lock().unwrap()[0].access(), &current);
    assert!(matches!(
        sharer.download(&current, &current_tag).await,
        (Served::Completed, None)
    ));
}

/// Two members' requests have one layout and carry neither device's key;
/// a tag made for another holder is refused there; and a request replayed
/// is answered under a channel key only its requester derives.
#[tokio::test]
async fn a_request_names_no_device_and_verifies_only_at_its_holder() {
    let members = devices(2);
    let (a, b) = (&members[0], &members[1]);
    let both: BTreeSet<_> = [a.id(), b.id()].into();
    let mut sharer = Sharer::new(Roster::new(&both));
    let descriptor = sharer.share();
    let of_a = credential(a, &descriptor);
    let of_b = credential(b, &descriptor);
    let tag_a = tagged(&a.access(), &of_a);
    let tag_b = tagged(&b.access(), &of_b);
    let (request_a, request_b) = (of_a.request(&tag_a, first()), of_b.request(&tag_b, first()));
    for request in [&request_a, &request_b] {
        for device in [a.id(), b.id()] {
            assert!(
                !request
                    .windows(32)
                    .any(|window| window == device.as_bytes()),
                "a request names no device"
            );
        }
    }
    assert_eq!(
        request_a[..41],
        request_b[..41],
        "version, file, generation"
    );
    let elsewhere = of_a
        .tag(&a.access(), b.id())
        .map(|tag| of_a.request(&tag, first()))
        .unwrap();
    assert_eq!(
        raw(&sharer, &elsewhere).await,
        (Served::Rejected, Vec::new()),
        "a tag made for another holder does not verify here"
    );
    let (served, answer) = raw(&sharer, &request_a).await;
    assert_eq!(served, Served::Completed);
    assert!(!answer
        .windows(CONTENT.len())
        .any(|window| window == CONTENT));
    assert!(matches!(
        sharer.download(&of_a, &tag_a).await,
        (Served::Completed, None)
    ));
    assert!(matches!(
        sharer.download(&of_b, &tag_b).await,
        (Served::Completed, None)
    ));
}

/// A current member asking a holder for a file it does not serve hears so
/// in an answer as long as an admission, and asks another holder; a file
/// no current version carries is not served even by its sharer.
#[tokio::test]
async fn a_file_the_holder_does_not_serve_is_answered_like_an_admission() {
    let members = devices(1);
    let a = &members[0];
    let roster = Roster::new(&[a.id()].into());
    let mut sharer = Sharer::new(roster.clone());
    let descriptor = sharer.share();
    let elsewhere = vor_files::test_utils::descriptor(
        descriptor.from(),
        vor_files::payload::SharedFileId::new([8; 32]),
        descriptor.key().clone(),
        descriptor.file().clone(),
    );
    let ask = |descriptor| {
        let credential = credential(a, descriptor);
        let tag = tagged(&roster.vaults.lock().unwrap()[0].access(), &credential);
        (credential, tag)
    };
    let (credential, tag) = ask(&elsewhere);
    let (_, heard) = raw(&sharer, &credential.request(&tag, first())).await;
    assert_eq!(heard.len(), ADMITTED_BYTES);
    let (served, heard) = sharer.download(&credential, &tag).await;
    assert_eq!(served, Served::Absent);
    assert!(matches!(heard, Some(TransferError::Absent)));
    *roster.current.write().unwrap() = Some([].into_iter().collect());
    let (credential, tag) = ask(&descriptor);
    assert_eq!(sharer.download(&credential, &tag).await.0, Served::Absent);
    *roster.current.write().unwrap() = Some([descriptor.id()].into_iter().collect());
    assert!(matches!(
        sharer.download(&credential, &tag).await,
        (Served::Completed, None)
    ));
}
