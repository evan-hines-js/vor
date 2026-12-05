//! Extensions sign with the device's identity only through `VaultAccess`, and
//! check another device's signature through it too: one check that the device
//! is a current member and signed the statement for this purpose in this vault.
use std::sync::Arc;
use vor_ids::GroupId;
use vor_keys::ExtensionPurpose;
use vor_vault::extension::ExtensionRefusal;

const FILES: ExtensionPurpose = vor_keys::extension_purpose!("files.v1");
const OTHER: ExtensionPurpose = vor_keys::extension_purpose!("other.v1");

#[test]
fn extension_signatures_count_only_from_current_members_for_their_purpose_and_vault() {
    let dir = vor_test_fixtures::vault_directory();
    let provider =
        |label: &str| vor_test_fixtures::provider(1201, label, &vor_test_fixtures::clock());
    let mut owner = vor_test_fixtures::owner_vault(
        &dir.path().join("owner.db"),
        GroupId::from_bytes([12; 32]),
        provider("owner"),
    );
    let member = vor_test_fixtures::join_vault(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &dir.path().join("member.db"),
        provider("member"),
        provider("member-open"),
    );
    let device = member.device_id().unwrap();
    let signature = member
        .access()
        .unwrap()
        .sign_extension(FILES, b"statement")
        .unwrap();
    {
        let access = owner.access().unwrap();
        assert_eq!(
            access.verify_member_extension(FILES, device, b"statement", &signature),
            Ok(())
        );
        assert_eq!(
            access.verify_member_extension(OTHER, device, b"statement", &signature),
            Err(ExtensionRefusal::BadSignature)
        );
        assert_eq!(
            access.verify_member_extension(FILES, device, b"other", &signature),
            Err(ExtensionRefusal::BadSignature)
        );
        assert_eq!(
            access.verify_member_extension(
                FILES,
                owner.device_id().unwrap(),
                b"statement",
                &signature
            ),
            Err(ExtensionRefusal::BadSignature)
        );
    }
    let foreign = vor_test_fixtures::owner_vault(
        &dir.path().join("foreign.db"),
        GroupId::from_bytes([12; 32]),
        provider("foreign"),
    );
    assert_eq!(
        foreign
            .access()
            .unwrap()
            .verify_member_extension(FILES, device, b"statement", &signature),
        Err(ExtensionRefusal::NotMember)
    );
    vor_test_fixtures::remove(&mut owner, device);
    assert_eq!(
        owner
            .access()
            .unwrap()
            .verify_member_extension(FILES, device, b"statement", &signature),
        Err(ExtensionRefusal::NotMember)
    );
}

/// What an observing extension heard, in order.
#[derive(Default)]
struct Heard(std::sync::Mutex<Vec<Event>>);

#[derive(Debug, Eq, PartialEq)]
enum Event {
    Stored(vor_core::vault::RevisionId, Option<Vec<u8>>),
    Membership,
}

impl vor_vault::extension::VaultObserver for Heard {
    fn objects(
        &self,
        _name: &vor_core::vault::EntryPath,
        _content: &vor_core::vault::EntryContent,
    ) -> Result<vor_core::vault::Objects, vor_core::vault::VaultError> {
        Ok(vor_core::vault::Objects::none())
    }
    fn stored(&self, entry: &vor_core::vault::EntryVersion) {
        self.0.lock().unwrap().push(Event::Stored(
            entry.revision(),
            entry
                .content()
                .value()
                .map(|value| value.as_bytes().to_vec()),
        ));
    }
    fn membership_changed(&self) {
        self.0.lock().unwrap().push(Event::Membership);
    }
}

#[test]
fn an_observer_hears_every_stored_version_and_every_membership_change() {
    let dir = vor_test_fixtures::vault_directory();
    let provider =
        |label: &str| vor_test_fixtures::provider(1201, label, &vor_test_fixtures::clock());
    let mut owner = vor_test_fixtures::owner_vault(
        &dir.path().join("owner.db"),
        GroupId::from_bytes([13; 32]),
        provider("observed owner"),
    );
    let mut member = vor_test_fixtures::join_vault(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &dir.path().join("member.db"),
        provider("observed member"),
        provider("observed member open"),
    );
    let heard = Arc::new(Heard::default());
    owner.observe(Some(heard.clone()));
    let value = |text: &str| vor_core::vault::EntryValue::new(text.as_bytes().to_vec()).unwrap();

    let written = owner
        .write(
            &vor_test_fixtures::clock::path("note"),
            vor_core::vault::EntryContent::Value(value("\"ours\"")),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let theirs = member
        .write(
            &vor_test_fixtures::clock::path("note"),
            vor_core::vault::EntryContent::Value(value("\"theirs\"")),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    let resolved = owner
        .resolve(
            &vor_test_fixtures::clock::path("note"),
            theirs,
            &[written, theirs].into(),
        )
        .unwrap();
    let deleted = owner
        .write(
            &vor_test_fixtures::clock::path("note"),
            vor_core::vault::EntryContent::Tombstone,
            &[resolved].into(),
        )
        .unwrap();
    vor_test_fixtures::remove(&mut owner, member.device_id().unwrap());
    owner.observe(None);
    owner
        .write(
            &vor_test_fixtures::clock::path("later"),
            vor_core::vault::EntryContent::Value(value("1")),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();

    assert_eq!(
        *heard.0.lock().unwrap(),
        [
            Event::Stored(written, Some(b"\"ours\"".to_vec())),
            Event::Stored(theirs, Some(b"\"theirs\"".to_vec())),
            Event::Stored(resolved, Some(b"\"theirs\"".to_vec())),
            Event::Stored(deleted, None),
            Event::Membership,
        ]
    );
}

/// The files each version names from its content, as a file layer reads
/// them: a value `file:<n>` carries one file, identified by `n`, and any
/// other content carries none. With `forging`, every version names that
/// file whatever its content holds.
struct Carries {
    forging: Option<u8>,
}

fn carried(file: u8) -> vor_core::vault::ObjectRef {
    vor_core::vault::ObjectRef::new(
        [file; 32],
        vor_core::vault::ObjectFacts::new([file; vor_core::vault::OBJECT_FACTS_BYTES]),
    )
}

impl vor_vault::extension::VaultObserver for Carries {
    fn objects(
        &self,
        _name: &vor_core::vault::EntryPath,
        content: &vor_core::vault::EntryContent,
    ) -> Result<vor_core::vault::Objects, vor_core::vault::VaultError> {
        let named = content
            .value()
            .and_then(|value| value.as_bytes().strip_prefix(b"file:"))
            .and_then(|file| std::str::from_utf8(file).ok()?.parse::<u8>().ok());
        vor_core::vault::Objects::new(self.forging.or(named).map(carried))
    }
    fn stored(&self, _entry: &vor_core::vault::EntryVersion) {}
    fn membership_changed(&self) {}
}

/// A reader keeps a member's version only when the files it signs beside
/// its seal are exactly those its content carries: a version naming a file
/// its content does not hold is never stored, and the vault's current
/// files are those of the versions it kept.
#[test]
fn a_reader_keeps_only_versions_whose_files_are_those_their_content_carries() {
    let dir = vor_test_fixtures::vault_directory();
    let provider =
        |label: &str| vor_test_fixtures::provider(1203, label, &vor_test_fixtures::clock());
    let mut owner = vor_test_fixtures::owner_vault(
        &dir.path().join("owner.db"),
        GroupId::from_bytes([14; 32]),
        provider("carrying owner"),
    );
    let mut member = vor_test_fixtures::join_vault(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &dir.path().join("member.db"),
        provider("carrying member"),
        provider("carrying member open"),
    );
    owner.observe(Some(Arc::new(Carries { forging: None })));
    let value = |text: &str| {
        vor_core::vault::EntryContent::Value(
            vor_core::vault::EntryValue::new(text.as_bytes().to_vec()).unwrap(),
        )
    };
    member.observe(Some(Arc::new(Carries { forging: None })));
    let honest = member
        .write(
            &vor_test_fixtures::clock::path("Shared"),
            value("file:7"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    member.observe(Some(Arc::new(Carries { forging: Some(9) })));
    let forged = member
        .write(
            &vor_test_fixtures::clock::path("Plain"),
            value("no file here"),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(
        member
            .access()
            .unwrap()
            .current_facts(&[9; 32])
            .unwrap()
            .len(),
        1,
        "the forging member keeps its own version"
    );
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    let access = owner.access().unwrap();
    let revisions: std::collections::BTreeSet<_> = access
        .directory()
        .unwrap()
        .into_iter()
        .flat_map(|row| row.revisions())
        .collect();
    assert!(revisions.contains(&honest), "the honest version is kept");
    assert!(
        !revisions.contains(&forged),
        "a version naming a file its content does not hold is not stored"
    );
    assert_eq!(
        access.current_facts(&[7; 32]).unwrap(),
        [*carried(7).facts()].into()
    );
    assert!(access.current_facts(&[9; 32]).unwrap().is_empty());
    assert_eq!(
        access.current_objects().unwrap(),
        [carried(7)].into(),
        "the current files are the kept versions' files"
    );
}
