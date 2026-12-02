//! Every version, its name included, is sealed under one generation of the
//! vault's data key. Any device verifies a sealed version's authorship and
//! scope without a key; only a reader holding its generation opens it.
use vor_core::{
    keys::{Generation, Keyring},
    vault::{
        EntryContent, EntryValue, EntryVersion, NewVersion, Objects, SealedVersion, VaultError,
    },
    version::VersionClock,
    EpochId, UnixSeconds,
};
use vor_ids::GroupId;
use vor_test_fixtures::clock::{keyring, keyring_of, path, ClockWriter};

const GROUP: GroupId = GroupId::from_bytes([61; 32]);

fn value(bytes: &[u8]) -> EntryContent {
    EntryContent::Value(EntryValue::new(bytes.to_vec()).unwrap())
}

fn write_at(generation: u32, name: &str, bytes: &[u8]) -> EntryVersion {
    let writer = ClockWriter::from_seed(GROUP, [3; 32]);
    let signer = writer.signer_at(EpochId::FIRST, Generation::new(generation));
    let draft = vor_test_fixtures::clock::next(&signer, &path(name), [], None).unwrap();
    vor_test_fixtures::clock::seal(draft, value(bytes), UnixSeconds::EPOCH).unwrap()
}

#[test]
fn a_device_without_the_data_key_verifies_a_version_and_reads_nothing() {
    let written = write_at(0, "Story/Source", b"meet at the bridge");
    let bytes = written.sealed().encode();
    for plaintext in [b"Story/Source".as_slice(), b"meet at the bridge".as_slice()] {
        assert!(!bytes
            .windows(plaintext.len())
            .any(|window| window == plaintext));
    }
    let relayed = SealedVersion::decode(&bytes).unwrap();
    assert_eq!(relayed.revision(), written.revision());
    assert_eq!(relayed.author(), written.author());
    assert_eq!(relayed.entry(), written.entry());
    assert_eq!(relayed.generation(), Generation::FIRST);
    let stranger = Keyring::new(
        GROUP,
        vec![vor_keys::MasterKey::for_test(b"another", b"root")
            .unwrap()
            .authority_root()
            .data_keys(GROUP)
            .key(vor_core::keys::GenerationStart::first(GROUP).as_bytes())],
    )
    .unwrap();
    assert!(matches!(
        EntryVersion::open(relayed.clone(), &stranger),
        Err(VaultError::Unreadable)
    ));
    let opened = EntryVersion::open(relayed, &keyring(GROUP)).unwrap();
    assert_eq!(opened.name(), &path("Story/Source"));
    assert_eq!(opened.content(), &value(b"meet at the bridge"));
}

#[test]
fn a_changed_sealed_byte_fails_the_authors_signature() {
    let written = write_at(0, "entry", b"value");
    let bytes = written.sealed().encode();
    for at in [bytes.len() - 65, bytes.len() - 80, bytes.len() / 2] {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert!(SealedVersion::decode(&changed).is_err(), "byte {at}");
    }
}

#[test]
fn small_sealed_versions_hide_name_and_value_lengths() {
    let cases = [
        ("A", Vec::new()),
        ("Passwords/Bank", b"private credential".to_vec()),
        ("Notes/A longer entry name", vec![71; 512]),
    ];
    let mut lengths = Vec::new();
    for (name, bytes) in cases {
        let written = write_at(0, name, &bytes);
        let encoded = written.sealed().encode();
        lengths.push(encoded.len());
        // A mailbox can verify and relay exactly these bytes without opening them.
        let relayed = SealedVersion::decode(&encoded).unwrap();
        let opened = EntryVersion::open(relayed, &keyring(GROUP)).unwrap();
        assert_eq!(opened.name(), &path(name));
        assert_eq!(opened.content(), &value(&bytes));
    }
    assert!(
        lengths.windows(2).all(|pair| pair[0] == pair[1]),
        "{lengths:?}"
    );
}

#[test]
fn a_reader_reads_only_the_generations_wrapped_to_it() {
    let before = write_at(0, "entry", b"before the removal");
    let after = write_at(1, "entry", b"after the removal");
    let removed = keyring_of(GROUP, 1);
    assert!(EntryVersion::open(before.sealed().clone(), &removed).is_ok());
    assert!(matches!(
        EntryVersion::open(after.sealed().clone(), &removed),
        Err(VaultError::MissingKey)
    ));
    let newcomer = keyring_of(GROUP, 2);
    assert_eq!(
        EntryVersion::open(before.sealed().clone(), &newcomer)
            .unwrap()
            .content(),
        &value(b"before the removal")
    );
    assert_eq!(
        EntryVersion::open(after.sealed().clone(), &newcomer)
            .unwrap()
            .content(),
        &value(b"after the removal")
    );
    assert_eq!(
        before.entry(),
        after.entry(),
        "an entry keeps its identifier"
    );
}

#[test]
fn a_writer_without_its_generation_writes_nothing() {
    let writer = ClockWriter::from_seed(GROUP, [3; 32]);
    let signer = writer.signer_at(EpochId::FIRST, Generation::new(1));
    let draft =
        VersionClock::next(&signer, keyring(GROUP).entry_id(&path("entry")), [], None).unwrap();
    assert!(matches!(
        EntryVersion::new(
            draft,
            NewVersion {
                name: &path("entry"),
                content: value(b"value"),
                saved: UnixSeconds::EPOCH,
                objects: Objects::none(),
            },
            &keyring(GROUP),
            [1; 32],
        ),
        Err(VaultError::MissingKey)
    ));
}

#[test]
fn a_name_seals_only_under_its_own_entry() {
    let writer = ClockWriter::from_seed(GROUP, [3; 32]);
    let signer = writer.signer();
    let draft = VersionClock::next(&signer, keyring(GROUP).entry_id(&path("A")), [], None).unwrap();
    assert!(matches!(
        EntryVersion::new(
            draft,
            NewVersion {
                name: &path("B"),
                content: value(b"value"),
                saved: UnixSeconds::EPOCH,
                objects: Objects::none(),
            },
            &keyring(GROUP),
            [1; 32],
        ),
        Err(VaultError::ScopeMismatch)
    ));
}

#[test]
fn the_files_a_version_carries_are_signed_beside_its_seal() {
    use vor_core::vault::{ObjectFacts, ObjectRef, MAX_OBJECTS, OBJECT_FACTS_BYTES};
    let writer = ClockWriter::from_seed(GROUP, [3; 32]);
    let signer = writer.signer();
    let facts = ObjectFacts::new([8; OBJECT_FACTS_BYTES]);
    let object = ObjectRef::new([5; 32], facts);
    let draft =
        VersionClock::next(&signer, keyring(GROUP).entry_id(&path("File")), [], None).unwrap();
    let version = EntryVersion::new(
        draft,
        NewVersion {
            name: &path("File"),
            content: value(b"{}"),
            saved: UnixSeconds::EPOCH,
            objects: Objects::new([object]).unwrap(),
        },
        &keyring(GROUP),
        [1; 32],
    )
    .unwrap();
    let relayed = SealedVersion::decode(&version.sealed().encode()).unwrap();
    assert_eq!(relayed.objects().get(&[5; 32]), Some(&facts));
    assert_eq!(relayed.objects().get(&[7; 32]), None);
    let many = (0..=MAX_OBJECTS).map(|index| {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&(index as u64).to_le_bytes());
        ObjectRef::new(id, facts)
    });
    assert_eq!(Objects::new(many).err(), Some(VaultError::TooManyObjects));
}
