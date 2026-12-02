//! The one layout of a home on disk. Every name is neutral: a home's
//! folder is named by 64 random lowercase hex characters, and the names
//! inside it are short fixed digits, so no name says what made the files
//! or what they hold. Every extension keeps its state inside its vault's
//! databases, the encrypted records of stored files included, so a home
//! holds no file per stored copy.
//!
//! ```text
//! <64 hex>/        one home's folder
//!   0              header
//!   1              header being replaced, during a change
//!   2              private vault's encrypted database, in a desktop home
//!   2.d/           this device's local state of the private vault
//!   30 … 37        each shared vault's encrypted database, one per place
//!                  the home's record names ([`crate::home::SharedSlot`])
//!   30.d/ … 37.d/  this device's local state of each shared vault
//!     0            process lock
//!     1/           Tor
//!     2            this device's local database of the vault's extensions
//!   4              the home's record, sealed
//!   5              record being replaced, during a change
//!   6              process lock of the home
//!   7              erasure journal, while the home is being erased
//!   8              erasure journal being written
//!   9              retained encrypted catch-up checkpoint, in a home without shared vaults
//!   a              checkpoint being replaced
//! ```
//!
//! Each vault's database is followed by `-journal` during a transaction.
use crate::home::SharedSlot;
use std::path::{Path, PathBuf};

/// The home's header, the one file of a home anything reads before
/// unlock.
pub(crate) const HEADER: &str = "0";
/// A header being replaced. Renaming it over [`HEADER`] is the only way a
/// header changes, so a crash leaves either the old header or the new one.
pub(crate) const HEADER_REPLACEMENT: &str = "1";
/// The private vault's encrypted database.
pub const PRIVATE_DATABASE: &str = "2";
/// What the name of every shared vault's encrypted database starts with.
const SHARED_DATABASE_PREFIX: &str = "3";
/// The home's record, sealed under its private root: what kind of home it
/// is, which shared vault it has, and its settings on this device.
pub(crate) const RECORD: &str = "4";
/// A record being replaced. Renaming it over [`RECORD`] is the only way a
/// record changes.
pub(crate) const RECORD_REPLACEMENT: &str = "5";
/// The process lock of the home, held while it is open.
pub(crate) const HOME_LOCK: &str = "6";
/// The journal of a home being erased: the names left to remove
/// ([`crate::erasure`]).
pub(crate) const ERASURE: &str = "7";
/// An erasure journal being written. Renaming it over [`ERASURE`] is the
/// only way a journal appears.
pub(crate) const ERASURE_REPLACEMENT: &str = "8";
pub(crate) const RECOVERY: &str = "9";
pub(crate) const RECOVERY_REPLACEMENT: &str = "a";
/// The process lock in a database's state folder.
pub(crate) const LOCK: &str = "0";
/// The device-local database in a database's state folder: what the
/// vault's extensions keep on this device alone, never in a portable copy.
pub(crate) const LOCAL_DATABASE: &str = "2";
/// How many random bytes name a home's folder.
pub(crate) const FOLDER_BYTES: usize = 32;

/// The name of the encrypted database of the shared vault kept at `slot`:
/// `3` followed by the place's number, so `30` to `37`.
#[must_use]
pub fn shared_database(slot: SharedSlot) -> String {
    format!("{SHARED_DATABASE_PREFIX}{}", slot.index())
}

/// This device's local state of the vault whose database is at
/// `database`: its path followed by `.d`.
#[must_use]
pub fn state_dir(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".d");
    PathBuf::from(name)
}

/// This device's local database of the extensions of the vault whose
/// database is at `database`, in its state folder.
#[must_use]
pub fn local_database(database: &Path) -> PathBuf {
    state_dir(database).join(LOCAL_DATABASE)
}

/// The name of a home's folder: `bytes` as lowercase hex.
pub(crate) fn folder_name(bytes: &[u8; FOLDER_BYTES]) -> String {
    vor_ids::hex_id::encode_bytes(bytes)
}

/// Whether `name` is a home folder's name: exactly 64 lowercase hex
/// characters.
pub(crate) fn is_folder_name(name: &str) -> bool {
    vor_ids::hex_id::decode_array::<FOLDER_BYTES>(name).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_home_folder_name_is_exactly_64_lowercase_hex_characters() {
        let name = folder_name(&[0xab; FOLDER_BYTES]);
        assert_eq!(name.len(), 64);
        assert!(is_folder_name(&name));
        assert!(!is_folder_name(&name.to_ascii_uppercase()));
        assert!(!is_folder_name(&name[..63]));
        assert!(!is_folder_name(&format!("{name}0")));
        assert!(!is_folder_name(&format!("{}g", &name[..63])));
        assert!(!is_folder_name("Vor"));
    }

    /// Every shared vault's database has a name of its own, and none is a
    /// name the home uses for anything else.
    #[test]
    fn each_shared_place_names_a_database_of_its_own() {
        let shared: std::collections::BTreeSet<String> =
            SharedSlot::all().map(shared_database).collect();
        assert_eq!(shared.len(), usize::from(crate::home::MAX_SHARED_VAULTS));
        for name in [
            HEADER,
            HEADER_REPLACEMENT,
            PRIVATE_DATABASE,
            RECORD,
            RECORD_REPLACEMENT,
            HOME_LOCK,
            ERASURE,
            ERASURE_REPLACEMENT,
            RECOVERY,
            RECOVERY_REPLACEMENT,
        ] {
            assert!(!shared.contains(name), "{name}");
        }
    }

    /// No name in a home's layout says what made it.
    #[test]
    fn every_name_in_the_layout_is_neutral() {
        let database = Path::new("home").join(shared_database(SharedSlot::FIRST));
        let shared: Vec<String> = SharedSlot::all().map(shared_database).collect();
        let names = [
            HEADER.to_owned(),
            HEADER_REPLACEMENT.to_owned(),
            PRIVATE_DATABASE.to_owned(),
            RECORD.to_owned(),
            RECORD_REPLACEMENT.to_owned(),
            HOME_LOCK.to_owned(),
            ERASURE.to_owned(),
            ERASURE_REPLACEMENT.to_owned(),
            RECOVERY.to_owned(),
            RECOVERY_REPLACEMENT.to_owned(),
            LOCK.to_owned(),
            LOCAL_DATABASE.to_owned(),
            state_dir(&database)
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
                .unwrap(),
        ];
        for name in names.iter().chain(&shared) {
            assert!(
                name.bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || byte == b'.'),
                "{name}"
            );
        }
    }
}
