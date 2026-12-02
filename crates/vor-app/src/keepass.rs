//! `KeePass` import: one `.kdbx` file, opened in memory with its password, its
//! key file, or both, becomes entries in the open vault. Each entry is saved
//! the way a person saves one (`Vault::write`, with the same permission and
//! size checks), and each attachment is shared as a file through `set_file`.
//!
//! The file is read whole into wiped memory, at most
//! [`MAX_DATABASE_BYTES`], and its outer header is checked before the `KeePass`
//! parser derives any key (`header`): a database that asks for more key
//! derivation work than Vor allows is refused before any of it runs.
//! `mapping` says how groups, titles and fields become keys and documents.
use crate::{files, read_access, refusal::Refusal, AppError, Application, Reply, VaultName};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    io::Read,
    path::{Path, PathBuf},
};
use vor_core::vault::EntryContent;
use zeroize::{Zeroize, Zeroizing};

mod header;
mod mapping;

pub use mapping::{Plan, Renamed, Summary};

const MIB: u64 = 1024 * 1024;
/// The largest `.kdbx` file Vor imports.
pub const MAX_DATABASE_BYTES: u64 = 64 * MIB;
/// The largest key file Vor reads.
pub const MAX_KEY_FILE_BYTES: u64 = MIB;
/// The largest payload a database may decompress to, attachments included:
/// four times the largest file. `KeePass`'s XML compresses to about a fifth of
/// its size and attachments barely compress, so a real database of up to
/// [`MAX_DATABASE_BYTES`] fits, while a gzip bomb stops here, before it can
/// take gigabytes.
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;
/// The deepest XML nesting the parser follows, in elements from the
/// document's root: about 58 levels of groups, where real ones rarely reach
/// ten. Parsing recurses once per level, and this many fit the 2 MiB stack
/// of the thread an import runs on.
pub const MAX_XML_DEPTH: usize = 64;

/// The `KeePass` password as the person typed it: not empty, and wiped when
/// dropped.
pub struct KeepassPassword(Zeroizing<String>);

/// What opens the database: its password, its key file, or both.
pub enum Credentials {
    Password(KeepassPassword),
    KeyFile(PathBuf),
    PasswordAndKeyFile(KeepassPassword, PathBuf),
}

impl Credentials {
    fn password(&self) -> Option<&str> {
        match self {
            Self::Password(password) | Self::PasswordAndKeyFile(password, _) => {
                Some(password.0.as_str())
            }
            Self::KeyFile(_) => None,
        }
    }

    fn key_file(&self) -> Option<&Path> {
        match self {
            Self::KeyFile(path) | Self::PasswordAndKeyFile(_, path) => Some(path),
            Self::Password(_) => None,
        }
    }

    /// The refusal for credentials that do not open the database.
    fn wrong(&self) -> KeepassError {
        match self {
            Self::Password(_) => KeepassError::WrongPassword,
            Self::KeyFile(_) => KeepassError::WrongKeyFile,
            Self::PasswordAndKeyFile(..) => KeepassError::WrongPasswordOrKeyFile,
        }
    }
}

/// Why a `KeePass` database was not imported. None of these carries anything
/// the file holds.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeepassError {
    #[error("Vor could not read that file. Check that it is still there, then try again.")]
    Unreadable,
    #[error(
        "This KeePass file is larger than {} MiB, more than Vor imports at once.",
        MAX_DATABASE_BYTES / MIB
    )]
    TooLarge,
    #[error(
        "This key file is larger than {} MiB. Choose the key file this database uses.",
        MAX_KEY_FILE_BYTES / MIB
    )]
    KeyFileTooLarge,
    #[error("This is not a KeePass database. Choose a .kdbx file.")]
    NotKeepass,
    #[error("Vor imports KeePass databases saved as KDBX 3.1 or KDBX 4. Open this one in KeePass or KeePassXC, save it as KDBX 4, and import that file.")]
    Unsupported,
    #[error(
        "This database asks for more key derivation work than Vor allows: Argon2 with at most {} MiB of memory, {} threads and {} GiB of work in all, or at most {} million AES rounds. In KeePass or KeePassXC, lower its key derivation settings, save it, and import it again.",
        header::MAX_ARGON2_MEMORY_BYTES / MIB,
        header::MAX_ARGON2_LANES,
        header::MAX_ARGON2_WORK_KIB / MIB,
        header::MAX_AES_ROUNDS / 1_000_000
    )]
    KdfTooCostly,
    #[error("That password does not open this KeePass database. If it also uses a key file, choose that too.")]
    WrongPassword,
    #[error("That key file does not open this KeePass database. If it also uses a password, enter that too.")]
    WrongKeyFile,
    #[error(
        "That password and key file do not open this KeePass database. Check both, then try again."
    )]
    WrongPasswordOrKeyFile,
    #[error("This KeePass file is damaged, so Vor cannot read it.")]
    Damaged,
    #[error(
        "This KeePass database unpacks to more than {} MiB, more than Vor imports at once.",
        MAX_PAYLOAD_BYTES as u64 / MIB
    )]
    Unpacked,
    #[error("This KeePass database nests its groups too deeply for Vor to import.")]
    TooDeep,
    #[error("Vor could not make a key from the name of an entry in this database.")]
    Unnamable,
    #[error(transparent)]
    Document(Refusal),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportRequest {
    vault: VaultName,
    database: PathBuf,
    #[serde(default, deserialize_with = "decode_password")]
    password: Option<KeepassPassword>,
    #[serde(default)]
    key_file: Option<PathBuf>,
}

/// An absent or empty password is none: the key file alone opens the
/// database.
fn decode_password<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<KeepassPassword>, D::Error> {
    Ok(Option::<String>::deserialize(decoder)?
        .map(Zeroizing::new)
        .filter(|typed| !typed.is_empty())
        .map(KeepassPassword))
}

/// The `import_keepass` command: the vault it imports into, the database's
/// path, and what opens it.
pub struct Import {
    vault: VaultName,
    database: PathBuf,
    credentials: Credentials,
}

impl Import {
    #[must_use]
    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }
}

impl<'de> Deserialize<'de> for Import {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let request = ImportRequest::deserialize(decoder)?;
        let credentials = match (request.password, request.key_file) {
            (Some(password), None) => Credentials::Password(password),
            (None, Some(key_file)) => Credentials::KeyFile(key_file),
            (Some(password), Some(key_file)) => Credentials::PasswordAndKeyFile(password, key_file),
            (None, None) => return Err(crate::refusal::refuse(Refusal::KeepassCredentials)),
        };
        Ok(Self {
            vault: request.vault,
            database: request.database,
            credentials,
        })
    }
}

/// The one way into a `KeePass` database: `database` is the whole file,
/// opened with `credentials`, and becomes the entries and files to save
/// beside the keys already `taken`, or a typed refusal.
///
/// # Errors
/// Returns a typed refusal for an oversized, unsupported, malformed, or
/// excessively costly database; unreadable or oversized key files; credentials
/// that do not open it; or entries that cannot become valid Vor documents.
pub fn open(
    database: &[u8],
    credentials: &Credentials,
    taken: BTreeSet<String>,
) -> Result<Plan, KeepassError> {
    if u64::try_from(database.len())
        .ok()
        .is_none_or(|length| length > MAX_DATABASE_BYTES)
    {
        return Err(KeepassError::TooLarge);
    }
    let format = header::check(database)?;
    let key = database_key(credentials)?;
    let limits = keepass::db::OpenLimits::default()
        .with_max_payload_size(MAX_PAYLOAD_BYTES)
        .with_max_xml_depth(MAX_XML_DEPTH);
    match keepass::Database::parse_with_limits(database, key, limits) {
        Ok(database) => mapping::plan(&mut Opened(database).0, taken),
        Err(error) => Err(refused(&error, format, credentials)),
    }
}

fn database_key(credentials: &Credentials) -> Result<keepass::DatabaseKey, KeepassError> {
    let mut key = keepass::DatabaseKey::new();
    if let Some(password) = credentials.password() {
        key = key.with_password(password);
    }
    if let Some(path) = credentials.key_file() {
        let bytes = read_bounded(path, MAX_KEY_FILE_BYTES, KeepassError::KeyFileTooLarge)?;
        key = key
            .with_keyfile(&mut bytes.as_slice())
            .map_err(|_| KeepassError::Unreadable)?;
    }
    Ok(key)
}

/// Why the parser refused: the key, or the file. KDBX 4 proves the key with
/// a header MAC; KDBX 3.1 shows a wrong key as a payload that does not
/// decrypt.
fn refused(
    error: &keepass::db::DatabaseOpenError,
    format: header::Format,
    credentials: &Credentials,
) -> KeepassError {
    use keepass::{db::DatabaseOpenError as Open, error::LimitExceeded};
    match error {
        Open::Key(_) => credentials.wrong(),
        Open::Cryptography(_) if format == header::Format::Kdbx3 => credentials.wrong(),
        Open::Limit(LimitExceeded::PayloadSize { .. }) => KeepassError::Unpacked,
        Open::Limit(LimitExceeded::XmlDepth { .. }) => KeepassError::TooDeep,
        _ => KeepassError::Damaged,
    }
}

/// An opened database, wiped when it is dropped, whatever the import did with
/// it: every field of every entry and of its history, attachments, custom
/// data, auto-type sequences, group names and notes, and the metadata.
struct Opened(keepass::Database);

impl Drop for Opened {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// The whole of the regular file at `path`, at most `limit` bytes, read
/// into one buffer that is wiped when dropped and never grows.
fn read_bounded(
    path: &Path,
    limit: u64,
    too_large: KeepassError,
) -> Result<Zeroizing<Vec<u8>>, KeepassError> {
    let mut file = std::fs::File::open(path).map_err(|_| KeepassError::Unreadable)?;
    let metadata = file.metadata().map_err(|_| KeepassError::Unreadable)?;
    if !metadata.is_file() {
        return Err(KeepassError::Unreadable);
    }
    if metadata.len() > limit {
        return Err(too_large);
    }
    let length = usize::try_from(metadata.len()).map_err(|_| KeepassError::Unreadable)?;
    let mut bytes = Zeroizing::new(vec![0; length]);
    file.read_exact(&mut bytes)
        .map_err(|_| KeepassError::Unreadable)?;
    let mut more = [0; 1];
    let grew = file.read(&mut more).map_err(|_| KeepassError::Unreadable)? != 0;
    more.zeroize();
    if grew {
        return Err(KeepassError::Unreadable);
    }
    Ok(bytes)
}

/// How much of an import was saved before something stopped it.
#[derive(Default)]
struct Saved {
    entries: usize,
    attachments: usize,
}

impl Saved {
    /// `cause`, with what was already saved when that is anything.
    fn stopped(&self, cause: AppError) -> AppError {
        if self.entries == 0 && self.attachments == 0 {
            return cause;
        }
        AppError::ImportStopped {
            entries: self.entries,
            attachments: self.attachments,
            cause: Box::new(cause),
        }
    }
}

/// "3 entries and 1 attachment", as an import stopped partway reports it.
pub(crate) fn saved_text(entries: usize, attachments: usize) -> String {
    let count = |count: usize, one: &str, many: &str| {
        format!("{count} {}", if count == 1 { one } else { many })
    };
    format!(
        "{} and {}",
        count(entries, "entry", "entries"),
        count(attachments, "attachment", "attachments")
    )
}

impl Application {
    /// Import the `KeePass` database at `database` into `vault`: entries
    /// through its save, an entry with attachments through its file layer,
    /// which the private vault has too. Each entry is its own durable save, so an
    /// import stopped partway keeps what it saved, and says so.
    pub(crate) fn import_keepass(&mut self, import: &Import) -> Result<Option<Reply>, AppError> {
        let Import {
            vault,
            database,
            credentials,
        } = import;
        let vault = *vault;
        let taken = self.taken_keys(vault)?;
        let bytes = read_bounded(database, MAX_DATABASE_BYTES, KeepassError::TooLarge)?;
        let Plan { entries, summary } = open(&bytes, credentials, taken)?;
        drop(bytes);
        let mut saved = Saved::default();
        for mapping::Planned {
            key,
            document,
            value,
            files,
        } in entries
        {
            if files.is_empty() {
                self.edit(vault, |engine| {
                    engine.write(&key, EntryContent::Value(value), &BTreeSet::new())
                })
                .map_err(|cause| saved.stopped(cause))?;
            } else {
                // The entry is written with its attachments, once they are
                // encrypted.
                drop(value);
                let count = files.len();
                let (fields, sources): (Vec<_>, Vec<_>) = files
                    .into_iter()
                    .map(|file| {
                        (
                            file.field,
                            files::FileSource::Bytes {
                                name: file.name,
                                bytes: file.bytes,
                            },
                        )
                    })
                    .unzip();
                self.set_file(
                    crate::FileTarget::of(vault),
                    files::SetFile::attaching(key, BTreeSet::new(), document, fields, sources),
                )
                .map_err(|cause| saved.stopped(cause))?;
                saved.attachments += count;
            }
            saved.entries += 1;
        }
        Ok(Some(Reply::Imported { summary }))
    }

    /// Every key `vault` holds, deleted ones included: an import never
    /// writes over one.
    fn taken_keys(&self, vault: VaultName) -> Result<BTreeSet<String>, AppError> {
        let local = self.vault_of(vault)?;
        let access = read_access(&local)?;
        Ok(access
            .directory()?
            .iter()
            .map(|row| row.name().as_str().to_owned())
            .collect())
    }
}
