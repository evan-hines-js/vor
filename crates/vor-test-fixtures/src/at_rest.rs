//! What Vor keeps on disk, checked file by file: its folder holds only the
//! encrypted database of each vault of a home, the encrypted records of its
//! stored files inside it, each vault's local database, their rollback
//! journals, sealed home headers and records, and empty lock files, and no
//! readable value, every one under a neutral name (`vor_vault::layout`). Tor keeps
//! its state in memory, so no file under a vault's Tor directory is one Vor
//! keeps.
use std::path::{Path, PathBuf};
use vor_vault::disk_names::{
    FOLDER_BYTES, HEADER, HEADER_REPLACEMENT, HOME_LOCK, JOURNAL_SUFFIX, LOCAL_DATABASE, RECORD,
    RECORD_REPLACEMENT, RECOVERY, RECOVERY_REPLACEMENT, STATE_LOCK,
};
use vor_vault::{
    home::SharedSlot,
    layout::{shared_database, PRIVATE_DATABASE},
};

/// The kind of a file Vor keeps in its folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stored {
    Lock,
    Header,
    Record,
    Recovery,
    Database,
    Journal,
}

/// What the file at `relative`, inside Vor's folder, is; `None` for a file
/// Vor never keeps.
#[must_use]
pub fn stored_kind(relative: &Path) -> Option<Stored> {
    let hex = |name: &str, bytes: usize| {
        name.len() == 2 * bytes
            && name
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let parts: Option<Vec<&str>> = relative.iter().map(std::ffi::OsStr::to_str).collect();
    let parts = parts?;
    let [vault, ref rest @ ..] = parts[..] else {
        return None;
    };
    if !hex(vault, FOLDER_BYTES) {
        return None;
    }
    let databases: Vec<String> = std::iter::once(PRIVATE_DATABASE.to_owned())
        .chain(SharedSlot::all().map(shared_database))
        .collect();
    let database = |name: &str| databases.iter().any(|database| database == name);
    let state = |name: &str| {
        databases
            .iter()
            .any(|database| vor_vault::layout::state_dir(Path::new(database)) == Path::new(name))
    };
    let journal = |name: &str| name.strip_suffix(JOURNAL_SUFFIX).is_some_and(database);
    match rest {
        [name] if *name == HEADER || *name == HEADER_REPLACEMENT => Some(Stored::Header),
        [name] if *name == RECORD || *name == RECORD_REPLACEMENT => Some(Stored::Record),
        [name] if *name == RECOVERY || *name == RECOVERY_REPLACEMENT => Some(Stored::Recovery),
        [name] if *name == HOME_LOCK => Some(Stored::Lock),
        [folder, name] if state(folder) && *name == STATE_LOCK => Some(Stored::Lock),
        [folder, name] if state(folder) && *name == LOCAL_DATABASE => Some(Stored::Database),
        [folder, name]
            if state(folder) && name.strip_suffix(JOURNAL_SUFFIX) == Some(LOCAL_DATABASE) =>
        {
            Some(Stored::Journal)
        }
        [name] if database(name) => Some(Stored::Database),
        [name] if journal(name) => Some(Stored::Journal),
        _ => None,
    }
}

/// Every file under `directory`, with its bytes.
#[must_use]
pub fn files_under(directory: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(directory) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_under(&path));
        } else if let Ok(bytes) = std::fs::read(&path) {
            found.push((path, bytes));
        }
    }
    found
}

/// Every file in Vor's folder under `home` is one Vor keeps encrypted, and
/// neither its bytes nor its path hold any of `markers`. Returns the files
/// with their kinds.
///
/// # Panics
/// On the first file that breaks the rule.
#[must_use]
pub fn assert_encrypted_at_rest(home: &Path, markers: &[&str]) -> Vec<(PathBuf, Stored)> {
    let folder = home.join(".vor");
    let stored = files_under(&folder);
    assert!(!stored.is_empty(), "{} holds no files", folder.display());
    let mut kinds = Vec::new();
    for (path, bytes) in stored {
        let name = path.display().to_string();
        let relative = path.strip_prefix(&folder).expect("listed under the folder");
        let Some(kind) = stored_kind(relative) else {
            panic!("{name} is not a file Vor keeps")
        };
        match kind {
            Stored::Lock => assert!(bytes.is_empty(), "{name} holds data"),
            Stored::Database => assert!(
                !bytes.starts_with(b"SQLite format 3\0"),
                "{name} is a plaintext database"
            ),
            Stored::Header | Stored::Record | Stored::Recovery | Stored::Journal => {}
        }
        let shown = relative.display().to_string();
        for marker in markers {
            assert!(
                !bytes
                    .windows(marker.len())
                    .any(|window| window == marker.as_bytes()),
                "{name} ({kind:?}) holds {marker}"
            );
            assert!(!shown.contains(marker), "{name} names {marker}");
        }
        assert!(
            !shown.to_ascii_lowercase().contains("vor"),
            "{name} names Vor"
        );
        kinds.push((path, kind));
    }
    kinds
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// Tor's state lives in memory: a file under a vault's Tor directory is
    /// one Vor never keeps, whatever it is.
    #[test]
    fn nothing_under_a_vaults_tor_directory_is_kept() {
        for file in ["state.json", "keys/hs.key", "cache/consensus"] {
            let path = Path::new(VAULT).join("2.d").join("1").join(file);
            assert_eq!(stored_kind(&path), None, "{}", path.display());
        }
        assert_eq!(
            stored_kind(&Path::new(VAULT).join("2")),
            Some(Stored::Database)
        );
    }

    /// Only the neutral layout counts: a vault folder named otherwise, or a
    /// name that says what Vor keeps, is not a file Vor keeps.
    #[test]
    fn only_neutral_names_are_kept() {
        for path in [
            Path::new("Vor").join(VAULT).join("2"),
            Path::new(&VAULT[..32]).join("2"),
            Path::new(&VAULT.to_ascii_uppercase()).join("2"),
            Path::new(VAULT).join("vault.meta"),
            Path::new(VAULT).join("vault.db"),
            Path::new(VAULT).join("2.d").join("files").join("files.db"),
            Path::new(VAULT)
                .join("2.d")
                .join("0123456789abcdef")
                .join("0")
                .join("x.blob"),
            Path::new(VAULT)
                .join("2.d")
                .join("0123456789abcdef")
                .join("0")
                .join(VAULT),
        ] {
            assert_eq!(stored_kind(&path), None, "{}", path.display());
        }
    }

    /// A stored file's records live inside its vault's database: a home
    /// keeps no file of its own for a stored copy, and a vault's local
    /// bookkeeping is one database in its state folder.
    #[test]
    fn a_home_keeps_no_file_per_stored_copy() {
        let state = Path::new(VAULT).join(vor_vault::layout::state_dir(Path::new(
            &shared_database(SharedSlot::FIRST),
        )));
        assert_eq!(
            stored_kind(&state.join(LOCAL_DATABASE)),
            Some(Stored::Database)
        );
        assert_eq!(
            stored_kind(&state.join(format!("{LOCAL_DATABASE}{JOURNAL_SUFFIX}"))),
            Some(Stored::Journal)
        );
        for path in [
            state.join(LOCAL_DATABASE).join(VAULT),
            state.join("3"),
            state.join("0123456789abcdef").join("1"),
            state.join("0123456789abcdef").join("0").join(VAULT),
        ] {
            assert_eq!(stored_kind(&path), None, "{}", path.display());
        }
    }
}
