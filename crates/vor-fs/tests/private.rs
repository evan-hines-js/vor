//! Vault state is readable only by the person who owns it, on every platform.
use std::io::Write;

#[test]
fn a_private_directory_tree_is_created_with_every_missing_parent() {
    let root = tempfile::tempdir().unwrap();
    let deep = root.path().join("a").join("b c").join("d");
    let created = vor_fs::create_private_dir_all(&deep).unwrap();
    assert_eq!(created.path(), deep);
    assert!(deep.is_dir());
    // An existing private directory is accepted as it is.
    vor_fs::create_private_dir_all(&deep).unwrap();
    for directory in [
        root.path().join("a"),
        root.path().join("a").join("b c"),
        deep,
    ] {
        assert_owner_only(&directory);
    }
}

/// A directory someone else can write to is never treated as private: they
/// could replace the files Vor keeps in it.
#[cfg(unix)]
#[test]
fn an_existing_directory_others_can_change_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let shared = root.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    for mode in [0o777, 0o775, 0o757, 0o720, 0o702] {
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
        let error = vor_fs::create_private_dir_all(&shared).unwrap_err();
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{mode:o}"
        );
    }
    for mode in [0o700, 0o755] {
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
        vor_fs::create_private_dir_all(&shared).unwrap();
    }
}

#[test]
fn an_existing_file_is_not_a_private_directory() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file");
    std::fs::write(&file, b"").unwrap();
    assert!(vor_fs::create_private_dir_all(&file).is_err());
}

#[test]
fn a_new_private_directory_never_reuses_an_existing_one() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("vault");
    vor_fs::create_private_dir(&directory).unwrap();
    assert_owner_only(&directory);
    let error = vor_fs::create_private_dir(&directory).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    let missing_parent = root.path().join("missing").join("vault");
    assert!(vor_fs::create_private_dir(&missing_parent).is_err());
}

#[test]
fn a_private_file_is_owner_only_inside_a_private_directory() {
    let root = tempfile::tempdir().unwrap();
    let directory = vor_fs::create_private_dir(&root.path().join("vault")).unwrap();
    let mut file = directory
        .open_options()
        .write(true)
        .create_new(true)
        .open("vault.db")
        .unwrap();
    file.write_all(b"sealed").unwrap();
    drop(file);
    assert_owner_only(&directory.path().join("vault.db"));
    let reopened = directory
        .open_options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open("vault.db")
        .unwrap();
    assert_eq!(reopened.metadata().unwrap().len(), 6);
}

/// A private file is created directly inside its private directory, never
/// beside it or below it.
#[test]
fn a_private_file_name_is_one_plain_component() {
    let root = tempfile::tempdir().unwrap();
    let directory = vor_fs::create_private_dir(&root.path().join("vault")).unwrap();
    for name in [
        "",
        ".",
        "..",
        "../escape",
        "a/b",
        "/abs",
        "a\\b",
        "vault.db:stream",
        "vault.db::$DATA",
        "CON",
        "nul.txt",
        "Com1",
        "lpt9.db",
        "trailing.",
        "trailing ",
        "nul\0byte",
        "line\nbreak",
        "a<b",
        "a|b",
        "a?b",
        "a*b",
        "a\"b",
    ] {
        let error = directory
            .open_options()
            .write(true)
            .create_new(true)
            .open(name)
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{name:?}");
    }
    assert!(!root.path().join("escape").exists());
}

/// Outside a private directory only Unix can make a file owner-only.
#[cfg(unix)]
#[test]
fn a_new_owner_file_is_owner_only_and_never_replaces_one() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("copy");
    vor_fs::create_new_owner_file(&path).unwrap();
    assert_owner_only(&path);
    let error = vor_fs::create_new_owner_file(&path).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
}

#[test]
fn a_directory_can_be_flushed_after_a_rename_into_it() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("staged"), b"header").unwrap();
    std::fs::rename(root.path().join("staged"), root.path().join("header")).unwrap();
    vor_fs::sync_directory(root.path()).unwrap();
    assert!(vor_fs::sync_directory(&root.path().join("missing")).is_err());
}

#[test]
fn free_space_is_reported_for_an_existing_directory_only() {
    let root = tempfile::tempdir().unwrap();
    assert!(vor_fs::available_space(root.path()).unwrap() > 0);
    assert!(vor_fs::available_space(&root.path().join("missing")).is_err());
}

#[cfg(unix)]
fn assert_owner_only(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let expected = if path.is_dir() { 0o700 } else { 0o600 };
    assert_eq!(mode, expected, "{}", path.display());
}

/// `icacls` lists each access entry on its own line; an inherited entry is
/// marked `(I)`. Owner-only means exactly the user and SYSTEM, both explicit
/// on a directory and inherited from it on a file, with inheritance from the
/// parent cut.
#[cfg(windows)]
fn assert_owner_only(path: &std::path::Path) {
    let output = std::process::Command::new("icacls")
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success());
    let listing = String::from_utf8_lossy(&output.stdout).replace(&*path.to_string_lossy(), "");
    let entries: Vec<&str> = listing
        .lines()
        .map(str::trim)
        .filter(|line| line.contains(":("))
        .collect();
    let user = std::env::var("USERNAME").unwrap().to_lowercase();
    assert_eq!(entries.len(), 2, "{listing}");
    assert!(
        entries
            .iter()
            .any(|entry| entry.starts_with("NT AUTHORITY\\SYSTEM:")),
        "{listing}"
    );
    assert!(
        entries.iter().any(|entry| entry
            .to_lowercase()
            .split(':')
            .next()
            .unwrap()
            .ends_with(&format!("\\{user}"))),
        "{listing}"
    );
    let inherited = entries.iter().filter(|entry| entry.contains("(I)")).count();
    assert_eq!(inherited, if path.is_dir() { 0 } else { 2 }, "{listing}");
}
