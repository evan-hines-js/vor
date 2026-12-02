//! The running window keeps nothing on disk: its web view's data store is
//! in memory. Opens a real Vor window, so it runs only on request, on a
//! desktop session:
//! `cargo test -p vor-desktop --test webview_store -- --ignored`.
use std::{path::Path, process::Command, time::Duration};

fn files_under(directory: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(directory) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        found.push(path.clone());
        if path.is_dir() {
            found.extend(files_under(&path));
        }
    }
    found
}

/// A window shown for a while, then closed, leaves its home as it found it:
/// no web view data store, cache, cookie, local storage or saved window
/// state, under any of the folders each system's web view writes to.
#[test]
#[ignore = "opens a real window; run on a desktop session"]
fn a_shown_window_leaves_nothing_in_its_home() {
    let home = tempfile::tempdir().unwrap();
    let mut window = Command::new(env!("CARGO_BIN_EXE_vor-desktop"))
        .env("HOME", home.path())
        .env("CFFIXED_USER_HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("XDG_DATA_HOME", home.path().join(".local/share"))
        .env("XDG_CACHE_HOME", home.path().join(".cache"))
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(10));
    assert!(window.try_wait().unwrap().is_none(), "the window opened");
    window.kill().unwrap();
    window.wait().unwrap();
    assert_eq!(files_under(home.path()), Vec::<std::path::PathBuf>::new());
}
