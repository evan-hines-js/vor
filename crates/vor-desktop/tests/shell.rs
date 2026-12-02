//! The window's page reaches only Vor's own commands. Widening the app shell
//! (another plugin permission, a looser content policy, a capturable window)
//! fails here first.
use std::{collections::BTreeSet, path::Path};

fn read(path: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}
fn json(path: &str) -> serde_json::Value {
    serde_json::from_str(&read(path)).unwrap()
}

#[test]
fn the_page_is_granted_exactly_vors_own_commands() {
    let files: Vec<_> =
        std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
    assert_eq!(files, ["main.json"]);
    let capability = json("capabilities/main.json");
    assert_eq!(capability["windows"], serde_json::json!(["main-*"]));
    assert_eq!(
        capability.get("remote"),
        None,
        "no remote origin is granted anything"
    );
    let granted: BTreeSet<_> = capability["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|permission| permission.as_str().unwrap().to_owned())
        .collect();
    // Every command the shell registers, and only those, is in the app
    // manifest and granted to the page: Tauri refuses any other.
    let registered = registered_commands();
    let expected: BTreeSet<_> = registered
        .iter()
        .map(|command| format!("allow-{}", command.replace('_', "-")))
        .collect();
    assert_eq!(granted, expected);
    assert_eq!(manifest_commands(), registered);
}

/// The names between `opening` and the next `]` in `source`.
fn names_after(source: &str, opening: &str) -> BTreeSet<String> {
    let list = source
        .split_once(opening)
        .and_then(|(_, rest)| rest.split_once(']'))
        .unwrap()
        .0;
    list.split(',')
        .map(|name| name.trim().trim_matches('"'))
        .map(|name| name.rsplit("::").next().unwrap().to_owned())
        .filter(|name| !name.is_empty())
        .collect()
}

/// The commands `main.rs` hands Tauri's `generate_handler!`.
fn registered_commands() -> BTreeSet<String> {
    names_after(&read("src/main.rs"), "generate_handler![")
}

/// The commands `build.rs` names in the app manifest.
fn manifest_commands() -> BTreeSet<String> {
    names_after(&read("build.rs"), ".commands(&[")
}

#[test]
fn the_window_keeps_a_strict_content_policy_and_stays_out_of_screen_capture() {
    let config = json("tauri.conf.json");
    assert_eq!(
        config["app"]["security"],
        serde_json::json!({"csp": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src ipc: http://ipc.localhost"})
    );
    let windows = config["app"]["windows"].as_array().unwrap();
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0]["contentProtected"], true);
    assert_eq!(config.get("plugins"), None);
}

/// Vor makes every window itself, from the one window setting, under the
/// labels its capability names (`main-1`, `main-2`, ...): the first at
/// startup, and a fresh one at every lock, which takes the place of the
/// window whose web view held the vault's secrets. Destroying that window
/// ends its web view's content processes, so their freed copies of typed
/// and revealed values leave memory.
#[test]
fn every_lock_replaces_the_window_with_a_fresh_one() {
    let config = json("tauri.conf.json");
    let windows = config["app"]["windows"].as_array().unwrap();
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0]["create"], false, "Vor makes its windows itself");
    assert_eq!(windows[0].get("label"), None);
    let source = read("src/main.rs");
    assert!(source.contains(r#"format!("main-{}""#));
    assert_eq!(
        source.matches("WebviewWindowBuilder::from_config").count(),
        1,
        "one way to make a window"
    );
    let screen = read("src/screen.rs");
    assert!(
        screen.contains("let locked = lock();\n        let _ = screen.window.renew();"),
        "every lock renews the window right after the vault locks"
    );
}

/// The Edge web view writes no crash dumps: its Crashpad reporter is off.
/// The arguments also keep the ones Tauri passes by default.
#[test]
fn the_windows_web_view_writes_no_crash_dumps() {
    let config = json("tauri.conf.json");
    let arguments: BTreeSet<_> = config["app"]["windows"][0]["additionalBrowserArgs"]
        .as_str()
        .unwrap()
        .split_whitespace()
        .collect();
    assert_eq!(
        arguments,
        [
            "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection",
            "--disable-breakpad",
            "--disable-crash-reporter",
        ]
        .into()
    );
}

/// The page runs in an in-memory data store (`WKWebsiteDataStore`
/// `nonPersistentDataStore` on macOS, an ephemeral `WebKitWebContext` on
/// Linux, `InPrivate` on Windows), from assets embedded in the binary, and
/// never stores anything itself.
#[test]
fn the_webview_keeps_its_data_in_memory() {
    let config = json("tauri.conf.json");
    let windows = config["app"]["windows"].as_array().unwrap();
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0]["incognito"], true);
    assert_eq!(windows[0].get("dataDirectory"), None);
    assert_eq!(windows[0].get("dataStoreIdentifier"), None);
    assert_eq!(config["build"].get("devUrl"), None);
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let pages = std::fs::read_dir(&ui)
        .unwrap()
        .chain(std::fs::read_dir(ui.join("vendor")).unwrap());
    for entry in pages {
        let path = entry.unwrap().path();
        if path
            .extension()
            .is_some_and(|extension| extension == "js" || extension == "html")
        {
            let source = std::fs::read_to_string(&path).unwrap();
            for storage in [
                "localStorage",
                "sessionStorage",
                "indexedDB",
                "serviceWorker",
                "caches",
                "document.cookie",
            ] {
                assert!(
                    !source.contains(storage),
                    "{} uses {storage}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn the_shell_links_no_file_shell_http_or_opener_plugin() {
    let manifest: BTreeSet<_> = read("Cargo.toml")
        .lines()
        .filter_map(|line| {
            line.split_once(" = ")
                .map(|(name, _)| name.trim().to_owned())
        })
        .filter(|name| name.starts_with("tauri-plugin"))
        .collect();
    assert_eq!(
        manifest,
        ["tauri-plugin-clipboard-manager", "tauri-plugin-dialog"]
            .map(str::to_owned)
            .into()
    );
}
