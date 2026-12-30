use std::io::Cursor;
use vor_app::{
    native_host::NativeHost,
    stdio::{request, serve},
    AppError, Application, Reply, Request,
};

fn exchange(
    mut execute: impl FnMut(Request) -> Result<Reply, AppError>,
    requests: &str,
) -> Vec<serde_json::Value> {
    let mut output = Vec::new();
    serve(
        request,
        |decoded| execute(decoded).map_err(|error| error.to_string()),
        Cursor::new(requests),
        &mut output,
    )
    .unwrap();
    String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// The host a read-only client of `home` talks to.
fn read_only(home: &std::path::Path) -> NativeHost {
    NativeHost::read_only(
        home.to_owned(),
        vor_test_fixtures::command_runtime().handle().clone(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
    )
}

#[cfg(feature = "networked")]
#[test]
fn readonly_client_uses_real_vault_and_cannot_mutate_or_read_after_lock() {
    readonly_vault(vor_app::VaultName::Shared(vor_app::SharedRef::FIRST));
}

#[test]
fn readonly_client_keeps_private_vault_read_only_and_unreadable_after_lock() {
    readonly_vault(vor_app::VaultName::Private);
}

fn readonly_vault(vault: vor_app::VaultName) {
    let home = tempfile::tempdir().unwrap();
    let mut owner = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    owner
        .run(Request::Change(Box::new(vor_app::ChangeRequest::Home(
            vor_app::HomeChange::Create {
                password: vor_keys::Password::new("test password".into()).unwrap(),
                place: vor_vault::location::Place::ThisComputer,
            },
        ))))
        .unwrap();
    #[cfg(feature = "networked")]
    if matches!(vault, vor_app::VaultName::Shared(_)) {
        owner
            .run(
                serde_json::from_value::<Request>(serde_json::json!({"kind":"create_shared"}))
                    .unwrap(),
            )
            .unwrap();
    }
    let directory = owner
        .run(Request::Change(Box::new(vor_app::ChangeRequest::Entry(
            vor_app::EntryChange::SetValue {
                vault,
                key: vor_core::vault::EntryPath::new("deployment".into()).unwrap(),
                value: vor_app::values::Draft::from_json(&vor_test_fixtures::entry::secret([(
                    "notes",
                    serde_json::json!("private credential"),
                )]))
                .expect("valid draft fixture"),
                keep: None,
                attach: Vec::new(),
                expected: std::collections::BTreeSet::default(),
            },
        ))))
        .unwrap();
    let directory = serde_json::to_value(directory).unwrap();
    assert!(!directory.to_string().contains("private credential"));
    let entries = match vault {
        vor_app::VaultName::Private => &directory["private"]["entries"],
        #[cfg(feature = "networked")]
        vor_app::VaultName::Shared(_) => &directory["shared"][0]["entries"],
    };
    let id = entries[0]["versions"][0]["revision"].as_str().unwrap();
    owner
        .run(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    let requests = [
        serde_json::json!({"kind":"open", "password":"test password"}),
        serde_json::json!({"kind":"reveal", "vault": vault, "revision":id, "field": "notes"}),
        serde_json::json!({"kind":"set_value", "vault": vault, "key":"deployment", "value":vor_test_fixtures::entry::secret([("notes", serde_json::json!("overwritten"))]), "expected":[id]}),
        serde_json::json!({"kind":"resolve", "vault": vault, "key":"deployment", "selected":id, "expected":[id]}),
        serde_json::json!({"kind":"create", "password":"password"}),
        serde_json::json!({"kind":"reveal", "vault": vault, "revision":id, "field": "notes"}),
        serde_json::json!({"kind":"lock"}),
        serde_json::json!({"kind":"reveal", "vault": vault, "revision":id, "field": "notes"}),
    ].into_iter().map(|r| r.to_string()+"\n").collect::<String>();
    let client = read_only(home.path());
    let replies = exchange(|request| client.execute(request), &requests);
    assert_eq!(replies[0]["value"]["status"], "open");
    #[cfg(feature = "networked")]
    if matches!(vault, vor_app::VaultName::Shared(_)) {
        assert_eq!(replies[0]["value"]["shared"][0]["status"], "unlocked");
    }
    assert_eq!(replies[1]["value"]["value"], "private credential");
    for reply in &replies[2..5] {
        assert_eq!(reply["status"], "error");
        assert_eq!(reply["error"], "This client has read-only access");
    }
    assert_eq!(replies[5]["value"]["value"], "private credential");
    assert_eq!(replies[6]["value"]["status"], "locked");
    assert_eq!(replies[7]["status"], "error");
    assert_eq!(
        std::fs::read_dir(home.path().join(".vor"))
            .unwrap()
            .filter(|entry| entry.as_ref().unwrap().path().is_dir())
            .count(),
        1,
        "a read-only client created a vault"
    );
    assert!(matches!(
        client
            .execute(Request::Read(vor_app::ReadRequest::List {
                since: vor_app::Since::new(),
            }))
            .unwrap(),
        Reply::Directory { .. }
    ));
}

/// A read-only client changes nothing and starts nothing: it reads, opens
/// and locks, and is refused every command that pulls, takes the vault
/// online or offline, or starts, stops or drops a file job.
#[cfg(feature = "networked")]
#[test]
fn a_readonly_client_is_refused_every_command_that_changes_anything() {
    let home = tempfile::tempdir().unwrap();
    let mut owner = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    owner
        .run(Request::Change(Box::new(vor_app::ChangeRequest::Home(
            vor_app::HomeChange::Create {
                password: vor_keys::Password::new("test password".into()).unwrap(),
                place: vor_vault::location::Place::ThisComputer,
            },
        ))))
        .unwrap();
    owner
        .run(Request::Change(Box::new(vor_app::ChangeRequest::Network(
            vor_app::NetworkChange::CreateShared {
                tor: vor_onion::bridges::TorEntry::Direct,
            },
        ))))
        .unwrap();
    owner
        .run(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    drop(owner);
    let refused = [
        serde_json::json!({"kind":"sync", "shared": 0}),
        serde_json::json!({"kind":"cancel_sync", "shared": 0}),
        serde_json::json!({"kind":"go_online", "shared": 0}),
        serde_json::json!({"kind":"go_offline", "shared": 0}),
        serde_json::json!({"kind":"cancel_file_job", "vault": {"shared": 0}, "job": format!("download-{}", "00".repeat(32))}),
        serde_json::json!({"kind":"forget_file_job", "vault": {"shared": 0}, "job": "share-1"}),
        serde_json::json!({"kind":"download", "shared": 0, "revision": "00".repeat(32), "file": "00".repeat(32)}),
    ];
    let requests = std::iter::once(serde_json::json!({"kind":"open", "password":"test password"}))
        .chain(refused.iter().cloned())
        .chain([
            serde_json::json!({"kind":"list"}),
            serde_json::json!({"kind":"members", "shared": 0}),
            serde_json::json!({"kind":"lock"}),
        ])
        .map(|request| request.to_string() + "\n")
        .collect::<String>();
    let client = read_only(home.path());
    let replies = exchange(|request| client.execute(request), &requests);
    assert_eq!(
        replies[0]["value"]["shared"][0]["status"], "unlocked",
        "{}",
        replies[0]
    );
    for (request, reply) in refused.iter().zip(&replies[1..]) {
        assert_eq!(
            reply,
            &serde_json::json!({"status": "error", "error": "This client has read-only access"}),
            "{request}"
        );
    }
    let read = &replies[1 + refused.len()..];
    assert_eq!(
        read[0]["value"]["shared"][0]["connectivity"]["kind"],
        "offline"
    );
    assert_eq!(read[1]["value"]["kind"], "members");
    assert_eq!(read[2]["value"]["status"], "locked");
}

#[test]
fn invalid_requests_are_rejected_without_echoing_values_and_next_frame_still_works() {
    let home = tempfile::tempdir().unwrap();
    let client = read_only(home.path());
    let replies = exchange(
        |request| client.execute(request),
        "{\"kind\":\"list\",\"secret\":\"do not echo\"}\n{\"kind\":\"list\"}\n",
    );
    assert_eq!(replies[0]["status"], "error");
    assert!(!replies[0].to_string().contains("do not echo"));
    assert_eq!(replies[1]["value"]["status"], "closed");
}

#[test]
fn oversized_and_truncated_frames_close_the_connection_without_execution() {
    let home = tempfile::tempdir().unwrap();
    for input in [vec![b' '; 1024 * 1024 + 1], b"{\"kind\":\"list\"}".to_vec()] {
        let mut app = Application::new(
            home.path().to_owned(),
            vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        let mut output = Vec::new();
        assert!(serve(
            request,
            |decoded| app.run(decoded).map_err(|error| error.to_string()),
            Cursor::new(input),
            &mut output,
        )
        .is_err());
        assert_eq!(output.len(), 0);
    }
}

#[cfg(feature = "networked")]
#[test]
fn a_readonly_client_opens_with_the_saved_tor_entry_and_cannot_replace_it() {
    const OBFS4: &str = "obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";
    let home = tempfile::tempdir().unwrap();
    let program = home.path().join("lyrebird");
    std::fs::write(&program, b"").unwrap();
    let programs = format!("obfs4 {}", program.display());
    let mut app = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    app.run(Request::Change(Box::new(vor_app::ChangeRequest::Home(
        vor_app::HomeChange::Create {
            password: vor_keys::Password::new("test password".into()).unwrap(),
            place: vor_vault::location::Place::ThisComputer,
        },
    ))))
    .unwrap();
    app.run(Request::Change(Box::new(vor_app::ChangeRequest::Network(
        vor_app::NetworkChange::CreateShared {
            tor: vor_onion::bridges::TorEntry::Direct,
        },
    ))))
    .unwrap();
    app.run(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    let requests = [
        serde_json::json!({"kind":"open", "password":"test password", "bridges": OBFS4, "programs": programs}),
        serde_json::json!({"kind":"set_bridges", "shared": 0, "bridges": OBFS4, "programs": programs}),
        serde_json::json!({"kind":"open", "password":"test password"}),
        serde_json::json!({"kind":"bridges", "shared": 0}),
    ]
    .into_iter()
    .map(|r| r.to_string() + "\n")
    .collect::<String>();
    drop(app);
    let client = read_only(home.path());
    let replies = exchange(|request| client.execute(request), &requests);
    assert_eq!(replies[0]["status"], "error");
    assert_eq!(replies[1]["error"], "This client has read-only access");
    assert_eq!(replies[2]["value"]["shared"][0]["status"], "unlocked");
    assert_eq!(
        replies[3]["value"],
        serde_json::json!({"kind": "bridges", "bridges": "", "programs": ""}),
        "a read-only client replaced the saved Tor entry"
    );
}

#[cfg(feature = "networked")]
#[test]
fn refused_requests_name_what_was_wrong_without_echoing_any_of_it() {
    const MARK: &str = "do-not-echo";
    const PLAIN: &str = "Bridge 192.0.2.66:443 316E643333645F6D79216558614D3931657A5F5F";
    const OBFS4: &str = "obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";
    let home = tempfile::tempdir().unwrap();
    let missing = home.path().join(MARK);
    let second = home.path().join("second").join(MARK);
    let mut app = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    let refusals = [
        (
            serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": format!("{PLAIN}\n\n{MARK}"), "programs": ""}),
            "Bridge line 3 is not a bridge Vor can use. Copy it exactly as you received it.",
        ),
        (
            serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": format!("\n{OBFS4}"), "programs": ""}),
            "Bridge line 2 needs the program that runs its transport. Add that program.",
        ),
        (
            serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": OBFS4, "programs": format!("obfs4 {}", missing.display())}),
            "A bridge program was not found on this device. Check each program’s full path.",
        ),
        (
            serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": OBFS4, "programs": format!("obfs4 {}\nobfs4 {}", missing.display(), second.display())}),
            "A transport has more than one program. Keep one line for it.",
        ),
        (
            serde_json::json!({"kind": "set_value", "vault": {"shared": 0}, "key": "k", "value": vor_test_fixtures::entry::secret([("notes", serde_json::json!(MARK.repeat(10_000)))]), "expected": []}),
            "This value is too large. Store it as a file instead.",
        ),
        (
            serde_json::json!({"kind": "set_value", "vault": {"shared": 0}, "key": "k", "value": vor_test_fixtures::entry::secret([("file", serde_json::json!({"type": "vor", "name": MARK}))]), "expected": []}),
            "Each field of an entry holds text.",
        ),
        (
            serde_json::json!({"kind": "set_value", "vault": {"shared": 0}, "key": format!("{MARK}//x"), "value": 1, "expected": []}),
            "Every part between “/” needs a name.",
        ),
        (
            serde_json::json!({"kind": "reveal", "vault": {"shared": 0}, "revision": MARK}),
            "Invalid revision",
        ),
        (
            serde_json::json!({"kind": "list", MARK: MARK}),
            "Invalid command",
        ),
        (serde_json::json!({"kind": MARK}), "Invalid command"),
    ];
    let requests = refusals
        .iter()
        .map(|(request, _)| request.to_string() + "\n")
        .collect::<String>();
    let replies = exchange(|request| app.run(request), &requests);
    assert_eq!(replies.len(), refusals.len());
    for ((request, refusal), reply) in refusals.iter().zip(&replies) {
        assert_eq!(
            reply,
            &serde_json::json!({"status": "error", "error": refusal}),
            "{request}"
        );
    }
}

#[test]
fn command_boundary_owns_a_zeroizing_password() {
    let command: vor_app::Request = serde_json::from_value(
        serde_json::json!({"kind":"create", "password":"sensitive password"}),
    )
    .unwrap();
    let vor_app::Request::Change(change) = command else {
        panic!("a change");
    };
    let vor_app::ChangeRequest::Home(vor_app::HomeChange::Create { password, .. }) = *change else {
        panic!("create");
    };
    let password: vor_keys::Password = password;
    assert_eq!(format!("{password:?}"), "Password([REDACTED])");
    assert!(serde_json::from_value::<vor_app::Request>(
        serde_json::json!({"kind":"open", "password":""})
    )
    .is_err());
}
