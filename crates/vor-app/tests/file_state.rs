use vor_app::{AppError, Application, Reply, Request};

fn request(value: serde_json::Value) -> Request {
    serde_json::from_value(value).unwrap()
}

fn directory(app: &mut Application) -> serde_json::Value {
    serde_json::to_value(
        app.run(Request::Read(vor_app::ReadRequest::List {
            since: vor_app::Since::new(),
        }))
        .unwrap(),
    )
    .unwrap()
}

/// Damage the file layer's tables in the one vault under `home`, whose
/// password is `file state password`.
fn damage_file_state(home: &std::path::Path) {
    assert!(vor_test_fixtures::faults::damage_file_state(
        &home.join(".vor"),
        &vor_keys::Password::new("file state password".to_owned()).unwrap(),
    ));
}

/// A damaged file store keeps the person out of nothing but files: the
/// vault opens, its passwords reveal, and every file command names the
/// file layer as the part that is unavailable.
#[test]
fn a_corrupt_file_store_leaves_passwords_open_and_files_unavailable() {
    let home = tempfile::tempdir().unwrap();
    let clock = vor_test_fixtures::clock();
    let mut app = Application::new(
        home.path().into(),
        vor_test_fixtures::provider(114, "file-state", &clock),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    app.run(request(
        serde_json::json!({"kind":"create", "password":"file state password"}),
    ))
    .unwrap();
    app.run(request(serde_json::json!({"kind": "create_shared"})))
        .unwrap();
    app.run(request(serde_json::json!({
        "kind": "set_value", "vault": {"shared": 0}, "key": "mail", "value": vor_test_fixtures::entry::secret([("notes", serde_json::json!("a private password"))]), "expected": [],
    })))
    .unwrap();
    app.run(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    damage_file_state(home.path());

    app.run(request(
        serde_json::json!({"kind":"open", "password":"file state password"}),
    ))
    .unwrap();

    let listed = directory(&mut app);
    assert_eq!(listed["shared"][0]["status"], "unlocked", "{listed}");
    assert_eq!(
        listed["shared"][0]["file_hosting"], "unavailable",
        "{listed}"
    );
    let revision = listed["shared"][0]["entries"][0]["versions"][0]["revision"].clone();
    assert!(matches!(
        app.run(request(serde_json::json!({"kind": "reveal", "vault": {"shared": 0}, "revision": revision, "field": "notes"}))),
        Ok(Reply::Field { value }) if value.as_str() == "a private password"
    ));
    let source = home.path().join("note.txt");
    std::fs::write(&source, b"a note").unwrap();
    let shared = app.run(request(serde_json::json!({
        "kind":"set_value", "vault": {"shared": 0}, "key": "note", "value": vor_test_fixtures::entry::secret_text(&[]), "attach": [{"field": "file", "source": source}], "expected": [],
    })));
    assert!(matches!(shared, Err(AppError::FileUnavailable(_))));
    let saved = app.run(request(serde_json::json!({
        "kind": "save_copy", "vault": {"shared": 0}, "revision": revision, "file": "00".repeat(32), "directory": home.path(),
    })));
    assert!(matches!(saved, Err(AppError::FileUnavailable(_))));
}

/// `key`'s history as `app` lists it.
fn history(app: &mut Application, key: &str) -> serde_json::Value {
    serde_json::to_value(
        app.run(request(
            serde_json::json!({"kind": "history", "vault": {"shared": 0}, "key": key}),
        ))
        .unwrap(),
    )
    .unwrap()
}

/// Each kind in `key`'s history, oldest first.
fn history_kinds(app: &mut Application, key: &str) -> Vec<serde_json::Value> {
    history(app, key)["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|version| version["kind"].clone())
        .collect()
}

fn row<'a>(listed: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
    listed["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["key"] == key)
        .unwrap()
}

/// `key`'s only shown version in `listed`.
fn shown(listed: &serde_json::Value, key: &str) -> serde_json::Value {
    let row = row(listed, key);
    assert_eq!(row["versions"].as_array().unwrap().len(), 1, "{row}");
    row["versions"][0].clone()
}

/// A version's kind comes from the version itself: with the file layer
/// unavailable every version still shows as a value or a file, and only
/// whether this device stores the file reads as unknown.
#[test]
fn history_shows_each_versions_kind_while_files_are_unavailable() {
    let home = tempfile::tempdir().unwrap();
    let clock = vor_test_fixtures::clock();
    let mut app = Application::new(
        home.path().into(),
        vor_test_fixtures::provider(115, "file-state", &clock),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    app.run(request(
        serde_json::json!({"kind":"create", "password":"file state password"}),
    ))
    .unwrap();
    app.run(request(serde_json::json!({"kind": "create_shared"})))
        .unwrap();
    let source = home.path().join("note.txt");
    std::fs::write(&source, b"a note").unwrap();
    app.run(request(serde_json::json!({
        "kind":"set_value", "vault": {"shared": 0}, "key": "note", "value": vor_test_fixtures::entry::secret_text(&[]), "attach": [{"field": "file", "source": source}], "expected": [],
    })))
    .unwrap();
    let shared = (0..1000)
        .find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            let listed = directory(&mut app);
            listed["shared"][0]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["key"] == "note")
                .then_some(listed)
        })
        .expect("the file is shared");
    let file = shown(&shared, "note");
    assert_eq!(file["kind"], "value", "{file}");
    assert_eq!(file["files"][0]["here"], "stored", "{file}");
    app.run(request(serde_json::json!({
        "kind": "set_value", "vault": {"shared": 0}, "key": "mail", "value": vor_test_fixtures::entry::secret([("notes", serde_json::json!("first"))]), "expected": [],
    })))
    .unwrap();
    let first = shown(&directory(&mut app), "mail")["revision"].clone();
    app.run(request(serde_json::json!({
        "kind": "set_value", "vault": {"shared": 0}, "key": "mail", "value": vor_test_fixtures::entry::secret([("notes", serde_json::json!("second"))]), "expected": [first],
    })))
    .unwrap();
    let open_history = ["mail", "note"].map(|key| history(&mut app, key));
    app.run(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    damage_file_state(home.path());
    app.run(request(
        serde_json::json!({"kind":"open", "password":"file state password"}),
    ))
    .unwrap();

    let listed = directory(&mut app);
    assert_eq!(
        listed["shared"][0]["file_hosting"], "unavailable",
        "{listed}"
    );
    assert_eq!(history_kinds(&mut app, "mail"), ["value", "value"]);
    assert_eq!(history_kinds(&mut app, "note"), ["value"]);
    for (key, open) in ["mail", "note"].into_iter().zip(&open_history) {
        assert_eq!(&history(&mut app, key), open);
    }
    let unknown = shown(&listed, "note");
    assert_eq!(unknown["kind"], "value", "{unknown}");
    assert_eq!(unknown["files"][0]["name"], "note.txt", "{unknown}");
    assert_eq!(unknown["files"][0]["here"], "unknown", "{unknown}");
    assert_eq!(shown(&listed, "mail")["kind"], "value");
}
