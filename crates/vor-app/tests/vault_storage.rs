//! Vor keeps vaults in its own folder under random names. Before a password
//! is entered, nothing the app shows depends on which vaults exist.
use vor_app::{Application, Request};

fn request(value: serde_json::Value) -> Result<Request, serde_json::Error> {
    serde_json::from_value(value)
}

/// Why the decoder of `request`'s own class refused it.
fn refusal(request: serde_json::Value) -> String {
    assert!(serde_json::from_value::<Request>(request.clone()).is_err());
    let refused = match request["kind"].as_str() {
        Some("open") => serde_json::from_value::<vor_app::SessionRequest>(request).err(),
        Some("create") => serde_json::from_value::<vor_app::HomeChange>(request).err(),
        #[cfg(feature = "networked")]
        Some("join") => serde_json::from_value::<vor_app::NetworkChange>(request).err(),
        _ => panic!("a home creation, opening, or join request"),
    };
    refused.unwrap().to_string()
}

fn closed_listing(home: &std::path::Path) -> serde_json::Value {
    let reply = Application::new(
        home.to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    )
    .run(Request::Read(vor_app::ReadRequest::List {
        since: vor_app::Since::new(),
    }))
    .unwrap();
    serde_json::to_value(reply).unwrap()
}

#[test]
fn the_closed_listing_is_the_same_whatever_vaults_exist() {
    let empty = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let mut app = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    for password in ["first private password", "second private password"] {
        app.run(request(serde_json::json!({"kind": "create", "password": password})).unwrap())
            .unwrap();
        #[cfg(feature = "networked")]
        app.run(request(serde_json::json!({"kind": "create_shared"})).unwrap())
            .unwrap();
        app.run(Request::Session(vor_app::SessionRequest::Lock {}))
            .unwrap();
    }
    drop(app);
    assert_eq!(
        std::fs::read_dir(home.path().join(".vor"))
            .unwrap()
            .filter(|entry| entry.as_ref().unwrap().path().is_dir())
            .count(),
        2
    );
    let listing = closed_listing(home.path());
    assert_eq!(listing, closed_listing(empty.path()));
    assert_eq!(listing["status"], "closed");
    assert!(!listing.to_string().contains(".vor"), "{listing}");
}

#[test]
fn create_open_and_join_take_no_location() {
    for kind in ["create", "open"] {
        let error = refusal(serde_json::json!({
            "kind": kind, "path": "/tmp/Family recipes.vor", "password": "a password"
        }));
        assert!(error.contains("unknown field `path`"), "{error}");
    }
    #[cfg(feature = "networked")]
    {
        let error = refusal(serde_json::json!({
            "kind": "join", "path": "/tmp/Work.vor"
        }));
        assert!(error.contains("unknown field `path`"), "{error}");
    }
}

#[test]
fn a_password_opens_its_own_private_vault() {
    password_opens_its_own_vault(vor_app::VaultName::Private);
}

#[cfg(feature = "networked")]
#[test]
fn a_password_opens_its_own_shared_vault() {
    password_opens_its_own_vault(vor_app::VaultName::Shared(vor_app::SharedRef::FIRST));
}

fn password_opens_its_own_vault(vault: vor_app::VaultName) {
    let home = tempfile::tempdir().unwrap();
    let mut app = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    for (password, value) in [
        ("first password", "first secret"),
        ("second password", "second secret"),
    ] {
        app.run(request(serde_json::json!({"kind": "create", "password": password})).unwrap())
            .unwrap();
        #[cfg(feature = "networked")]
        if matches!(vault, vor_app::VaultName::Shared(_)) {
            app.run(request(serde_json::json!({"kind": "create_shared"})).unwrap())
                .unwrap();
        }
        app.run(Request::Change(Box::new(vor_app::ChangeRequest::Entry(
            vor_app::EntryChange::SetValue {
                vault,
                key: vor_core::vault::EntryPath::new("note".into()).unwrap(),
                value: vor_app::values::Draft::from_json(&vor_test_fixtures::entry::secret([(
                    "notes",
                    serde_json::json!(value),
                )]))
                .expect("valid draft fixture"),
                keep: None,
                attach: Vec::new(),
                expected: std::collections::BTreeSet::default(),
            },
        ))))
        .unwrap();
        app.run(Request::Session(vor_app::SessionRequest::Lock {}))
            .unwrap();
    }
    for (password, value) in [
        ("second password", "second secret"),
        ("first password", "first secret"),
    ] {
        let listing = serde_json::to_value(
            app.run(request(serde_json::json!({"kind": "open", "password": password})).unwrap())
                .unwrap(),
        )
        .unwrap();
        let selected = match vault {
            vor_app::VaultName::Private => &listing["private"],
            #[cfg(feature = "networked")]
            vor_app::VaultName::Shared(_) => &listing["shared"][0],
        };
        let revision = selected["entries"][0]["versions"][0]["revision"]
            .as_str()
            .unwrap();
        let revealed = serde_json::to_value(
            app.run(
                request(
                    serde_json::json!({"kind": "reveal", "vault": vault, "revision": revision, "field": "notes"}),
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(revealed["value"], value);
    }
    let error = app
        .run(request(serde_json::json!({"kind": "open", "password": "never used"})).unwrap())
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "No vault on this computer or its drives opens with this password."
    );
    let error = app
        .run(request(serde_json::json!({"kind": "create", "password": "first password"})).unwrap())
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "This password already opens a vault on this computer or one of its drives. Choose a different password for each vault."
    );
}
