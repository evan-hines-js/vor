#[path = "support/approval.rs"]
mod approval;
use std::time::Duration;
use vor_onion::MockNetwork;
mod online;
mod support;
use std::sync::Arc;
use vor_app::{
    native_host::NativeHost, ChangeRequest, ReadRequest, Reply, SessionRequest, VaultReply,
};

/// Save `text` as a new entry `key` of the shared vault.
fn shared_text(key: &str, text: &str) -> ChangeRequest {
    ChangeRequest::Entry(vor_app::EntryChange::SetValue {
        vault: vor_app::VaultName::Shared(vor_app::SharedRef::FIRST),
        key: vor_core::vault::EntryPath::new(key.into()).unwrap(),
        value: vor_app::values::Draft::from_json(&vor_test_fixtures::entry::secret([(
            "notes",
            serde_json::json!(text),
        )]))
        .expect("valid draft fixture"),
        keep: None,
        attach: Vec::new(),
        expected: std::collections::BTreeSet::default(),
    })
}

/// Joining happens from inside an open home: a join on a device with no
/// home open is refused plainly, and nothing is made.
#[test]
fn a_join_without_an_open_home_is_refused() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    let network = MockNetwork::new();
    let owner_home = tempfile::tempdir().unwrap();
    let visitor_home = tempfile::tempdir().unwrap();
    let owner = NativeHost::new(
        owner_home.path().to_owned(),
        runtime.handle().clone(),
        Arc::new(support::Launcher::new(&network, 1)),
        vor_test_fixtures::provider(43, "application", &vor_test_fixtures::clock()),
    );
    let visitor = NativeHost::new(
        visitor_home.path().to_owned(),
        runtime.handle().clone(),
        Arc::new(support::Launcher::new(&network, 2)),
        vor_test_fixtures::provider(44, "application", &vor_test_fixtures::clock()),
    );
    create_owned(&owner, "owner password");
    online::online(&runtime, &owner);
    let Reply::Invitation { invitation, .. } = owner
        .execute(ChangeRequest::Membership(
            vor_app::MembershipChange::Share {
                shared: vor_app::SharedRef::FIRST,
                access: vor_core::vault::MemberAccess::ReadWrite,
            },
        ))
        .unwrap()
    else {
        panic!("missing invitation")
    };
    let refused = visitor
        .execute(
            serde_json::from_value::<vor_app::Request>(
                serde_json::json!({"kind":"join", "invitation":invitation}),
            )
            .unwrap(),
        )
        .err()
        .unwrap();
    assert!(matches!(refused, vor_app::AppError::NoVault), "{refused:?}");
    assert_eq!(refused.to_string(), "Open a vault first");
    assert_eq!(directory(&visitor)["status"], "closed");
    assert_eq!(
        std::fs::read_dir(visitor_home.path()).unwrap().count(),
        0,
        "nothing was made"
    );
}

#[test]
fn offline_invitation_survives_restart_and_connects_without_rescanning() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    let network = MockNetwork::new();
    let owner_transport = Arc::new(support::Launcher::new(&network, 1));
    let visitor_transport = Arc::new(support::Launcher::new(&network, 2));
    let owner_home = tempfile::tempdir().unwrap();
    let visitor_home = tempfile::tempdir().unwrap();
    let owner = NativeHost::new(
        owner_home.path().to_owned(),
        runtime.handle().clone(),
        owner_transport.clone(),
        vor_test_fixtures::provider(41, "application", &vor_test_fixtures::clock()),
    );
    let visitor = NativeHost::new(
        visitor_home.path().to_owned(),
        runtime.handle().clone(),
        visitor_transport.clone(),
        vor_test_fixtures::provider(42, "application", &vor_test_fixtures::clock()),
    );
    visitor_transport.release.send_replace(false);
    create_owned(&owner, "owner password");
    owner
        .execute(shared_text("Welcome", "saved before the scan"))
        .unwrap();
    online::online(&runtime, &owner);
    let Reply::Invitation { invitation, .. } = owner
        .execute(ChangeRequest::Membership(
            vor_app::MembershipChange::Share {
                shared: vor_app::SharedRef::FIRST,
                access: vor_core::vault::MemberAccess::ReadWrite,
            },
        ))
        .unwrap()
    else {
        panic!("missing invitation")
    };
    create_home(&visitor, "visitor password");
    visitor
        .execute(
            serde_json::from_value::<vor_app::Request>(
                serde_json::json!({"kind":"join", "invitation":invitation}),
            )
            .unwrap(),
        )
        .unwrap();
    runtime.block_on(async {
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let listing = directory(&visitor);
    assert_eq!(listing["shared"][0]["status"], "joining");
    assert_eq!(listing["shared"][0]["connectivity"]["kind"], "connecting");
    assert!(
        listing["shared"][0].get("entries").is_none(),
        "a joining vault lists no entries"
    );
    drop(visitor);

    let mut visitor = NativeHost::new(
        visitor_home.path().to_owned(),
        runtime.handle().clone(),
        visitor_transport.clone(),
        vor_test_fixtures::provider(43, "application", &vor_test_fixtures::clock()),
    );
    visitor_transport.release.send_replace(false);
    visitor
        .execute(SessionRequest::Open {
            password: vor_keys::Password::new("visitor password".into()).unwrap(),
        })
        .unwrap();
    runtime.block_on(async { tokio::time::sleep(Duration::from_secs(300)).await });
    runtime.block_on(async {
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let listing = directory(&visitor);
    assert_eq!(listing["shared"][0]["status"], "joining");
    assert!(
        listing["shared"][0].get("entries").is_none(),
        "a joining vault lists no entries"
    );
    visitor_transport.release.send_replace(true);
    online::online(&runtime, &visitor);
    approve_join(&runtime, &owner, &visitor);
    wait_for_secret(&runtime, &mut visitor, "Welcome", "saved before the scan");
    owner.execute(SessionRequest::Lock {}).unwrap();
    visitor.execute(SessionRequest::Lock {}).unwrap();
}

/// An application in `home` over `transport`, drawing from stream `seed`.
fn host(
    runtime: &tokio::runtime::Runtime,
    home: &tempfile::TempDir,
    transport: &Arc<support::Launcher>,
    seed: u64,
) -> NativeHost {
    NativeHost::new(
        home.path().to_owned(),
        runtime.handle().clone(),
        transport.clone(),
        vor_test_fixtures::provider(seed, "application", &vor_test_fixtures::clock()),
    )
}

/// `owner` cannot invite while offline, connects once its bootstrap is
/// released, and attaches the open vault without reopening it.
fn online_after_bootstrap(
    runtime: &tokio::runtime::Runtime,
    owner: &NativeHost,
    transport: &support::Launcher,
) {
    assert!(matches!(
        owner.execute(ChangeRequest::Membership(
            vor_app::MembershipChange::Share {
                shared: vor_app::SharedRef::FIRST,
                access: vor_core::vault::MemberAccess::ReadWrite,
            }
        )),
        Ok(Reply::Offline {
            action: vor_app::NeedsNetwork::Share
        })
    ));
    owner
        .execute(ChangeRequest::Network(vor_app::NetworkChange::GoOnline {
            shared: vor_app::SharedRef::FIRST,
        }))
        .unwrap();
    runtime.block_on(async {
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let status = directory(owner);
    assert_eq!(status["shared"][0]["connectivity"]["kind"], "connecting");
    // Bootstrap finishing attaches to the existing local vault without reopening it.
    transport.release.send_replace(true);
    online::online(runtime, owner);
}

/// A new home on `host`, opened by `password`.
fn create_home(host: &NativeHost, password: &str) {
    host.execute(ChangeRequest::Home(vor_app::HomeChange::Create {
        password: vor_keys::Password::new(password.into()).unwrap(),
        place: vor_vault::location::Place::ThisComputer,
    }))
    .unwrap();
}

/// A new home on `joiner` whose shared vault joins through
/// `invitation`.
fn join_home(joiner: &NativeHost, password: &str, invitation: &str) {
    create_home(joiner, password);
    joiner
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind": "join", "invitation": invitation,
            }))
            .unwrap(),
        )
        .unwrap();
}

/// A new home on `host` whose shared vault this device owns.
fn create_owned(host: &NativeHost, password: &str) {
    create_home(host, password);
    host.execute(ChangeRequest::Network(
        vor_app::NetworkChange::CreateShared {
            tor: vor_onion::bridges::TorEntry::Direct,
        },
    ))
    .unwrap();
}

/// `joiner` joins through `invitation` and syncs until it is let in.
fn join_until_unlocked(
    runtime: &tokio::runtime::Runtime,
    owner: &NativeHost,
    joiner: &NativeHost,
    invitation: &str,
) {
    create_home(joiner, "joiner password");
    joiner
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind":"join", "invitation":invitation,
            }))
            .unwrap(),
        )
        .unwrap();
    approve_join(runtime, owner, joiner);
    for _ in 0..20 {
        runtime.block_on(async {
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let _ = joiner.execute(ChangeRequest::Network(vor_app::NetworkChange::Sync {
            shared: vor_app::SharedRef::FIRST,
        }));
        if directory(joiner)["shared"][0]["status"] == "unlocked" {
            return;
        }
    }
    panic!("background admission did not finish");
}

/// Let every ready task run once.
fn yield_once(runtime: &tokio::runtime::Runtime) {
    runtime.block_on(async {
        tokio::task::yield_now().await;
    });
}

#[test]
fn two_applications_join_through_the_same_api_and_lock_stops_network_access() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::pause();
    });
    let network = MockNetwork::new();
    let owner_transport = Arc::new(support::Launcher::new(&network, 1));
    let joiner_transport = Arc::new(support::Launcher::new(&network, 2));
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    let mut owner = host(&runtime, &home_a, &owner_transport, 1);
    let mut joiner = host(&runtime, &home_b, &joiner_transport, 2);
    owner_transport.release.send_replace(false);
    create_owned(&owner, "owner password");
    online_after_bootstrap(&runtime, &owner, &owner_transport);
    let Reply::Invitation { invitation, .. } = owner
        .execute(ChangeRequest::Membership(
            vor_app::MembershipChange::Share {
                shared: vor_app::SharedRef::FIRST,
                access: vor_core::vault::MemberAccess::ReadWrite,
            },
        ))
        .unwrap()
    else {
        panic!("missing invitation")
    };
    join_until_unlocked(&runtime, &owner, &joiner, &invitation);
    owner
        .execute(shared_text("Shared secret", "from owner"))
        .unwrap();
    wait_for_secret(&runtime, &mut joiner, "Shared secret", "from owner");
    // Only encrypted durable state survives; no invitation or in-memory route.
    drop(joiner);
    yield_once(&runtime);
    let joiner = NativeHost::new(
        home_b.path().to_owned(),
        runtime.handle().clone(),
        joiner_transport.clone(),
        vor_test_fixtures::provider(3, "application", &vor_test_fixtures::clock()),
    );
    joiner
        .execute(SessionRequest::Open {
            password: vor_keys::Password::new("joiner password".into()).unwrap(),
        })
        .unwrap();
    joiner
        .execute(ChangeRequest::Network(vor_app::NetworkChange::GoOnline {
            shared: vor_app::SharedRef::FIRST,
        }))
        .unwrap();
    joiner
        .execute(shared_text("Return secret", "from joiner"))
        .unwrap();
    wait_for_secret(&runtime, &mut owner, "Return secret", "from joiner");
    owner.execute(SessionRequest::Lock {}).unwrap();
    assert!(owner
        .execute(ChangeRequest::Membership(
            vor_app::MembershipChange::Share {
                shared: vor_app::SharedRef::FIRST,
                access: vor_core::vault::MemberAccess::ReadWrite,
            }
        ))
        .is_err());
    joiner
        .execute(shared_text("While asleep", "offline edit"))
        .unwrap();
    runtime.block_on(async {
        tokio::time::sleep(Duration::from_secs(6)).await;
    });
    owner
        .execute(SessionRequest::Open {
            password: vor_keys::Password::new("owner password".into()).unwrap(),
        })
        .unwrap();
    owner
        .execute(ChangeRequest::Network(vor_app::NetworkChange::GoOnline {
            shared: vor_app::SharedRef::FIRST,
        }))
        .unwrap();
    wait_for_secret(&runtime, &mut owner, "While asleep", "offline edit");
    owner.execute(SessionRequest::Lock {}).unwrap();
    joiner.execute(SessionRequest::Lock {}).unwrap();
    yield_once(&runtime);
    assert!(matches!(
        joiner
            .execute(ReadRequest::List {
                since: vor_app::Since::new(),
            })
            .unwrap(),
        Reply::Directory {
            vault: VaultReply::Locked,
            ..
        }
    ));
}

#[test]
fn a_contributor_joins_through_the_api_and_changes_only_its_own_entries() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    let network = MockNetwork::new();
    let owner_transport = Arc::new(support::Launcher::new(&network, 1));
    let joiner_transport = Arc::new(support::Launcher::new(&network, 2));
    let (home_a, home_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut owner = NativeHost::new(
        home_a.path().to_owned(),
        runtime.handle().clone(),
        owner_transport,
        vor_test_fixtures::provider(51, "application", &vor_test_fixtures::clock()),
    );
    let mut joiner = NativeHost::new(
        home_b.path().to_owned(),
        runtime.handle().clone(),
        joiner_transport,
        vor_test_fixtures::provider(52, "application", &vor_test_fixtures::clock()),
    );
    create_owned(&owner, "owner password");
    owner
        .execute(shared_text("Owner note", "the owner's"))
        .unwrap();
    online::online(&runtime, &owner);
    let Reply::Invitation { invitation, .. } = owner
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind":"share", "shared": 0, "access":"contributor",
            }))
            .unwrap(),
        )
        .unwrap()
    else {
        panic!("missing invitation")
    };
    create_home(&joiner, "joiner password");
    joiner
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind":"join", "invitation":invitation,
            }))
            .unwrap(),
        )
        .unwrap();
    approve_join(&runtime, &owner, &joiner);
    wait_for_secret(&runtime, &mut joiner, "Owner note", "the owner's");
    let members = serde_json::to_value(
        joiner
            .execute(ReadRequest::Members {
                shared: vor_app::SharedRef::FIRST,
            })
            .unwrap(),
    )
    .unwrap();
    let local = members["membership"]["local"].clone();
    let role = members["membership"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|member| member["device"] == local)
        .map(|member| member["role"].clone());
    assert_eq!(role, Some(serde_json::json!("contributor")));
    let row = shared_row(&joiner, "Owner note");
    assert_eq!(row["can_change"], false);
    let theirs = row["versions"][0]["revision"].clone();
    let refused = joiner
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind":"set_value", "vault": {"shared": 0}, "key":"Owner note", "value":vor_test_fixtures::entry::secret([("notes", serde_json::json!("replaced"))]),
                "expected":[theirs],
            }))
            .unwrap(),
        )
        .err()
        .map(|error| error.to_string());
    assert_eq!(
        refused.as_deref(),
        Some("This device can add entries and change only the ones it wrote. Another member wrote a version of this entry.")
    );
    joiner
        .execute(shared_text("Contributed", "the contributor's"))
        .unwrap();
    wait_for_secret(&runtime, &mut owner, "Contributed", "the contributor's");
    assert_eq!(shared_row(&joiner, "Contributed")["can_change"], true);
    wait_for_secret(&runtime, &mut owner, "Owner note", "the owner's");
    let revisions = shared_row(&owner, "Contributed")["revisions"].clone();
    owner.execute(serde_json::from_value::<vor_app::Request>(serde_json::json!({
        "kind":"set_value", "vault":{"shared":0}, "key":"Contributed",
        "value":vor_test_fixtures::entry::secret([("notes", serde_json::json!("owner updated it"))]),
        "expected":revisions,
    })).unwrap()).unwrap();
    wait_for_secret(&runtime, &mut joiner, "Contributed", "owner updated it");
    assert_eq!(shared_row(&joiner, "Contributed")["can_change"], false);
    owner.execute(SessionRequest::Lock {}).unwrap();
    joiner.execute(SessionRequest::Lock {}).unwrap();
}

/// A read-only member's `KeePass` import is refused by the vault's own write
/// check, the one every save passes, and saves nothing.
#[test]
fn a_read_only_member_imports_nothing_from_keepass() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    let network = MockNetwork::new();
    let (home_a, home_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let owner = NativeHost::new(
        home_a.path().to_owned(),
        runtime.handle().clone(),
        Arc::new(support::Launcher::new(&network, 1)),
        vor_test_fixtures::provider(61, "application", &vor_test_fixtures::clock()),
    );
    let mut reader = NativeHost::new(
        home_b.path().to_owned(),
        runtime.handle().clone(),
        Arc::new(support::Launcher::new(&network, 2)),
        vor_test_fixtures::provider(62, "application", &vor_test_fixtures::clock()),
    );
    create_owned(&owner, "owner password");
    owner
        .execute(shared_text("Owner note", "the owner's"))
        .unwrap();
    online::online(&runtime, &owner);
    let command =
        |value: serde_json::Value| -> vor_app::Request { serde_json::from_value(value).unwrap() };
    let Reply::Invitation { invitation, .. } = owner
        .execute(command(serde_json::json!({
            "kind":"share", "shared": 0, "access":"read_only",
        })))
        .unwrap()
    else {
        panic!("missing invitation")
    };
    create_home(&reader, "reader password");
    reader
        .execute(command(
            serde_json::json!({"kind":"join", "invitation":invitation}),
        ))
        .unwrap();
    approve_join(&runtime, &owner, &reader);
    wait_for_secret(&runtime, &mut reader, "Owner note", "the owner's");
    let refused_write = reader
        .execute(command(serde_json::json!({
            "kind":"set_value", "vault": {"shared": 0}, "key":"Mine", "value":vor_test_fixtures::entry::secret([("notes", serde_json::json!("mine"))]), "expected":[],
        })))
        .err()
        .map(|error| error.to_string());
    let refused_import = reader
        .execute(command(serde_json::json!({
            "kind": "import_keepass",
            "vault": {"shared": 0},
            "database": std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/keepass/vault.kdbx"),
            "password": "a friendly KeePass password",
        })))
        .err()
        .map(|error| error.to_string());
    assert!(refused_write.is_some());
    assert_eq!(refused_import, refused_write);
    let keys: Vec<_> = directory(&reader)["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["key"].clone())
        .collect();
    assert_eq!(keys, [serde_json::json!("Owner note")]);
    owner.execute(SessionRequest::Lock {}).unwrap();
    reader.execute(SessionRequest::Lock {}).unwrap();
}

fn wait_for_secret(
    runtime: &tokio::runtime::Runtime,
    app: &mut NativeHost,
    name: &str,
    value: &str,
) {
    // A Sync pressed inside the pace window waits up to one window.
    for _ in 0..120 {
        let _ = app.execute(ChangeRequest::Network(vor_app::NetworkChange::Sync {
            shared: vor_app::SharedRef::FIRST,
        }));
        runtime.block_on(async {
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let reply = serde_json::to_value(
            app.execute(ReadRequest::List {
                since: vor_app::Since::new(),
            })
            .unwrap(),
        )
        .unwrap();
        if let Some(row) = reply["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["key"] == name)
        {
            let revision = row["versions"][0]["revision"].as_str().unwrap().to_owned();
            let Reply::Field { value: actual } = app
                .execute(
                    serde_json::from_value::<vor_app::Request>(serde_json::json!({
                        "kind": "reveal", "vault": {"shared": 0}, "revision": revision, "field": "notes",
                    }))
                    .unwrap(),
                )
                .unwrap()
            else {
                panic!("missing secret")
            };
            if actual.as_str() == value {
                return;
            }
        }
    }
    panic!("secret did not sync: {name}");
}

#[test]
fn three_applications_recover_existing_state_and_exchange_later_edits() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    let network = MockNetwork::new();
    let homes: [_; 3] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
    let mut apps: [_; 3] = std::array::from_fn(|index| {
        let transport = Arc::new(support::Launcher::new(&network, index as u64 + 1));
        NativeHost::new(
            homes[index].path().to_owned(),
            runtime.handle().clone(),
            transport.clone(),
            vor_test_fixtures::provider(
                100 + index as u64,
                "application",
                &vor_test_fixtures::clock(),
            ),
        )
    });
    create_owned(&apps[0], "local password");
    apps[0]
        .execute(shared_text("Before anyone joined", "existing state"))
        .unwrap();
    online::online(&runtime, &apps[0]);
    for index in 1..3 {
        let Reply::Invitation { invitation, .. } = apps[0]
            .execute(ChangeRequest::Membership(
                vor_app::MembershipChange::Share {
                    shared: vor_app::SharedRef::FIRST,
                    access: vor_core::vault::MemberAccess::ReadWrite,
                },
            ))
            .unwrap()
        else {
            panic!("missing invitation")
        };
        create_home(&apps[index], "local password");
        apps[index]
            .execute(
                serde_json::from_value::<vor_app::Request>(serde_json::json!({
                    "kind":"join", "invitation":invitation,
                }))
                .unwrap(),
            )
            .unwrap();
        approve_join_with(&runtime, &apps[0], &apps[index], "local password");
        wait_for_secret(
            &runtime,
            &mut apps[index],
            "Before anyone joined",
            "existing state",
        );
        let name = format!("From member {index}");
        apps[index]
            .execute(ChangeRequest::Entry(vor_app::EntryChange::SetValue {
                vault: vor_app::VaultName::Shared(vor_app::SharedRef::FIRST),
                key: vor_core::vault::EntryPath::new(name.clone()).unwrap(),
                value: vor_app::values::Draft::from_json(&vor_test_fixtures::entry::secret([(
                    "notes",
                    serde_json::json!("member contribution"),
                )]))
                .expect("valid draft fixture"),
                keep: None,
                attach: Vec::new(),
                expected: std::collections::BTreeSet::default(),
            }))
            .unwrap();
        wait_for_secret(&runtime, &mut apps[0], &name, "member contribution");
    }
    wait_for_secret(
        &runtime,
        &mut apps[1],
        "From member 2",
        "member contribution",
    );
    wait_for_secret(
        &runtime,
        &mut apps[2],
        "From member 1",
        "member contribution",
    );
    for app in &mut apps {
        app.execute(SessionRequest::Lock {}).unwrap();
    }
}

/// An invitation that holds its joiner until verified: the joiner waits
/// showing its code, the owner sees the same code on the invitation, marks
/// it verified, and the joiner's running Sync lets it in. Each side keeps
/// its own mark in the members list.
#[test]
fn a_held_join_waits_for_the_owner_to_check_the_code_through_the_api() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    let network = MockNetwork::new();
    let homes = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let owner = application(&network, &runtime, &homes[0], 1);
    let joiner = application(&network, &runtime, &homes[1], 2);
    create(&runtime, &owner);
    let Reply::Invitation { invitation, .. } = owner
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind": "share", "shared": 0, "access": "read_write",
            }))
            .unwrap(),
        )
        .unwrap()
    else {
        panic!("missing invitation")
    };
    join_home(&joiner, "joiner password", &invitation);
    online::online(&runtime, &joiner);
    joiner
        .execute(ChangeRequest::Network(vor_app::NetworkChange::Sync {
            shared: vor_app::SharedRef::FIRST,
        }))
        .unwrap();
    let mut waiting = directory(&joiner);
    for _ in 0..120 {
        if waiting["shared"][0]["sync"]["kind"] == "awaiting_verification" {
            break;
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
        waiting = directory(&joiner);
    }
    assert_eq!(
        waiting["shared"][0]["sync"]["kind"],
        "awaiting_verification"
    );
    let code = waiting["shared"][0]["join_code"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(code.len(), 29, "six groups of four digits: {code}");
    let held = membership(&owner)["invitations"][0]["held"].clone();
    assert_eq!(held["code"], code.as_str());
    assert_eq!(membership(&owner)["members"].as_array().unwrap().len(), 1);
    let device = held["device"].as_str().unwrap().to_owned();
    let shown = owner
        .execute(
            serde_json::from_value::<vor_app::Request>(
                serde_json::json!({"kind": "mark_verified", "shared": 0, "device": device}),
            )
            .unwrap(),
        )
        .unwrap();
    approval::approve_shown(&owner, shown, "owner password").unwrap();
    for _ in 0..120 {
        if directory(&joiner)["shared"][0]["status"] == "unlocked" {
            break;
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
    }
    assert_eq!(directory(&joiner)["shared"][0]["status"], "unlocked");
    let at_owner = membership(&owner);
    let member = member_with(&at_owner, &device);
    assert_eq!(member["verification"]["code"], code.as_str());
    assert_eq!(member["verification"]["status"], "verified");
    let at_joiner = membership(&joiner);
    let owner_device = at_owner["local"].as_str().unwrap();
    let listed = member_with(&at_joiner, owner_device);
    assert_eq!(listed["verification"]["code"], code.as_str());
    assert_eq!(listed["verification"]["status"], "unverified");
    joiner
        .execute(
            serde_json::from_value::<vor_app::Request>(
                serde_json::json!({"kind": "mark_verified", "shared": 0, "device": owner_device}),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        member_with(&membership(&joiner), owner_device)["verification"]["status"],
        "verified"
    );
    owner.execute(SessionRequest::Lock {}).unwrap();
    joiner.execute(SessionRequest::Lock {}).unwrap();
}

/// Run `request`, given as JSON, on `host`.
fn run(host: &NativeHost, request: serde_json::Value) -> Result<Reply, vor_app::AppError> {
    host.execute(serde_json::from_value::<vor_app::Request>(request).unwrap())
}

/// A server holds the committer's role while the desktop keeps the vault's
/// authority key. The server joins as a member, and the desktop names it
/// committer. The server's invitation answers a new device; the desktop
/// sees the join waiting for its approval, answered by the server, with
/// the join code the joining device shows; it approves, and the server
/// lets the device in. The server approves nothing itself.
#[test]
fn a_server_committer_answers_a_join_the_desktop_approves() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    let network = MockNetwork::new();
    let homes = [
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    ];
    let desktop = application(&network, &runtime, &homes[0], 11);
    let server = application(&network, &runtime, &homes[1], 12);
    let joiner = application(&network, &runtime, &homes[2], 13);
    create(&runtime, &desktop);
    join(&runtime, &desktop, &server, "server password");
    let server_device = membership(&server)["local"].as_str().unwrap().to_owned();
    assert_eq!(membership(&desktop)["authority"], true);
    assert_eq!(membership(&server)["authority"], false);

    let shown = run(
        &desktop,
        serde_json::json!({"kind": "name_committer", "shared": 0, "device": server_device}),
    )
    .unwrap();
    approval::approve_shown(&desktop, shown, "owner password").unwrap();
    syncing_until(&runtime, &desktop, || {
        membership(&server)["committer"] == server_device.as_str()
            && membership(&desktop)["committer"] == server_device.as_str()
    });
    assert_eq!(membership(&server)["committer"], server_device.as_str());
    assert_eq!(membership(&desktop)["committer"], server_device.as_str());

    // The server answers invitations now, and the desktop makes none.
    assert!(run(
        &desktop,
        serde_json::json!({"kind": "share", "shared": 0, "access": "read_write"}),
    )
    .is_err());
    let Reply::Invitation { invitation, .. } = run(
        &server,
        serde_json::json!({"kind": "share", "shared": 0, "access": "read_write"}),
    )
    .unwrap() else {
        panic!("the server's invitation")
    };
    join_home(&joiner, "joiner password", &invitation);
    online::online(&runtime, &joiner);
    joiner
        .execute(ChangeRequest::Network(vor_app::NetworkChange::Sync {
            shared: vor_app::SharedRef::FIRST,
        }))
        .unwrap();
    let mut code = None;
    for _ in 0..120 {
        if let Some(shown) = directory(&joiner)["shared"][0]["join_code"].as_str() {
            code = Some(shown.to_owned());
            break;
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
    }
    let code = code.expect("the joining device shows its join code");

    let waiting_join = || {
        membership(&desktop)["awaiting"]
            .as_array()
            .and_then(|items| items.iter().find(|item| item["kind"] == "join").cloned())
    };
    syncing_until(&runtime, &desktop, || waiting_join().is_some());
    let waiting = waiting_join().unwrap_or_default();
    assert_eq!(waiting["code"], code.as_str());
    assert_eq!(waiting["role"], "read_write");
    assert!(membership(&server)["awaiting"]
        .as_array()
        .unwrap()
        .is_empty());
    let device = waiting["device"].as_str().unwrap().to_owned();
    assert!(run(
        &server,
        serde_json::json!({"kind": "name_committer", "shared": 0, "device": device}),
    )
    .is_err());

    let shown = run(
        &desktop,
        serde_json::json!({"kind": "mark_verified", "shared": 0, "device": device}),
    )
    .unwrap();
    approval::approve_shown(&desktop, shown, "owner password").unwrap();
    syncing_until(&runtime, &desktop, || {
        directory(&joiner)["shared"][0]["status"] == "unlocked"
    });
    assert_eq!(directory(&joiner)["shared"][0]["status"], "unlocked");
    member_with(&membership(&server), &device);
    assert_eq!(membership(&joiner)["committer"], server_device.as_str());
    for host in [&desktop, &server, &joiner] {
        host.execute(SessionRequest::Lock {}).unwrap();
    }
}

/// Sync `app`'s first shared vault once a second until `done`, for at most
/// two minutes of paused time.
fn syncing_until(
    runtime: &tokio::runtime::Runtime,
    app: &NativeHost,
    mut done: impl FnMut() -> bool,
) {
    for _ in 0..120 {
        if done() {
            return;
        }
        let _ = app.execute(ChangeRequest::Network(vor_app::NetworkChange::Sync {
            shared: vor_app::SharedRef::FIRST,
        }));
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
    }
}

/// The member of `view`, a membership reply, whose device is `device`.
fn member_with(view: &serde_json::Value, device: &str) -> serde_json::Value {
    view["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|member| member["device"] == device)
        .unwrap()
        .clone()
}

fn join(
    runtime: &tokio::runtime::Runtime,
    owner: &NativeHost,
    joiner: &NativeHost,
    password: &str,
) {
    let Reply::Invitation { invitation, .. } = owner
        .execute(ChangeRequest::Membership(
            vor_app::MembershipChange::Share {
                shared: vor_app::SharedRef::FIRST,
                access: vor_core::vault::MemberAccess::ReadWrite,
            },
        ))
        .unwrap()
    else {
        panic!("missing invitation")
    };
    create_home(joiner, password);
    joiner
        .execute(
            serde_json::from_value::<vor_app::Request>(serde_json::json!({
                "kind": "join", "invitation": invitation,
            }))
            .unwrap(),
        )
        .unwrap();
    online::online(runtime, joiner);
    joiner
        .execute(ChangeRequest::Network(vor_app::NetworkChange::Sync {
            shared: vor_app::SharedRef::FIRST,
        }))
        .unwrap();
    approve_join(runtime, owner, joiner);
    for _ in 0..60 {
        if directory(joiner)["shared"][0]["status"] == "unlocked" {
            return;
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
    }
    panic!("the joiner did not get in");
}

/// Press Sync whenever none runs, until one finishes with every member.
fn synced(runtime: &tokio::runtime::Runtime, app: &NativeHost) {
    for _ in 0..120 {
        let reply = directory(app);
        if reply["shared"][0]["sync"]["kind"] == "synced"
            && reply["shared"][0]["status"] == "unlocked"
        {
            return;
        }
        if !["waiting", "asking", "awaiting_verification", "running"]
            .contains(&reply["shared"][0]["sync"]["kind"].as_str().unwrap())
        {
            app.execute(ChangeRequest::Network(vor_app::NetworkChange::Sync {
                shared: vor_app::SharedRef::FIRST,
            }))
            .unwrap();
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
    }
    panic!("no Sync finished: {}", directory(app)["shared"][0]["sync"]);
}

fn shared_row(host: &NativeHost, key: &str) -> serde_json::Value {
    directory(host)["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["key"] == key)
        .unwrap()
        .clone()
}

fn directory(host: &NativeHost) -> serde_json::Value {
    serde_json::to_value(
        host.execute(ReadRequest::List {
            since: vor_app::Since::new(),
        })
        .unwrap(),
    )
    .unwrap()
}

fn membership(host: &NativeHost) -> serde_json::Value {
    serde_json::to_value(
        host.execute(ReadRequest::Members {
            shared: vor_app::SharedRef::FIRST,
        })
        .unwrap(),
    )
    .unwrap()["membership"]
        .clone()
}

fn application(
    network: &Arc<MockNetwork>,
    runtime: &tokio::runtime::Runtime,
    home: &tempfile::TempDir,
    device: u64,
) -> NativeHost {
    NativeHost::new(
        home.path().to_owned(),
        runtime.handle().clone(),
        Arc::new(support::Launcher::new(network, device)),
        vor_test_fixtures::provider(700 + device, "application", &vor_test_fixtures::clock()),
    )
}

fn create(runtime: &tokio::runtime::Runtime, owner: &NativeHost) {
    create_owned(owner, "owner password");
    online::online(runtime, owner);
}

/// Tor can take many minutes to confirm a descriptor. A member arriving
/// through the current address proves others reach it, so the address reads
/// reachable from then on, while Tor still has not reported.
#[test]
fn a_member_arriving_at_the_current_address_makes_it_read_reachable() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    let network = MockNetwork::builder()
        .status_lag(Duration::from_hours(24))
        .build();
    let homes: [_; 2] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
    let owner = application(&network, &runtime, &homes[0], 1);
    let joiner = application(&network, &runtime, &homes[1], 2);
    create(&runtime, &owner);
    assert_eq!(
        directory(&owner)["shared"][0]["connectivity"]["address"],
        "alone"
    );
    join(&runtime, &owner, &joiner, "joiner password");
    synced(&runtime, &joiner);
    assert_eq!(
        directory(&owner)["shared"][0]["connectivity"],
        serde_json::json!({"kind": "ready", "address": "reachable"})
    );
    owner.execute(SessionRequest::Lock {}).unwrap();
    joiner.execute(SessionRequest::Lock {}).unwrap();
}

/// A Sync waiting on some members names each one by its place in the
/// member list: who is done, and who has not answered for how long.
#[test]
fn a_sync_reports_its_selected_peers_and_an_offline_peer_does_not_starve_the_next() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { tokio::time::pause() });
    let network = MockNetwork::new();
    let homes: [_; 3] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
    let apps: [_; 3] = std::array::from_fn(|index| {
        application(&network, &runtime, &homes[index], 11 + index as u64)
    });
    create(&runtime, &apps[0]);
    join(&runtime, &apps[0], &apps[1], "first password");
    join(&runtime, &apps[0], &apps[2], "second password");
    synced(&runtime, &apps[1]);
    let roster = membership(&apps[0]);
    let position = |app: &NativeHost| {
        let device = membership(app)["local"].clone();
        roster["members"]
            .as_array()
            .unwrap()
            .iter()
            .position(|member| member["device"] == device)
            .unwrap()
            + 1
    };
    let silent = position(&apps[2]);
    let answering = position(&apps[1]);
    apps[2].execute(SessionRequest::Lock {}).unwrap();
    let mut saw_silent = false;
    let mut saw_answer = false;
    // The first member may still need catch-up after the second joined:
    // route discovery, membership catch-up and a current-generation exchange
    // occupy separate Syncs. Eight Syncs cover those steps and a subsequent
    // check.
    for _ in 0..8 {
        apps[0]
            .execute(ChangeRequest::Network(vor_app::NetworkChange::Sync {
                shared: vor_app::SharedRef::FIRST,
            }))
            .unwrap();
        let sync = (0..150)
            .find_map(|_| {
                runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
                let _clock = runtime.enter();
                let sync = directory(&apps[0])["shared"][0]["sync"].clone();
                (!matches!(
                    sync["kind"].as_str(),
                    Some("running" | "queued" | "connecting")
                ))
                .then_some(sync)
            })
            .expect("a Sync must end within 150 seconds");
        match sync["kind"].as_str().unwrap() {
            // A goal that could not complete tried every other member once.
            "checked" => {
                let members = sync["members"].as_array().unwrap();
                assert_eq!(members.len(), 2, "{sync}");
                assert_ne!(members[0]["member"], members[1]["member"], "{sync}");
                for check in members {
                    if check["member"] == silent {
                        assert_eq!(check["outcome"], "unfinished", "{sync}");
                        saw_silent = true;
                    } else {
                        assert_eq!(check["member"], answering, "{sync}");
                        saw_answer |= check["outcome"] == "matched";
                    }
                }
            }
            "unreached" => {}
            _ => panic!("a Sync that cannot complete ends checked or unreached: {sync}"),
        }
    }
    assert!(saw_silent, "the offline member is reported as unfinished");
    assert!(
        saw_answer,
        "an offline selection cannot starve the online member"
    );
    apps[0].execute(SessionRequest::Lock {}).unwrap();
    apps[1].execute(SessionRequest::Lock {}).unwrap();
}

/// A vault an older test build made opens nothing at the app: the person
/// is told so in plain words, and no network starts for it.
#[test]
fn a_vault_an_older_build_made_is_refused_plainly_and_starts_no_network() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let network = MockNetwork::new();
    let launcher = Arc::new(support::Launcher::new(&network, 1));
    let home = tempfile::tempdir().unwrap();
    let password = || vor_keys::Password::new("older build password".into()).unwrap();
    let host = |label| {
        NativeHost::new(
            home.path().to_owned(),
            runtime.handle().clone(),
            launcher.clone(),
            vor_test_fixtures::provider(44, label, &vor_test_fixtures::clock()),
        )
    };
    let created = host("create");
    created
        .execute(ChangeRequest::Home(vor_app::HomeChange::Create {
            password: password(),
            place: vor_vault::location::Place::ThisComputer,
        }))
        .unwrap();
    created
        .execute(ChangeRequest::Network(
            vor_app::NetworkChange::CreateShared {
                tor: vor_onion::bridges::TorEntry::Direct,
            },
        ))
        .unwrap();
    created.execute(SessionRequest::Lock {}).unwrap();
    drop(created);
    vor_test_fixtures::faults::stale_vault(&home.path().join(".vor"), &password());
    let started = launcher.launches.load(std::sync::atomic::Ordering::SeqCst);

    let opened = host("open");
    let Err(refused) = opened.execute(SessionRequest::Open {
        password: password(),
    }) else {
        panic!("the vault an older build made opened");
    };
    assert_eq!(
        refused.to_string(),
        "This vault was made by an older test build of Vor and can't be opened. Create a new one."
    );
    runtime.block_on(async { tokio::time::sleep(Duration::from_secs(60)).await });
    let listing = directory(&opened);
    assert_eq!(listing["status"], "closed", "{listing}");
    assert!(listing.get("shared").is_none(), "{listing}");
    assert_eq!(
        launcher.launches.load(std::sync::atomic::Ordering::SeqCst),
        started,
        "a network launched for the refused vault"
    );
    assert!(network.hosted_by(1).is_empty());
}

fn approve_join(runtime: &tokio::runtime::Runtime, owner: &NativeHost, joiner: &NativeHost) {
    approve_join_with(runtime, owner, joiner, "owner password");
}

/// [`approve_join`] on an owner's home whose password is `password`.
fn approve_join_with(
    runtime: &tokio::runtime::Runtime,
    owner: &NativeHost,
    joiner: &NativeHost,
    password: &str,
) {
    joiner
        .execute(ChangeRequest::Network(vor_app::NetworkChange::Sync {
            shared: vor_app::SharedRef::FIRST,
        }))
        .unwrap();
    for _ in 0..120 {
        if approval::compare_and_approve(owner, vor_app::SharedRef::FIRST, joiner, password) {
            return;
        }
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
    }
    panic!("no matching join code reached the owner");
}
