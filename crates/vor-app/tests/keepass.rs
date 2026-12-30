//! `KeePass` import through the application command, against databases
//! written by `scripts/keepass-fixtures.py`: what arrives in the vault, what
//! is renamed or skipped, and every refusal, none of which carries anything
//! the database holds.
#[path = "support/topology.rs"]
mod topology;

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use vor_app::{keepass::KeepassError, refusal::Refusal, Application, Request};

const VAULT_PASSWORD: &str = "a friendly KeePass password";
const KEYFILE_PASSWORD: &str = "key file friend";
const TOTP_URI: &str =
    "otpauth://totp/Mail:ada?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Mail";
const ATTACHMENT: &[u8] = b"client\nremote vpn.example 1194\n";
/// The entry whose attachment field holds the fixture's attachment.
const ATTACHMENT_KEY: &str = "Work/VPN-Office";
/// Everything the fixtures hold that no summary or refusal may repeat.
const SECRETS: [&str; 18] = [
    VAULT_PASSWORD,
    KEYFILE_PASSWORD,
    "gmail-secret-1",
    "gmail-secret-2",
    "gmail-old-password",
    "a grey cat",
    "GEZDGNBVGY3TQOJQ",
    "recovery codes",
    "backup@example.org",
    "ada@example.org",
    "vpn-secret",
    "bank-secret",
    "wifi-secret",
    "deleted-secret",
    "a very long note",
    "remote vpn.example",
    "root-secret",
    "router-secret",
];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/keepass")
        .join(name)
}

/// The vault these tests import into: the desktop home's own, which the
/// desktop shows after unlocking.
const VAULT: &str = "private";

fn request(value: &serde_json::Value) -> Request {
    vor_app::refusal::decode_value(value).unwrap()
}

fn answer(app: &mut Application, value: &serde_json::Value) -> serde_json::Value {
    serde_json::to_value(app.run(request(value)).unwrap()).unwrap()
}

/// A new desktop home whose private vault holds `documents` at their keys.
fn vault(home: &Path, documents: &[(&str, serde_json::Value)]) -> Application {
    let mut app = Application::new(
        home.join("home"),
        vor_test_fixtures::provider(131, "keepass", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    answer(
        &mut app,
        &serde_json::json!({"kind": "create", "password": "vor vault password"}),
    );
    for (key, document) in documents {
        answer(
            &mut app,
            &serde_json::json!({"kind": "set_value", "vault": VAULT, "key": key, "value": vor_test_fixtures::entry::from_flat(document), "expected": []}),
        );
    }
    app
}

/// Import `database` into [`VAULT`], unless `fields` name another, with the
/// other `fields` of the command.
fn import(
    app: &mut Application,
    database: &Path,
    fields: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let mut command =
        serde_json::json!({"kind": "import_keepass", "vault": VAULT, "database": database});
    let serde_json::Value::Object(fields) = fields else {
        panic!("fields are an object");
    };
    for (name, value) in fields {
        command[name] = value;
    }
    app.run(request(&command))
        .map(|reply| serde_json::to_value(reply).unwrap())
        .map_err(|error| error.to_string())
}

fn listed(app: &mut Application) -> serde_json::Value {
    answer(app, &serde_json::json!({"kind": "list"}))
}

/// The rows of [`VAULT`] in a directory reply.
fn rows(listed: &serde_json::Value) -> &Vec<serde_json::Value> {
    listed["private"]["entries"].as_array().unwrap()
}

fn keys(app: &mut Application) -> Vec<String> {
    rows(&listed(app))
        .iter()
        .map(|row| row["key"].as_str().unwrap().to_owned())
        .collect()
}

fn revision(app: &mut Application, key: &str) -> serde_json::Value {
    let listed = listed(app);
    rows(&listed)
        .iter()
        .find(|row| row["key"] == key)
        .map_or_else(
            || panic!("no {key} in {listed}"),
            |row| row["versions"][0]["revision"].clone(),
        )
}

/// The whole document `key` holds now, read one field at a time.
fn reveal(app: &mut Application, key: &str) -> serde_json::Value {
    let revision = revision(app, key);
    let opened = answer(
        app,
        &serde_json::json!({"kind": "entry", "vault": VAULT, "revision": revision}),
    );
    let fields = opened["fields"].as_array().expect("document fields");
    let mut document = serde_json::Map::new();
    for field in fields {
        let name = field["name"].as_str().unwrap().to_owned();
        let text = if field["kind"] == "plain" {
            field["value"].clone()
        } else {
            answer(
                app,
                &serde_json::json!({"kind": "reveal", "vault": VAULT, "revision": revision, "field": name}),
            )["value"]
                .clone()
        };
        document.insert(name, text);
    }
    serde_json::Value::Object(document)
}

/// The directory once `key` holds a stored file.
fn until_file(app: &mut Application, key: &str) -> serde_json::Value {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let listed = listed(app);
        let stored = rows(&listed)
            .iter()
            .any(|row| row["key"] == key && row["versions"][0]["files"][0]["here"] == "stored");
        if stored {
            return listed;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "imported attachment did not settle: {key}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn assert_no_secrets(text: &str) {
    for secret in SECRETS {
        assert!(!text.contains(secret), "{secret:?} in {text}");
    }
}

/// The fixture's attachment stays attached to its entry with its name and bytes.
fn assert_the_attachment_arrived(app: &mut Application) {
    let listed = until_file(app, ATTACHMENT_KEY);
    let file = rows(&listed)
        .iter()
        .find(|row| row["key"] == ATTACHMENT_KEY)
        .map(|row| row["versions"][0].clone())
        .unwrap();
    assert_eq!(file["kind"], "value", "{file}");
    assert_eq!(file["files"][0]["name"], "office.ovpn", "{file}");
    assert_eq!(file["files"][0]["size"], ATTACHMENT.len(), "{file}");
    let copies = tempfile::tempdir().unwrap();
    answer(
        app,
        &serde_json::json!({"kind": "save_copy", "vault": VAULT, "revision": file["revision"], "file": file["files"][0]["id"], "directory": copies.path()}),
    );
    let copy = copies.path().join("office.ovpn");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::fs::read(&copy).ok().as_deref() != Some(ATTACHMENT) {
        assert!(
            std::time::Instant::now() < deadline,
            "attachment export did not preserve its bytes"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn a_keepass_database_arrives_as_entries_folders_and_a_file() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vault(home.path(), &[]);
    let summary = import(
        &mut app,
        &fixture("vault.kdbx"),
        serde_json::json!({"password": VAULT_PASSWORD}),
    )
    .unwrap();
    assert_eq!(
        summary,
        serde_json::json!({
            "kind": "imported",
            "entries": 7,
            "folders": 2,
            "attachments": 1,
            "renamed": [{"from": "Work/Email/Gmail", "to": "Work/Email/Gmail (from KeePass)"}],
            "recycle_bin": 1,
            "too_large": ["Huge notes"],
            "too_large_attachments": 1,
            "with_history": 1,
        })
    );
    assert_no_secrets(&summary.to_string());
    assert_eq!(
        reveal(&mut app, "Work/Email/Gmail"),
        serde_json::json!({
            "Username": "ada@example.org",
            "Password": "gmail-secret-1",
            "Website": "https://mail.example",
            "Notes": "recovery codes are in the blue box",
            "2FA": TOTP_URI,
            "Recovery email": "backup@example.org",
            "Security answer": "a grey cat",
        })
    );
    for (key, document) in [
        (
            "Work/Email/Gmail (from KeePass)",
            serde_json::json!({"Username": "ada.work@example.org", "Password": "gmail-secret-2"}),
        ),
        (
            "Work/VPN-Office",
            serde_json::json!({"Password": "vpn-secret"}),
        ),
        (
            "Work/Untitled",
            serde_json::json!({"Username": "nobody@example.org", "Password": "untitled-secret"}),
        ),
        (
            "Bank",
            serde_json::json!({"Username": "lovelace", "Password": "bank-secret"}),
        ),
        ("Wi-Fi", serde_json::json!({"Password": "wifi-secret"})),
        // KeePass 2's own 2FA fields arrive as one link Vor reads.
        (
            "Router",
            serde_json::json!({
                "Password": "router-secret",
                "2FA": "otpauth://totp/KeePass?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60",
            }),
        ),
    ] {
        // An entry with an attachment is written once its file is encrypted.
        if key == ATTACHMENT_KEY {
            until_file(&mut app, key);
        }
        assert_eq!(reveal(&mut app, key), document, "{key}");
    }

    // The 2FA field shows its code, like one a person typed in.
    let gmail = revision(&mut app, "Work/Email/Gmail");
    let code = answer(
        &mut app,
        &serde_json::json!({"kind": "totp", "vault": VAULT, "revision": gmail}),
    );
    assert_eq!(code["state"], "code", "{code}");
    assert_eq!(
        code["code"],
        vor_app::totp::Totp::parse(TOTP_URI)
            .unwrap()
            .code(vor_test_fixtures::BASE_TIME)
            .code
            .to_string()
    );

    assert_the_attachment_arrived(&mut app);

    // Nothing from the recycle bin, and nothing cut short.
    let mut imported = keys(&mut app);
    imported.sort();
    assert_eq!(
        imported,
        [
            "Bank",
            "Router",
            "Wi-Fi",
            "Work/Email/Gmail",
            "Work/Email/Gmail (from KeePass)",
            "Work/Untitled",
            "Work/VPN-Office",
        ]
    );
}

#[test]
fn imported_fields_and_attachment_bytes_survive_reopening_the_home() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vault(home.path(), &[]);
    import(
        &mut app,
        &fixture("vault.kdbx"),
        serde_json::json!({"password": VAULT_PASSWORD}),
    )
    .unwrap();
    assert_the_attachment_arrived(&mut app);
    let document = reveal(&mut app, ATTACHMENT_KEY);
    let gmail = reveal(&mut app, "Work/Email/Gmail");
    let imported = keys(&mut app);
    answer(&mut app, &serde_json::json!({"kind": "lock"}));
    drop(app);

    let mut reopened = Application::new(
        home.path().join("home"),
        vor_test_fixtures::provider(132, "keepass-reopen", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    answer(
        &mut reopened,
        &serde_json::json!({"kind": "open", "password": "vor vault password"}),
    );
    assert_eq!(keys(&mut reopened), imported);
    assert_eq!(reveal(&mut reopened, ATTACHMENT_KEY), document);
    assert_eq!(reveal(&mut reopened, "Work/Email/Gmail"), gmail);
    assert_the_attachment_arrived(&mut reopened);
}

#[test]
fn multiple_keepass_attachments_preserve_every_reference_and_byte() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vault(home.path(), &[]);
    let summary = import(
        &mut app,
        &fixture("attachments.kdbx"),
        serde_json::json!({"password": VAULT_PASSWORD}),
    )
    .unwrap();
    assert_eq!(summary["entries"], 2);
    assert_eq!(summary["attachments"], 4);
    let binary: Vec<u8> = (0..257).flat_map(|_| 0..=255u8).collect();
    for (key, names) in [
        ("Bundle", vec!["again.bin", "all-bytes.bin", "empty.bin"]),
        ("Reference", vec!["copy.bin"]),
    ] {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let version = loop {
            let directory = listed(&mut app);
            if let Some(row) = rows(&directory).iter().find(|row| row["key"] == key) {
                let version = &row["versions"][0];
                if let Some(files) = version["files"].as_array() {
                    if files.len() == names.len() && files.iter().all(|f| f["here"] == "stored") {
                        break version.clone();
                    }
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "attachments did not settle for {key}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let files = version["files"].as_array().unwrap();
        let mut actual: Vec<_> = files.iter().map(|f| f["name"].as_str().unwrap()).collect();
        actual.sort_unstable();
        assert_eq!(actual, names);
        let copies = tempfile::tempdir().unwrap();
        for file in files {
            answer(
                &mut app,
                &serde_json::json!({
                    "kind": "save_copy", "vault": VAULT, "revision": version["revision"],
                    "file": file["id"], "directory": copies.path(),
                }),
            );
            let name = file["name"].as_str().unwrap();
            let expected = if name == "empty.bin" {
                &[][..]
            } else {
                binary.as_slice()
            };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while std::fs::read(copies.path().join(name)).ok().as_deref() != Some(expected) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "wrong exported bytes for {name}"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
    assert_eq!(reveal(&mut app, "Bundle")["file"], "custom field kept");
    assert_eq!(
        reveal(&mut app, "Reference")["Password"],
        "reference password"
    );
}

#[test]
fn keys_the_vault_holds_are_never_written_over() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vault(
        home.path(),
        &[
            ("Bank", serde_json::json!({"username": "mine"})),
            ("Work/Email/Gmail", serde_json::json!({"password": "kept"})),
            ("Wi-Fi", serde_json::json!({"notes": "deleted later"})),
        ],
    );
    let deleted = revision(&mut app, "Wi-Fi");
    answer(
        &mut app,
        &serde_json::json!({"kind": "delete", "vault": VAULT, "key": "Wi-Fi", "expected": [deleted]}),
    );
    let summary = import(
        &mut app,
        &fixture("vault.kdbx"),
        serde_json::json!({"password": VAULT_PASSWORD}),
    )
    .unwrap();
    assert_eq!(
        summary["renamed"],
        serde_json::json!([
            {"from": "Bank", "to": "Bank (from KeePass)"},
            {"from": "Wi-Fi", "to": "Wi-Fi (from KeePass)"},
            {"from": "Work/Email/Gmail", "to": "Work/Email/Gmail (from KeePass)"},
            {"from": "Work/Email/Gmail", "to": "Work/Email/Gmail (from KeePass 2)"},
        ])
    );
    assert_eq!(
        reveal(&mut app, "Bank"),
        serde_json::json!({"username": "mine"})
    );
    assert_eq!(
        reveal(&mut app, "Work/Email/Gmail"),
        serde_json::json!({"password": "kept"})
    );
    assert_eq!(
        reveal(&mut app, "Bank (from KeePass)"),
        serde_json::json!({"Username": "lovelace", "Password": "bank-secret"})
    );
    assert_eq!(
        reveal(&mut app, "Work/Email/Gmail (from KeePass 2)")["Password"],
        "gmail-secret-2"
    );
    assert_eq!(
        reveal(&mut app, "Wi-Fi (from KeePass)"),
        serde_json::json!({"Password": "wifi-secret"})
    );

    // Importing the same file again is safe: every entry and the attachment
    // arrive once more, under the next free names.
    until_file(&mut app, ATTACHMENT_KEY);
    let again = import(
        &mut app,
        &fixture("vault.kdbx"),
        serde_json::json!({"password": VAULT_PASSWORD}),
    )
    .unwrap();
    assert_eq!(again["entries"], 7);
    assert_eq!(again["attachments"], 1);
    assert_eq!(again["renamed"].as_array().unwrap().len(), 7, "{again}");
    until_file(&mut app, &format!("{ATTACHMENT_KEY} (from KeePass)"));
    assert_eq!(
        reveal(&mut app, "Bank (from KeePass 2)"),
        serde_json::json!({"Username": "lovelace", "Password": "bank-secret"})
    );
}

#[test]
fn a_key_file_opens_its_database_and_wrong_credentials_are_told_apart() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vault(home.path(), &[]);
    let database = fixture("keyfile.kdbx");
    let key_file = fixture("keyfile.keyx");
    let mut refusals = Vec::new();
    for (fields, refused) in [
        (
            serde_json::json!({"password": KEYFILE_PASSWORD}),
            KeepassError::WrongPassword,
        ),
        (
            serde_json::json!({"key_file": key_file}),
            KeepassError::WrongKeyFile,
        ),
        (
            serde_json::json!({"password": "not the password", "key_file": key_file}),
            KeepassError::WrongPasswordOrKeyFile,
        ),
        (
            serde_json::json!({"password": KEYFILE_PASSWORD, "key_file": fixture("vault.kdbx")}),
            KeepassError::WrongPasswordOrKeyFile,
        ),
        (
            serde_json::json!({"password": "", "key_file": key_file}),
            KeepassError::WrongKeyFile,
        ),
    ] {
        let error = import(&mut app, &database, fields.clone()).unwrap_err();
        assert_eq!(error, refused.to_string(), "{fields}");
        refusals.push(error);
    }
    assert_eq!(
        import(
            &mut app,
            &fixture("vault.kdbx"),
            serde_json::json!({"password": "not it"})
        )
        .unwrap_err(),
        KeepassError::WrongPassword.to_string()
    );
    assert_eq!(keys(&mut app).len(), 0);
    let summary = import(
        &mut app,
        &database,
        serde_json::json!({"password": KEYFILE_PASSWORD, "key_file": key_file}),
    )
    .unwrap();
    assert_eq!(summary["entries"], 1, "{summary}");
    assert_eq!(
        reveal(&mut app, "Server/root"),
        serde_json::json!({"Username": "root", "Password": "root-secret"})
    );
    for refusal in refusals {
        assert_no_secrets(&refusal);
    }
}

#[test]
fn a_command_without_a_password_or_key_file_is_refused_as_it_is_read() {
    for fields in [
        serde_json::json!({}),
        serde_json::json!({"password": ""}),
        serde_json::json!({"password": null, "key_file": null}),
    ] {
        let mut command =
            serde_json::json!({"kind": "import_keepass", "vault": VAULT, "database": "/a.kdbx"});
        for (name, value) in fields.as_object().unwrap() {
            command[name] = value.clone();
        }
        assert_eq!(
            vor_app::refusal::decode_value(&command).err(),
            Some(Refusal::KeepassCredentials),
            "{fields}"
        );
    }
    // Every import names its vault; none is assumed.
    for command in [
        serde_json::json!({
            "kind": "import_keepass", "vault": VAULT, "database": "/a.kdbx", "password": "pw",
            "group": "x",
        }),
        serde_json::json!({"kind": "import_keepass", "database": "/a.kdbx", "password": "pw"}),
        serde_json::json!({
            "kind": "import_keepass", "vault": "both", "database": "/a.kdbx", "password": "pw",
        }),
    ] {
        assert_eq!(
            vor_app::refusal::decode_value(&command).err(),
            Some(Refusal::Command),
            "{command}"
        );
    }
}

/// `vault.kdbx` with its Argon2 memory set to `memory` bytes and its header
/// hash made to match, so only the limit stands between it and the parser.
fn with_argon2_memory(memory: u64) -> Vec<u8> {
    let mut file = std::fs::read(fixture("vault.kdbx")).unwrap();
    let mut at = 12;
    loop {
        let kind = file[at];
        let length = u32::from_le_bytes(file[at + 1..at + 5].try_into().unwrap()) as usize;
        if kind == 11 {
            let parameters = &file[at + 5..at + 5 + length];
            let marker = b"\x05\x01\x00\x00\x00M\x08\x00\x00\x00";
            let found = parameters
                .windows(marker.len())
                .position(|window| window == marker)
                .unwrap();
            let value = at + 5 + found + marker.len();
            file[value..value + 8].copy_from_slice(&memory.to_le_bytes());
        }
        at += 5 + length;
        if kind == 0 {
            break;
        }
    }
    let digest = Sha256::digest(&file[..at]);
    file[at..at + 32].copy_from_slice(&digest);
    file
}

#[test]
fn costly_key_derivation_and_oversized_files_are_refused_before_any_work() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vault(home.path(), &[]);
    let files = tempfile::tempdir().unwrap();
    let put = |name: &str, bytes: &[u8]| {
        let path = files.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    };
    let password = serde_json::json!({"password": VAULT_PASSWORD});

    // A terabyte of Argon2 memory: the parser would try to allocate it.
    let costly = put("costly.kdbx", &with_argon2_memory(1 << 40));
    assert_eq!(
        import(&mut app, &costly, password.clone()).unwrap_err(),
        KeepassError::KdfTooCostly.to_string()
    );
    // The same file at the fixture's own memory opens: only the limit
    // refused it.
    let modest = put("modest.kdbx", &with_argon2_memory(64 * 1024));
    assert_eq!(
        import(&mut app, &modest, password.clone()).unwrap()["entries"],
        7
    );
    until_file(&mut app, ATTACHMENT_KEY);

    // KDBX 3.1 has no header hash, so endless AES rounds would run.
    let mut kdbx3 = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 3, 0];
    for (kind, value) in [
        (2u8, vec![0x31; 16]),
        (3, 1u32.to_le_bytes().to_vec()),
        (4, vec![1; 32]),
        (5, vec![2; 32]),
        (6, u64::MAX.to_le_bytes().to_vec()),
        (7, vec![3; 16]),
        (8, vec![4; 32]),
        (9, vec![5; 32]),
        (10, 2u32.to_le_bytes().to_vec()),
        (0, b"\r\n\r\n".to_vec()),
    ] {
        kdbx3.push(kind);
        kdbx3.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
        kdbx3.extend(value);
    }
    kdbx3.extend([0; 64]);
    let endless = put("endless.kdbx", &kdbx3);
    assert_eq!(
        import(&mut app, &endless, password.clone()).unwrap_err(),
        KeepassError::KdfTooCostly.to_string()
    );

    let oversized = files.path().join("oversized.kdbx");
    std::fs::File::create(&oversized)
        .unwrap()
        .set_len(vor_app::keepass::MAX_DATABASE_BYTES + 1)
        .unwrap();
    assert_eq!(
        import(&mut app, &oversized, password.clone()).unwrap_err(),
        KeepassError::TooLarge.to_string()
    );
    let big_key = files.path().join("big.keyx");
    std::fs::File::create(&big_key)
        .unwrap()
        .set_len(vor_app::keepass::MAX_KEY_FILE_BYTES + 1)
        .unwrap();
    assert_eq!(
        import(
            &mut app,
            &fixture("keyfile.kdbx"),
            serde_json::json!({"password": KEYFILE_PASSWORD, "key_file": big_key}),
        )
        .unwrap_err(),
        KeepassError::KeyFileTooLarge.to_string()
    );
    assert_eq!(
        vor_app::keepass::open(
            &vec![0; usize::try_from(vor_app::keepass::MAX_DATABASE_BYTES).unwrap() + 1],
            password_only(VAULT_PASSWORD).credentials(),
            std::collections::BTreeSet::new(),
        )
        .err(),
        Some(KeepassError::TooLarge)
    );
}

/// An import of one password, decoded the way the command decodes it.
fn password_only(password: &str) -> vor_app::keepass::Import {
    let Request::Change(change) = request(&serde_json::json!({
        "kind": "import_keepass", "vault": VAULT, "database": "/unused.kdbx", "password": password,
    })) else {
        panic!("a change");
    };
    let vor_app::ChangeRequest::File(vor_app::FileChange::ImportKeepass(import)) = *change else {
        panic!("an import");
    };
    import
}

#[test]
fn a_gzip_bomb_and_endless_nesting_are_refused_without_harm() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vault(home.path(), &[]);
    let password = serde_json::json!({"password": VAULT_PASSWORD});
    assert_eq!(
        import(&mut app, &fixture("bomb.kdbx"), password.clone()).unwrap_err(),
        KeepassError::Unpacked.to_string()
    );
    // A test thread has the standard 2 MiB stack, as the desktop's blocking
    // pool threads do.
    assert_eq!(
        import(&mut app, &fixture("deep.kdbx"), password).unwrap_err(),
        KeepassError::TooDeep.to_string()
    );
    assert_eq!(keys(&mut app).len(), 0);
}

#[test]
fn other_files_are_refused_plainly() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vault(home.path(), &[]);
    let files = tempfile::tempdir().unwrap();
    let put = |name: &str, bytes: &[u8]| {
        let path = files.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    };
    let password = serde_json::json!({"password": VAULT_PASSWORD});
    let original = std::fs::read(fixture("vault.kdbx")).unwrap();
    let mut payload = original.clone();
    let middle = payload.len() - 60;
    payload[middle] ^= 1;
    let mut header = original.clone();
    header[40] ^= 1;
    let mut keepass_1 = vec![0x03, 0xd9, 0xa2, 0x9a, 0x65, 0xfb, 0x4b, 0xb5];
    keepass_1.extend([0; 116]);
    for (path, refused) in [
        (
            put("notes.txt", b"just some notes"),
            KeepassError::NotKeepass,
        ),
        (put("old.kdb", &keepass_1), KeepassError::Unsupported),
        (put("payload.kdbx", &payload), KeepassError::Damaged),
        (put("header.kdbx", &header), KeepassError::Damaged),
        (put("short.kdbx", &original[..100]), KeepassError::Damaged),
        (files.path().join("missing.kdbx"), KeepassError::Unreadable),
        (files.path().to_owned(), KeepassError::Unreadable),
    ] {
        assert_eq!(
            import(&mut app, &path, password.clone()).unwrap_err(),
            refused.to_string(),
            "{}",
            path.display()
        );
    }
    assert_eq!(keys(&mut app).len(), 0);
}

#[test]
fn a_locked_home_imports_nothing() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vault(home.path(), &[]);
    answer(&mut app, &serde_json::json!({"kind": "lock"}));
    for vault in topology::vaults() {
        assert!(import(
            &mut app,
            &fixture("vault.kdbx"),
            serde_json::json!({"vault": vault, "password": VAULT_PASSWORD}),
        )
        .is_err());
    }
    answer(
        &mut app,
        &serde_json::json!({"kind": "open", "password": "vor vault password"}),
    );
    assert_eq!(keys(&mut app).len(), 0);
}

/// Shared imports keep their attachments as private originals without
/// changing existing private entries.
#[cfg(feature = "networked")]
#[test]
fn a_shared_import_keeps_private_attachment_originals() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vault(
        home.path(),
        &[("Bank", serde_json::json!({"password": "mine"}))],
    );
    let password = serde_json::json!({"vault": {"shared": 0}, "password": VAULT_PASSWORD});
    assert_eq!(
        import(&mut app, &fixture("vault.kdbx"), password.clone()).unwrap_err(),
        vor_app::AppError::NoSharedVault.to_string()
    );
    answer(&mut app, &serde_json::json!({"kind": "create_shared"}));
    let summary = import(&mut app, &fixture("vault.kdbx"), password).unwrap();
    assert_eq!(summary["entries"], 7, "{summary}");
    assert_eq!(summary["renamed"].as_array().unwrap().len(), 1, "{summary}");
    let shared = loop {
        let listed = listed(&mut app);
        let stored = listed["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["key"] == ATTACHMENT_KEY && row["versions"][0]["files"][0]["here"] == "stored"
            });
        if stored {
            break listed;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    assert!(shared["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["key"] == "Bank"));
    assert_eq!(keys(&mut app), ["Bank", "Shared by me/Work/VPN-Office"]);
    assert_eq!(
        reveal(&mut app, "Bank"),
        serde_json::json!({"password": "mine"})
    );
}

/// A read-only client imports nowhere.
#[test]
fn a_read_only_client_imports_no_entries() {
    let home = tempfile::tempdir().unwrap();
    let mut server = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(133, "keepass", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    answer(
        &mut server,
        &serde_json::json!({"kind": "create", "password": "vor vault password"}),
    );
    #[cfg(feature = "networked")]
    answer(&mut server, &serde_json::json!({"kind": "create_shared"}));
    answer(&mut server, &serde_json::json!({"kind": "lock"}));
    drop(server);
    let client = vor_app::native_host::NativeHost::read_only(
        home.path().to_owned(),
        vor_test_fixtures::command_runtime().handle().clone(),
        vor_test_fixtures::provider(132, "keepass", &vor_test_fixtures::clock()),
    );
    client
        .execute(request(
            &serde_json::json!({"kind": "open", "password": "vor vault password"}),
        ))
        .unwrap();
    for vault in topology::vaults() {
        let refused = client
            .execute(request(&serde_json::json!({
                "kind": "import_keepass",
                "vault": vault,
                "database": fixture("vault.kdbx"),
                "password": VAULT_PASSWORD,
            })))
            .err()
            .map(|error| error.to_string());
        assert_eq!(refused.as_deref(), Some("This client has read-only access"));
    }
    let listed = serde_json::to_value(
        client
            .execute(request(&serde_json::json!({"kind": "list"})))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        listed["private"]["entries"],
        serde_json::json!([]),
        "{listed}"
    );
    #[cfg(feature = "networked")]
    assert_eq!(
        listed["shared"][0]["entries"],
        serde_json::json!([]),
        "{listed}"
    );
}

#[test]
fn a_summary_and_every_refusal_name_keys_and_counts_only() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vault(home.path(), &[]);
    let summary = import(
        &mut app,
        &fixture("vault.kdbx"),
        serde_json::json!({"password": VAULT_PASSWORD}),
    )
    .unwrap();
    assert_no_secrets(&summary.to_string());
    until_file(&mut app, ATTACHMENT_KEY);
    let credentials = password_only(VAULT_PASSWORD);
    let bytes = std::fs::read(fixture("vault.kdbx")).unwrap();
    let plan = vor_app::keepass::open(
        &bytes,
        credentials.credentials(),
        std::collections::BTreeSet::new(),
    )
    .unwrap();
    assert_no_secrets(&format!("{:?}", plan.summary()));
    for refusal in [
        KeepassError::Unreadable,
        KeepassError::TooLarge,
        KeepassError::KeyFileTooLarge,
        KeepassError::NotKeepass,
        KeepassError::Unsupported,
        KeepassError::KdfTooCostly,
        KeepassError::WrongPassword,
        KeepassError::WrongKeyFile,
        KeepassError::WrongPasswordOrKeyFile,
        KeepassError::Damaged,
        KeepassError::Unpacked,
        KeepassError::TooDeep,
        KeepassError::Unnamable,
    ] {
        assert_no_secrets(&refusal.to_string());
        assert_no_secrets(&format!("{refusal:?}"));
    }
    let stopped = vor_app::AppError::ImportStopped {
        entries: 3,
        attachments: 1,
        cause: Box::new(vor_app::AppError::VaultLocked),
    };
    assert_eq!(
        stopped.to_string(),
        "Vor imported 3 entries and 1 attachment from KeePass, and they stay. Importing the file again saves every entry again, under “(from KeePass)” names where a key is taken. It stopped because: vault is locked"
    );
}
