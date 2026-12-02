//! A password opens at most one vault on a device, even when separate
//! processes create vaults or change passwords at the same moment.
use std::{
    path::{Path, PathBuf},
    process::{Child, Command},
};
use vor_ids::GroupId;
use vor_test_fixtures::password as pw;
use vor_vault::location::{Homes, LocationError};

const HOME: &str = "VOR_RACE_HOME";
const GO: &str = "VOR_RACE_GO";
const OUTCOME: &str = "VOR_RACE_OUTCOME";
const STREAM: &str = "VOR_RACE_STREAM";
/// Absent for a creation; otherwise the identifier of the vault whose
/// password changes, and its current password.
const VAULT: &str = "VOR_RACE_VAULT";
const CURRENT: &str = "VOR_RACE_CURRENT";
const SHARED: &str = "the one shared password";

fn encode(group: GroupId) -> String {
    group
        .as_bytes()
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

fn decode(text: &str) -> GroupId {
    let bytes: Vec<u8> = text.split(' ').map(|byte| byte.parse().unwrap()).collect();
    GroupId::from_bytes(bytes.try_into().unwrap())
}

/// One racer: waits for the start signal, then installs `SHARED` once and
/// records how that went.
#[test]
#[ignore = "run by the racing tests below"]
fn password_racer() {
    let var = |name| std::env::var(name).unwrap();
    let home = Homes::for_test(PathBuf::from(var(HOME)));
    let go = PathBuf::from(var(GO));
    let stream = var(STREAM);
    // A password changes on an open vault, so each changing racer opens its
    // own before the start.
    let open = std::env::var(VAULT).ok().map(|vault| {
        let opened = home.unlock_password_only(&pw(&var(CURRENT))).unwrap();
        let private = opened
            .open_private(vor_test_fixtures::provider(
                1401,
                &stream,
                &vor_test_fixtures::clock(),
            ))
            .unwrap();
        assert_eq!(private.group_id(), decode(&vault));
        opened
    });
    while !go.exists() {
        std::thread::yield_now();
    }
    let result = match &open {
        Some(opened) => home
            .change_password(
                &opened.header_key(),
                &pw(&var(CURRENT)),
                &pw(SHARED),
                &vor_test_fixtures::provider(1401, &stream, &vor_test_fixtures::clock()),
            )
            .map(drop),
        None => home
            .create_private_for_test(
                &vor_vault::location::Place::ThisComputer,
                &pw(SHARED),
                vor_test_fixtures::provider(1401, &stream, &vor_test_fixtures::clock()),
            )
            .map(drop),
    };
    let outcome = match result {
        Ok(()) => "installed".to_owned(),
        Err(LocationError::PasswordInUse) => "in use".to_owned(),
        Err(error) => format!("failed: {error:?}"),
    };
    std::fs::write(var(OUTCOME), outcome).unwrap();
}

fn racer(home: &Path, scratch: &Path, index: usize, change: Option<(GroupId, &str)>) -> Child {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "password_racer", "--ignored", "--nocapture"])
        .env(HOME, home)
        .env(GO, scratch.join("go"))
        .env(OUTCOME, scratch.join(format!("outcome-{index}")))
        .env(STREAM, format!("racer-{index}"));
    if let Some((group, current)) = change {
        command.env(VAULT, encode(group)).env(CURRENT, current);
    }
    command.spawn().unwrap()
}

/// Start every racer at once and return what each one saw.
fn race(home: &Path, changes: &[Option<(GroupId, &str)>]) -> Vec<String> {
    let scratch = tempfile::tempdir().unwrap();
    let children: Vec<_> = changes
        .iter()
        .enumerate()
        .map(|(index, change)| racer(home, scratch.path(), index, *change))
        .collect();
    std::fs::write(scratch.path().join("go"), b"").unwrap();
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
    let mut outcomes: Vec<_> = (0..changes.len())
        .map(|index| {
            std::fs::read_to_string(scratch.path().join(format!("outcome-{index}"))).unwrap()
        })
        .collect();
    outcomes.sort();
    outcomes
}

/// What each racer does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Racing {
    Creations,
    Changes,
}

/// At most one racer installs the password, and every other one is told it
/// is in use: racers that see each other may all back out, and the person
/// tries again. The password then opens the one vault installed, or none,
/// and no vault a racer backed out of stays behind.
fn assert_at_most_one_winner(
    home: &Homes,
    root: &Path,
    racing: Racing,
    before: usize,
    outcomes: &[String],
) {
    assert!(
        outcomes
            .iter()
            .all(|outcome| outcome == "installed" || outcome == "in use"),
        "{outcomes:?}"
    );
    let installed = outcomes
        .iter()
        .filter(|outcome| *outcome == "installed")
        .count();
    assert!(installed <= 1, "{outcomes:?}");
    let opened = home.unlock_private_for_test(
        &pw(SHARED),
        vor_test_fixtures::provider(1401, "check", &vor_test_fixtures::clock()),
    );
    if installed == 1 {
        drop(opened.unwrap());
    } else {
        assert!(
            matches!(opened, Err(LocationError::NoVault)),
            "{outcomes:?}"
        );
    }
    let after = match racing {
        Racing::Creations => before + installed,
        Racing::Changes => before,
    };
    assert_eq!(vault_folders(root), after, "{outcomes:?}");
}

/// How many folders `root` holds: Vor keeps nothing there but vaults.
fn vault_folders(root: &Path) -> usize {
    std::fs::read_dir(root).unwrap().count()
}

#[test]
fn processes_creating_vaults_with_one_password_install_it_once() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(".vor");
    let home = Homes::for_test(path.clone());
    // Existing vaults widen the time each creation spends checking.
    for index in 0..2 {
        home.create_private_for_test(
            &vor_vault::location::Place::ThisComputer,
            &pw(&format!("existing password {index}")),
            vor_test_fixtures::provider(
                1401,
                &format!("existing-{index}"),
                &vor_test_fixtures::clock(),
            ),
        )
        .unwrap();
    }
    let outcomes = race(&path, &[None, None, None]);
    assert_at_most_one_winner(&home, &path, Racing::Creations, 2, &outcomes);
}

#[test]
fn processes_changing_two_vaults_to_one_password_install_it_once() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(".vor");
    let home = Homes::for_test(path.clone());
    let mut vaults = Vec::new();
    for current in ["first password", "second password"] {
        let group = home
            .create_private_for_test(
                &vor_vault::location::Place::ThisComputer,
                &pw(current),
                vor_test_fixtures::provider(1401, current, &vor_test_fixtures::clock()),
            )
            .unwrap()
            .group_id();
        vaults.push(Some((group, current)));
    }
    let outcomes = race(&path, &vaults);
    assert_at_most_one_winner(&home, &path, Racing::Changes, 2, &outcomes);
}
