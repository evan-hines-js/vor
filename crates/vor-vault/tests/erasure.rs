//! A home's one erasure, which "Forget this vault on this device" runs:
//! afterwards nothing of the home is left, and an unlock answers exactly as
//! for a password no home has.
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use vor_fs::{Drive, TestDrives};
use vor_keys::Password;
use vor_vault::{
    home::Home,
    location::{Homes, Job, LocationError, Place, Workers},
};

/// Runs each job before `spawn` returns, so an erasure's background half
/// is done when the call that started it answers.
struct Inline;

impl Workers for Inline {
    fn spawn(&self, job: Job) {
        job();
    }
}

fn pw(text: &str) -> Password {
    Password::new(text.to_owned()).unwrap()
}

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(1401, label, &vor_test_fixtures::clock())
}

struct Computer {
    _dir: tempfile::TempDir,
    vor: PathBuf,
    stick: PathBuf,
    homes: Homes,
    _removable: vor_fs::RemovableFolder,
}

impl Computer {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let vor = dir.path().join("home/.vor");
        let stick = dir.path().join("Volumes/STICK");
        std::fs::create_dir_all(&stick).unwrap();
        let removable = vor_fs::treat_as_removable(&stick);
        let drives = Arc::new(TestDrives::default());
        drives.plug(Drive::new("STICK".to_owned(), stick.clone()));
        let homes = Homes::new(vor.clone(), drives, Arc::new(Inline));
        Self {
            _dir: dir,
            vor,
            stick,
            homes,
            _removable: removable,
        }
    }

    fn create(&self, place: &Place, password: &str, label: &str) -> Home {
        self.homes
            .create(place, &pw(password), &provider(label))
            .unwrap()
    }

    /// Forget `home`, whose password is `password`.
    fn forget(&self, home: Home, password: &str) {
        let forgetting = self
            .homes
            .confirm_forget(&home.header_key(), &pw(password))
            .unwrap();
        drop(home);
        self.homes.forget(forgetting).unwrap();
    }

    fn unlock(&self, text: &str) -> Result<(), LocationError> {
        self.homes.unlock(&pw(text)).map(drop)
    }
}

/// Everything under `root`, as relative paths.
fn contents(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path.clone());
            }
            found.push(path.strip_prefix(root).unwrap().to_owned());
        }
    }
    found.sort();
    found
}

fn no_vault(result: Result<(), LocationError>) -> String {
    match result {
        Err(error @ LocationError::NoVault) => error.to_string(),
        other => panic!("expected no vault, got {other:?}"),
    }
}

/// Forgetting takes the home's current password, and then runs the
/// erasure: nothing of the home is left, and its password answers as a
/// password no home has.
#[test]
fn forgetting_a_home_takes_its_password_and_erases_it() {
    let computer = Computer::new();
    let home = computer.create(&Place::ThisComputer, "forget me", "forget");
    let folder = home.directory().to_owned();
    let wrong = no_vault(computer.unlock("not the password"));
    assert!(matches!(
        computer
            .homes
            .confirm_forget(&home.header_key(), &pw("not it")),
        Err(LocationError::CurrentPassword)
    ));
    assert!(folder.is_dir(), "a wrong password changes nothing");
    computer.forget(home, "forget me");
    assert!(!folder.exists(), "nothing of the home is left");
    assert_eq!(contents(&computer.vor), Vec::<PathBuf>::new());
    assert_eq!(no_vault(computer.unlock("forget me")), wrong);
}

/// A home on a drive is erased the same way, and a home elsewhere is
/// untouched.
#[test]
fn a_home_on_a_drive_is_erased_the_same_way() {
    let computer = Computer::new();
    let stick = computer.create(&Place::Drive(computer.stick.clone()), "stick pw", "stick");
    let laptop = computer.create(&Place::ThisComputer, "laptop pw", "laptop");
    drop(laptop);
    computer.forget(stick, "stick pw");
    assert_eq!(contents(&computer.stick), Vec::<PathBuf>::new());
    no_vault(computer.unlock("stick pw"));
    assert!(computer.unlock("laptop pw").is_ok());
}
