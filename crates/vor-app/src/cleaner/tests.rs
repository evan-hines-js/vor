//! The cleaner contract, proven with small shell scripts standing in for
//! a real cleaner: the file goes in on standard input, the cleaned file
//! comes back on standard output, and every other ending refuses.
#![cfg(unix)]
use super::*;
use std::os::unix::fs::PermissionsExt as _;
use std::time::Instant;

/// A cleaner that runs `script` with `/bin/sh`, kept in `folder`.
fn script(folder: &Path, name: &str, script: &str) -> Cleaner {
    let path = folder.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    cleaner(&path, &[])
}

fn cleaner(path: &Path, arguments: &[&str]) -> Cleaner {
    Cleaner::new(Text {
        program: path.to_str().unwrap().to_owned(),
        arguments: arguments
            .iter()
            .map(|argument| (*argument).to_owned())
            .collect(),
    })
    .unwrap()
}

fn clean(cleaner: &Cleaner, content: &[u8]) -> Result<Cleaned, CleanError> {
    clean_within(cleaner, content, STALL)
}

fn clean_within(cleaner: &Cleaner, content: &[u8], stall: Duration) -> Result<Cleaned, CleanError> {
    let size = FileSize::new(content.len() as u64).unwrap();
    cleaner.clean(&mut &content[..], size, &Cancel::default(), stall)
}

const PHOTO: &[u8] = b"a photo taken at home, lat 59.33 lon 18.06";

#[test]
fn the_file_goes_in_on_standard_input_and_the_cleaned_file_is_what_comes_back() {
    let folder = tempfile::tempdir().unwrap();
    let upper = script(folder.path(), "upper", "exec tr '[:lower:]' '[:upper:]'");
    let cleaned = clean(&upper, PHOTO).unwrap();
    assert_eq!(cleaned.bytes.as_slice(), PHOTO.to_ascii_uppercase());
    assert_eq!(cleaned.size().get(), PHOTO.len() as u64);
    let large = vec![b'x'; 3 * CHUNK + 17];
    let cleaned = clean(&upper, &large).unwrap();
    assert_eq!(cleaned.bytes.as_slice(), vec![b'X'; 3 * CHUNK + 17]);
}

#[test]
fn the_cleaner_gets_its_arguments_and_no_environment_but_path() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("echo-args");
    std::fs::write(
        &path,
        "#!/bin/sh\ncat >/dev/null\nprintf '%s|' \"$@\" \"${HOME-unset}\" \"$(pwd)\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cleaned = clean(&cleaner(&path, &["-all=", "-o", "-", "-"]), PHOTO).unwrap();
    assert_eq!(cleaned.bytes.as_slice(), b"-all=|-o|-|-|unset|/|");
}

#[test]
fn a_cleaner_that_fails_refuses_the_share() {
    let folder = tempfile::tempdir().unwrap();
    let failing = script(
        folder.path(),
        "failing",
        "cat >/dev/null\necho partial\nexit 3",
    );
    assert!(matches!(clean(&failing, PHOTO), Err(CleanError::Failed(3))));
}

#[test]
fn a_cleaner_ended_by_a_signal_refuses_the_share() {
    let folder = tempfile::tempdir().unwrap();
    let killed = script(
        folder.path(),
        "killed",
        "cat >/dev/null\necho partial\nkill -9 $$",
    );
    assert!(matches!(clean(&killed, PHOTO), Err(CleanError::Ended)));
}

#[test]
fn a_cleaner_that_gives_back_nothing_refuses_the_share() {
    let folder = tempfile::tempdir().unwrap();
    let silent = script(folder.path(), "silent", "cat >/dev/null");
    assert!(matches!(clean(&silent, PHOTO), Err(CleanError::Empty)));
}

#[test]
fn a_cleaner_that_gives_back_more_than_the_file_and_its_margin_refuses_the_share() {
    let folder = tempfile::tempdir().unwrap();
    let growing = script(
        folder.path(),
        "growing",
        &format!("cat\nhead -c {} /dev/zero", MARGIN + 1),
    );
    assert!(matches!(clean(&growing, PHOTO), Err(CleanError::TooLarge)));
    let within = script(
        folder.path(),
        "within",
        &format!("cat\nhead -c {MARGIN} /dev/zero"),
    );
    assert_eq!(
        clean(&within, PHOTO).unwrap().size().get(),
        PHOTO.len() as u64 + MARGIN
    );
}

#[test]
fn a_cleaner_that_ends_without_taking_the_file_refuses_the_share() {
    let folder = tempfile::tempdir().unwrap();
    let early = script(folder.path(), "early", "echo cleaned\nexit 0");
    let large = vec![b'x'; 4 << 20];
    assert!(matches!(clean(&early, &large), Err(CleanError::Stream(_))));
}

#[test]
fn a_file_that_cannot_be_read_refuses_the_share() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::PermissionDenied.into())
        }
    }
    let folder = tempfile::tempdir().unwrap();
    let upper = script(folder.path(), "upper", "exec tr '[:lower:]' '[:upper:]'");
    let size = FileSize::new(10).unwrap();
    assert!(matches!(
        upper.clean(&mut Broken, size, &Cancel::default(), STALL),
        Err(CleanError::Stream(std::io::ErrorKind::PermissionDenied))
    ));
}

#[test]
fn a_missing_program_refuses_the_share() {
    let folder = tempfile::tempdir().unwrap();
    let missing = cleaner(&folder.path().join("no-such-cleaner"), &[]);
    assert!(matches!(clean(&missing, PHOTO), Err(CleanError::Start(_))));
}

/// The script's own `sleep` keeps standard output open after the shell
/// ends, so only ending the whole process group lets the share stop.
#[test]
fn a_stalled_cleaner_and_every_program_it_started_end_after_the_stall_window() {
    let folder = tempfile::tempdir().unwrap();
    let hanging = script(folder.path(), "hanging", "sleep 60\necho late");
    let started = Instant::now();
    assert!(matches!(
        clean_within(&hanging, PHOTO, Duration::from_millis(300)),
        Err(CleanError::Stalled)
    ));
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[test]
fn a_slow_cleaner_that_keeps_giving_output_is_not_stalled() {
    let folder = tempfile::tempdir().unwrap();
    let slow = script(
        folder.path(),
        "slow",
        "cat >/dev/null\nfor step in 1 2 3 4 5; do echo $step; sleep 0.2; done",
    );
    let cleaned = clean_within(&slow, PHOTO, Duration::from_millis(600)).unwrap();
    assert_eq!(cleaned.bytes.as_slice(), b"1\n2\n3\n4\n5\n");
}

#[test]
fn a_cancel_ends_a_running_cleaner_at_once() {
    let folder = tempfile::tempdir().unwrap();
    let hanging = script(folder.path(), "hanging", "sleep 60\necho late");
    let cancel = Cancel::default();
    let started = Instant::now();
    let result = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(200));
            cancel.cancel();
        });
        hanging.clean(
            &mut &PHOTO[..],
            FileSize::new(PHOTO.len() as u64).unwrap(),
            &cancel,
            STALL,
        )
    });
    assert!(matches!(result, Err(CleanError::Canceled)));
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[test]
fn the_sample_test_says_whether_the_hidden_details_are_gone() {
    let folder = tempfile::tempdir().unwrap();
    let upper = script(folder.path(), "upper", "exec tr '[:lower:]' '[:upper:]'");
    assert!(upper.test_sample(STALL).unwrap());
    let unchanged = script(folder.path(), "unchanged", "exec cat");
    assert!(!unchanged.test_sample(STALL).unwrap());
    let failing = script(folder.path(), "failing", "cat >/dev/null\nexit 1");
    assert!(matches!(
        failing.test_sample(STALL),
        Err(CleanError::Failed(1))
    ));
}

#[test]
fn cleaning_is_off_by_default_and_the_setting_reads_back_as_saved() {
    assert_eq!(Cleaning::default(), Cleaning::Off);
    let on = Cleaning::On(cleaner(Path::new("/usr/bin/exiftool"), &EXIFTOOL_ARGUMENTS));
    for cleaning in [Cleaning::Off, on] {
        assert_eq!(Cleaning::decode(&cleaning.encode()).unwrap(), cleaning);
    }
    assert!(Cleaning::decode(br#"{"program":"exiftool","arguments":[]}"#).is_err());
}

#[test]
fn a_cleaner_names_its_program_by_full_path_and_takes_bounded_arguments() {
    let decode = |value: serde_json::Value| {
        crate::refusal::decode_value(&serde_json::json!({"kind": "set_cleaner", "cleaner": value}))
    };
    assert!(decode(serde_json::Value::Null).is_ok());
    assert!(
        decode(serde_json::json!({"program": "/usr/bin/exiftool", "arguments": ["-all="]})).is_ok()
    );
    for (cleaner, refusal) in [
        (
            serde_json::json!({"program": "exiftool", "arguments": []}),
            Refusal::CleanerProgram,
        ),
        (
            serde_json::json!({"program": "/usr/bin/exif\u{0}tool", "arguments": []}),
            Refusal::CleanerProgram,
        ),
        (
            serde_json::json!({"program": "/usr/bin/exiftool", "arguments": ["a\u{0}b"]}),
            Refusal::CleanerArguments,
        ),
        (
            serde_json::json!({"program": "/usr/bin/exiftool", "arguments": vec!["-x"; MOST_ARGUMENTS + 1]}),
            Refusal::CleanerArguments,
        ),
    ] {
        assert_eq!(decode(cleaner).err(), Some(refusal));
    }
}

#[test]
fn exiftool_is_suggested_only_from_the_folders_path_names() {
    let path = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    assert_eq!(suggestion(None), None);
    let listed = std::env::join_paths([path.path()]).unwrap();
    assert_eq!(suggestion(Some(&listed)), None);
    script(elsewhere.path(), EXIFTOOL, "exit 0");
    assert_eq!(suggestion(Some(&listed)), None, "only PATH is searched");
    std::fs::write(path.path().join(EXIFTOOL), "not runnable").unwrap();
    assert_eq!(suggestion(Some(&listed)), None, "only a runnable file");
    let found = script(path.path(), EXIFTOOL, "exit 0");
    let suggested = suggestion(Some(&listed)).unwrap();
    assert_eq!(suggested.program, found.program);
    assert_eq!(suggested.arguments, EXIFTOOL_ARGUMENTS);
}

/// Cleaning in the one share path: a file a person shares with a vault's
/// members goes through the cleaner first when this device turned it on.
mod sharing {
    use super::*;
    use crate::{blocking_pool, Application};
    use serde_json::{json, Value};
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::sync::Arc;

    fn app(home: &Path, pool: Arc<dyn blocking_pool::BlockingPool>) -> Application {
        let mut app = Application::new(
            home.to_owned(),
            vor_test_fixtures::provider(9420, "cleaner", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        app.pool = pool;
        run(&mut app, &json!({"kind": "create", "password": "pw"}));
        run(&mut app, &json!({"kind": "create_shared"}));
        app
    }

    fn run(app: &mut Application, command: &Value) -> Value {
        serde_json::to_value(
            app.run(crate::refusal::decode_value(command).unwrap())
                .unwrap(),
        )
        .unwrap()
    }

    fn use_cleaner(app: &mut Application, cleaner: &Cleaner) -> Value {
        run(app, &json!({"kind": "set_cleaner", "cleaner": cleaner}))
    }

    fn share(app: &mut Application, key: &str, source: &Path) -> Value {
        run(
            app,
            &json!({"kind": "set_value", "vault": {"shared": 0}, "key": key,
                "value": vor_test_fixtures::entry::secret_text(&[]),
                "attach": [{"field": "file", "source": source}], "expected": []}),
        )
    }

    /// The shared vault's version of `key`, when it has one.
    fn shared_version(app: &mut Application, key: &str) -> Option<Value> {
        let listed = run(app, &json!({"kind": "list"}));
        listed["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == key)
            .map(|entry| entry["versions"][0].clone())
    }

    /// Save a copy of the file this device shared as `key` in `directory`,
    /// from the private vault's kept original when the list points there.
    fn saved_copy(app: &mut Application, key: &str, directory: &Path) -> Vec<u8> {
        let listed = run(app, &json!({"kind": "list"}));
        let version = shared_version(app, key).expect("a shared version");
        let file = &version["files"][0];
        let (vault, revision, id) = if file["here"] == "private" {
            let kept = listed["private"]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|entry| entry["versions"].as_array().unwrap())
                .find(|version| version["files"][0]["name"] == file["name"])
                .expect("the kept original");
            (
                json!("private"),
                kept["revision"].clone(),
                kept["files"][0]["id"].clone(),
            )
        } else {
            (
                json!({"shared": 0}),
                version["revision"].clone(),
                file["id"].clone(),
            )
        };
        let saved = run(
            app,
            &json!({"kind": "save_copy", "vault": vault, "revision": revision,
                "file": id, "directory": directory}),
        );
        assert_eq!(saved["status"]["kind"], "saved", "{saved}");
        std::fs::read(saved["status"]["path"].as_str().unwrap()).unwrap()
    }

    /// Every file under `root` holding `needle`.
    fn holding(root: &Path, needle: &[u8]) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut pending = vec![root.to_owned()];
        while let Some(folder) = pending.pop() {
            for entry in std::fs::read_dir(&folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if std::fs::read(&path)
                    .is_ok_and(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
                {
                    found.push(path);
                }
            }
        }
        found
    }

    #[test]
    fn a_file_shared_with_cleaning_on_goes_as_the_cleaner_gave_it_and_no_plain_copy_touches_the_home(
    ) {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut app = app(home.path(), Arc::new(blocking_pool::Immediate));
        let upper = script(outside.path(), "upper", "exec tr '[:lower:]' '[:upper:]'");
        let listed = use_cleaner(&mut app, &upper);
        assert_eq!(listed["cleaner"], json!(upper));
        let source = outside.path().join("photo.jpg");
        std::fs::write(&source, PHOTO).unwrap();
        let shared = share(&mut app, "Photo", &source);
        assert_eq!(shared["status"]["kind"], "shared", "{shared}");
        let copies = tempfile::tempdir().unwrap();
        assert_eq!(
            saved_copy(&mut app, "Photo", copies.path()),
            PHOTO.to_ascii_uppercase()
        );
        for needle in [PHOTO.to_vec(), PHOTO.to_ascii_uppercase()] {
            assert_eq!(holding(home.path(), &needle), Vec::<PathBuf>::new());
        }
    }

    #[test]
    fn a_failing_cleaner_refuses_the_share_and_nothing_goes_in_its_place() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut app = app(home.path(), Arc::new(blocking_pool::Immediate));
        let source = outside.path().join("photo.jpg");
        std::fs::write(&source, PHOTO).unwrap();
        for (name, body) in [
            ("failing", "cat >/dev/null\nexit 1"),
            ("silent", "cat >/dev/null"),
        ] {
            use_cleaner(&mut app, &script(outside.path(), name, body));
            let refused = share(&mut app, name, &source);
            assert_eq!(refused["status"]["kind"], "failed", "{refused}");
            assert!(refused["status"]["error"]
                .as_str()
                .unwrap()
                .contains("nothing was shared"));
            assert_eq!(shared_version(&mut app, name), None);
        }
        let listed = run(&mut app, &json!({"kind": "list"}));
        assert_eq!(listed["private"]["entries"], json!([]), "no original kept");
        assert_eq!(holding(home.path(), PHOTO), Vec::<PathBuf>::new());
    }

    #[test]
    fn with_cleaning_off_a_file_goes_as_it_is() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut app = app(home.path(), Arc::new(blocking_pool::Immediate));
        let listed = run(&mut app, &json!({"kind": "list"}));
        assert_eq!(listed["cleaner"], Value::Null);
        use_cleaner(&mut app, &script(outside.path(), "failing", "exit 1"));
        let listed = run(&mut app, &json!({"kind": "set_cleaner", "cleaner": null}));
        assert_eq!(listed["cleaner"], Value::Null);
        let source = outside.path().join("photo.jpg");
        std::fs::write(&source, PHOTO).unwrap();
        let shared = share(&mut app, "Photo", &source);
        assert_eq!(shared["status"]["kind"], "shared", "{shared}");
        let copies = tempfile::tempdir().unwrap();
        assert_eq!(saved_copy(&mut app, "Photo", copies.path()), PHOTO);
    }

    #[test]
    fn the_cleaner_setting_stays_sealed_in_the_home_across_a_lock() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut app = app(home.path(), Arc::new(blocking_pool::Immediate));
        let upper = script(outside.path(), "upper", "exec tr '[:lower:]' '[:upper:]'");
        use_cleaner(&mut app, &upper);
        let locked = run(&mut app, &json!({"kind": "lock"}));
        assert_eq!(locked["cleaner"], Value::Null);
        let reopened = run(&mut app, &json!({"kind": "open", "password": "pw"}));
        assert_eq!(reopened["cleaner"], json!(upper));
        assert_eq!(
            holding(home.path(), upper.program.0.as_bytes()),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn the_test_runs_the_cleaner_on_the_built_in_sample() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut app = app(home.path(), Arc::new(blocking_pool::Immediate));
        let upper = script(outside.path(), "upper", "exec tr '[:lower:]' '[:upper:]'");
        let unchanged = script(outside.path(), "unchanged", "exec cat");
        for (cleaner, removed) in [(upper, true), (unchanged, false)] {
            let tested = run(
                &mut app,
                &json!({"kind": "test_cleaner", "cleaner": cleaner}),
            );
            assert_eq!(tested, json!({"kind": "cleaner_test", "removed": removed}));
        }
        let failing = script(outside.path(), "failing", "exit 1");
        let refused = app
            .run(
                crate::refusal::decode_value(&json!({"kind": "test_cleaner", "cleaner": failing}))
                    .unwrap(),
            )
            .err();
        assert!(matches!(
            refused,
            Some(AppError::Clean(CleanError::Failed(1)))
        ));
    }

    #[test]
    fn exiftool_is_suggested_from_this_computer_s_path() {
        let home = tempfile::tempdir().unwrap();
        let mut app = app(home.path(), Arc::new(blocking_pool::Immediate));
        let suggested = run(&mut app, &json!({"kind": "suggest_cleaner"}));
        assert_eq!(
            suggested,
            json!({"kind": "cleaner_suggestion",
                "cleaner": suggestion(std::env::var_os("PATH").as_deref())})
        );
    }

    /// Locking ends a share's cleaner while it runs, with every program it
    /// started.
    #[test]
    fn locking_ends_a_running_cleaner() {
        assert_eq!(
            ending_a_running_cleaner(&json!({"kind": "lock"}))["status"],
            "locked"
        );
    }

    #[test]
    fn forgetting_a_shared_vault_ends_its_running_cleaner_and_keeps_the_home_open() {
        let listed = ending_a_running_cleaner(&json!({
            "kind": "forget_shared", "shared": 0, "password": "pw"
        }));
        assert_eq!(listed["status"], "open");
        assert_eq!(listed["shared"], json!([]));
        assert_eq!(listed["private"]["entries"], json!([]));
    }

    fn ending_a_running_cleaner(command: &Value) -> Value {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut app = app(home.path(), Arc::new(blocking_pool::RuntimePool));
        let pid = outside.path().join("pid");
        let hanging = script(
            outside.path(),
            "hanging",
            &format!("echo $$ > {}\nexec sleep 60", pid.display()),
        );
        use_cleaner(&mut app, &hanging);
        let source = outside.path().join("photo.jpg");
        std::fs::write(&source, PHOTO).unwrap();
        share(&mut app, "Photo", &source);
        let running = loop {
            match std::fs::read_to_string(&pid) {
                Ok(text) if text.ends_with('\n') => break text.trim().to_owned(),
                _ => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        let alive = || {
            std::process::Command::new("kill")
                .args(["-0", &running])
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        assert!(alive());
        let listed = run(&mut app, command);
        let deadline = Instant::now() + Duration::from_secs(10);
        while alive() {
            assert!(
                Instant::now() < deadline,
                "the cleaner survived closing its vault"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        listed
    }
}
