//! The actual production headless executable, without starting any network work.
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn production_stdio_defaults_to_readonly_and_keeps_one_command_path() {
    let home = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_vor-headless"))
        .arg("--api-stdio")
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    for request in [
        serde_json::json!({"kind":"list"}),
        serde_json::json!({"kind":"create","password":"synthetic password"}),
        serde_json::json!({"kind":"list"}),
    ] {
        writeln!(input, "{request}").unwrap();
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let replies: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies.len(), 3);
    for index in [0, 2] {
        assert_eq!(replies[index]["status"], "success");
        assert_eq!(replies[index]["value"]["status"], "closed");
        assert!(
            replies[index]["value"].get("shared").is_none(),
            "a closed home lists no shared vault"
        );
    }
    assert_eq!(replies[1]["error"], "This client has read-only access");
    // The walls need Vor's folder to exist before they close, so it is
    // made empty and owner-only at start; a read-only client puts nothing
    // in it.
    let folder = home.path().join(".vor");
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
}

#[test]
fn unknown_cli_access_flags_do_not_start_the_host() {
    let output = Command::new(env!("CARGO_BIN_EXE_vor-headless"))
        .args(["--api-stdio", "--admin"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(output.stdout.len(), 0);
}
