//! The macOS App Sandbox, from the one entitlements file the desktop app is
//! signed with. The probe signs a copy of this test binary ad hoc with
//! that file, runs it, and the copy reports what it could and could not
//! do from inside the sandbox.
#![cfg(target_os = "macos")]
use std::{
    io::Read,
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
};

const ENTITLEMENTS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../vor-desktop/macos/entitlements.plist"
);
const INFO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../vor-desktop/Info.plist");
const PROBE: &str = "VOR_SANDBOX_PROBE";
const PROBE_INFO: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.vor.vault.sandbox-probe</string>
<key>CFBundleExecutable</key><string>vor-sandbox-probe</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
"#;

fn entitlement(name: &str) -> bool {
    std::fs::read_to_string(ENTITLEMENTS)
        .expect("the entitlements file")
        .contains(&format!("<key>{name}</key>"))
}

/// Reading QR codes from the camera needs the camera entitlement under
/// the hardened runtime, and a reason macOS shows the person.
#[test]
fn the_signed_app_may_read_qr_codes_with_the_camera() {
    assert!(entitlement("com.apple.security.device.camera"));
    assert!(std::fs::read_to_string(INFO)
        .expect("the Info.plist")
        .contains("<key>NSCameraUsageDescription</key>"));
}

#[test]
fn the_signed_app_is_sandboxed_with_only_what_vor_needs() {
    for needed in [
        "com.apple.security.app-sandbox",
        "com.apple.security.network.client",
        "com.apple.security.network.server",
        "com.apple.security.files.user-selected.read-write",
        "com.apple.security.temporary-exception.files.absolute-path.read-write",
        "com.apple.security.device.usb",
        "com.apple.security.device.camera",
    ] {
        assert!(entitlement(needed), "{needed}");
    }
    for refused in [
        "com.apple.security.device.microphone",
        "com.apple.security.personal-information.location",
        "com.apple.security.automation.apple-events",
        "com.apple.security.cs.allow-jit",
        "com.apple.security.cs.disable-library-validation",
    ] {
        assert!(!entitlement(refused), "{refused}");
    }
}

/// What the signed copy reports, one `case outcome` line each.
fn probe() {
    let canary = PathBuf::from(std::env::var_os("VOR_CANARY").expect("canary"));
    let person = PathBuf::from(std::env::var_os("VOR_PERSON").expect("person"));
    let port: u16 = std::env::var("VOR_PORT")
        .expect("port")
        .parse()
        .expect("a port");
    let home = std::env::temp_dir().join("vor-probe-home");
    let _ = std::fs::create_dir_all(&home);
    let confined = vor_fs::sandbox::confine(&vor_fs::sandbox::Confinement::new(
        home.clone(),
        &person,
        session(),
    ));
    println!(
        "confined {:?}",
        confined.as_ref().map(|state| state.walls())
    );
    let outcome = |result: std::io::Result<()>| match result {
        Ok(()) => "ok".to_owned(),
        Err(error) => format!("{:?}", error.kind()),
    };
    println!(
        "read-canary {}",
        outcome(std::fs::File::open(&canary).map(drop))
    );
    println!(
        "launch-agent {}",
        outcome(std::fs::write(
            person.join("Library/LaunchAgents/org.vor.probe.plist"),
            b"<plist/>"
        ))
    );
    let child = Command::new("/bin/cat").arg(&canary).output();
    println!(
        "exec-cat {}",
        match child {
            Ok(output) if output.status.success() => "ok",
            Ok(_) => "refused",
            Err(_) => "not-started",
        }
    );
    println!(
        "write-home {}",
        outcome(std::fs::write(home.join("note"), b"inside"))
    );
    println!(
        "loopback {}",
        outcome(std::net::TcpStream::connect(("127.0.0.1", port)).map(drop))
    );
}

fn reported(output: &str, case: &str) -> String {
    output
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{case} ")))
        .unwrap_or_else(|| panic!("{case} not reported in:\n{output}"))
        .to_owned()
}

/// Both native probes use the application's one entitlement file.
fn signed_probe(work: &Path) -> PathBuf {
    // The App Sandbox needs a bundle identifier, so the copy runs from an
    // app bundle of its own.
    let bundle = work.join("Probe.app");
    let contents = bundle.join("Contents");
    std::fs::create_dir_all(contents.join("MacOS")).expect("bundle folders");
    std::fs::write(contents.join("Info.plist"), PROBE_INFO).expect("bundle Info.plist");
    let copy = contents.join("MacOS/vor-sandbox-probe");
    std::fs::copy(std::env::current_exe().expect("this test"), &copy).expect("copy");
    let signed = Command::new("codesign")
        .args(["--force", "--sign", "-", "--entitlements", ENTITLEMENTS])
        .arg(&bundle)
        .status()
        .expect("codesign");
    assert!(signed.success());
    copy
}

/// This probe only reports the running process's confinement; it needs no
/// canary in the person's home or launch-agent folder.
#[test]
#[ignore = "signs and runs a copy of this test binary; run explicitly on macOS"]
fn a_signed_process_reports_verified_app_sandbox_protection() {
    const CHILD: &str = "VOR_SANDBOX_REPORT_PROBE";
    if std::env::var_os(CHILD).is_some() {
        let folder = std::env::temp_dir();
        let state = vor_fs::sandbox::confine(&vor_fs::sandbox::Confinement::new(
            folder.clone(),
            &folder,
            session(),
        ))
        .expect("the signed process can verify its sandbox");
        assert_eq!(state.walls(), vor_fs::sandbox::Walls::Full);
        println!("verified-app-sandbox");
        return;
    }
    let work = tempfile::tempdir().expect("a probe folder");
    let copy = signed_probe(work.path());
    let output = Command::new(copy)
        .args([
            "--exact",
            "a_signed_process_reports_verified_app_sandbox_protection",
            "--ignored",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .expect("the signed probe starts");
    assert!(
        output.status.success(),
        "signed probe failed ({}): {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line == "verified-app-sandbox"));
}

/// Signs a copy of this test binary ad hoc with the app's entitlements and
/// runs it: macOS then applies the App Sandbox exactly as to the app.
#[test]
#[ignore = "signs and runs a copy of this test binary; CI runs it on macOS"]
fn a_copy_signed_with_vor_s_entitlements_is_walled_in() {
    if std::env::var_os(PROBE).is_some() {
        probe();
        return;
    }
    let person = PathBuf::from(std::env::var_os("HOME").expect("HOME"));
    let work = tempfile::tempdir().expect("a work folder");
    let canary = person.join(format!("vor-canary-{}", std::process::id()));
    std::fs::write(&canary, b"the person's own file").expect("canary");
    std::fs::create_dir_all(person.join("Library/LaunchAgents")).expect("LaunchAgents");
    let copy = signed_probe(work.path());
    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
    let port = listener.local_addr().expect("its port").port();
    let output = Command::new(&copy)
        .args([
            "--exact",
            "a_copy_signed_with_vor_s_entitlements_is_walled_in",
            "--ignored",
            "--nocapture",
        ])
        .env(PROBE, "1")
        .env("VOR_CANARY", &canary)
        .env("VOR_PERSON", &person)
        .env("VOR_PORT", port.to_string())
        .output()
        .expect("the signed copy runs");
    let _ = std::fs::remove_file(&canary);
    let _ = std::fs::remove_file(person.join("Library/LaunchAgents/org.vor.probe.plist"));
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    let _ = output.stderr.as_slice().read_to_string(&mut text);
    assert_eq!(reported(&text, "confined"), "Ok(Full)");
    assert_eq!(reported(&text, "read-canary"), "PermissionDenied");
    assert_eq!(reported(&text, "launch-agent"), "PermissionDenied");
    assert_ne!(
        reported(&text, "exec-cat"),
        "ok",
        "a child inherits the sandbox"
    );
    assert_eq!(reported(&text, "write-home"), "ok");
    assert_eq!(reported(&text, "loopback"), "ok");
    assert!(Path::new(&copy).exists());
}

/// The session folders of this test's session, as the app reads them.
fn session() -> vor_fs::sandbox::SessionFolders {
    vor_fs::sandbox::SessionFolders {
        config: std::env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from),
        runtime: std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from),
    }
}
