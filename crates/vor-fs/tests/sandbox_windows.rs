//! Windows walls, live: each case re-runs this test binary with
//! `VOR_SANDBOX_PROBE=<case>`; the child confines itself, tries one thing
//! and reports what happened. A test process, not a product helper.
#![cfg(windows)]
// The probe makes the refused calls itself.
#![allow(unsafe_code)]
use std::{net::TcpListener, path::PathBuf, process::Command};
use vor_fs::sandbox::{confine, Confined, Confinement};
use windows_sys::Win32::{
    System::Memory::{
        VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE,
    },
    UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_SETBEEP},
};

const PROBE: &str = "VOR_SANDBOX_PROBE";

fn child(case: &str) {
    let home = PathBuf::from(std::env::var_os("VOR_HOME").expect("home"));
    let confined = confine(&Confinement::new(home.clone(), &home, session())).expect("confined");
    println!("level {}", matches!(confined, Confined::Windows { .. }));
    let outcome = match case {
        "executable-memory" => {
            // SAFETY: a fresh one-page reservation, freed at once if it is
            // granted.
            let page = unsafe {
                VirtualAlloc(
                    std::ptr::null(),
                    4096,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                )
            };
            if page.is_null() {
                "refused".to_owned()
            } else {
                // SAFETY: `page` is the allocation just made.
                unsafe { VirtualFree(page, 0, MEM_RELEASE) };
                "ok".to_owned()
            }
        }
        "system-parameters" => {
            // SAFETY: SPI_SETBEEP takes its value in the first argument and
            // no buffer; the job's UI limits refuse it.
            let set = unsafe { SystemParametersInfoW(SPI_SETBEEP, 1, std::ptr::null_mut(), 0) };
            if set == 0 { "refused" } else { "ok" }.to_owned()
        }
        "write-inside" => match std::fs::write(home.join("inside"), b"x") {
            Ok(()) => "ok".to_owned(),
            Err(error) => format!("{:?}", error.kind()),
        },
        "loopback" => {
            let port: u16 = std::env::var("VOR_PORT")
                .expect("port")
                .parse()
                .expect("port");
            match std::net::TcpStream::connect(("127.0.0.1", port)) {
                Ok(_) => "ok".to_owned(),
                Err(error) => format!("{:?}", error.kind()),
            }
        }
        other => panic!("unknown case {other}"),
    };
    println!("outcome {outcome}");
}

fn run(case: &str) -> String {
    let home = tempfile::tempdir().expect("a home");
    let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let output = Command::new(std::env::current_exe().expect("this test"))
        .args(["--exact", "probe", "--nocapture"])
        .env(PROBE, case)
        .env("VOR_HOME", home.path())
        .env(
            "VOR_PORT",
            listener.local_addr().expect("port").port().to_string(),
        )
        .output()
        .expect("the probe runs");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(text.contains("level true"), "{text}");
    text.lines()
        .find_map(|line| line.strip_prefix("outcome "))
        .unwrap_or("none")
        .to_owned()
}

#[test]
fn probe() {
    if let Ok(case) = std::env::var(PROBE) {
        child(&case);
    }
}

#[test]
fn executable_memory_is_refused() {
    assert_eq!(run("executable-memory"), "refused");
}

#[test]
fn system_settings_are_refused() {
    assert_eq!(run("system-parameters"), "refused");
}

#[test]
fn writing_inside_home_works() {
    assert_eq!(run("write-inside"), "ok");
}

#[test]
fn loopback_tcp_still_works() {
    assert_eq!(run("loopback"), "ok");
}

/// The session folders of this test's session, as the app reads them.
fn session() -> vor_fs::sandbox::SessionFolders {
    vor_fs::sandbox::SessionFolders {
        config: std::env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from),
        runtime: std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from),
    }
}
