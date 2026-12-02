//! Linux walls, live: each case re-runs this test binary with
//! `VOR_SANDBOX_PROBE=<case>`; the child confines itself with a temporary
//! home, tries one thing, and reports what happened. A test process, not a
//! product helper.
#![cfg(target_os = "linux")]
// The probe makes the forbidden system calls itself.
#![allow(unsafe_code)]
use std::{
    net::TcpListener,
    os::unix::process::ExitStatusExt,
    path::PathBuf,
    process::{Command, Output},
};
use vor_fs::sandbox::{confine, Confinement};

const PROBE: &str = "VOR_SANDBOX_PROBE";

/// The child: confine, run `case`, print `outcome <result>` and the level.
fn child(case: &str) {
    let home = PathBuf::from(std::env::var_os("VOR_HOME").expect("home"));
    let person = PathBuf::from(std::env::var_os("VOR_PERSON").expect("person"));
    let confined = confine(&Confinement::new(home.clone(), &person, session())).expect("confined");
    println!("level {confined:?}");
    let result: std::io::Result<()> = match case {
        "write-outside" => std::fs::write(person.join("outside"), b"x"),
        "write-inside" => std::fs::write(home.join("inside"), b"x"),
        "exec-shell" => Command::new("/bin/sh")
            .arg("-c")
            .arg("true")
            .status()
            .map(drop),
        "ptrace" => {
            let parent = rustix::process::getppid().expect("a parent");
            // SAFETY: PTRACE_ATTACH takes a pid and two ignored arguments;
            // the filter ends the process before the kernel acts on it.
            let attached =
                unsafe { libc::ptrace(libc::PTRACE_ATTACH, parent.as_raw_nonzero().get(), 0, 0) };
            if attached == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
        "process-vm-readv" => {
            let parent = rustix::process::getppid().expect("a parent");
            let mut byte = 0u8;
            let local = libc::iovec {
                iov_base: std::ptr::from_mut(&mut byte).cast(),
                iov_len: 1,
            };
            let remote = libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 1,
            };
            // SAFETY: one local one-byte buffer this frame owns; the filter
            // ends the process before the kernel reads anything.
            let read = unsafe {
                libc::process_vm_readv(
                    parent.as_raw_nonzero().get(),
                    std::ptr::from_ref(&local),
                    1,
                    std::ptr::from_ref(&remote),
                    1,
                    0,
                )
            };
            if read >= 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
        "signal-parent" => {
            let parent = rustix::process::getppid().expect("a parent");
            rustix::process::test_kill_process(parent).map_err(std::io::Error::from)
        }
        "raw-socket" => std::net::UdpSocket::bind("0.0.0.0:0")
            .map(drop)
            .and(packet_socket()),
        "loopback" => {
            let port: u16 = std::env::var("VOR_PORT")
                .expect("port")
                .parse()
                .expect("port");
            std::net::TcpStream::connect(("127.0.0.1", port)).map(drop)
        }
        other => panic!("unknown case {other}"),
    };
    match result {
        Ok(()) => println!("outcome ok"),
        Err(error) => println!("outcome {}", error.raw_os_error().unwrap_or(-1)),
    }
}

/// An `AF_PACKET` socket, which the filter refuses with `EPERM`.
fn packet_socket() -> std::io::Result<()> {
    // SAFETY: socket(2) takes three integers and returns a descriptor,
    // closed here when it opens.
    let socket = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0) };
    if socket < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `socket` is the descriptor just opened, closed once.
    unsafe { libc::close(socket) };
    Ok(())
}

fn run(case: &str) -> (Output, String) {
    let home = tempfile::tempdir().expect("a home");
    let person = tempfile::tempdir().expect("a person");
    let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let output = Command::new(std::env::current_exe().expect("this test"))
        .args(["--exact", "probe", "--nocapture"])
        .env(PROBE, case)
        .env("VOR_HOME", home.path())
        .env("VOR_PERSON", person.path())
        .env(
            "VOR_PORT",
            listener.local_addr().expect("port").port().to_string(),
        )
        .output()
        .expect("the probe runs");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    (output, text)
}

fn outcome(text: &str) -> String {
    text.lines()
        .find_map(|line| line.strip_prefix("outcome "))
        .unwrap_or("none")
        .to_owned()
}

/// The entry point the parent re-runs; a plain test run does nothing.
#[test]
fn probe() {
    if let Ok(case) = std::env::var(PROBE) {
        child(&case);
    }
}

#[test]
fn writing_outside_home_is_refused() {
    let (_, text) = run("write-outside");
    assert_eq!(outcome(&text), libc_eacces());
}

#[test]
fn writing_inside_home_works() {
    let (_, text) = run("write-inside");
    assert_eq!(outcome(&text), "ok");
}

#[test]
fn running_a_shell_is_refused() {
    let (_, text) = run("exec-shell");
    assert_eq!(outcome(&text), libc_eacces());
}

#[test]
fn a_packet_socket_is_refused() {
    let (_, text) = run("raw-socket");
    assert_eq!(outcome(&text), libc::EPERM.to_string());
}

#[test]
fn loopback_tcp_still_works() {
    let (_, text) = run("loopback");
    assert_eq!(outcome(&text), "ok");
}

#[test]
fn tracing_the_parent_ends_the_process() {
    for case in ["ptrace", "process-vm-readv"] {
        let (output, text) = run(case);
        assert_eq!(output.status.signal(), Some(libc::SIGSYS), "{case}: {text}");
        assert_eq!(outcome(&text), "none", "{case}");
    }
}

/// Landlock ABI 6 scopes signals to processes inside the same walls.
#[test]
fn signalling_the_parent_is_refused_where_signals_are_scoped() {
    let (_, text) = run("signal-parent");
    if kernel_landlock_abi().is_some_and(|abi| abi >= 6) {
        assert_eq!(outcome(&text), "1", "EPERM");
    }
}

/// The level the child reports matches the kernel's own Landlock ABI,
/// read independently of `Confined`.
#[test]
fn the_reported_level_matches_the_kernel() {
    let (_, text) = run("write-inside");
    let kernel = kernel_landlock_abi();
    let level = text
        .lines()
        .find_map(|line| line.strip_prefix("level "))
        .expect("a level");
    match kernel {
        None => assert!(level.contains("Unavailable"), "{level}"),
        Some(abi) => assert!(
            level.contains(&format!("LandlockAbi({})", abi.min(9))),
            "{level} against kernel ABI {abi}"
        ),
    }
}

/// The kernel's Landlock ABI from `/sys/kernel/security/lsm` and the
/// running kernel, without asking the code under test.
fn kernel_landlock_abi() -> Option<u8> {
    let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").ok()?;
    if !lsm.split(',').any(|module| module.trim() == "landlock") {
        return None;
    }
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let mut parts = release.trim().split(['.', '-']);
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let abi = [
        ((7, 1), 9),
        ((7, 0), 8),
        ((6, 15), 7),
        ((6, 12), 6),
        ((6, 10), 5),
        ((6, 7), 4),
        ((6, 2), 3),
        ((5, 19), 2),
        ((5, 13), 1),
    ]
    .into_iter()
    .find(|((a, b), _)| (major, minor) >= (*a, *b))
    .map(|(_, abi)| abi)?;
    Some(abi)
}

fn libc_eacces() -> String {
    libc::EACCES.to_string()
}

/// The session folders of this test's session, as the app reads them.
fn session() -> vor_fs::sandbox::SessionFolders {
    vor_fs::sandbox::SessionFolders {
        config: std::env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from),
        runtime: std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from),
    }
}
