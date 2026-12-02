//! Scan the live memory of processes for canaries, for test suites outside
//! Rust such as the Playwright webview check. Reads one JSON document on
//! standard input:
//!
//! ```json
//! {"pids": [1234], "canaries": [{"name": "entry password", "hex": "4b71…"}]}
//! ```
//!
//! and writes one JSON line per form found:
//! `{"pid":1234,"canary":"entry password","encoding":"Raw","place":"heap at …"}`.
//! On Linux it runs as root with `CAP_SYS_PTRACE` and reads `/proc`; on
//! macOS it runs as root and reads each process's task, which a debug
//! build signed with `get-task-allow` allows. Any process memory it cannot
//! read that may hold written data is an error, never an empty answer. File
//! pages past their file's end, the one memory it may leave unread, are
//! listed on standard error.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn main() -> std::process::ExitCode {
    match scan() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vor-memory-scan: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn scan() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    use vor_forensics::{canary::Secret, scan::Scanner};
    #[cfg(target_os = "linux")]
    let read = |pid: u32, scanner: &Scanner| -> Result<_, Box<dyn std::error::Error>> {
        Ok(vor_forensics::process::Process::new(pid)?.scan(scanner)?)
    };
    #[cfg(target_os = "macos")]
    let read = |pid: u32, scanner: &Scanner| -> Result<_, Box<dyn std::error::Error>> {
        Ok(vor_forensics::task::Task::for_pid(pid)?.scan(scanner)?)
    };
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let request: serde_json::Value = serde_json::from_str(&input)?;
    let mut names = Vec::new();
    let mut secrets = Vec::new();
    for canary in request["canaries"].as_array().ok_or("no canaries")? {
        let name = canary["name"].as_str().ok_or("a canary without a name")?;
        let hex = canary["hex"].as_str().ok_or("a canary without hex")?;
        secrets.push(Secret::new(
            data_encoding::HEXLOWER_PERMISSIVE.decode(hex.as_bytes())?,
        )?);
        names.push(name.to_owned());
    }
    let scanner = Scanner::new(&secrets)?;
    for pid in request["pids"].as_array().ok_or("no pids")? {
        let pid = pid
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or("a pid that is not a number")?;
        let checked = read(pid, &scanner)?;
        for unread in checked.unread_file_pages() {
            eprintln!("vor-memory-scan: process {pid}: file pages past the file's end: {unread}");
        }
        for found in checked.found() {
            println!(
                "{}",
                serde_json::json!({
                    "pid": pid,
                    "canary": names[found.hit.canary],
                    "encoding": format!("{:?}", found.hit.encoding),
                    "place": found.place(),
                })
            );
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn main() -> std::process::ExitCode {
    eprintln!("vor-memory-scan runs on Linux and macOS only");
    std::process::ExitCode::FAILURE
}
