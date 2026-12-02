//! Memory forensics for Vor's tests: secret canaries, their encodings, and a
//! scanner that finds them in the live memory of a running Vor process:
//! through `/proc` on Linux ([`process`]) and the Mach APIs on macOS
//! ([`task`]).
pub mod canary;
pub mod checked;
pub mod maps;
#[cfg(target_os = "linux")]
pub mod process;
pub mod resident;
pub mod scan;
#[cfg(target_os = "macos")]
pub mod task;
