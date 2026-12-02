//! A program Vor starts and ends whole: on Unix it runs in a process group
//! of its own, so ending it also ends every program it started, and none
//! of them keeps its output open after it.
use std::{
    io,
    process::{Child, Command, ExitStatus},
};

/// Start the program `command` names in a process group of its own.
pub fn own_group(command: &mut Command) -> &mut Command {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0)
    }
    #[cfg(not(unix))]
    {
        command
    }
}

/// End `child`, started through [`own_group`], and on Unix every program
/// in its group, then wait for it. Call it only on a child not yet waited
/// for, so its group is still its own.
///
/// # Errors
/// Returns errors signaling the process group, killing the child, or waiting
/// for it. An already absent group or already exited child is not an error.
pub fn end(child: &mut Child) -> io::Result<ExitStatus> {
    #[cfg(unix)]
    {
        let group = rustix::process::Pid::from_child(child);
        match rustix::process::kill_process_group(group, rustix::process::Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(error) => return Err(error.into()),
        }
    }
    match child.kill() {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => {}
        Err(error) => return Err(error),
    }
    child.wait()
}
