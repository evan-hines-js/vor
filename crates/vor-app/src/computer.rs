//! The `computer_check` reply: what this computer may write of Vor's memory
//! to its disk ([`vor_fs::this_computer`]), in the same plain words on
//! every host, and the one-time word that sleep came before a lock
//! finished.
use serde::Serialize;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// What the next unlock says after sleep went ahead before Vor finished
/// locking.
pub const SLEPT_BEFORE_LOCKING: &str = "Your computer went to sleep before Vor finished locking.";

/// Set by the desktop when the computer slept before a lock finished; the
/// next `computer_check` reply says so once.
#[derive(Clone, Default)]
pub struct SleepNotice(Arc<AtomicBool>);

impl SleepNotice {
    /// Sleep went ahead before a lock finished.
    pub fn slept_before_locking(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn take(&self) -> bool {
        self.0.swap(false, Ordering::SeqCst)
    }
}

#[derive(Serialize)]
pub struct ComputerReply {
    /// Whether this computer can write Vor's memory to its disk
    /// unencrypted; the page then shows `summary` as a banner.
    exposed: bool,
    summary: &'static str,
    /// Each thing checked, one plain sentence each.
    findings: Vec<String>,
    /// [`SLEPT_BEFORE_LOCKING`], once, after it happened.
    #[serde(skip_serializing_if = "Option::is_none")]
    sleep: Option<&'static str>,
}

impl ComputerReply {
    pub(crate) fn new(computer: &vor_fs::ThisComputer, sleep: &SleepNotice) -> Self {
        Self {
            exposed: computer.exposed(),
            summary: computer.summary().text(),
            findings: computer
                .findings()
                .iter()
                .map(ToString::to_string)
                .collect(),
            sleep: sleep.take().then_some(SLEPT_BEFORE_LOCKING),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sleep_notice_is_said_once_after_it_happened() {
        let notice = SleepNotice::default();
        let computer = vor_fs::this_computer();
        assert_eq!(ComputerReply::new(&computer, &notice).sleep, None);
        notice.clone().slept_before_locking();
        assert_eq!(
            ComputerReply::new(&computer, &notice).sleep,
            Some(SLEPT_BEFORE_LOCKING)
        );
        assert_eq!(ComputerReply::new(&computer, &notice).sleep, None);
    }

    #[test]
    fn the_reply_names_the_summary_and_every_finding() {
        let computer = vor_fs::this_computer();
        let reply = serde_json::to_value(ComputerReply::new(&computer, &SleepNotice::default()))
            .expect("a JSON reply");
        assert_eq!(reply["exposed"], computer.exposed());
        assert_eq!(reply["summary"], computer.summary().text());
        assert_eq!(
            reply["findings"].as_array().map(Vec::len),
            Some(computer.findings().len())
        );
        assert_eq!(reply.get("sleep"), None);
    }
}
