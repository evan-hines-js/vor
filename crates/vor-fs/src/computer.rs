//! What this computer may write of Vor's memory to its disk, read from
//! local state alone and at once: the check asks nothing of the person,
//! needs no administrator rights, and never waits on another process.
use crate::SwapProtection;
use std::fmt;

/// The whole answer, as one plain sentence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Summary {
    /// The computer can write Vor's memory to its disk unencrypted.
    Exposed,
    /// Vor's memory stays out of swap.
    OutOfSwap,
    /// Everything the computer writes of Vor's memory to its disk is
    /// encrypted.
    Encrypted,
}

impl Summary {
    #[must_use]
    pub fn text(self) -> &'static str {
        match self {
            Self::Exposed => EXPOSED,
            Self::OutOfSwap => "Vor's memory stays out of swap on this computer.",
            Self::Encrypted => {
                "This computer encrypts whatever it writes of Vor's memory to its disk."
            }
        }
    }
}

#[cfg(windows)]
const EXPOSED: &str = "This computer can write Vor's memory to its disk unencrypted. Turn on BitLocker with a PIN, or encrypt the paging file, and turn off hibernation.";
#[cfg(target_os = "linux")]
const EXPOSED: &str = "This computer can write Vor's memory to its disk unencrypted. Use zram, or swap encrypted with a new random key at each boot, and turn off hibernation.";
#[cfg(target_os = "macos")]
const EXPOSED: &str =
    "This computer can write Vor's memory to its disk unencrypted. Turn on FileVault.";
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
const EXPOSED: &str = "This computer can write Vor's memory to its disk unencrypted.";

/// What this computer does with memory it moves to disk, and the one
/// sentence that sums it up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThisComputer {
    summary: Summary,
    findings: Vec<Finding>,
}

impl ThisComputer {
    pub(crate) fn new(summary: Summary, findings: Vec<Finding>) -> Self {
        Self { summary, findings }
    }

    #[must_use]
    pub fn summary(&self) -> Summary {
        self.summary
    }

    /// Whether the person should hear about it as soon as a vault opens.
    #[must_use]
    pub fn exposed(&self) -> bool {
        self.summary == Summary::Exposed
    }

    /// Each thing checked, in the order checked.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }
}

/// Read this computer's swap, hibernation and disk encryption, the
/// protection [`crate::keep_memory_out_of_swap`] gave this process, and the
/// walls [`crate::sandbox::confine`] put around it.
#[must_use]
pub fn this_computer() -> ThisComputer {
    let protection = crate::swap_protection();
    #[cfg(target_os = "linux")]
    let mut computer = crate::linux::this_computer(protection);
    #[cfg(windows)]
    let mut computer = crate::windows::this_computer(protection);
    #[cfg(target_os = "macos")]
    let mut computer = crate::macos::this_computer(protection);
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let mut computer = ThisComputer::new(Summary::Exposed, vec![Finding::Protection(protection)]);
    computer
        .findings
        .push(Finding::Walls(crate::sandbox::confinement()));
    computer
}

/// How one Linux swap device keeps what it holds.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapKind {
    /// Compressed in RAM; nothing reaches the disk.
    Zram,
    /// dm-crypt with a new random key at each boot (`/etc/crypttab`), so
    /// nothing in it survives a reboot.
    RandomKey,
    /// On an encrypted volume with a lasting key: readable to whoever can
    /// unlock that volume.
    EncryptedVolume,
    /// Written to the disk as it is.
    Plain,
    /// A device or file whose encryption Vor could not trace.
    Untraced,
}

/// One thing the check found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    /// The protection this process runs with, or `None` when it started
    /// without one.
    Protection(Option<SwapProtection>),
    /// One swap device or file, as `/proc/swaps` lists it.
    #[cfg(target_os = "linux")]
    Swap { device: String, kind: SwapKind },
    /// `/proc/swaps` could not be read.
    #[cfg(target_os = "linux")]
    SwapUnreadable,
    #[cfg(target_os = "linux")]
    NoSwap,
    /// Whether hibernation is set up: a resume device on Linux, a
    /// hibernation file on Windows, a hibernate mode for any power source
    /// on macOS; `None` when it could not be read.
    #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
    Hibernation(Option<bool>),
    /// Whether NTFS encrypts the paging file (`EncryptPagingFile`).
    #[cfg(windows)]
    PagingFileEncrypted(Option<bool>),
    /// BitLocker's protectors are readable only to administrators.
    #[cfg(windows)]
    BitLockerUnread,
    /// Whether FileVault encrypts the data volume.
    #[cfg(target_os = "macos")]
    FileVault(Option<bool>),
    /// The walls around this process, or `None` when it started without
    /// putting them up.
    Walls(Option<crate::sandbox::Confined>),
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&match self {
            Self::Protection(protection) => protection_text(*protection).to_owned(),
            #[cfg(target_os = "linux")]
            Self::Swap { device, kind } => format!("{device}: {}", swap_text(*kind)),
            #[cfg(target_os = "linux")]
            Self::SwapUnreadable => "Vor could not read this computer's list of swap.".to_owned(),
            #[cfg(target_os = "linux")]
            Self::NoSwap => "This computer has no swap.".to_owned(),
            #[cfg(target_os = "linux")]
            Self::Hibernation(Some(true)) => {
                "Hibernation is set up: sleeping to disk writes all memory to swap.".to_owned()
            }
            #[cfg(windows)]
            Self::Hibernation(Some(true)) => {
                "Hibernation is on: Windows writes all memory to hiberfil.sys.".to_owned()
            }
            #[cfg(target_os = "macos")]
            Self::Hibernation(Some(true)) => "Hibernation is on: when sleep lasts or the battery runs low, macOS writes all memory to its sleep image, which FileVault encrypts.".to_owned(),
            #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
            Self::Hibernation(Some(false)) => "Hibernation is off.".to_owned(),
            #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
            Self::Hibernation(None) => "Vor could not read whether hibernation is on.".to_owned(),
            #[cfg(windows)]
            Self::PagingFileEncrypted(Some(true)) => "The paging file is encrypted.".to_owned(),
            #[cfg(windows)]
            Self::PagingFileEncrypted(Some(false)) => {
                "The paging file is encrypted only where BitLocker protects its drive.".to_owned()
            }
            #[cfg(windows)]
            Self::PagingFileEncrypted(None) => {
                "Vor could not read whether the paging file is encrypted.".to_owned()
            }
            #[cfg(windows)]
            Self::BitLockerUnread => "BitLocker's settings are readable only to administrators. With BitLocker, use a PIN at startup: BitLocker with the TPM alone unlocks the disk for anyone who turns the computer on.".to_owned(),
            #[cfg(target_os = "macos")]
            Self::FileVault(Some(true)) => "FileVault encrypts this computer's disk.".to_owned(),
            #[cfg(target_os = "macos")]
            Self::FileVault(Some(false)) => "FileVault is off.".to_owned(),
            #[cfg(target_os = "macos")]
            Self::FileVault(None) => "Vor could not read whether FileVault is on.".to_owned(),
            Self::Walls(Some(confined)) => confined.text().to_owned(),
            Self::Walls(None) => "Vor started without its walls.".to_owned(),
        })
    }
}

fn protection_text(protection: Option<SwapProtection>) -> &'static str {
    match protection {
        #[cfg(target_os = "linux")]
        Some(SwapProtection::NoSwapGroup) => {
            "Vor and its window run in a group the system never swaps."
        }
        #[cfg(target_os = "linux")]
        Some(SwapProtection::AllLocked) => {
            "All of Vor's own memory is locked in RAM; its window's memory can be swapped."
        }
        #[cfg(windows)]
        Some(SwapProtection::WorkingSet { .. }) => {
            "Windows keeps Vor's working memory resident, and Vor's keys are locked in RAM."
        }
        #[cfg(target_os = "macos")]
        Some(SwapProtection::EncryptedSwap) => {
            "macOS encrypts swap with a key it discards at every boot."
        }
        Some(SwapProtection::PinnedKeys) => {
            "Vor's keys are locked in RAM; the rest of its memory can be swapped."
        }
        None => "Vor started without its swap protection.",
    }
}

#[cfg(target_os = "linux")]
fn swap_text(kind: SwapKind) -> &'static str {
    match kind {
        SwapKind::Zram => "swap compressed in RAM (zram).",
        SwapKind::RandomKey => "swap encrypted with a new random key at each boot.",
        SwapKind::EncryptedVolume => {
            "swap on an encrypted volume, readable to whoever can unlock it."
        }
        SwapKind::Plain => "swap written to the disk unencrypted.",
        SwapKind::Untraced => "swap whose encryption Vor could not trace.",
    }
}
