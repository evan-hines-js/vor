//! Typed application failures, rendered at the UI and API boundaries.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("What you were asked to approve changed, or was already approved. Nothing was approved. Review it again.")]
    PlanChanged,
    #[error("Lock the current home before restoring a backup.")]
    RestoreNeedsLock,
    #[error("vault is locked")]
    VaultLocked,
    #[error("this device is waiting for access approval")]
    MembershipPending,
    #[error("Open a vault first")]
    NoVault,
    #[error("This home holds no shared vault by that number. Start one or join one first.")]
    NoSharedVault,
    #[error("Choose another vault to copy into: a copy goes from one vault to a different one.")]
    CopyIntoItself,
    #[error("This vault's files went away, so Vor locked it and saved nothing. If the vault is on a drive, plug the drive back in and unlock it again.")]
    StoreLost,
    #[error("Networking is not available")]
    NetworkUnavailable,
    #[error("File sharing is unavailable for this vault: {0}. Your passwords are unaffected. Lock and open the vault to try again.")]
    FileUnavailable(#[source] FileFault),
    #[error("File jobs are unavailable")]
    FileJobsUnavailable,
    #[error("File job IDs exhausted")]
    FileJobsExhausted,
    #[error("Automatic downloads stopped")]
    DownloadsStopped,
    #[error("This file is too large to share")]
    FileTooLarge,
    #[error("Choose a named file")]
    FileNameRequired,
    #[error("This device shared this file, so it is already stored here.")]
    FileAlreadyStored,
    #[error("Choose a folder to save the copy in.")]
    DirectoryRequired,
    #[error("Unknown file job")]
    UnknownFileJob,
    #[error("Cancel the file job first")]
    FileJobRunning,
    #[error("This version was deleted")]
    DeletedVersion,
    #[error("This version is damaged and cannot be shown.")]
    DamagedVersion,
    #[error("This entry lists the files a member helps share. Vor keeps it up to date; it has no fields to show.")]
    HoldingsEntry,
    #[error("This version has no field by that name.")]
    NoSuchField,
    #[error("Name the field to reveal.")]
    FieldRequired,
    #[error("Could not render invitation")]
    InvitationRendering,
    #[error("This vault has no saved way into Tor.")]
    MissingBridges,
    #[error("Vault state unavailable")]
    VaultStateUnavailable,
    #[error("This file name cannot be shared. Rename the file so every system can save it: no < > : \" | ? *, no dot or space at the end, and not a reserved name such as CON or NUL.")]
    InvalidFileName,
    #[error("This client has read-only access")]
    ReadOnly,
    #[error("Filesystem adapters are configured before opening a vault")]
    HostAlreadyOpened,
    #[error("This vault is full.")]
    VaultFull,
    #[error("This invitation has ended.")]
    InvitationEnded,
    #[error(
        "This device could not save what it received, so Sync stopped. Press Sync to try again."
    )]
    SyncStopped,
    #[error("Sync stopped unexpectedly on this device. Press Sync to try again.")]
    SyncTaskEnded,
    #[error("{0}. Vor tries again after the next sync.")]
    FilePublish(#[source] vor_files::agent::PublishError),
    #[error("Enter the vault's password first.")]
    NothingToUnlock,
    #[error("This bundle is no longer in this home's inbox or outbox. Read it again from where it came.")]
    NoSuchBundle,
    #[error("This home already applied that bundle. Nothing changed.")]
    BundleApplied,
    #[error("This bundle is being applied now. Wait for it to finish.")]
    BundleApplying,
    #[error("Choose the vault and the key this copy goes to.")]
    BundleDestination,
    #[error("Only an entry copy goes into a vault. Apply this bundle without choosing one.")]
    BundleNotAnEntry,
    #[error("Could not draw this bundle's QR codes.")]
    BundleRendering,
    #[error("The bundle file holds another bundle now. Take it in again from where it came. Nothing was applied.")]
    BundleChanged,
    #[error("This computer does not keep approvals for that vault, or the request came from another computer than the one running it. Nothing was applied.")]
    NotKeepingApprovals,
    #[error("This computer holds that vault's approval key itself, so approvals never cross to it. Nothing was applied.")]
    ApprovalsHere,
    #[error("Vor does not know yet which computer approves for this vault. Carry this computer's first bundle from your other computer here, then try again.")]
    NoApprovalComputer,
    #[error("This approval came from a different computer than the one that approves for this vault. Nothing was applied.")]
    UnexpectedApprovalComputer,
    #[error("The approval computer has verified newer vault changes. Sync this vault, then apply the bundle again.")]
    ApprovalPolicyAhead,
    #[error("This vault now runs on your other computer. This computer keeps its copy of what the vault held until then, and approves for it without going online.")]
    VaultMovedAway,
    #[error(transparent)]
    Bundle(#[from] vor_bundle::BundleError),
    #[error(transparent)]
    Pairing(#[from] vor_bundle::PairingError),
    #[error(transparent)]
    SecurityKey(#[from] vor_authenticator::KeyFault),
    #[error(transparent)]
    Local(#[from] vor_vault::local::LocalVaultError),
    #[error(transparent)]
    Vault(vor_vault::VaultError),
    #[error(transparent)]
    Read(#[from] vor_vault::VaultReadError),
    #[error(transparent)]
    Location(#[from] vor_vault::location::LocationError),
    #[error(transparent)]
    Crypto(#[from] vor_crypto::CryptoError),
    #[error(transparent)]
    #[cfg(feature = "networked")]
    Bridge(#[from] vor_onion::bridges::BridgeError),
    #[error(transparent)]
    Files(#[from] vor_files::agent::AgentError),
    #[error(transparent)]
    FileCredential(#[from] vor_files::transfer::CredentialError),
    #[error(transparent)]
    Totp(#[from] crate::totp::TotpError),
    #[error(transparent)]
    Keepass(#[from] crate::keepass::KeepassError),
    /// A `KeePass` import saved `entries` and started `attachments`, then
    /// `cause` stopped it.
    #[error("Vor imported {} from KeePass, and they stay. Importing the file again saves every entry again, under “(from KeePass)” names where a key is taken. It stopped because: {cause}", crate::keepass::saved_text(*entries, *attachments))]
    ImportStopped {
        entries: usize,
        attachments: usize,
        cause: Box<AppError>,
    },
    #[error(transparent)]
    Clean(#[from] crate::cleaner::CleanError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Refused(#[from] crate::refusal::Refusal),
}

/// Why this vault's file layer did not open: the error opening it gave.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{0}")]
pub struct FileFault(std::sync::Arc<AppError>);

impl FileFault {
    pub(crate) fn new(error: AppError) -> Self {
        Self(std::sync::Arc::new(error))
    }
}

/// A retained task failure, rendered only when a reply is serialized.
#[derive(Clone, Debug)]
pub struct ErrorReport(std::sync::Arc<dyn std::error::Error + Send + Sync>);
impl ErrorReport {
    pub fn new(error: impl Into<AppError>) -> Self {
        Self(std::sync::Arc::new(error.into()))
    }
    /// A file layer failure that the layer keeps, shown as it reads.
    #[must_use]
    pub fn shared(error: std::sync::Arc<vor_files::agent::AgentError>) -> Self {
        Self(error)
    }
}
impl serde::Serialize for ErrorReport {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

/// Command-boundary selection of a member capability from the current phase.
pub(crate) trait CommandPhase {
    type Member;
    fn member_for_command(self) -> Result<Self::Member, AppError>;
}
impl<'a> CommandPhase for vor_vault::local::Phase<'a> {
    type Member = vor_vault::local::EngineMut<'a>;
    fn member_for_command(self) -> Result<Self::Member, AppError> {
        use vor_vault::local::Phase;
        match self {
            Phase::Unlocked(member) => Ok(member),
            Phase::Locked(_) => Err(AppError::VaultLocked),
            Phase::Joining(_) => Err(AppError::MembershipPending),
            Phase::Copied => Err(vor_vault::local::LocalVaultError::Copied.into()),
        }
    }
}
impl<'a> CommandPhase for vor_vault::local::PhaseRef<'a> {
    type Member = &'a vor_vault::Vault;
    fn member_for_command(self) -> Result<Self::Member, AppError> {
        use vor_vault::local::PhaseRef;
        match self {
            PhaseRef::Unlocked(member) => Ok(member),
            PhaseRef::Locked => Err(AppError::VaultLocked),
            PhaseRef::Joining(_) => Err(AppError::MembershipPending),
            PhaseRef::Copied => Err(vor_vault::local::LocalVaultError::Copied.into()),
        }
    }
}

/// A vault error as the person sees it: damaged stored data in the plain
/// words every read shows, everything else as it is.
impl From<vor_vault::VaultError> for AppError {
    fn from(error: vor_vault::VaultError) -> Self {
        if vor_vault::VaultReadError::is_damage(&error) {
            Self::Read(vor_vault::VaultReadError::Unreadable(error))
        } else {
            Self::Vault(error)
        }
    }
}
