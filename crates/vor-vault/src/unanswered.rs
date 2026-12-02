//! A device that keeps dialing and that no one answers. Nothing tells an
//! older copy of a device, whose addresses no one hosts any more, from a
//! device whose members are all offline: both dial and hear nothing. After
//! a device has dialed for `UNANSWERED_SECONDS` without finishing an
//! exchange with anyone, the app says so plainly, as a possibility and not
//! a verdict. The span counts from the first dial to the latest, so time
//! spent offline or locked without dialing never adds to it.
use crate::{Vault, VaultAccess, VaultError};
use vor_core::time::UnixSeconds;

/// Two weeks. Members of a small vault travel, keep a laptop closed for a
/// week, or lose a phone for some days; two weeks of dialing with no answer
/// at all is past what such absences usually last, yet short enough that an
/// older copy hears within a fortnight that it may need a new invitation.
pub const UNANSWERED_SECONDS: u64 = 14 * 24 * 60 * 60;

impl VaultAccess<'_> {
    /// Since when no member has answered, once this device has dialed for
    /// `UNANSWERED_SECONDS` without finishing an exchange: when it last
    /// reached anyone, or its first unanswered dial if it never did.
    ///
    /// # Errors
    /// Propagates storage and saved dial or exchange timestamp decoding errors.
    pub fn unanswered_since(&self) -> Result<Option<UnixSeconds>, VaultError> {
        let store = &self.vault.store;
        let Some((first, latest)) = store.unanswered_dials()? else {
            return Ok(None);
        };
        if latest.as_secs().saturating_sub(first.as_secs()) < UNANSWERED_SECONDS {
            return Ok(None);
        }
        Ok(Some(store.last_reached()?.unwrap_or(first)))
    }
}

impl Vault {
    /// Record a dial now.
    pub(crate) fn dialed(&self) -> Result<(), VaultError> {
        let now = self.session.provider().unix_seconds()?;
        Ok(self.store.record_dial(now)?)
    }
}
