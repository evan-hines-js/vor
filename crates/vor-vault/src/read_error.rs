//! Typed presentation boundary for persisted vault reads. Sources stay available
//! for diagnosis, but their payloads are never included in user-facing text.
use crate::VaultError;

#[derive(Debug, thiserror::Error)]
pub enum VaultReadError {
    #[error("This vault contains data this version of Vor cannot read. It may be from an incompatible version or damaged. Your vault has not been replaced.")]
    Unreadable(#[source] VaultError),
    #[error("Could not read this vault. Check that its folder is available and try again.")]
    Unavailable(#[source] VaultError),
}
impl VaultReadError {
    /// Whether `error` means the vault's stored data can't be read as this
    /// version wrote it: the one rule every caller shows as
    /// [`Self::Unreadable`].
    #[must_use]
    pub fn is_damage(error: &VaultError) -> bool {
        matches!(
            error,
            VaultError::Storage(
                crate::store::StoreError::Corrupt { .. } | crate::store::StoreError::Setting { .. },
            )
        )
    }
}

impl From<VaultError> for VaultReadError {
    fn from(error: VaultError) -> Self {
        if Self::is_damage(&error) {
            Self::Unreadable(error)
        } else {
            Self::Unavailable(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_argument_does_not_describe_the_vault_as_damaged() {
        assert!(matches!(
            VaultReadError::from(VaultError::Invalid),
            VaultReadError::Unavailable(_)
        ));
    }
    #[test]
    fn invalid_peer_entry_does_not_describe_the_vault_as_damaged() {
        assert!(matches!(
            VaultReadError::from(VaultError::Entry(
                vor_core::vault::VaultError::InvalidEncoding
            )),
            VaultReadError::Unavailable(_)
        ));
    }
}
