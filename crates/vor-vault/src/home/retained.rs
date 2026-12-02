//! An offline home can carry recovery ciphertext without creating a shared
//! database or interpreting its MLS state. It is separate from the private
//! database so private-only exports do not implicitly include shared access.
use super::Home;
use crate::{
    layout::{RECOVERY, RECOVERY_REPLACEMENT},
    location::LocationError,
    recovery::{MemberRecovery, MAX_RECOVERY_BYTES},
};
use std::io::Read;

impl Home {
    pub(super) fn discard_retained_recovery(&self) -> Result<(), LocationError> {
        let mut removed = false;
        for name in [RECOVERY, RECOVERY_REPLACEMENT] {
            match std::fs::remove_file(self.directory.join(name)) {
                Ok(()) => removed = true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        if removed {
            vor_fs::sync_directory(&self.directory)?;
        }
        Ok(())
    }
    /// Keep an authenticated envelope for later explicit export or networked
    /// restore. This neither opens a shared vault nor changes membership.
    ///
    /// # Errors
    /// Rejects a home that already holds a shared vault or an envelope that
    /// does not authenticate under its root. Propagates storage and durable
    /// replacement errors, including unconfirmed publication.
    pub fn retain_shared_recovery(
        &mut self,
        recovery: &MemberRecovery,
    ) -> Result<(), LocationError> {
        self.retain_shared_recovery_at(recovery, &mut vor_fs::no_checkpoint)
    }

    fn retain_shared_recovery_at(
        &mut self,
        recovery: &MemberRecovery,
        checkpoint: vor_fs::Checkpoint<'_>,
    ) -> Result<(), LocationError> {
        if self.has_shared() {
            return Err(LocationError::SharedVaultExists);
        }
        recovery.authenticate(&self.root)?;
        self.holder.storage(&self.directory)?.replace(
            RECOVERY,
            RECOVERY_REPLACEMENT,
            recovery.as_bytes(),
            checkpoint,
        )?;
        Ok(())
    }

    /// The sealed checkpoint retained by a private-only home. An installed shared
    /// vault must instead capture its current state through `shared_recovery`.
    ///
    /// # Errors
    /// Rejects a home with shared vaults, a non-file or oversized checkpoint,
    /// and malformed or unauthenticated recovery material. Propagates I/O errors.
    pub fn retained_shared_recovery(&self) -> Result<Option<MemberRecovery>, LocationError> {
        if self.has_shared() {
            return Err(LocationError::SharedVaultExists);
        }
        let path = self.directory.join(RECOVERY);
        let metadata = match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            result => result?,
        };
        if !metadata.is_file() || metadata.len() > MAX_RECOVERY_BYTES as u64 {
            return Err(LocationError::InvalidMetadata);
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(MAX_RECOVERY_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_RECOVERY_BYTES {
            return Err(LocationError::InvalidMetadata);
        }
        let recovery = MemberRecovery::from_bytes(bytes)?;
        recovery.authenticate(&self.root)?;
        Ok(Some(recovery))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::location::{Homes, Place};

    fn provider() -> vor_crypto::Provider {
        vor_test_fixtures::provider(8184, "retained", &vor_test_fixtures::clock())
    }

    #[test]
    fn interrupted_replacement_keeps_one_complete_authenticated_checkpoint() {
        for crash in vor_fs::Replacement::STEPS {
            let directory = tempfile::tempdir().unwrap();
            let homes = Homes::for_test(directory.path().join("homes"));
            let password = vor_test_fixtures::password("retained fixture");
            let mut home = homes
                .create(&Place::ThisComputer, &password, &provider())
                .unwrap();
            // Opaque means this layer authenticates the envelope, not MLS
            // decoding. Only explicit networked restore interprets its content.
            let entropy = provider();
            let mut rng = entropy.rng();
            let mut envelope = |bytes: &[u8]| {
                MemberRecovery::from_bytes(
                    home.root
                        .seal(vor_keys::SealPurpose::VaultRecovery, bytes, &mut rng)
                        .unwrap()
                        .as_bytes()
                        .to_vec(),
                )
                .unwrap()
            };
            let old = envelope(b"old opaque checkpoint");
            let new = envelope(b"new opaque checkpoint");
            home.retain_shared_recovery(&old).unwrap();
            assert!(home
                .retain_shared_recovery_at(&new, &mut |step| {
                    if step == crash {
                        Err(std::io::Error::other("injected crash"))
                    } else {
                        Ok(())
                    }
                })
                .is_err());
            drop(home);
            let home = homes.unlock_password_only(&password).unwrap();
            let actual = home.retained_shared_recovery().unwrap().unwrap();
            let published = matches!(
                crash,
                vor_fs::Replacement::Renamed | vor_fs::Replacement::DirectorySynced
            );
            assert_eq!(
                actual.as_bytes(),
                if published {
                    new.as_bytes()
                } else {
                    old.as_bytes()
                },
                "{crash:?}"
            );
            assert!(!home.has_shared());
            let path = home.directory.join(RECOVERY);
            let mut bytes = std::fs::read(&path).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            std::fs::write(&path, bytes).unwrap();
            assert!(home.retained_shared_recovery().is_err());
            std::fs::File::create(path)
                .unwrap()
                .set_len(MAX_RECOVERY_BYTES as u64 + 1)
                .unwrap();
            assert!(home.retained_shared_recovery().is_err());
        }
    }
}
