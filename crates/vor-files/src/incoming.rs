//! Private-store ownership of one incoming copy. The application wraps it
//! with its private engine lease; only a write-only sink reaches networking.
use crate::{
    cancel::Cancel,
    payload::{OwnDescriptor, SignedDescriptor},
    transfer::{sign_share, DownloadSink, Durability, Partial, ReceivedRecord, TransferError},
};
use std::collections::BTreeSet;
use vor_core::vault::{EntryContent, EntryPath, EntryValue, RevisionId};
use vor_vault::{Vault, VaultError};

pub struct IncomingCopy {
    partial: Partial,
    descriptor: OwnDescriptor,
    lifetime: Cancel,
    gate: std::sync::Weak<crate::store::StoreGate>,
}
impl IncomingCopy {
    pub(crate) fn new(
        partial: Partial,
        descriptor: OwnDescriptor,
        lifetime: Cancel,
        gate: std::sync::Weak<crate::store::StoreGate>,
    ) -> Self {
        Self {
            partial,
            descriptor,
            lifetime,
            gate,
        }
    }
    ///
    /// # Errors
    /// Returns an error if the store is no longer available or removal of
    /// the incoming copy fails.
    pub fn abort(&mut self) -> Result<(), TransferError> {
        let gate = self.gate.upgrade().ok_or(TransferError::Canceled)?;
        gate.with_store(|store| store.abort_incoming(self.id()))??;
        Ok(())
    }
    #[must_use]
    pub fn id(&self) -> crate::payload::SharedFileId {
        self.descriptor.id()
    }
    #[must_use]
    pub fn records(&self) -> crate::record::RecordCount {
        self.partial.records()
    }
    #[must_use]
    pub fn progress(&self) -> crate::progress::Progress {
        self.partial.progress()
    }
    ///
    /// # Errors
    /// Returns an error if canceled, the record is out of sequence or fails
    /// authentication, capacity is insufficient, or storage fails.
    pub fn append(&mut self, record: ReceivedRecord) -> Result<(), TransferError> {
        self.partial.append(record)
    }
    /// Commit every record kept so far, so the next attempt resumes after
    /// them.
    ///
    /// # Errors
    /// Returns a storage error if pending records cannot be committed.
    /// A canceled copy performs no new commit.
    pub fn keep(&mut self) -> Result<(), TransferError> {
        self.partial.keep()
    }
    ///
    /// # Errors
    /// Returns an error if canceled, the complete copy fails verification,
    /// or pending records cannot be committed.
    pub async fn flush(&mut self) -> Result<Durability, TransferError> {
        self.partial.commit().await
    }
    /// Commit the attachment and copy state together, after flushing. The
    /// enclosing application holds the same unlock lease used to issue it.
    ///
    /// # Errors
    /// Returns an error if the lifetime ended, vault access or signing fails,
    /// composition fails, or the atomic entry/copy-state write fails.
    pub fn commit(
        &self,
        vault: &mut Vault,
        name: &EntryPath,
        compose: &dyn Fn(&[SignedDescriptor]) -> Result<EntryValue, VaultError>,
    ) -> Result<RevisionId, VaultError> {
        self.lifetime.proceed(|| {
            let signed = sign_share(&vault.access()?, &self.descriptor)?;
            let value = compose(&[signed])?;
            let namespace = vor_vault::extension::ExtensionNamespace::new("files")
                .map_err(|_| VaultError::Invalid)?;
            let id = self.id();
            vault.write_with_extension(name, EntryContent::Value(value), &BTreeSet::new(), namespace, &mut |tx| {
                tx.execute("INSERT INTO ext_files_shared_files SELECT * FROM ext_files_imports WHERE id = ?1", rusqlite::params![id.as_bytes().as_slice()])?;
                tx.execute("DELETE FROM ext_files_imports WHERE id = ?1", rusqlite::params![id.as_bytes().as_slice()])?;
                Ok(())
            })
        }).ok_or(VaultError::Invalid)?
    }
}

/// Private-vault issuance of a scoped write capability. This port has no
/// operation that returns stored bytes or a storage key.
#[async_trait::async_trait]
pub trait DownloadTarget: Send + Sync {
    async fn begin(
        &self,
        descriptor: &crate::payload::UnboundDescriptor,
        cancel: &Cancel,
    ) -> Result<Box<dyn DownloadSink>, crate::agent::AgentError>;

    /// The person canceled `download`: remove the partial copy it fills,
    /// with its file key and encrypted records. A finished copy stays.
    ///
    /// # Errors
    /// Returns an error if the target cannot access its private store or
    /// remove the partial copy.
    fn discard(&self, download: crate::payload::DownloadId)
        -> Result<(), crate::agent::AgentError>;
}
