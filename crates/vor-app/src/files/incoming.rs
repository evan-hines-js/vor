//! The private engine's write-only download port. Network code sees only
//! the trait object, never the private agent, vault, or their keys.
use super::{
    AgentError, Cancel, Durability, FileAgent, LocalVault, Mutex, Progress, UnboundDescriptor,
};
use std::sync::Weak;
use vor_files::{
    incoming::{DownloadTarget, IncomingCopy},
    transfer::{DownloadSink, ReceivedRecord, TransferError},
};

pub(super) struct Target {
    pub local: Weak<Mutex<LocalVault>>,
    pub agent: Weak<FileAgent>,
}
#[async_trait::async_trait]
impl DownloadTarget for Target {
    async fn begin(
        &self,
        descriptor: &UnboundDescriptor,
        cancel: &Cancel,
    ) -> Result<Box<dyn DownloadSink>, AgentError> {
        let local = self.local.upgrade().ok_or(AgentError::Canceled)?;
        let agent = self.agent.upgrade().ok_or(AgentError::Canceled)?;
        let local = local.lock().await;
        let lease = local.lease().map_err(|_| AgentError::Canceled)?;
        let access = local
            .view()
            .member()
            .ok_or(AgentError::Canceled)?
            .access()?;
        // Through the job's cancel, so a Cancel that returned finds every
        // partial copy this download began, and none begins after it.
        let copy = cancel
            .proceed(|| agent.incoming(&access, descriptor))
            .ok_or(AgentError::Canceled)??;
        Ok(Box::new(Sink {
            local: self.local.clone(),
            agent: self.agent.clone(),
            lease,
            copy,
            title: descriptor.file().name().as_str().to_owned(),
            cancel: cancel.clone(),
        }))
    }

    fn discard(&self, download: vor_files::payload::DownloadId) -> Result<(), AgentError> {
        self.agent
            .upgrade()
            .ok_or(AgentError::Canceled)?
            .discard_incoming(download)
    }
}
struct Sink {
    local: Weak<Mutex<LocalVault>>,
    agent: Weak<FileAgent>,
    lease: vor_vault::local::UnlockLease,
    copy: IncomingCopy,
    title: String,
    cancel: Cancel,
}
#[async_trait::async_trait]
impl DownloadSink for Sink {
    fn records(&self) -> vor_files::record::RecordCount {
        self.copy.records()
    }
    fn progress(&self) -> Progress {
        self.copy.progress()
    }
    fn append(&mut self, record: ReceivedRecord) -> Result<(), TransferError> {
        if self.cancel.is_canceled() {
            return Err(TransferError::Canceled);
        }
        self.cancel
            .proceed(|| self.copy.append(record))
            .ok_or(TransferError::Canceled)?
    }
    fn keep(&mut self) -> Result<(), TransferError> {
        self.copy.keep()
    }
    async fn commit(&mut self) -> Result<Durability, TransferError> {
        if self.cancel.is_canceled() {
            return Err(TransferError::Canceled);
        }
        let durability = self.copy.flush().await?;
        let local = self.local.upgrade().ok_or(TransferError::Canceled)?;
        let agent = self.agent.upgrade().ok_or(TransferError::Canceled)?;
        let mut local = local.lock().await;
        let mut vault = local
            .engine_for(&self.lease)
            .map_err(|_| TransferError::Canceled)?;
        let access = vault.access().map_err(vault_error)?;
        let rows = access.directory().map_err(vault_error)?;
        for row in &rows {
            for revision in row.revisions() {
                if agent
                    .indexed(&access, revision)
                    .map_err(|_| TransferError::Canceled)?
                    .is_some_and(|entry| {
                        entry
                            .descriptors()
                            .iter()
                            .any(|file| file.id() == self.copy.id())
                    })
                {
                    return Ok(durability);
                }
            }
        }
        let taken = rows
            .iter()
            .map(|row| row.name().as_str().to_owned())
            .collect();
        let name = super::private_name("Downloads", &self.title, &taken).map_err(vault_error)?;
        self.cancel
            .proceed(|| {
                self.copy.commit(&mut vault, &name, &|signed| {
                    let [signed] = signed else {
                        return Err(vor_vault::VaultError::Invalid);
                    };
                    crate::values::Document::default()
                        .attach("File".into(), signed)
                        .and_then(|document| document.encode())
                        .map_err(|_| vor_vault::VaultError::Invalid)
                })
            })
            .ok_or(TransferError::Canceled)?
            .map_err(vault_error)?;
        Ok(durability)
    }
    fn abort(&mut self) -> Result<(), TransferError> {
        self.cancel.cancel();
        self.copy.abort()
    }
}
fn vault_error(error: vor_vault::VaultError) -> TransferError {
    vor_files::store::StoreError::Vault(error).into()
}
