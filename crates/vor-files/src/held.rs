//! The copies a device holds to serve files it did not share: the
//! mailbox's, which it fills blind, and those of a member that helps share,
//! which it checks under the file's key as it downloads them. Every record
//! either keeps was checked against the commitment its sharer signed as it
//! arrived. Either is the sharer's records as they are, served the same way
//! the sharer serves its own, with the digest of each.
use crate::{
    cancel::Cancel,
    objects::ObjectLength,
    progress::Progress,
    record::{FileKey, Layout, RecordCount, RecordLeaves, StoredRecords, RECORD_BYTES},
    store::{HeldCopy, StoreGate},
    transfer::{ensure_space, DownloadSink, Durability, ReceivedRecord, TransferError},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// What a held copy checks each record against as it keeps it, beside the
/// commitment its sharer signed, which every record is checked against.
pub(crate) enum Check {
    /// The mailbox holds no key: it keeps each record that matches the
    /// commitment as it arrived.
    Blind,
    /// A member that helps share also authenticates each record under the
    /// file's key in its slot of the file's layout, and the whole file
    /// against its descriptor's digest before it serves any of it.
    Keyed {
        key: FileKey,
        layout: Layout,
        digest: [u8; 32],
    },
}

/// A held copy being filled, with the digest of every record in. It
/// survives dropped connections and restarts: opening it again keeps every
/// whole record already in, each that still authenticates when it is
/// keyed, and cuts off anything after.
pub(crate) struct HeldPartial {
    file: Box<dyn crate::objects::ObjectWriter>,
    copy: HeldCopy,
    check: Check,
    hash: Sha256,
    leaves: RecordLeaves,
    cancel: Cancel,
    gate: std::sync::Weak<StoreGate>,
}

impl HeldPartial {
    pub(crate) fn open(
        copy: HeldCopy,
        check: Check,
        cancel: Cancel,
        gate: std::sync::Weak<StoreGate>,
    ) -> Result<Self, TransferError> {
        use std::io::Read;
        let mut file = copy.objects.resume(copy.blob)?;
        let length = file.len()?;
        let mut hash = Sha256::new();
        let mut leaves = RecordLeaves::new();
        let mut record = vec![0u8; RECORD_BYTES];
        for index in copy.object.stored().after(RecordCount::ZERO) {
            if index.through().sealed_bytes() > length.bytes() {
                break;
            }
            file.read_exact(&mut record)?;
            if let Check::Keyed { key, layout, .. } = &check {
                let Ok(plain) = layout.slot(index).and_then(|slot| key.open(slot, &record)) else {
                    break;
                };
                hash.update(Zeroizing::new(plain).as_slice());
            }
            leaves.push(index, &record)?;
        }
        file.truncate(
            ObjectLength::new(leaves.count().sealed_bytes()).map_err(std::io::Error::from)?,
        )?;
        let held = Self {
            file,
            copy,
            check,
            hash,
            leaves,
            cancel,
            gate,
        };
        held.ensure_space()?;
        Ok(held)
    }

    fn stored(&self) -> StoredRecords {
        self.copy.object.stored()
    }

    fn ensure_space(&self) -> Result<(), TransferError> {
        ensure_space(&*self.copy.objects, self.stored(), self.leaves.count())
    }

    fn append_received(&mut self, record: ReceivedRecord) -> Result<(), TransferError> {
        let index = self.stored().index(self.leaves.count().following()?)?;
        if index != record.index() {
            return Err(TransferError::Mismatch);
        }
        self.ensure_space()?;
        let sealed = match &self.check {
            Check::Blind => record.relayed()?,
            Check::Keyed { key, layout, .. } => {
                let (sealed, plain) = record.authenticate(key, *layout)?;
                self.hash.update(plain.as_slice());
                sealed
            }
        };
        self.file.append(&sealed)?;
        self.leaves.push(index, &sealed)?;
        Ok(())
    }

    /// Whether the held copy is the file its records were checked
    /// against: every record in, their digests the commitment its sharer
    /// signed, and, when keyed, the descriptor's digest.
    fn verified(&self) -> bool {
        self.leaves.root(self.stored()) == Some(self.copy.object.records())
            && match &self.check {
                Check::Blind => true,
                Check::Keyed { digest, .. } => {
                    <[u8; 32]>::from(self.hash.clone().finalize()) == *digest
                }
            }
    }
}

#[async_trait::async_trait]
impl DownloadSink for HeldPartial {
    fn records(&self) -> RecordCount {
        self.leaves.count()
    }
    fn progress(&self) -> Progress {
        Progress::after(self.stored(), self.leaves.count())
    }
    fn append(&mut self, record: ReceivedRecord) -> Result<(), TransferError> {
        self.cancel
            .clone()
            .proceed(|| self.append_received(record))
            .ok_or(TransferError::Canceled)?
    }
    /// Nothing is committed once `cancel` is canceled; the commit holds no
    /// step, as [`crate::transfer::Partial`]'s does not.
    fn keep(&mut self) -> Result<(), TransferError> {
        if !self.cancel.is_canceled() {
            self.file.sync()?;
        }
        Ok(())
    }
    /// Flush the held copy, then record it whole with the digest of each
    /// record, so it is served from then on.
    async fn commit(&mut self) -> Result<Durability, TransferError> {
        if self.cancel.is_canceled() {
            return Err(TransferError::Canceled);
        }
        if !self.verified() {
            return Err(TransferError::Mismatch);
        }
        let durability = self.file.sync()?;
        if durability == Durability::Durable {
            let gate = self.gate.upgrade().ok_or(TransferError::Canceled)?;
            let file = self.copy.object.id();
            let leaves = &self.leaves;
            self.cancel
                .proceed(|| gate.with_store(|store| store.held_stored(file, leaves)))
                .ok_or(TransferError::Canceled)???;
        }
        Ok(durability)
    }
    /// A held copy that is not the file is removed, so the next fetch
    /// starts it over.
    fn abort(&mut self) -> Result<(), TransferError> {
        let gate = self.gate.upgrade().ok_or(TransferError::Canceled)?;
        let file = self.copy.object.id();
        gate.with_store(|store| store.drop_held(file))??;
        Ok(())
    }
}

/// A download into a member's private copy that also fills the copy it
/// holds to help share, each record kept by whichever of the two still
/// lacks it, so either resumes on its own.
pub(crate) struct Both {
    pub(crate) private: Box<dyn DownloadSink>,
    pub(crate) held: HeldPartial,
}

#[async_trait::async_trait]
impl DownloadSink for Both {
    fn records(&self) -> RecordCount {
        self.private.records().min(self.held.records())
    }
    fn progress(&self) -> Progress {
        Progress::after(self.held.stored(), self.records())
    }
    fn append(&mut self, record: ReceivedRecord) -> Result<(), TransferError> {
        if self.private.records() == record.index().before() {
            self.private.append(record.clone())?;
        }
        if self.held.records() == record.index().before() {
            DownloadSink::append(&mut self.held, record)?;
        }
        Ok(())
    }
    fn keep(&mut self) -> Result<(), TransferError> {
        let private = self.private.keep();
        self.held.keep().and(private)
    }
    /// The private copy commits first, with its entry: a held copy that is
    /// not the file never keeps the private one from being stored.
    async fn commit(&mut self) -> Result<Durability, TransferError> {
        let private = self.private.commit().await?;
        match self.held.commit().await {
            Ok(_) => Ok(private),
            Err(TransferError::Mismatch) => {
                self.held.abort()?;
                Ok(private)
            }
            Err(error) => Err(error),
        }
    }
    fn abort(&mut self) -> Result<(), TransferError> {
        self.held.abort()?;
        self.private.abort()
    }
}
