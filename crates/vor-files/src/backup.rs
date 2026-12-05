//! A portable backup of the private vault: its database, which holds the
//! encrypted records of every stored file, and the shared vault's sealed
//! credentials. A backup carries only copies that check: every complete
//! copy authenticates record by record and matches its digest before the
//! database is captured, and a restored home checks each again before it
//! is published, keeping of an incoming copy only its authenticated prefix.
use crate::{
    cancel::Cancel,
    objects::ObjectLength,
    payload::FileFacts,
    record::{FileKey, Layout, RECORD_BYTES},
    store::StoreError,
};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub(crate) enum CaptureKind {
    Complete,
    Incoming,
}

pub(crate) struct ObjectMetadata {
    pub facts: FileFacts,
    pub key: FileKey,
    pub kind: CaptureKind,
}

/// Everything needed to export private data; shared material is credentials
/// only. The private root stays inside the vault's one-use export capability.
pub struct Save {
    pub plan: vor_vault::backup::ExportPlan,
    pub membership: Option<vor_vault::recovery::MemberRecovery>,
    pub provider: vor_crypto::Provider,
    pub name: crate::payload::FileName,
    /// The source vault's own directory, where SQLite may stage its encrypted snapshot.
    pub snapshot_parent: std::path::PathBuf,
}

pub(crate) fn save_archive(
    gate: &crate::store::StoreGate,
    request: Save,
    directory: &std::path::Path,
    names: &crate::store::JournalNames,
    cancel: &Cancel,
    capture: impl FnOnce(
        &vor_fs::StorageDir,
        vor_fs::FileName<'_>,
        &Cancel,
    ) -> Result<(), crate::agent::AgentError>,
) -> Result<crate::transfer::Published, crate::agent::AgentError> {
    use crate::{agent::AgentError, transfer::SaveDirectory};
    use vor_vault::backup::Part;
    let result = (|| {
        if cancel.is_canceled() {
            return Err(AgentError::Canceled);
        }
        let directory = SaveDirectory::open(directory).map_err(StoreError::from)?;
        let staging = vor_fs::TemporaryStorageDir::new_in(&request.snapshot_parent)
            .map_err(StoreError::from)?;
        let snapshot = vor_fs::FileName::new("0").map_err(StoreError::from)?;
        capture(staging.storage(), snapshot, cancel)?;
        let mut output = crate::writing::Writing::begin(gate, directory.as_path(), names)?;
        let destination = CanceledOutput {
            output: output.file(),
            cancel,
        };
        let mut archive = request.plan.begin(destination).map_err(StoreError::from)?;
        let mut database = std::fs::File::open(staging.path().join(snapshot.as_str()))
            .map_err(StoreError::from)?;
        archive = archive
            .append(Part::PrivateDatabase, &mut database)
            .map_err(StoreError::from)?;
        if let Some(membership) = request.membership {
            archive = archive
                .append(Part::Membership, &mut membership.as_bytes())
                .map_err(StoreError::from)?;
        }
        archive
            .finish(&mut request.provider.rng())
            .map_err(StoreError::from)?;
        let flushed = output.flush()?;
        cancel
            .proceed(|| crate::transfer::place(flushed, &request.name))
            .ok_or(AgentError::Canceled)?
            .map_err(AgentError::from)
    })();
    // Cancellation may surface from a bounded writer as an I/O error. Preserve
    // a successful publication, otherwise report the cancellation explicitly.
    match result {
        Err(_) if cancel.is_canceled() => Err(AgentError::Canceled),
        result => result,
    }
}

struct CanceledOutput<'a> {
    output: &'a mut std::fs::File,
    cancel: &'a Cancel,
}
impl Write for CanceledOutput<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.cancel
            .proceed(|| self.output.write(bytes))
            .ok_or_else(|| std::io::Error::other(StoreError::Canceled))?
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
}

/// Check every copy an unpublished home restored from a backup holds,
/// inside its database: a complete copy that does not authenticate in
/// full or match its digest refuses the restore, and an incoming copy
/// keeps only its authenticated prefix.
///
/// # Errors
/// Returns an error if the vault store cannot be opened, cancellation is
/// requested, a complete copy fails authentication or its digest check,
/// or reading and repairing stored copies fails.
pub fn restore_objects(
    home: &vor_vault::extension::ExtensionHome,
    disk: std::sync::Arc<dyn crate::transfer::Disk>,
    cancel: &Cancel,
) -> Result<(), StoreError> {
    crate::store::ShareStore::open(home, disk)?.check_copies(Check::Restore, cancel)
}

/// Why the stored copies are checked, and so what a copy that does not
/// check means.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Check {
    /// Before a backup captures them: every complete copy must check.
    Capture,
    /// In a home restored from a backup: every complete copy must check,
    /// and each incoming one is cut to its authenticated prefix.
    Restore,
}

/// How much of `source`, the stored records of a copy described by
/// `metadata`, authenticates under its key in its layout: a complete copy
/// must authenticate in full, end there and match its digest; an incoming
/// copy counts up to its first record that does not open. Work is bounded
/// by the file's recorded size, however long the source is.
pub(crate) fn verify(
    source: &mut dyn Read,
    metadata: &ObjectMetadata,
    cancel: &Cancel,
) -> Result<ObjectLength, StoreError> {
    let layout = Layout::new(metadata.facts.size());
    let mut record = vec![0; RECORD_BYTES];
    let mut hash = Sha256::new();
    let mut length = ObjectLength::ZERO;
    let incoming = matches!(metadata.kind, CaptureKind::Incoming);
    for slot in layout.slots() {
        if cancel.is_canceled() {
            return Err(StoreError::Canceled);
        }
        match source.read_exact(&mut record) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && incoming => {
                return Ok(length)
            }
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(StoreError::Conflicting)
            }
            Err(error) => return Err(error.into()),
        }
        let plain = match metadata.key.open(slot, &record) {
            Ok(plain) => Zeroizing::new(plain),
            Err(_) if incoming => return Ok(length),
            Err(error) => return Err(error.into()),
        };
        hash.update(plain.as_slice());
        length = ObjectLength::new(slot.index().through().sealed_bytes())
            .map_err(std::io::Error::from)?;
    }
    if <[u8; 32]>::from(hash.finalize()) != metadata.facts.sha256() {
        return Err(StoreError::Conflicting);
    }
    if !incoming && source.read(&mut [0])? != 0 {
        return Err(StoreError::Conflicting);
    }
    Ok(length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        payload::{FileDigest, FileName},
        record::{FileSize, CHUNK_BYTES},
    };

    /// The records of a two-record file, the second damaged or the whole
    /// cut short as asked, and the facts and key they are checked under.
    fn copy(kind: CaptureKind, damage: bool, truncate: bool) -> (Vec<u8>, ObjectMetadata) {
        let plain = vec![7; CHUNK_BYTES + 1];
        let facts = FileFacts::new(
            FileName::new("test".into()).unwrap(),
            FileSize::new(plain.len() as u64).unwrap(),
            FileDigest::new(Sha256::digest(&plain).into()),
            crate::record::RecordsRoot::from_bytes([3; 32]),
        );
        let key = FileKey::from_bytes([9; 32]);
        let mut records = Vec::new();
        for slot in Layout::new(facts.size()).slots() {
            let index =
                usize::try_from(slot.index().get()).expect("fixture record index fits usize");
            let start = (index * CHUNK_BYTES).min(plain.len());
            let chunk = &plain[start..start + slot.length()];
            records.extend_from_slice(key.seal(slot.chunk(chunk).unwrap()).unwrap().as_bytes());
        }
        if damage {
            records[RECORD_BYTES + 1] ^= 1;
        }
        if truncate {
            records.truncate(RECORD_BYTES + 5);
        }
        (records, ObjectMetadata { facts, key, kind })
    }

    fn checked(kind: CaptureKind, damage: bool, truncate: bool) -> Result<u64, StoreError> {
        let (records, metadata) = copy(kind, damage, truncate);
        verify(&mut records.as_slice(), &metadata, &Cancel::default()).map(ObjectLength::bytes)
    }

    #[test]
    fn verification_accepts_only_whole_authenticated_records_and_complete_copy_hashes() {
        let (records, metadata) = copy(CaptureKind::Complete, false, false);
        assert_eq!(
            checked(CaptureKind::Complete, false, false).unwrap(),
            records.len() as u64
        );
        for (damage, truncate) in [(true, false), (false, true)] {
            assert!(checked(CaptureKind::Complete, damage, truncate).is_err());
        }
        let mut longer = records.clone();
        longer.push(0);
        assert!(verify(&mut longer.as_slice(), &metadata, &Cancel::default()).is_err());
        let wrong_digest = ObjectMetadata {
            facts: FileFacts::new(
                metadata.facts.name().clone(),
                metadata.facts.size(),
                FileDigest::new([1; 32]),
                metadata.facts.records(),
            ),
            key: metadata.key.clone(),
            kind: CaptureKind::Complete,
        };
        assert!(verify(&mut records.as_slice(), &wrong_digest, &Cancel::default()).is_err());
    }

    #[test]
    fn an_incoming_copy_keeps_only_its_authenticated_prefix() {
        for (damage, truncate) in [(true, false), (false, true)] {
            assert_eq!(
                checked(CaptureKind::Incoming, damage, truncate).unwrap(),
                RECORD_BYTES as u64
            );
        }
        assert_eq!(
            verify(
                &mut [].as_slice(),
                &copy(CaptureKind::Incoming, false, false).1,
                &Cancel::default()
            )
            .unwrap(),
            ObjectLength::ZERO
        );
    }

    #[test]
    fn a_canceled_verification_checks_nothing() {
        let cancel = Cancel::default();
        cancel.cancel();
        let (records, metadata) = copy(CaptureKind::Complete, false, false);
        assert!(matches!(
            verify(&mut records.as_slice(), &metadata, &cancel),
            Err(StoreError::Canceled)
        ));
    }
}
