//! How far one file job has come, in bytes of the file's stored records.
//! Encrypting a file in, downloading it, and saving a copy each report it
//! after every record, padding records included, so a person sees a large
//! file move from its first record to its last.
use crate::record::{RecordCount, StoredRecords};

/// `done` of a file's `total` bytes of stored records, counted in whole
/// records.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct Progress {
    done: u64,
    total: u64,
}

impl Progress {
    /// The bytes the first `records` of `stored` take.
    #[must_use]
    pub fn after(stored: StoredRecords, records: RecordCount) -> Self {
        Self {
            done: records.min(stored.count()).sealed_bytes(),
            total: stored.sealed_bytes(),
        }
    }

    #[must_use]
    pub fn done(self) -> u64 {
        self.done
    }

    #[must_use]
    pub fn total(self) -> u64 {
        self.total
    }
}

/// Where a file job's progress goes.
pub type Report<'a> = &'a (dyn Fn(Progress) + Sync);
