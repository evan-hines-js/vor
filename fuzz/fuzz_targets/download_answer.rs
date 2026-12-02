//! What a holder answers a recipient's download request: the one-byte
//! answer, then its X25519 key and its ML-KEM encapsulation, then wrapped
//! records. A real member device signs the request; the recipient sends
//! nothing after it, keeps no record that does not unwrap and authenticate,
//! and requires a complete padded answer from a holder without the file.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vor_files::{
    progress::Progress,
    record::{Layout, RecordCount, RecordIndex},
    transfer::{receive, DownloadSink, Durability, ReceivedRecord, TransferError, REQUEST_BYTES},
};

/// A sink that keeps nothing it is given, counting it.
struct Counting {
    layout: Layout,
    kept: u64,
}

#[async_trait::async_trait]
impl DownloadSink for Counting {
    fn records(&self) -> RecordCount {
        RecordIndex::new(self.kept).map_or(RecordCount::ZERO, RecordIndex::before)
    }
    fn progress(&self) -> Progress {
        Progress::after(self.layout.stored(), self.records())
    }
    fn append(&mut self, _record: ReceivedRecord) -> Result<(), TransferError> {
        self.kept += 1;
        Ok(())
    }
    fn keep(&mut self) -> Result<(), TransferError> {
        Ok(())
    }
    async fn commit(&mut self) -> Result<Durability, TransferError> {
        unreachable!("receive never commits")
    }
    fn abort(&mut self) -> Result<(), TransferError> {
        unreachable!("receive never aborts")
    }
}

fuzz_target!(|answer: &[u8]| {
    let credential = vor_fuzz::download_credential();
    let layout = Layout::new(credential.descriptor().file().size());
    let (result, written, kept) = vor_fuzz::runtime().block_on(async {
        let (mut recipient, mut holder) = tokio::io::duplex(1 << 18);
        let answer = answer.to_vec();
        let peer = tokio::spawn(async move {
            let _ = holder.write_all(&answer).await;
            let _ = holder.shutdown().await;
            let mut written = Vec::new();
            let _ = holder.read_to_end(&mut written).await;
            written
        });
        let mut sink = Counting { layout, kept: 0 };
        let result = receive(
            &mut recipient,
            credential,
            vor_fuzz::download_tagged(),
            &mut sink,
            &|_| {},
        )
        .await;
        drop(recipient);
        (result, peer.await.expect("peer task"), sink.kept)
    });
    // The request resumes at the first record, and nothing follows it.
    assert_eq!(
        written.as_slice(),
        credential
            .request(
                vor_fuzz::download_tagged(),
                RecordIndex::new(0).expect("first record"),
            )
            .as_slice()
    );
    assert_eq!(written.len(), REQUEST_BYTES);
    // No holder's bytes forge a record of the file's key.
    assert_eq!(kept, 0);
    let header = answer.get(..vor_files::transfer::ADMITTED_BYTES);
    let absent =
        header.is_some_and(|header| header[0] == 2 && header[1..].iter().all(|byte| *byte == 0));
    match result {
        Err(TransferError::Absent) => {
            assert!(absent);
        }
        Err(TransferError::Response) => {
            assert!(header.is_some());
            assert_ne!(answer.first(), Some(&1));
            assert!(!absent);
        }
        Err(TransferError::Unavailable) => {
            assert!(header.is_none() || answer.first() == Some(&1));
        }
        Err(TransferError::KeyAgreement) => {
            assert!(header.is_some());
            assert_eq!(answer.first(), Some(&1));
        }
        Err(TransferError::PeerRecord(_)) => {
            assert_eq!(answer.first(), Some(&1));
            assert!(answer.len() >= vor_files::transfer::ADMITTED_BYTES);
        }
        other => panic!("unexpected {other:?}"),
    }
});
