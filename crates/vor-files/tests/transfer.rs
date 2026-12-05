//! A recipient downloads from a holder over one stream, as over Tor: the
//! holder sends its stored records wrapped in the stream's channel, and the
//! recipient authenticates each under the file's key before keeping it.
mod common;

use common::{devices, fresh, sharer, Device, Roster};
use rand::SeedableRng;
use std::{
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use vor_files::{
    cancel::Cancel,
    payload::{FileName, UnboundDescriptor},
    record::{FileSize, RecordIndex, CHUNK_BYTES, RECORD_BYTES, WIRE_RECORD_BYTES},
    store::StoreGate,
    test_utils::{self, FaultDisk, Faults, Operation, Recipient},
    transfer::{
        receive, serve, Admission, Authorized, Credential, Disk, DownloadSink, Durability,
        Gatekeeper, Partial, Served, SystemDisk, Tagged, TransferError, UnverifiedRequest,
        REQUEST_BYTES, RESERVED_BYTES,
    },
};
use vor_onion::StallRule;

const FIRST: StallRule = StallRule::new(std::time::Duration::from_secs(5));

/// What the holder of `descriptor`'s file sends before its first record:
/// one byte admitting the request, and its keys, whatever the file.
fn header(_: &UnboundDescriptor) -> usize {
    vor_files::transfer::ADMITTED_BYTES
}

struct Peer {
    home: vor_test_fixtures::TemporaryStorageDir,
    /// The recipient's own file state, where its downloads are stored.
    received: vor_test_fixtures::TemporaryStorageDir,
    store: std::sync::Mutex<Recipient>,
    gate: Arc<StoreGate>,
    roster: Arc<Roster>,
    rng: rand_chacha::ChaCha20Rng,
    recipient: Device,
    /// How many downloads the recipient began: each takes its own import.
    begun: std::sync::atomic::AtomicU8,
}

impl Peer {
    fn new() -> Self {
        let home = vor_test_fixtures::vault_directory();
        let recipient = devices(1).pop().unwrap();
        let roster = Roster::new(&[recipient.id()].into());
        let gate = StoreGate::open(
            &vor_test_fixtures::extension_home(home.path(), 1),
            sharer(),
            roster.clone(),
            Arc::new(SystemDisk),
        )
        .unwrap();
        let received = vor_test_fixtures::vault_directory();
        Self {
            store: std::sync::Mutex::new(
                Recipient::open(&vor_test_fixtures::extension_home(received.path(), 2)).unwrap(),
            ),
            home,
            received,
            gate: Arc::new(gate),
            roster,
            rng: rand_chacha::ChaCha20Rng::seed_from_u64(77),
            recipient,
            begun: std::sync::atomic::AtomicU8::new(0),
        }
    }

    fn share(&mut self, content: &[u8]) -> UnboundDescriptor {
        let file = self
            .gate
            .import(
                &mut &content[..],
                vor_files::store::Import {
                    name: FileName::new("report.pdf".into()).unwrap(),
                    size: FileSize::new(content.len() as u64).unwrap(),
                    copy: fresh(&mut self.rng),
                },
                &Cancel::default(),
                &|_| {},
            )
            .unwrap();
        let descriptor = test_utils::shared_descriptor(sharer(), &file);
        test_utils::commit(&self.gate, &descriptor).unwrap();
        descriptor
    }

    fn credential(&self, descriptor: &UnboundDescriptor) -> Credential {
        vor_files::test_utils::credential(&self.recipient.access(), descriptor).unwrap()
    }

    /// The tag a current member makes for downloading `credential`'s file
    /// from this holder.
    fn tagged(&self, credential: &Credential) -> Tagged {
        credential
            .tag(&self.roster.vaults.lock().unwrap()[0].access(), sharer())
            .unwrap()
    }

    /// A current member's request for `descriptor`'s file from this
    /// holder, resuming at `from`.
    fn request(&self, descriptor: &UnboundDescriptor, from: RecordIndex) -> [u8; REQUEST_BYTES] {
        let credential = self.credential(descriptor);
        credential.request(&self.tagged(&credential), from)
    }

    fn partial(&self, descriptor: &UnboundDescriptor) -> Partial {
        self.partial_on(descriptor, Arc::new(SystemDisk)).unwrap()
    }

    fn partial_on(
        &self,
        descriptor: &UnboundDescriptor,
        disk: Arc<dyn Disk>,
    ) -> Result<Partial, TransferError> {
        let copy = self
            .store
            .lock()
            .unwrap()
            .begin(
                descriptor,
                [self.begun
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed); 32],
            )
            .unwrap();
        vor_files::test_utils::partial_with_objects(
            copy,
            Arc::new(
                vor_files::objects::VaultObjects::open(&self.recipient_home(), disk)
                    .map_err(std::io::Error::other)?,
            ),
            Cancel::default(),
        )
    }

    /// The sharer's file state.
    fn sharer_home(&self) -> vor_vault::extension::ExtensionHome {
        vor_test_fixtures::extension_home(self.home.path(), 1)
    }

    /// The recipient's file state.
    fn recipient_home(&self) -> vor_vault::extension::ExtensionHome {
        vor_test_fixtures::extension_home(self.received.path(), 2)
    }

    /// Delete the recipient's stored copies, so its next attempt asks for
    /// every record again.
    fn forget_copies(&self) {
        test_utils::forget_copies(&self.recipient_home());
    }

    /// The bytes of the sharer's stored copies.
    fn shared(&self) -> Vec<Vec<u8>> {
        test_utils::stored_copies(&self.sharer_home())
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect()
    }

    /// The bytes of the recipient's stored copies.
    fn stored(&self) -> Vec<Vec<u8>> {
        test_utils::stored_copies(&self.recipient_home())
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect()
    }

    fn serve(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ) -> tokio::task::JoinHandle<Served> {
        Self::serve_through(self.gate.clone(), stream)
    }

    /// As `serve`, deciding through `gate`.
    fn serve_through(
        gate: Arc<dyn Gatekeeper>,
        mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ) -> tokio::task::JoinHandle<Served> {
        tokio::spawn(async move {
            serve(
                &mut stream,
                gate.as_ref(),
                FIRST,
                vor_files::transfer::ServerKeys::new(&[2; 32], &[3; 32]),
            )
            .await
            .unwrap()
        })
    }
}

fn content(size: usize) -> Vec<u8> {
    (0..size)
        .map(|i| u8::try_from(i * 31 % 251).expect("remainder fits one byte"))
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn first() -> RecordIndex {
    RecordIndex::new(0).unwrap()
}

/// Each download is stored encrypted, as the very records its holder
/// stores: the file was encrypted once, under its own key.
#[tokio::test(start_paused = true)]
async fn recipient_downloads_verifies_and_stores_each_file_as_its_holders_records() {
    let mut peer = Peer::new();
    let data = content(3 * CHUNK_BYTES + 17);
    for descriptor in [peer.share(&data), peer.share(&data)] {
        let (result, served) = attempt(&peer, &descriptor).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(served, Served::Completed);
    }
    let mut stored = peer.stored();
    assert_eq!(stored.len(), 2, "each download has its own stored copy");
    let mut shared = peer.shared();
    stored.sort();
    shared.sort();
    assert_eq!(stored, shared, "the recipient keeps its holder's records");
    assert_ne!(stored[0], stored[1], "each share has its own key");
    for copy in stored {
        assert_eq!(
            copy.len(),
            16 * RECORD_BYTES,
            "four data records, then padding to the floor, sealed"
        );
        assert!(
            !contains(&copy, &data[..32]) && !contains(&copy, &data[CHUNK_BYTES..CHUNK_BYTES + 32])
        );
    }
}

/// Request a whole download and read everything the holder sends. Returns
/// every byte the holder sent.
async fn raw_wire_bytes(peer: &Peer, descriptor: &UnboundDescriptor) -> usize {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let outcome = peer.serve(server);
    client
        .write_all(&peer.request(descriptor, first()))
        .await
        .unwrap();
    let mut received = Vec::new();
    client.read_to_end(&mut received).await.unwrap();
    assert_eq!(outcome.await.unwrap(), Served::Completed);
    received.len()
}

/// A file crosses the wire as exactly its stored records, padding
/// included, each with its path to the records' commitment, all wrapped in
/// the stream's channel: every file up to the floor moves the
/// same bytes, and a larger one moves its bucket.
#[tokio::test(start_paused = true)]
async fn a_download_moves_the_padded_record_count() {
    let mut peer = Peer::new();
    for (bytes, records) in [
        (0, 16),
        (1, 16),
        (2048, 16),
        (CHUNK_BYTES, 16),
        (CHUNK_BYTES + 1, 16),
        (15 * CHUNK_BYTES + 3, 16),
        (16 * CHUNK_BYTES + 1, 18),
        (17 * CHUNK_BYTES + 1, 18),
    ] {
        let descriptor = peer.share(&content(bytes));
        assert_eq!(
            raw_wire_bytes(&peer, &descriptor).await,
            vor_files::transfer::ADMITTED_BYTES + records * WIRE_RECORD_BYTES,
            "{bytes} bytes"
        );
    }
}

/// An empty file is stored as the floor of padding records, like any
/// small file: its holder serves them, and its download is stored as
/// those records and saves as no bytes.
#[tokio::test(start_paused = true)]
async fn an_empty_file_downloads_as_the_floor_of_records() {
    let mut peer = Peer::new();
    let empty = peer.share(&[]);
    let (result, served) = attempt(&peer, &empty).await;
    assert_eq!(result.unwrap(), Durability::Durable);
    assert_eq!(served, Served::Completed);
    let stored = peer.stored();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].len(), 16 * RECORD_BYTES);
    assert_eq!(stored, peer.shared());
}

/// The facts every holder reads, the mailbox included, and that the
/// sharer signs carry the padded count of stored records, never the exact
/// size or the plaintext digest: a holder without the key cannot confirm
/// that a file it holds is a document it knows.
#[tokio::test(start_paused = true)]
async fn the_facts_every_holder_reads_name_neither_size_nor_digest() {
    use sha2::{Digest, Sha256};
    let mut peer = Peer::new();
    let small = content(10);
    let larger = content(2048 + 7);
    let one = peer.share(&small);
    let other = peer.share(&larger);
    assert_eq!(one.object().stored(), other.object().stored());
    assert_eq!(one.object().stored().count().get(), 16);
    for (descriptor, data) in [(&one, &small), (&other, &larger)] {
        let statement = descriptor.object().statement();
        let digest: [u8; 32] = Sha256::digest(data).into();
        assert_eq!(descriptor.file().sha256(), digest);
        assert!(!contains(&statement, &digest), "the digest stays sealed");
        assert!(
            !contains(&statement, &(data.len() as u64).to_le_bytes()),
            "the exact size stays sealed"
        );
        assert!(contains(&statement, &16_u64.to_le_bytes()));
    }
}

/// A current member asking a holder that does not serve the file is told
/// so in an answer as long as an admitting one.
#[tokio::test(start_paused = true)]
async fn an_absent_answer_has_the_admitted_size() {
    let peer = Peer::new();
    let mut elsewhere = Peer::new();
    let descriptor = elsewhere.share(&content(10));
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let outcome = peer.serve(server);
    client
        .write_all(&peer.request(&descriptor, first()))
        .await
        .unwrap();
    let mut received = Vec::new();
    client.read_to_end(&mut received).await.unwrap();
    assert_eq!(outcome.await.unwrap(), Served::Absent);
    assert_eq!(received.len(), vor_files::transfer::ADMITTED_BYTES);
}

/// One download attempt into the recipient's copy, committed once every
/// record is in, and how the holder ended.
async fn attempt(
    peer: &Peer,
    descriptor: &UnboundDescriptor,
) -> (Result<Durability, TransferError>, Served) {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let outcome = peer.serve(server);
    let mut partial = peer.partial(descriptor);
    let credential = peer.credential(descriptor);
    let result = match receive(
        &mut client,
        &credential,
        &peer.tagged(&credential),
        &mut partial,
        &|_| {},
    )
    .await
    {
        Ok(()) => partial.commit().await,
        Err(error) => Err(error),
    };
    drop(client);
    (result, outcome.await.unwrap())
}

/// A member downloads a file as often as it asks, while a current version
/// carries it: no download is spent, and none expires.
#[tokio::test(start_paused = true)]
async fn a_file_downloads_again_whenever_a_member_asks() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(10));
    assert_eq!(attempt(&peer, &descriptor).await.1, Served::Completed);
    peer.forget_copies();
    let (result, served) = attempt(&peer, &descriptor).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(served, Served::Completed);
}

/// A removal stops a transfer in progress: the holder admitted the
/// request at a membership generation the removal ends.
#[tokio::test(start_paused = true)]
async fn revoking_a_recipient_stops_a_transfer_in_progress() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(40 * CHUNK_BYTES));
    let (mut client, server) = tokio::io::duplex(WIRE_RECORD_BYTES);
    let outcome = peer.serve(server);
    client
        .write_all(&peer.request(&descriptor, first()))
        .await
        .unwrap();
    let mut record = vec![0; header(&descriptor) + WIRE_RECORD_BYTES];
    client.read_exact(&mut record).await.unwrap();
    change_membership(&peer.roster);
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await.unwrap();
    assert!(
        rest.len() < 3 * WIRE_RECORD_BYTES,
        "transfer continued after revocation"
    );
    assert_eq!(outcome.await.unwrap(), Served::Revoked);
}

/// A file that no current version carries any more stops being served in
/// the middle of a transfer, through the same one check.
#[tokio::test(start_paused = true)]
async fn a_file_no_longer_current_stops_a_transfer_in_progress() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(40 * CHUNK_BYTES));
    let (mut client, server) = tokio::io::duplex(WIRE_RECORD_BYTES);
    let outcome = peer.serve(server);
    client
        .write_all(&peer.request(&descriptor, first()))
        .await
        .unwrap();
    let mut record = vec![0; header(&descriptor) + WIRE_RECORD_BYTES];
    client.read_exact(&mut record).await.unwrap();
    *peer.roster.current.write().unwrap() = Some([].into_iter().collect());
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await.unwrap();
    assert!(rest.len() < 3 * WIRE_RECORD_BYTES);
    assert_eq!(outcome.await.unwrap(), Served::Revoked);
}

/// Commit one membership change in the vault behind `roster`: its second
/// device leaves. The roster the file layer sees stays the same.
fn change_membership(roster: &Roster) {
    let mut vaults = roster.vaults.lock().unwrap();
    let departing = vaults[1].id();
    vor_test_fixtures::remove(&mut vaults[0].vault, departing);
}

/// Runs `change` once, as the write that begins at byte `at` starts: after
/// the holder checked the record it writes there, before any of its bytes
/// leave.
struct ChangeAt<S> {
    inner: S,
    at: usize,
    written: usize,
    change: Option<Box<dyn FnOnce() + Send>>,
}
impl<S: AsyncRead + Unpin> AsyncRead for ChangeAt<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for ChangeAt<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.written == self.at {
            if let Some(change) = self.change.take() {
                change();
            }
        }
        let result = Pin::new(&mut self.inner).poll_write(cx, bytes);
        if let Poll::Ready(Ok(count)) = &result {
            self.written += *count;
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A membership change landing between the check of a record and its
/// write lets that one record leave, and nothing after it, even when the
/// recipient stays a member. A fresh request is admitted again.
#[tokio::test(start_paused = true)]
async fn no_record_leaves_after_a_membership_change() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(40 * CHUNK_BYTES));
    let (mut client, server) = tokio::io::duplex(1 << 23);
    let roster = peer.roster.clone();
    let outcome = peer.serve(ChangeAt {
        inner: server,
        at: header(&descriptor) + 2 * WIRE_RECORD_BYTES,
        written: 0,
        change: Some(Box::new(move || change_membership(&roster))),
    });
    client
        .write_all(&peer.request(&descriptor, first()))
        .await
        .unwrap();
    let mut allowed = vec![0; header(&descriptor) + 3 * WIRE_RECORD_BYTES];
    client.read_exact(&mut allowed).await.unwrap();
    client.shutdown().await.unwrap();
    let mut after = Vec::new();
    client.read_to_end(&mut after).await.unwrap();
    assert!(
        after.is_empty(),
        "{} records left after the membership changed",
        after.len() / WIRE_RECORD_BYTES
    );
    assert_eq!(outcome.await.unwrap(), Served::Revoked);
    assert_eq!(
        attempt(&peer, &descriptor).await.1,
        Served::Completed,
        "a request after the change was not admitted"
    );
}

/// The store's gatekeeper, with one membership change committed as it
/// answers: after its decision, before the holder writes anything.
struct ChangingGate {
    gate: Arc<StoreGate>,
    roster: Arc<Roster>,
}
#[async_trait::async_trait]
impl Gatekeeper for ChangingGate {
    async fn authorize(&self, request: &UnverifiedRequest) -> Admission {
        let admission = self.gate.authorize(request).await;
        change_membership(&self.roster);
        admission
    }
    async fn still_valid(&self, authorized: &Authorized) -> bool {
        self.gate.still_valid(authorized).await
    }
}

/// What reaches the recipient of `descriptor` from a holder whose
/// membership changes as it answers, and how that holder ends.
async fn answered_across_a_change(
    peer: &Peer,
    descriptor: &UnboundDescriptor,
) -> (Vec<u8>, Served) {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let gate = Arc::new(ChangingGate {
        gate: peer.gate.clone(),
        roster: peer.roster.clone(),
    });
    let outcome = Peer::serve_through(gate, server);
    client
        .write_all(&peer.request(descriptor, first()))
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut received = Vec::new();
    client.read_to_end(&mut received).await.unwrap();
    (received, outcome.await.unwrap())
}

/// A membership change between admitting a download and answering it lets
/// neither the admission nor the holder's key leave.
#[tokio::test(start_paused = true)]
async fn no_admission_leaves_after_a_membership_change() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(10));
    let (received, served) = answered_across_a_change(&peer, &descriptor).await;
    assert!(received.is_empty(), "{} bytes left", received.len());
    assert_eq!(served, Served::Revoked);
}

/// A membership change between deciding the holder does not serve a file
/// and saying so lets no answer leave.
#[tokio::test(start_paused = true)]
async fn no_absent_answer_leaves_after_a_membership_change() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(10));
    *peer.roster.current.write().unwrap() = Some([].into_iter().collect());
    let (received, served) = answered_across_a_change(&peer, &descriptor).await;
    assert!(received.is_empty(), "{} bytes left", received.len());
    assert_eq!(served, Served::Revoked);
}

/// Fails the connection after a fixed number of bytes reach the recipient.
struct CutAfter<S> {
    inner: S,
    remaining: Arc<AtomicUsize>,
}
impl<S: AsyncRead + Unpin> AsyncRead for CutAfter<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for CutAfter<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let remaining = self.remaining.load(Ordering::SeqCst);
        if remaining == 0 {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        let allowed = bytes.len().min(remaining);
        let result = Pin::new(&mut self.inner).poll_write(cx, &bytes[..allowed]);
        if let Poll::Ready(Ok(count)) = &result {
            self.remaining.fetch_sub(*count, Ordering::SeqCst);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test(start_paused = true)]
async fn a_cut_connection_resumes_at_the_next_record() {
    let mut peer = Peer::new();
    let data = content(20 * CHUNK_BYTES + 5);
    let descriptor = peer.share(&data);
    let credential = peer.credential(&descriptor);
    let mut partial = peer.partial(&descriptor);
    {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let cut = CutAfter {
            inner: server,
            remaining: Arc::new(AtomicUsize::new(
                header(&descriptor) + 2 * WIRE_RECORD_BYTES + 100,
            )),
        };
        let gate = peer.gate.clone();
        let outcome = tokio::spawn(async move {
            let mut cut = cut;
            serve(
                &mut cut,
                gate.as_ref(),
                FIRST,
                vor_files::transfer::ServerKeys::new(&[4; 32], &[14; 32]),
            )
            .await
        });
        assert!(receive(
            &mut client,
            &credential,
            &peer.tagged(&credential),
            &mut partial,
            &|_| {}
        )
        .await
        .is_err());
        drop(client);
        assert!(outcome.await.unwrap().is_err());
    }
    assert_eq!(
        partial.records().get(),
        2,
        "only complete verified records count"
    );
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let outcome = peer.serve(server);
    receive(
        &mut client,
        &credential,
        &peer.tagged(&credential),
        &mut partial,
        &|_| {},
    )
    .await
    .unwrap();
    assert_eq!(partial.commit().await.unwrap(), Durability::Durable);
    drop(client);
    assert_eq!(outcome.await.unwrap(), Served::Completed);
}

/// Flips one bit of the byte at offset `.2` on the way to the recipient,
/// the first byte of the first wrapped record; `.1` counts the bytes
/// written.
struct Tamper<S>(S, usize, usize);
impl<S: AsyncRead + Unpin> AsyncRead for Tamper<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Tamper<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let (offset, at) = (self.1, self.2);
        let result = if (offset..offset + bytes.len()).contains(&at) {
            let mut changed = bytes.to_vec();
            changed[at - offset] ^= 1;
            Pin::new(&mut self.0).poll_write(cx, &changed)
        } else {
            Pin::new(&mut self.0).poll_write(cx, bytes)
        };
        if let Poll::Ready(Ok(count)) = &result {
            self.1 += *count;
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Counts the bytes the recipient has read from its stream.
struct Counting<S>(S, Arc<AtomicUsize>);
impl<S: AsyncRead + Unpin> AsyncRead for Counting<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.0).poll_read(cx, buf);
        self.1
            .fetch_add(buf.filled().len() - before, Ordering::Relaxed);
        result
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Counting<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// A recipient checks each record against the records' commitment by the
/// path that comes with it, holding no other record's digest: nothing
/// precedes the first record but the admission, so a first record whose
/// path was altered on the way is refused after the recipient read only
/// the admission and that one record, however many records the file
/// claims.
#[tokio::test(start_paused = true)]
async fn a_recipient_checks_each_record_by_its_path_alone() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(100));
    let (client, server) = tokio::io::duplex(1 << 20);
    let gate = peer.gate.clone();
    let path_byte = header(&descriptor) + RECORD_BYTES + 1;
    tokio::spawn(async move {
        let mut tampered = Tamper(server, 0, path_byte);
        serve(
            &mut tampered,
            gate.as_ref(),
            FIRST,
            vor_files::transfer::ServerKeys::new(&[5; 32], &[15; 32]),
        )
        .await
    });
    let read = Arc::new(AtomicUsize::new(0));
    let mut client = Counting(client, read.clone());
    let mut partial = peer.partial(&descriptor);
    let credential = peer.credential(&descriptor);
    assert!(matches!(
        receive(
            &mut client,
            &credential,
            &peer.tagged(&credential),
            &mut partial,
            &|_| {}
        )
        .await,
        Err(TransferError::PeerRecord(
            vor_files::record::RecordError::Authentication
        ))
    ));
    assert_eq!(partial.records().get(), 0);
    assert_eq!(
        read.load(Ordering::Relaxed),
        header(&descriptor) + WIRE_RECORD_BYTES,
        "the recipient read one record and its path"
    );
}

#[tokio::test(start_paused = true)]
async fn tampered_records_are_rejected_before_writing() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(100));
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let gate = peer.gate.clone();
    let first_record = header(&descriptor);
    tokio::spawn(async move {
        let mut tampered = Tamper(server, 0, first_record);
        serve(
            &mut tampered,
            gate.as_ref(),
            FIRST,
            vor_files::transfer::ServerKeys::new(&[5; 32], &[15; 32]),
        )
        .await
    });
    let mut partial = peer.partial(&descriptor);
    let credential = peer.credential(&descriptor);
    assert!(matches!(
        receive(
            &mut client,
            &credential,
            &peer.tagged(&credential),
            &mut partial,
            &|_| {}
        )
        .await,
        Err(TransferError::PeerRecord(_))
    ));
    assert_eq!(partial.records().get(), 0);
    assert_eq!(peer.stored(), Vec::<Vec<u8>>::new(), "nothing was written");
}

/// A record its channel carries intact, yet not encrypted under the file's
/// key, as a holder that does not hold the file sends, is refused before it
/// is written: the descriptor's key checks every record from every holder.
#[tokio::test(start_paused = true)]
async fn a_record_not_under_the_files_key_is_rejected_before_writing() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(100));
    let home = peer.sharer_home();
    for (object, bytes) in test_utils::stored_copies(&home) {
        for index in 0..bytes.len() / RECORD_BYTES {
            test_utils::replace_record(&home, object, index as u64, &vec![0x5a; RECORD_BYTES]);
        }
    }
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let gate = peer.gate.clone();
    tokio::spawn(async move {
        let mut server = server;
        serve(
            &mut server,
            gate.as_ref(),
            FIRST,
            vor_files::transfer::ServerKeys::new(&[7; 32], &[17; 32]),
        )
        .await
    });
    let mut partial = peer.partial(&descriptor);
    let credential = peer.credential(&descriptor);
    let result = receive(
        &mut client,
        &credential,
        &peer.tagged(&credential),
        &mut partial,
        &|_| {},
    )
    .await;
    assert!(
        matches!(result, Err(TransferError::PeerRecord(_))),
        "{result:?}"
    );
    assert_eq!(partial.records().get(), 0);
    assert_eq!(peer.stored(), Vec::<Vec<u8>>::new(), "nothing was written");
}

/// A request tagged before a removal names a generation the holder left:
/// it is refused in silence, while a current member's request is served.
#[tokio::test(start_paused = true)]
async fn a_removed_member_is_refused_and_a_current_one_admitted() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(10));
    let before = peer.credential(&descriptor);
    let stale = peer.tagged(&before);
    change_membership(&peer.roster);
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let outcome = peer.serve(server);
    client
        .write_all(&before.request(&stale, first()))
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut received = Vec::new();
    client.read_to_end(&mut received).await.unwrap();
    assert!(
        received.is_empty(),
        "a removed member is refused in silence"
    );
    assert_eq!(outcome.await.unwrap(), Served::Rejected);
    assert_eq!(attempt(&peer, &descriptor).await.1, Served::Completed);
}
/// Reports `plenty` for the first `calls` checks, then almost nothing.
struct Shrinking {
    calls: AtomicUsize,
}
impl Faults for Shrinking {
    fn available(&self, _: &std::path::Path) -> std::io::Result<u64> {
        let left = self.calls.load(Ordering::SeqCst);
        if left == 0 {
            return Ok(RESERVED_BYTES);
        }
        self.calls.store(left - 1, Ordering::SeqCst);
        Ok(u64::MAX)
    }
}

/// A fixed amount of free space.
struct Free(u64);
impl Faults for Free {
    fn available(&self, _: &std::path::Path) -> std::io::Result<u64> {
        Ok(self.0)
    }
}

#[tokio::test(start_paused = true)]
async fn a_download_that_would_not_fit_never_starts() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(10 * CHUNK_BYTES));
    let stored = 16 * RECORD_BYTES as u64;
    assert!(matches!(
        peer.partial_on(
            &descriptor,
            Arc::new(FaultDisk::new(Free(stored + RESERVED_BYTES - 1)))
        ),
        Err(TransferError::InsufficientSpace)
    ));
    assert_eq!(peer.stored(), Vec::<Vec<u8>>::new(), "nothing was written");
    assert!(peer
        .partial_on(
            &descriptor,
            Arc::new(FaultDisk::new(Free(stored + RESERVED_BYTES)))
        )
        .is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_download_stops_before_filling_the_disk_and_keeps_what_it_stored() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(10 * CHUNK_BYTES));
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let _served = peer.serve(server);
    let disk = Arc::new(FaultDisk::new(Shrinking {
        calls: AtomicUsize::new(3),
    }));
    let mut partial = peer.partial_on(&descriptor, disk).unwrap();
    let credential = peer.credential(&descriptor);
    assert!(matches!(
        receive(
            &mut client,
            &credential,
            &peer.tagged(&credential),
            &mut partial,
            &|_| {}
        )
        .await,
        Err(TransferError::InsufficientSpace)
    ));
    assert_eq!(partial.records().get(), 2);
    drop(partial);
    assert_eq!(
        peer.partial(&descriptor).records().get(),
        2,
        "a later attempt resumes after the stored records"
    );
}

#[tokio::test(start_paused = true)]
async fn an_unfinished_record_is_cut_off_when_a_partial_download_opens_again() {
    let mut peer = Peer::new();
    let data = content(6 * CHUNK_BYTES);
    let descriptor = peer.share(&data);
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let cut = CutAfter {
        inner: server,
        remaining: Arc::new(AtomicUsize::new(
            header(&descriptor) + 4 * WIRE_RECORD_BYTES,
        )),
    };
    let gate = peer.gate.clone();
    tokio::spawn(async move {
        let mut cut = cut;
        serve(
            &mut cut,
            gate.as_ref(),
            FIRST,
            vor_files::transfer::ServerKeys::new(&[6; 32], &[16; 32]),
        )
        .await
    });
    let credential = peer.credential(&descriptor);
    let mut partial = peer.partial(&descriptor);
    assert!(receive(
        &mut client,
        &credential,
        &peer.tagged(&credential),
        &mut partial,
        &|_| {}
    )
    .await
    .is_err());
    drop(partial);
    let home = peer.recipient_home();
    let [(blob, bytes)] = &test_utils::stored_copies(&home)[..] else {
        panic!("one received copy")
    };
    // A crash after the third record's commit, and a flipped bit in the third.
    home.raw_for_test()
        .unwrap()
        .execute(
            "DELETE FROM ext_files_records WHERE object = ?1 AND idx >= 3",
            [blob.as_bytes().as_slice()],
        )
        .unwrap();
    let mut third = bytes[2 * RECORD_BYTES..3 * RECORD_BYTES].to_vec();
    third[7] ^= 1;
    test_utils::replace_record(&home, *blob, 2, &third);
    let mut partial = peer.partial(&descriptor);
    assert_eq!(
        partial.records().get(),
        2,
        "only records that still authenticate are kept"
    );
    assert_eq!(peer.stored(), vec![bytes[..2 * RECORD_BYTES].to_vec()]);
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let outcome = peer.serve(server);
    receive(
        &mut client,
        &credential,
        &peer.tagged(&credential),
        &mut partial,
        &|_| {},
    )
    .await
    .unwrap();
    assert_eq!(partial.commit().await.unwrap(), Durability::Durable);
    drop(client);
    assert_eq!(outcome.await.unwrap(), Served::Completed);
}

/// The system disk, except that no record can be committed.
struct Unflushable;
impl Faults for Unflushable {
    fn before(&self, operation: Operation<'_>) -> std::io::Result<()> {
        if operation == Operation::Records(vor_files::objects::RecordOperation::Write) {
            return Err(std::io::Error::other("injected fault"));
        }
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn a_download_that_cannot_be_flushed_is_not_stored() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(100));
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let outcome = peer.serve(server);
    let mut partial = peer
        .partial_on(&descriptor, Arc::new(FaultDisk::new(Unflushable)))
        .unwrap();
    let credential = peer.credential(&descriptor);
    assert!(
        receive(
            &mut client,
            &credential,
            &peer.tagged(&credential),
            &mut partial,
            &|_| {},
        )
        .await
        .is_err(),
        "the disk could not commit the records"
    );
    assert!(
        partial.commit().await.is_err(),
        "the disk could not commit the stored copy"
    );
    assert_eq!(peer.stored(), Vec::<Vec<u8>>::new(), "nothing is stored");
    drop(client);
    assert_eq!(outcome.await.unwrap(), Served::Completed);
}

#[test]
fn imports_must_match_their_declared_size() {
    let home = vor_test_fixtures::vault_directory();
    let gate = StoreGate::open(
        &vor_test_fixtures::extension_home(home.path(), 1),
        sharer(),
        Roster::new(&std::collections::BTreeSet::new()),
        Arc::new(SystemDisk),
    )
    .unwrap();
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(1);
    let name = || FileName::new("x".into()).unwrap();
    let mut import = |size| {
        gate.import(
            &mut &[1u8; 10][..],
            vor_files::store::Import {
                name: name(),
                size: FileSize::new(size).unwrap(),
                copy: fresh(&mut rng),
            },
            &Cancel::default(),
            &|_| {},
        )
    };
    assert!(import(11).is_err());
    assert!(import(9).is_err());
    assert!(import(10).is_ok());
    assert_eq!(
        test_utils::stored_objects(&vor_test_fixtures::extension_home(home.path(), 1)).len(),
        1,
        "a rejected import leaves no record"
    );
    drop(gate);
    assert!(
        StoreGate::open(
            &vor_test_fixtures::extension_home(home.path(), 2),
            sharer(),
            Roster::new(&std::collections::BTreeSet::new()),
            Arc::new(SystemDisk),
        )
        .is_err(),
        "wrong key cannot open the store"
    );
}

/// Everything the system disk writes, a stored copy or a saved plaintext
/// copy, is readable only by the person who owns it.
#[cfg(unix)]
#[test]
fn the_system_disk_creates_owner_only_files() {
    use std::os::unix::fs::PermissionsExt;
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("report.pdf");
    let file = vor_files::transfer::Disk::create(&SystemDisk, &path).unwrap();
    drop(file);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

/// A download is stored, from its first record, in a file only the person
/// who owns it can read.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_download_is_stored_in_an_owner_only_file() {
    use std::os::unix::fs::PermissionsExt;
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(10));
    let _partial = peer.partial(&descriptor);
    let database = peer
        .received
        .path()
        .join(vor_vault::layout::shared_database(
            vor_vault::home::SharedSlot::FIRST,
        ));
    let mode = std::fs::metadata(&database).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the vault database holding its records");
}

/// A copy whose records are all in, from an attempt cut before it was
/// committed, commits without asking a holder again.
#[tokio::test(start_paused = true)]
async fn a_complete_partial_copy_commits_without_asking_again() {
    let mut peer = Peer::new();
    let descriptor = peer.share(&content(16 * CHUNK_BYTES));
    let credential = peer.credential(&descriptor);
    let mut partial = peer.partial(&descriptor);
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let serving = peer.serve(server);
    receive(
        &mut client,
        &credential,
        &peer.tagged(&credential),
        &mut partial,
        &|_| {},
    )
    .await
    .unwrap();
    drop(client);
    assert_eq!(serving.await.unwrap(), Served::Completed);
    drop(partial);
    let mut partial = peer.partial(&descriptor);
    let (mut client, mut holder) = tokio::io::duplex(1 << 16);
    receive(
        &mut client,
        &credential,
        &peer.tagged(&credential),
        &mut partial,
        &|_| {},
    )
    .await
    .unwrap();
    drop(client);
    let mut sent = Vec::new();
    holder.read_to_end(&mut sent).await.unwrap();
    assert!(sent.is_empty(), "no holder is asked again");
    assert_eq!(partial.commit().await.unwrap(), Durability::Durable);
}

#[tokio::test]
async fn a_download_cannot_commit_after_its_private_lease_ends() {
    let mut peer = Peer::new();
    let descriptor = peer.share(b"private download");
    let credential = peer.credential(&descriptor);
    let cancel = Cancel::default();
    let copy = peer
        .store
        .lock()
        .unwrap()
        .begin(&descriptor, [6; 32])
        .unwrap();
    let mut partial = vor_files::test_utils::partial(copy, cancel.clone()).unwrap();
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let serving = peer.serve(server);
    receive(
        &mut client,
        &credential,
        &peer.tagged(&credential),
        &mut partial,
        &|_| {},
    )
    .await
    .unwrap();
    cancel.cancel();
    assert!(matches!(
        partial.commit().await,
        Err(TransferError::Canceled)
    ));
    drop(client);
    let _ = serving.await;
}
