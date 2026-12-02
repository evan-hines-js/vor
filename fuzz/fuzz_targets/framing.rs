//! The message framing every Tor and TCP sync stream uses. Arbitrary bytes
//! from the remote end must yield exactly the messages a reference reading
//! of the same bytes gives (the reply, then whole cells), then a clean
//! close. Messages sent the other way must appear on the wire unchanged.
#![no_main]
vor_fuzz::cap_allocations!();
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vor_crypto::noise::{CELL_BYTES, REPLY_BYTES};

#[derive(Arbitrary, Debug)]
struct Case {
    /// Bytes the remote end writes, in these runs.
    incoming: Vec<Vec<u8>>,
    /// Messages this end sends: each a byte repeated over a count of cells.
    outgoing: Vec<(u8, u8)>,
}

/// The messages a dialed byte stream holds: its reply, then every whole
/// cell after it.
fn reference(bytes: &[u8]) -> Vec<Vec<u8>> {
    let Some((reply, rest)) = bytes.split_at_checked(REPLY_BYTES) else {
        return Vec::new();
    };
    std::iter::once(reply.to_vec())
        .chain(rest.chunks_exact(CELL_BYTES).map(<[u8]>::to_vec))
        .collect()
}

fuzz_target!(|case: Case| {
    let incoming: Vec<u8> = case.incoming.concat();
    let expected = reference(&incoming);
    vor_fuzz::runtime().block_on(async {
        let (local, remote) = tokio::io::duplex(1 << 16);
        let (read, write) = tokio::io::split(local);
        let mut stream = vor_onion::framing::wrap_dialed(read, write);
        let (mut remote_read, mut remote_write) = tokio::io::split(remote);
        let runs = case.incoming;
        let writer = tokio::spawn(async move {
            for run in runs {
                if remote_write.write_all(&run).await.is_err() {
                    return remote_write;
                }
            }
            remote_write
        });
        let mut received = Vec::new();
        while received.len() < expected.len() {
            match stream.recv().await {
                Ok(message) => received.push(message),
                Err(_) => break,
            }
        }
        assert_eq!(received, expected);
        let _remote_write = writer.await.expect("writer task");
        let outgoing: Vec<Vec<u8>> = case
            .outgoing
            .into_iter()
            .take(8)
            .map(|(byte, cells)| vec![byte; CELL_BYTES * (1 + usize::from(cells % 4))])
            .collect();
        let wire = outgoing.concat();
        let length = wire.len();
        let drain = tokio::spawn(async move {
            let mut seen = vec![0; length];
            remote_read.read_exact(&mut seen).await.map(|_| seen)
        });
        for message in outgoing {
            if stream.send(message).await.is_err() {
                // The incoming bytes already ended the connection.
                return;
            }
        }
        let seen = drain
            .await
            .expect("drain task")
            .expect("sent messages reach the wire");
        assert_eq!(seen, wire);
    });
});
