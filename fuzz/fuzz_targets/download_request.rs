//! The fixed download request a caller sends a holder of a file, read by
//! the real serving loop. Only a complete, current-version request reaches
//! the gatekeeper; a file the holder does not serve is answered with its
//! one byte and zeros, as long as an admission, and a refused request with
//! nothing.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vor_files::transfer::{
    serve, Admission, Authorized, Gatekeeper, Served, ServerKeys, UnverifiedRequest,
};
use vor_onion::StallRule;

struct Gate {
    absent: bool,
    asked: AtomicBool,
}

#[async_trait::async_trait]
impl Gatekeeper for Gate {
    async fn authorize(&self, _request: &UnverifiedRequest) -> Admission {
        self.asked.store(true, Ordering::SeqCst);
        if self.absent {
            Admission::Absent(vor_fuzz::membership_watch())
        } else {
            Admission::Refused
        }
    }
    async fn still_valid(&self, _authorized: &Authorized) -> bool {
        unreachable!("no request is admitted")
    }
}

// The first byte chooses the gatekeeper's answer; the rest is the request.
fuzz_target!(|data: &[u8]| {
    let Some((choice, request)) = data.split_first() else {
        return;
    };
    let absent = choice % 2 == 1;
    let gate = Gate {
        absent,
        asked: AtomicBool::new(false),
    };
    let complete = request.len() >= vor_files::transfer::REQUEST_BYTES;
    // Version, file, generation, resume index, X25519 key, ML-KEM key, tag.
    let current = complete && request[0] == 7 && {
        let index = u64::from_le_bytes(request[41..49].try_into().expect("complete index"));
        let kem = &request[81..81 + vor_crypto::kem::ENCAPSULATION_KEY_BYTES];
        vor_crypto::kem::KemPublic::try_from(kem).is_ok()
            && vor_files::record::RecordIndex::new(index).is_ok()
    };
    let (served, answer) = vor_fuzz::runtime().block_on(async {
        let (mut caller, mut server) = tokio::io::duplex(1 << 16);
        let request = request.to_vec();
        let sent = tokio::spawn(async move {
            let _ = caller.write_all(&request).await;
            let _ = caller.shutdown().await;
            let mut answer = Vec::new();
            let _ = caller.read_to_end(&mut answer).await;
            answer
        });
        let served = serve(
            &mut server,
            &gate,
            StallRule::new(StallRule::FIRST_WINDOW),
            ServerKeys::new(&[6; 32], &[7; 32]),
        )
        .await;
        drop(server);
        (served, sent.await.expect("caller task"))
    });
    assert_eq!(gate.asked.load(Ordering::SeqCst), complete && current);
    match served {
        Ok(Served::Absent) => {
            assert!(complete && current && absent);
            let mut absent_answer = vec![0; vor_files::transfer::ADMITTED_BYTES];
            absent_answer[0] = 2;
            assert_eq!(answer, absent_answer);
        }
        Ok(Served::Rejected) => {
            assert!(complete && !(current && absent));
            assert!(answer.is_empty());
        }
        Err(_) => assert!(!complete),
        Ok(other) => panic!("no request is admitted, yet {other:?}"),
    }
});
