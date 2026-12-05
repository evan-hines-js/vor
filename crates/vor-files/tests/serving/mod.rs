//! A sharing device's store serving its files to real member devices over
//! an in-memory stream, without an agent.
use crate::common::{fresh, sharer, Device, Roster};
use rand::SeedableRng;
use std::{sync::Arc, time::Duration};
use vor_files::{
    cancel::Cancel,
    payload::{FileName, UnboundDescriptor},
    record::FileSize,
    store::{Import, StoreGate},
    test_utils::{self, Recipient},
    transfer::{
        receive, serve, Credential, DownloadSink, Served, SystemDisk, Tagged, TransferError,
    },
};
use vor_onion::StallRule;

/// The window the sharing device gives a caller's first message.
pub const FIRST: StallRule = StallRule::new(Duration::from_secs(5));

/// The content every file these tests share holds.
pub const CONTENT: &[u8] = b"secret contract";

pub struct Sharer {
    _home: vor_test_fixtures::TemporaryStorageDir,
    pub gate: Arc<StoreGate>,
    rng: rand_chacha::ChaCha20Rng,
}

impl Sharer {
    /// A sharing device whose vault is `roster`.
    pub fn new(roster: Arc<Roster>) -> Self {
        let home = vor_test_fixtures::vault_directory();
        let gate = Arc::new(
            StoreGate::open(
                &vor_test_fixtures::extension_home(home.path(), 1),
                sharer(),
                roster,
                Arc::new(SystemDisk),
            )
            .unwrap(),
        );
        Self {
            _home: home,
            gate,
            rng: rand_chacha::ChaCha20Rng::seed_from_u64(1),
        }
    }

    /// Share a file and commit it, as its entry write does.
    pub fn share(&mut self) -> UnboundDescriptor {
        let file = self
            .gate
            .import(
                &mut &CONTENT[..],
                Import {
                    name: FileName::new("c.pdf".into()).unwrap(),
                    size: FileSize::new(CONTENT.len() as u64).unwrap(),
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

    /// The recipient's end of one stream the sharing device serves, and
    /// what it served.
    pub fn serve(&self) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<Served>) {
        let (client, mut server) = tokio::io::duplex(1 << 18);
        let gate = self.gate.clone();
        let outcome = tokio::spawn(async move {
            serve(
                &mut server,
                gate.as_ref(),
                FIRST,
                vor_files::transfer::ServerKeys::new(&[2; 32], &[3; 32]),
            )
            .await
            .unwrap()
        });
        (client, outcome)
    }

    /// One download attempt, tagged `tagged`: what the sharing device
    /// served, and what the recipient heard when it did not store the
    /// whole file.
    pub async fn download(
        &self,
        credential: &Credential,
        tagged: &Tagged,
    ) -> (Served, Option<TransferError>) {
        let (mut client, outcome) = self.serve();
        // The recipient's own file state.
        let state = vor_test_fixtures::vault_directory();
        let copy = Recipient::open(&vor_test_fixtures::extension_home(state.path(), 4))
            .unwrap()
            .begin(credential.descriptor(), [5; 32])
            .unwrap();
        let mut partial = test_utils::partial(copy, Cancel::default()).unwrap();
        let heard = match receive(&mut client, credential, tagged, &mut partial, &|_| {}).await {
            Ok(()) => partial.commit().await.err(),
            Err(error) => Some(error),
        };
        drop(client);
        (outcome.await.unwrap(), heard)
    }
}

/// `device`'s keys for downloading `descriptor`.
pub fn credential(device: &Device, descriptor: &UnboundDescriptor) -> Credential {
    test_utils::credential(&device.access(), descriptor).unwrap()
}

/// The tag the member whose vault is `access` makes for downloading
/// `credential`'s file from the sharing device.
pub fn tagged(access: &vor_vault::VaultAccess<'_>, credential: &Credential) -> Tagged {
    credential.tag(access, sharer()).unwrap()
}
