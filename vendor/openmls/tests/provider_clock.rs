use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::{MemoryStorage, OpenMlsRustCrypto, RustCrypto};
use openmls_traits::{clock::OpenMlsClock, OpenMlsProvider};
use rand_chacha::rand_core::SeedableRng;
use std::sync::atomic::{AtomicU64, Ordering};
use tls_codec::{Deserialize, Serialize};

struct Provider {
    inner: OpenMlsRustCrypto,
    now: AtomicU64,
}
impl Provider {
    fn new() -> Self {
        Self {
            inner: OpenMlsRustCrypto::default(),
            now: AtomicU64::new(10_000),
        }
    }
}
impl OpenMlsClock for Provider {
    fn unix_seconds(&self) -> Option<u64> {
        Some(self.now.load(Ordering::SeqCst))
    }
}
impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;
    fn crypto(&self) -> &RustCrypto {
        self.inner.crypto()
    }
    fn rand(&self) -> &RustCrypto {
        self.inner.rand()
    }
    fn storage(&self) -> &MemoryStorage {
        self.inner.storage()
    }
    fn clock(&self) -> &dyn OpenMlsClock {
        self
    }
}
const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
fn identity(name: &[u8], provider: &Provider) -> (SignatureKeyPair, CredentialWithKey) {
    let (private, public) = provider
        .crypto()
        .signature_key_gen(SUITE.signature_algorithm())
        .unwrap();
    let signer = SignatureKeyPair::from_raw(SUITE.signature_algorithm(), private, public);
    signer.store(provider.storage()).unwrap();
    let credential = CredentialWithKey {
        credential: BasicCredential::new(name.to_vec()).into(),
        signature_key: signer.public().to_vec().into(),
    };
    (signer, credential)
}

#[test]
fn provider_clock_controls_generation_validation_and_received_add_commit() {
    for receive_time in [10_099, 10_100] {
        check_received_commit(receive_time);
    }
}

fn check_received_commit(receive_time: u64) {
    run_world(receive_time, None);
}

fn run_world(receive_time: u64, seed: Option<[u8; 32]>) -> Vec<Vec<u8>> {
    let make_provider = |device: u8| match seed {
        None => Provider::new(),
        Some(mut seed) => {
            seed[0] ^= device;
            Provider {
                inner: OpenMlsRustCrypto::with_crypto(RustCrypto::with_rng(
                    rand_chacha::ChaCha20Rng::from_seed(seed),
                )),
                now: AtomicU64::new(10_000),
            }
        }
    };
    let alice = make_provider(0);
    let bob = make_provider(1);
    let carol = make_provider(2);
    let (alice_signer, alice_credential) = identity(b"alice", &alice);
    let (bob_signer, bob_credential) = identity(b"bob", &bob);
    let (carol_signer, carol_credential) = identity(b"carol", &carol);
    let config = MlsGroupCreateConfig::builder()
        .use_ratchet_tree_extension(true)
        .lifetime(Lifetime::default_with_clock(alice.clock()).unwrap())
        .build();
    let mut group = MlsGroup::new(&alice, &alice_signer, &config, alice_credential).unwrap();
    let bob_package = KeyPackage::builder()
        .build(SUITE, &bob, &bob_signer, bob_credential)
        .unwrap();
    let (_, welcome, _) = group
        .add_members(&alice, &alice_signer, &[bob_package.key_package().clone()])
        .unwrap();
    group.merge_pending_commit(&alice).unwrap();
    let join_config = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build();
    let welcome_bytes = welcome.tls_serialize_detached().unwrap();
    let MlsMessageBodyIn::Welcome(welcome) =
        MlsMessageIn::tls_deserialize(&mut welcome_bytes.as_slice())
            .unwrap()
            .extract()
    else {
        panic!("expected welcome")
    };
    let mut bob_group = StagedWelcome::new_from_welcome(&bob, &join_config, welcome, None)
        .unwrap()
        .into_group(&bob)
        .unwrap();
    let carol_package = KeyPackage::builder()
        .key_package_lifetime(Lifetime::with_clock(100, carol.clock()).unwrap())
        .build(SUITE, &carol, &carol_signer, carol_credential)
        .unwrap();
    let package: MlsMessageOut = carol_package.key_package().clone().into();
    let encoded = package.tls_serialize_detached().unwrap();
    let MlsMessageBodyIn::KeyPackage(incoming) =
        MlsMessageIn::tls_deserialize(&mut encoded.as_slice())
            .unwrap()
            .extract()
    else {
        panic!("expected package")
    };
    assert!(incoming
        .clone()
        .validate_with_provider(&bob, ProtocolVersion::Mls10)
        .is_ok());
    bob.now.store(10_100, Ordering::SeqCst);
    assert!(incoming
        .validate_with_provider(&bob, ProtocolVersion::Mls10)
        .is_err());
    let (commit, _, _) = group
        .add_members(
            &alice,
            &alice_signer,
            &[carol_package.key_package().clone()],
        )
        .unwrap();
    let encoded = commit.tls_serialize_detached().unwrap();
    let message = MlsMessageIn::tls_deserialize(&mut encoded.as_slice())
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    bob.now.store(receive_time, Ordering::SeqCst);
    assert_eq!(
        bob_group.process_message(&bob, message).is_ok(),
        receive_time < 10_100
    );
    let values: std::collections::BTreeMap<_, _> = alice
        .storage()
        .values
        .read()
        .unwrap()
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let canonical = serde_json::to_vec(&values.into_iter().collect::<Vec<_>>()).unwrap();
    let checkpoint_digest = alice
        .crypto()
        .hash(openmls_traits::types::HashType::Sha2_256, &canonical)
        .unwrap();
    vec![welcome_bytes, encoded, checkpoint_digest]
}

#[test]
fn entire_mls_world_replays_with_supplied_provider() {
    let first = run_world(10_099, Some([4; 32]));
    assert_eq!(first, run_world(10_099, Some([4; 32])));
    assert_ne!(first, run_world(10_099, Some([5; 32])));
}
