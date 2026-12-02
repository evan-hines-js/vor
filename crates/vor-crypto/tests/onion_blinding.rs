//! Known-answer vectors and differential tests for the epoch onion blinding
//! (`docs/ONION_ADDRESSES.md` §1).
//!
//! `reference` is an independent implementation of the design's formulas,
//! written directly against curve25519-dalek, SHA-2, HMAC, HKDF and Argon2. It
//! generates `tests/vectors/onion_blinding.json`; the production derivations
//! in `vor_crypto::onion` and `vor_crypto::device` must reproduce every field.
//! Tor's blinding (`tor_llcrypto::pk::keymanip`), ed25519-dalek strict
//! verification and Arti's `HsId`/`HsIdKeypair` types are the third view.
//!
//! Regenerate the file with
//! `cargo test -p vor-crypto --test onion_blinding -- --ignored regenerate`.
use curve25519_dalek::Scalar;
use rand::{Rng, RngExt, SeedableRng};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use tor_hscrypto::pk::{HsId, HsIdKey, HsIdKeypair};
use tor_llcrypto::pk::{ed25519 as tor_ed25519, keymanip};
use vor_crypto::{
    device::DeviceSecrets,
    onion::{EpochAddressSecret, HostedKey, OnionKey},
};
use vor_ids::OnionAddress;
use vor_ids::{DeviceKey, GroupId};
use vor_keys::InvitationSeed;
use vor_keys::MasterKey;

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/onion_blinding.json"
);

/// The design's formulas, computed without the production code.
mod reference {
    use curve25519_dalek::{edwards::CompressedEdwardsY, EdwardsPoint, Scalar};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::{Digest, Sha256, Sha512};

    /// `MasterKey::for_test`: SHA-256 of `label ‖ 0x00 ‖ variant`.
    pub fn master(label: &[u8], variant: &[u8]) -> [u8; 32] {
        Sha256::new()
            .chain_update(label)
            .chain_update([0])
            .chain_update(variant)
            .finalize()
            .into()
    }

    /// HKDF-SHA256 without salt; `info` is the domain and then each material
    /// field, every one prefixed with its 8-byte big-endian length.
    pub fn subkey(master: &[u8; 32], domain: &[u8], material: &[Vec<u8>]) -> [u8; 32] {
        let mut info = Vec::new();
        for field in std::iter::once(domain).chain(material.iter().map(Vec::as_slice)) {
            info.extend_from_slice(&u64::try_from(field.len()).unwrap().to_be_bytes());
            info.extend_from_slice(field);
        }
        let mut out = [0; 32];
        hkdf::Hkdf::<Sha256>::new(None, master)
            .expand(&info, &mut out)
            .unwrap();
        out
    }

    /// rend-spec-v3 A.2 / RFC 8032 clamping, written out.
    pub fn clamp(mut bytes: [u8; 32]) -> [u8; 32] {
        bytes[0] &= 0b1111_1000;
        bytes[31] &= 0b0111_1111;
        bytes[31] |= 0b0100_0000;
        bytes
    }

    pub struct Expanded {
        /// The clamped integer before reduction modulo the group order.
        pub clamped: [u8; 32],
        pub scalar: Scalar,
        pub prefix: [u8; 32],
        pub public: [u8; 32],
    }

    /// The Ed25519 expansion of a 32-byte seed.
    pub fn expand(seed: &[u8; 32]) -> Expanded {
        let digest = Sha512::digest(seed);
        let clamped = clamp(digest[..32].try_into().unwrap());
        let scalar = Scalar::from_bytes_mod_order(clamped);
        Expanded {
            clamped,
            scalar,
            prefix: digest[32..].try_into().unwrap(),
            public: EdwardsPoint::mul_base(&scalar).compress().0,
        }
    }

    /// `h = HMAC-SHA256(S_e, frame("vor.onion.blind.v2", G, e, D, A))`.
    pub fn factor(
        secret: &[u8; 32],
        group: &[u8; 32],
        epoch: u64,
        device: &[u8; 32],
        public: &[u8; 32],
    ) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        for part in [
            b"vor.onion.blind.v2".as_slice(),
            group,
            &epoch.to_be_bytes(),
            device,
            public,
        ] {
            mac.update(&u64::try_from(part.len()).unwrap().to_be_bytes());
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    pub struct Blinded {
        pub factor_clamped: [u8; 32],
        pub factor_scalar: Scalar,
        pub scalar: Scalar,
        pub prefix: [u8; 32],
        pub public: [u8; 32],
    }

    /// `k = clamp(h) mod l`, `A' = k·A`, `a' = k·a mod l`,
    /// `r' = SHA-512(frame("vor.onion.prefix.v2", r, h))[0..32]`.
    pub fn blind(long_term: &Expanded, factor: &[u8; 32]) -> Blinded {
        let factor_clamped = clamp(*factor);
        let factor_scalar = Scalar::from_bytes_mod_order(factor_clamped);
        let scalar = factor_scalar * long_term.scalar;
        let point = CompressedEdwardsY(long_term.public).decompress().unwrap();
        let public = (factor_scalar * point).compress().0;
        assert_eq!(
            EdwardsPoint::mul_base(&scalar).compress().0,
            public,
            "k·A equals (k·a)·B"
        );
        let mut hash = Sha512::new();
        for part in [b"vor.onion.prefix.v2".as_slice(), &long_term.prefix, factor] {
            hash.update(u64::try_from(part.len()).unwrap().to_be_bytes());
            hash.update(part);
        }
        Blinded {
            factor_clamped,
            factor_scalar,
            scalar,
            prefix: hash.finalize()[..32].try_into().unwrap(),
            public,
        }
    }

    /// The v3 onion address: base32(A ‖ SHA3-256(".onion checksum" ‖ A ‖ 3)[..2] ‖ 3).
    pub fn address(public: &[u8; 32]) -> String {
        use sha3::Digest as _;
        let mut hash = sha3::Sha3_256::new();
        hash.update(b".onion checksum");
        hash.update(public);
        hash.update([3]);
        let checksum = hash.finalize();
        let mut bytes = public.to_vec();
        bytes.extend_from_slice(&checksum[..2]);
        bytes.push(3);
        format!(
            "{}.onion",
            data_encoding::BASE32_NOPAD
                .encode(&bytes)
                .to_ascii_lowercase()
        )
    }

    /// RFC 8032 signing with an expanded key `(scalar, prefix)`.
    pub fn sign(scalar: &Scalar, prefix: &[u8; 32], public: &[u8; 32], message: &[u8]) -> [u8; 64] {
        let nonce = Scalar::from_bytes_mod_order_wide(
            &Sha512::new()
                .chain_update(prefix)
                .chain_update(message)
                .finalize()
                .into(),
        );
        let r = EdwardsPoint::mul_base(&nonce).compress().0;
        let challenge = Scalar::from_bytes_mod_order_wide(
            &Sha512::new()
                .chain_update(r)
                .chain_update(public)
                .chain_update(message)
                .finalize()
                .into(),
        );
        let s = nonce + challenge * scalar;
        let mut signature = [0; 64];
        signature[..32].copy_from_slice(&r);
        signature[32..].copy_from_slice(&s.to_bytes());
        signature
    }
}

// ---------------------------------------------------------------- vector file

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Vectors {
    description: String,
    master: Master,
    group: String,
    messages: Vec<String>,
    devices: Vec<Device>,
    epochs: Vec<Epoch>,
    invitations: Vec<Invitation>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Master {
    kdf: String,
    label: String,
    variant: String,
    key: String,
}

/// An Ed25519 key, from seed (when it has one) to address and signatures over
/// `messages`.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Key {
    seed: String,
    clamped: String,
    scalar: String,
    prefix: String,
    public: String,
    address: String,
    signatures: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Device {
    device: String,
    onion: Key,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Epoch {
    number: u64,
    secret: String,
    devices: Vec<BlindedKey>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct BlindedKey {
    device: String,
    factor: String,
    factor_clamped: String,
    factor_scalar: String,
    scalar: String,
    prefix: String,
    public: String,
    address: String,
    signatures: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Invitation {
    owner: String,
    seed: String,
    onion: Key,
}

const LABEL: &[u8] = b"vor onion known-answer vectors";
const VARIANT: &[u8] = b"vor-onion-kat-01";
const GROUP: [u8; 32] = [0x47; 32];
const EPOCHS: [u64; 6] = [1, 2, 3, 255, 256, 0x0102_0304_0506_0708];
const DEVICE_SEEDS: [u8; 3] = [0x11, 0x22, 0x33];
/// `(owner device index, invitation seed byte)`.
const INVITATIONS: [(usize, u8); 3] = [(0, 0xa1), (0, 0xa2), (1, 0xa1)];

fn messages() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        b"vor onion known-answer".to_vec(),
        (0..=255).collect(),
    ]
}

fn device_ids() -> Vec<[u8; 32]> {
    DEVICE_SEEDS
        .iter()
        .map(|seed| {
            ed25519_dalek::SigningKey::from_bytes(&[*seed; 32])
                .verifying_key()
                .to_bytes()
        })
        .collect()
}

fn epoch_secret(epoch: u64) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::new()
        .chain_update(b"vor.vectors.epoch-secret")
        .chain_update(epoch.to_be_bytes())
        .finalize()
        .into()
}

/// The derivation fields after the domain: the vault, the device, and, for
/// an invitation, its seed.
fn material(group: &[u8; 32], device: &[u8; 32], extra: &[u8]) -> Vec<Vec<u8>> {
    let mut fields = vec![group.to_vec(), device.to_vec()];
    if !extra.is_empty() {
        fields.push(extra.to_vec());
    }
    fields
}

fn key_vector(seed: &[u8; 32], messages: &[Vec<u8>]) -> Key {
    let expanded = reference::expand(seed);
    Key {
        seed: hex::encode(seed),
        clamped: hex::encode(expanded.clamped),
        scalar: hex::encode(expanded.scalar.to_bytes()),
        prefix: hex::encode(expanded.prefix),
        public: hex::encode(expanded.public),
        address: reference::address(&expanded.public),
        signatures: messages
            .iter()
            .map(|m| {
                hex::encode(reference::sign(
                    &expanded.scalar,
                    &expanded.prefix,
                    &expanded.public,
                    m,
                ))
            })
            .collect(),
    }
}

/// Every vector, from the reference implementation alone.
fn generate() -> Vectors {
    let messages = messages();
    let master = reference::master(LABEL, VARIANT);
    let devices: Vec<([u8; 32], [u8; 32])> = device_ids()
        .into_iter()
        .map(|device| {
            let seed = reference::subkey(
                &master,
                b"vor.onion.identity.v2",
                &material(&GROUP, &device, &[]),
            );
            (device, seed)
        })
        .collect();
    let epochs = EPOCHS
        .iter()
        .map(|&epoch| {
            let secret = epoch_secret(epoch);
            Epoch {
                number: epoch,
                secret: hex::encode(secret),
                devices: devices
                    .iter()
                    .map(|(device, seed)| {
                        let long_term = reference::expand(seed);
                        let factor =
                            reference::factor(&secret, &GROUP, epoch, device, &long_term.public);
                        let blinded = reference::blind(&long_term, &factor);
                        BlindedKey {
                            device: hex::encode(device),
                            factor: hex::encode(factor),
                            factor_clamped: hex::encode(blinded.factor_clamped),
                            factor_scalar: hex::encode(blinded.factor_scalar.to_bytes()),
                            scalar: hex::encode(blinded.scalar.to_bytes()),
                            prefix: hex::encode(blinded.prefix),
                            public: hex::encode(blinded.public),
                            address: reference::address(&blinded.public),
                            signatures: messages
                                .iter()
                                .map(|m| {
                                    hex::encode(reference::sign(
                                        &blinded.scalar,
                                        &blinded.prefix,
                                        &blinded.public,
                                        m,
                                    ))
                                })
                                .collect(),
                        }
                    })
                    .collect(),
            }
        })
        .collect();
    let invitations = INVITATIONS
        .iter()
        .map(|&(owner, seed_byte)| {
            let owner = devices[owner].0;
            let seed = reference::subkey(
                &master,
                b"vor.onion.invitation.v2",
                &material(&GROUP, &owner, &[seed_byte; 32]),
            );
            Invitation {
                owner: hex::encode(owner),
                seed: hex::encode([seed_byte; 32]),
                onion: key_vector(&seed, &messages),
            }
        })
        .collect();
    Vectors {
        description: "Vor epoch onion blinding (docs/ONION_ADDRESSES.md §1). Hex fields are \
                      little-endian scalars or raw bytes; `clamped` values are the clamped \
                      integers before reduction mod l; signatures are over `messages` in order."
            .into(),
        master: Master {
            kdf: "sha256(label || 0x00 || variant) (MasterKey::for_test)".into(),
            label: String::from_utf8(LABEL.to_vec()).unwrap(),
            variant: String::from_utf8(VARIANT.to_vec()).unwrap(),
            key: hex::encode(master),
        },
        group: hex::encode(GROUP),
        messages: messages.iter().map(hex::encode).collect(),
        devices: devices
            .iter()
            .map(|(device, seed)| Device {
                device: hex::encode(device),
                onion: key_vector(seed, &messages),
            })
            .collect(),
        epochs,
        invitations,
    }
}

fn load() -> Vectors {
    serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap()
}

fn bytes32(text: &str) -> [u8; 32] {
    hex::decode(text).unwrap().try_into().unwrap()
}

fn bytes64(text: &str) -> [u8; 64] {
    hex::decode(text).unwrap().try_into().unwrap()
}

#[test]
#[ignore = "writes the committed vector file"]
fn regenerate() {
    let json = serde_json::to_string_pretty(&generate()).unwrap();
    std::fs::write(VECTORS, json + "\n").unwrap();
}

/// The committed file is exactly what the reference computes.
#[test]
fn committed_vectors_match_the_reference_implementation() {
    assert_eq!(load(), generate());
}

/// Every reduction the vectors claim actually happened: clamped integers are at
/// least 2^254, above the group order, and reduce to a different encoding.
#[test]
fn vectors_cover_scalar_reduction() {
    let vectors = load();
    for key in vectors
        .devices
        .iter()
        .map(|d| &d.onion)
        .chain(vectors.invitations.iter().map(|i| &i.onion))
    {
        assert_ne!(key.clamped, key.scalar);
        let scalar = bytes32(&key.scalar);
        assert!(bool::from(Scalar::from_canonical_bytes(scalar).is_some()));
    }
    for blinded in vectors.epochs.iter().flat_map(|e| &e.devices) {
        assert_ne!(blinded.factor_clamped, blinded.factor_scalar);
        for scalar in [&blinded.factor_scalar, &blinded.scalar] {
            assert!(bool::from(
                Scalar::from_canonical_bytes(bytes32(scalar)).is_some()
            ));
        }
    }
}

// ---------------------------------------------------------- production checks

fn production_master(vectors: &Vectors) -> MasterKey {
    MasterKey::for_test(
        vectors.master.label.as_bytes(),
        vectors.master.variant.as_bytes(),
    )
    .unwrap()
}

fn arti_keypair(expanded: &[u8; 64]) -> tor_ed25519::ExpandedKeypair {
    tor_ed25519::ExpandedKeypair::from_secret_key_bytes(*expanded).unwrap()
}

/// Checks a production key's expansion, address and signatures against a
/// vector key, and that Tor, ed25519-dalek and Arti accept them.
fn check_key(context: &str, secret: &HostedKey, key: &Key, messages: &[Vec<u8>]) {
    let expanded = secret.expanded();
    assert_eq!(
        hex::encode(&expanded[..32]),
        key.scalar,
        "{context}: scalar"
    );
    assert_eq!(
        hex::encode(&expanded[32..]),
        key.prefix,
        "{context}: prefix"
    );
    assert_eq!(
        hex::encode(secret.address().key()),
        key.public,
        "{context}: public"
    );
    assert_eq!(
        secret.address().to_string(),
        key.address,
        "{context}: address"
    );
    check_signatures(context, &expanded, &key.address, &key.signatures, messages);
}

fn check_signatures(
    context: &str,
    expanded: &[u8; 64],
    address: &str,
    signatures: &[String],
    messages: &[Vec<u8>],
) {
    let keypair = arti_keypair(expanded);
    let parsed = OnionAddress::from_str(address).unwrap();
    assert_eq!(
        keypair.public().as_bytes(),
        parsed.key(),
        "{context}: Tor public"
    );
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(parsed.key()).unwrap();
    let hs_keypair = HsIdKeypair::from(arti_keypair(expanded));
    let hs_key = HsIdKey::from(&hs_keypair);
    assert_eq!(
        hs_key.id(),
        HsId::from_str(address).unwrap(),
        "{context}: Arti HsId"
    );
    for (message, expected) in messages.iter().zip(signatures) {
        let signature = keypair.sign(message);
        assert_eq!(
            hex::encode(signature.to_bytes()),
            *expected,
            "{context}: signature"
        );
        let dalek = ed25519_dalek::Signature::from_bytes(&bytes64(expected));
        verifying.verify_strict(message, &dalek).unwrap();
        let arti_signature = hs_keypair.as_ref().sign(message);
        assert_eq!(
            arti_signature.to_bytes(),
            bytes64(expected),
            "{context}: Arti signature"
        );
        hs_key.verify(message, &arti_signature).unwrap();
    }
}

/// Production reproduces every vector: master key → long-term onion key,
/// epoch secret → factor → blinded key → address, and invitation keys.
#[test]
fn production_reproduces_every_vector() {
    let vectors = load();
    let master = production_master(&vectors);
    let group = GroupId::from_bytes(bytes32(&vectors.group));
    let messages: Vec<Vec<u8>> = vectors
        .messages
        .iter()
        .map(|m| hex::decode(m).unwrap())
        .collect();
    let mut long_terms = BTreeMap::new();
    for device in &vectors.devices {
        let id = DeviceKey::from_bytes(&(bytes32(&device.device))).unwrap();
        let context = format!("long-term key of device {}", device.device);
        assert_eq!(
            hex::encode(*master.onion_identity_seed(group, id)),
            device.onion.seed,
            "{context}: seed"
        );
        let secrets = DeviceSecrets::derive(&master, group, id);
        assert_eq!(
            hex::encode(secrets.public().onion().as_bytes()),
            device.onion.public,
            "{context}: credential onion key"
        );
        let long_term = HostedKey::for_tests(&bytes32(&device.onion.seed));
        check_key(&context, &long_term, &device.onion, &messages);
        // The standard Ed25519 signer agrees on the long-term key.
        let signing = ed25519_dalek::SigningKey::from_bytes(&bytes32(&device.onion.seed));
        for (message, expected) in messages.iter().zip(&device.onion.signatures) {
            use ed25519_dalek::Signer;
            assert_eq!(hex::encode(signing.sign(message).to_bytes()), *expected);
        }
        long_terms.insert(device.device.clone(), (id, secrets, long_term));
    }
    for epoch in &vectors.epochs {
        let secret = EpochAddressSecret::from_bytes(&bytes32(&epoch.secret));
        for blinded in &epoch.devices {
            let context = format!("epoch {} device {}", epoch.number, blinded.device);
            let (id, secrets, long_term) = &long_terms[&blinded.device];
            let onion = secrets.public().onion();
            let factor = || secret.factor(group, vor_core::EpochId::new(epoch.number), *id, &onion);
            assert_eq!(
                hex::encode(onion.blind(factor()).unwrap().key()),
                blinded.public,
                "{context}: public blinding"
            );
            let service = secrets.epoch_service(factor()).unwrap();
            let key = Key {
                seed: String::new(),
                clamped: String::new(),
                scalar: blinded.scalar.clone(),
                prefix: blinded.prefix.clone(),
                public: blinded.public.clone(),
                address: blinded.address.clone(),
                signatures: blinded.signatures.clone(),
            };
            check_key(&context, &service, &key, &messages);
            // Tor's public blinding with the same factor gives the same key,
            // and Tor's private blinding the same scalar with its own prefix.
            let h = bytes32(&blinded.factor);
            let tor_public = keymanip::blind_pubkey(
                &tor_ed25519::PublicKey::from_bytes(onion.as_bytes()).unwrap(),
                h,
            )
            .unwrap();
            assert_eq!(
                hex::encode(tor_public.as_bytes()),
                blinded.public,
                "{context}: Tor blind_pubkey"
            );
            let tor_secret =
                keymanip::blind_keypair(&arti_keypair(&long_term.expanded()), h).unwrap();
            let tor_bytes = tor_secret.to_secret_key_bytes();
            assert_eq!(
                hex::encode(&tor_bytes[..32]),
                blinded.scalar,
                "{context}: Tor blind_keypair scalar"
            );
            assert_ne!(
                hex::encode(&tor_bytes[32..]),
                blinded.prefix,
                "{context}: prefix is factor-bound"
            );
            check_time_period_blinding(&context, &service.expanded());
        }
    }
    for invitation in &vectors.invitations {
        let context = format!("invitation {} of {}", invitation.seed, invitation.owner);
        let owner = DeviceKey::from_bytes(&(bytes32(&invitation.owner))).unwrap();
        let seed = InvitationSeed::from_bytes(bytes32(&invitation.seed));
        assert_eq!(
            hex::encode(*master.invitation_service_seed(group, owner, &seed)),
            invitation.onion.seed,
            "{context}: seed"
        );
        let service = DeviceSecrets::invitation_service(&master, group, owner, &seed);
        check_key(&context, &service, &invitation.onion, &messages);
    }
}

/// Arti derives its per-time-period key from the supplied identity; that key
/// signs, and its public half is the public blinding of the address.
fn check_time_period_blinding(context: &str, expanded: &[u8; 64]) {
    use std::time::{Duration, SystemTime};
    let period = tor_hscrypto::time::TimePeriod::new(
        Duration::from_hours(24),
        SystemTime::UNIX_EPOCH + Duration::from_hours(500_000),
        Duration::from_hours(12),
    )
    .unwrap();
    let identity = HsIdKeypair::from(arti_keypair(expanded));
    let (public, keypair, subcredential) = identity.compute_blinded_key(period).unwrap();
    let (from_id, from_id_subcredential) = HsIdKey::try_from(HsIdKey::from(&identity).id())
        .unwrap()
        .compute_blinded_key(period)
        .unwrap();
    assert_eq!(public.id(), from_id.id(), "{context}: Arti period blinding");
    assert_eq!(
        subcredential.as_ref(),
        from_id_subcredential.as_ref(),
        "{context}: subcredential"
    );
    let signature = keypair.as_ref().sign(b"descriptor signing key certificate");
    public
        .verify(b"descriptor signing key certificate", &signature)
        .unwrap();
}

// ------------------------------------------------------------ property tests

struct Case {
    master: MasterKey,
    label: [u8; 16],
    master_bytes: [u8; 32],
    group: GroupId,
    devices: Vec<DeviceKey>,
    epochs: Vec<(u64, [u8; 32])>,
}

fn case(rng: &mut rand_chacha::ChaCha20Rng) -> Case {
    let mut label = [0; 16];
    rng.fill_bytes(&mut label);
    let master = MasterKey::for_test(&label, VARIANT).unwrap();
    let devices = (0..4)
        .map(|_| {
            DeviceKey::try_from(
                ed25519_dalek::SigningKey::from_bytes(&rng.random()).verifying_key(),
            )
            .unwrap()
        })
        .collect();
    let mut numbers = BTreeSet::new();
    while numbers.len() < 5 {
        numbers.insert(rng.random::<u64>() >> rng.random_range(0..64));
    }
    Case {
        master,
        label,
        master_bytes: reference::master(&label, VARIANT),
        group: GroupId::from_bytes(rng.random()),
        devices,
        epochs: numbers.into_iter().map(|e| (e, rng.random())).collect(),
    }
}

struct Derived {
    long_term: OnionKey,
    factor: [u8; 32],
    address: OnionAddress,
    expanded: [u8; 64],
}

fn derive(
    master: &MasterKey,
    group: GroupId,
    device: DeviceKey,
    epoch: u64,
    secret: [u8; 32],
) -> Derived {
    let secrets = DeviceSecrets::derive(master, group, device);
    let long_term = secrets.public().onion();
    let factor = || {
        EpochAddressSecret::from_bytes(&secret).factor(
            group,
            vor_core::EpochId::new(epoch),
            device,
            &long_term,
        )
    };
    let service = secrets.epoch_service(factor()).unwrap();
    assert_eq!(long_term.blind(factor()).unwrap(), service.address());
    Derived {
        long_term,
        factor: reference::factor(
            &secret,
            group.as_bytes(),
            epoch,
            device.as_bytes(),
            long_term.as_bytes(),
        ),
        address: service.address(),
        expanded: *service.expanded(),
    }
}

const CASES: u64 = 48;

/// Different epochs and devices give different addresses and prefixes; equal
/// inputs give equal outputs; production, the reference and Tor agree.
#[test]
fn seeded_properties_of_epoch_addresses() {
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x766f_725f_6f6e_696f);
    for _ in 0..CASES {
        let case = case(&mut rng);
        let again = MasterKey::for_test(&case.label, VARIANT).unwrap();
        let mut addresses = BTreeSet::new();
        let mut prefixes: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
        let mut long_terms = BTreeSet::new();
        for &device in &case.devices {
            let mut tor_prefixes = BTreeSet::new();
            for &(epoch, secret) in &case.epochs {
                let derived = derive(&case.master, case.group, device, epoch, secret);
                let repeated = derive(&again, case.group, device, epoch, secret);
                assert_eq!(derived.address, repeated.address);
                assert_eq!(derived.expanded, repeated.expanded);
                assert_eq!(derived.factor, repeated.factor);

                let seed = reference::subkey(
                    &case.master_bytes,
                    b"vor.onion.identity.v2",
                    &material(case.group.as_bytes(), device.as_bytes(), &[]),
                );
                let expected = reference::blind(&reference::expand(&seed), &derived.factor);
                assert_eq!(derived.address.key(), &expected.public);
                assert_eq!(derived.expanded[..32], expected.scalar.to_bytes());
                assert_eq!(derived.expanded[32..], expected.prefix);
                assert_eq!(
                    derived.address.to_string(),
                    reference::address(&expected.public)
                );

                let tor = keymanip::blind_pubkey(
                    &tor_ed25519::PublicKey::from_bytes(derived.long_term.as_bytes()).unwrap(),
                    derived.factor,
                )
                .unwrap();
                assert_eq!(tor.as_bytes(), derived.address.key());
                let tor_secret = keymanip::blind_keypair(
                    &arti_keypair(&HostedKey::for_tests(&seed).expanded()),
                    derived.factor,
                )
                .unwrap();
                tor_prefixes.insert(tor_secret.to_secret_key_bytes()[32..].to_vec());

                let prefix: [u8; 32] = derived.expanded[32..].try_into().unwrap();
                assert_ne!(prefix, reference::expand(&seed).prefix);
                assert!(addresses.insert(derived.address), "address repeated");
                assert!(
                    prefixes.insert(derived.factor, prefix).is_none(),
                    "factor repeated"
                );
                long_terms.insert(*derived.long_term.as_bytes());
            }
            // Tor's own private blinding gives every epoch one prefix; ours does not.
            assert_eq!(tor_prefixes.len(), 1);
        }
        let distinct_prefixes: BTreeSet<_> = prefixes.values().collect();
        assert_eq!(
            distinct_prefixes.len(),
            prefixes.len(),
            "prefix repeated across factors"
        );
        for long_term in &long_terms {
            assert!(!addresses.iter().any(|a| a.key() == long_term));
        }
        assert_eq!(long_terms.len(), case.devices.len());
    }
}

/// Changing only the epoch number, the vault, or the device moves the address
/// even under one epoch secret.
#[test]
fn seeded_single_input_changes_move_the_address() {
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x6269_6e64_696e_6773);
    for _ in 0..CASES {
        let case = case(&mut rng);
        let (epoch, secret) = case.epochs[0];
        let device = case.devices[0];
        let base = derive(&case.master, case.group, device, epoch, secret);
        let variants = [
            derive(
                &case.master,
                case.group,
                device,
                epoch.wrapping_add(1),
                secret,
            ),
            derive(
                &case.master,
                GroupId::from_bytes(rng.random()),
                device,
                epoch,
                secret,
            ),
            derive(&case.master, case.group, case.devices[1], epoch, secret),
            derive(&case.master, case.group, device, epoch, rng.random()),
        ];
        for variant in variants {
            assert_ne!(variant.factor, base.factor);
            assert_ne!(variant.address, base.address);
            assert_ne!(variant.expanded[32..], base.expanded[32..]);
        }
    }
}

/// Invitation addresses are independent of each other and of the owner's
/// long-term and epoch keys.
#[test]
fn seeded_invitation_addresses_are_independent() {
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x696e_7669_7465);
    for _ in 0..CASES {
        let case = case(&mut rng);
        let owner = case.devices[0];
        let mut addresses = BTreeSet::new();
        for &(epoch, secret) in &case.epochs {
            addresses.insert(derive(&case.master, case.group, owner, epoch, secret).address);
        }
        let long_term = DeviceSecrets::derive(&case.master, case.group, owner)
            .public()
            .onion();
        addresses.insert(OnionAddress::try_from(*long_term.as_bytes()).unwrap());
        for _ in 0..4 {
            let bytes: [u8; 32] = rng.random();
            let seed = InvitationSeed::from_bytes(bytes);
            let first = DeviceSecrets::invitation_service(&case.master, case.group, owner, &seed);
            let second = DeviceSecrets::invitation_service(&case.master, case.group, owner, &seed);
            assert_eq!(*first.expanded(), *second.expanded());
            let expected = reference::expand(&reference::subkey(
                &case.master_bytes,
                b"vor.onion.invitation.v2",
                &material(case.group.as_bytes(), owner.as_bytes(), &bytes),
            ));
            assert_eq!(first.address().key(), &expected.public);
            assert_eq!(first.expanded()[..32], expected.scalar.to_bytes());
            assert!(
                addresses.insert(first.address()),
                "invitation address repeated"
            );
        }
    }
}
