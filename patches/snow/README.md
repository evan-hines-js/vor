# snow handshake wiping and ML-KEM hybrid forward secrecy

Base: published snow 0.10.0, snow commit
`4bb43f50370bdb3e8b1b57814ac662864db2704f`.
Upstream: https://github.com/mcginty/snow (repository root).
Not yet submitted.

Apply with `git am` from the stated base.

1. An optional `zeroize` feature, off by default, that wipes handshake
   secrets. `SymmetricStateData` is `Clone` instead of `Copy` and wipes
   its chaining key and handshake hash on drop, so the live state and each
   `write_message`/`read_message` checkpoint are wiped. `mix_key`,
   `mix_key_and_hash` and `split` wipe their HKDF outputs and cipher keys;
   the default `Hash::hmac`, `Hash::hkdf` and `Cipher::rekey` wipe their
   intermediates; DH outputs and `dangerously_get_raw_split`'s HKDF outputs
   are wiped after use. The feature lives in one module, `src/wipe.rs`;
   without it every wipe is a no-op. The added
   `chaining_key_and_hash_are_wiped_on_drop` unit test runs with the
   feature. Written against the vendored sources and not yet run in an
   upstream checkout.

2. The hfs extension gains `KemChoice::MlKem768` (`MLKEM768` in protocol
   names) for a caller's `CryptoResolver` to supply; the default resolver
   supplies none. `Kem::generate` returns `Result` like `Dh::generate`,
   and `Kem::encapsulate` takes the handshake's `Random`, so a KEM draws
   all its randomness from the handshake and a seeded handshake replays
   exactly. The KEM shared-secret buffers are wiped after they are mixed.
   The added `test_IKpsk0hfs_caller_kem_session` test runs an
   `IKpsk0+hfs` handshake under a stand-in KEM.
3. With `zeroize`, the pre-shared-key slots are wiped: they live in a
   `Psks` type that wipes them on drop, each PSK token mixes its key by
   reference, and the Builder's and `set_psk`'s copies are wiped. The added
   `psk_slots_are_wiped_on_drop` unit test runs with the feature.

Patches 2 and 3 are written against the vendored sources and not yet run
in an upstream checkout; run the vendored tests with
`--features zeroize,hfs`.

Vor turns on `zeroize` and `hfs`. The patches leave the default resolver's primitives
as they are: their keys (`Dh25519`, `CipherChaChaPoly` and the rest) are not
wiped. Vor supplies its own X25519, ChaCha20-Poly1305 and entropy through
`CryptoResolver` (`crates/vor-crypto/src/noise.rs`), and uses snow's
BLAKE2s, whose `blake2` 0.10 state has no wiping. Vor supplies its own ML-KEM-768 the same way.

These dependency sources retain their upstream Apache-2.0 OR MIT license.
