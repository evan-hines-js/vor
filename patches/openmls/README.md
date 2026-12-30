# OpenMLS provider patches

Base: OpenMLS 0.10.0 (`openmls_traits`, `openmls_rust_crypto`,
`openmls_basic_credential` and `openmls_memory_storage` 0.7.0), tag `v0.10.0`,
commit `b6ba93c45caede1161d2397e1d346b819ba53d1c`.
Apply this series with `git am` from that revision. These dependency-only commits
are local, unsigned, and have not been pushed. They contain no Vor policy.
First written against 0.9.0 (`3a3e35de3feeca8f6605143c464d5452ae584d43`).

0.10.0 does what three of the former patches did, so they are gone:

- Key-package lifetimes at the caller's time, and commits applied whatever the
  receiver's clock reads: `LeafNodeLifetimePolicy::VerifyAt` and `Skip`, which
  every builder and `process_message_with_lifetime_policy` take. Vor passes
  its provider's time to each (`Provider::lifetimes` in `vor-crypto`).
- Member-specific proposals in leaf order: OpenMLS keeps them in a `BTreeMap`.

1. `a257b9f3`: provider timestamps for epoch-secret retention. Adds
   `OpenMlsClock` and `OpenMlsProvider::clock()`, with the system's clock as
   the default. Persisted MLS state now replays with controlled time,
   including creation and epoch changes.
2. `2ae98f96`: supplied entropy throughout RustCrypto. Adds `with_rng` and
   `with_crypto`; HPKE receives advancing child streams from the supplied RNG.
   Requires the HPKE patch in `../hpke`. Default constructors retain OS entropy.
3. Fixed-order update-path encryption. Path secrets are derived and sealed
   sequentially instead of on rayon threads, so every draw from the supplied
   RNG lands on the same ciphertext in every run; the `rayon` dependency is
   removed. Vor's `crates/vor-vault/tests/mls_determinism.rs` covers it.
   Upstream plan: propose an OpenMLS `parallel` cargo feature (on by
   default) so deterministic callers can turn rayon off without a patch.
4. Optional NIST curves. `openmls_rust_crypto` and `openmls_basic_credential`
   gain a default-on `nist-curves` feature for ECDSA P-256/P-384 and, in the
   provider, DH-KEM(P-256)/(P-384) of `hpke-rs-rust-crypto` (requires the
   second patch in `../hpke`). Without it, the P-256 ciphersuite and the
   post-quantum ciphersuites signed with ECDSA are unsupported, and ECDSA
   key generation, signing, and verification return
   `UnsupportedSignatureScheme`. ML-DSA and the `experimental` HPKE KEMs come
   only with `draft-ietf-mls-pq-ciphersuites`. Vor turns `nist-curves` off;
   `crates/vor-crypto/tests/security_invariants.rs` pins the result. The
   added `curve_features` and `ecdsa_keys_exist_exactly_when_the_nist_curves_are_built`
   tests passed with and without the feature.
5. `RustCrypto::fill_bytes` writes the stream's next bytes into the
   caller's buffer, with no intermediate vector; `random_array` and
   `random_vec` share it. Output is unchanged. Covered by the added
   `fill_bytes_writes_the_next_draw_into_the_callers_buffer` test.
6. Optional fast key erasure (`fast-key-erasure` feature, off by default;
   Vor turns it on). Every draw, signature key generation included, ends by
   re-keying the ChaCha20 stream from its own next 32 bytes, so the state
   left in memory cannot regenerate any earlier output. Equal seeds still
   give equal output, so seeded replay holds. The feature turns on the
   same erasure in `hpke-rs-rust-crypto` and requires `../hpke` 0003. The
   added `each_draw_rekeys_the_stream_from_its_own_output` test models the
   construction.
7. Optional wiping in `openmls_memory_storage` (`zeroize` feature, off by
   default; Vor turns it on). Values are stored as `Zeroizing<Vec<u8>>`
   (the public `StoredValue` alias), so each is wiped when overwritten,
   deleted, or dropped with the storage; lists rewritten in place are
   wiped first. Keys, which are identifiers, are not wiped. Independently
   of the feature, keys and values serialize into buffers of exactly their
   length, byte-identical to `serde_json::to_vec`. The package
   carries OpenMLS's MIT `LICENSE`.

Controlled callers must give OpenMLS a lifetime policy and construct lifetimes
at their provider's time: its defaults read the system's clock. The optional
extension-draft app-data staging API still uses system time; Vor does not enable
that feature.

Validation on 2026-12-29, on macOS with Rust 1.101.0: `verify-vendor.py`
rebuilds the vendored copy from the release and these patches byte for byte,
and Vor's own crypto, vault and workspace tests and simulations pass against
it. OpenMLS's own test suite was not run with these patches on 0.10.0.

Use Cargo path overrides for all three patched HPKE packages when testing the
upstream checkout. The portable patch files are the durable source artifacts;
normal Vor builds use `vendor/`, never temporary checkout paths.

Vor integration tests exercise invitation expiry, restart, membership removal,
storage failures, and seeded cryptographic replay. Upstream results alone do not
prove those application contracts or the desktop walkthrough.
