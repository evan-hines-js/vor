# OpenMLS provider patches

Base: OpenMLS 0.9.2 (`openmls_traits`, `openmls_rust_crypto` and
`openmls_basic_credential` 0.6.0), tag `v0.9.2`, commit
`8a8f83b4b61fc45f28facec25e914992b3465de6`.
Apply this series with `git am` from that revision. These dependency-only commits
are local, unsigned, and have not been pushed. They contain no Vor policy.
First written against 0.9.0 (`3a3e35de3feeca8f6605143c464d5452ae584d43`).
On 0.9.2, which splits verified-message processing out of
`process_unverified_message` to apply sender-ratchet updates only after
success, 0005 passes the lifetime policy through the new
`process_verified_message`; the others re-applied unchanged. 0.9.2 removes the
unused imports itself, so the former 0007 ("Remove unused imports") is dropped
and the former 0008 is now 0007.

1. `934cc1de`: provider-controlled key-package validation time. Adds
   `OpenMlsClock`, secure system defaults, and clock-aware construction and
   validation APIs. Incoming proposals and commits use the provider clock.
   Unavailable time and expiry overflow fail closed.
2. `a257b9f3`: provider timestamps for epoch-secret retention. Persisted MLS
   state now replays with controlled time, including creation and epoch changes.
3. `2ae98f96`: supplied entropy throughout RustCrypto. Adds `with_rng` and
   `with_crypto`; HPKE receives advancing child streams from the supplied RNG.
   Requires the HPKE patch in `../hpke`. Default constructors retain OS entropy.
4. Fixed-order update-path encryption. Path secrets are derived and sealed
   sequentially instead of on rayon threads, so every draw from the supplied
   RNG lands on the same ciphertext in every run; the `rayon` dependency is
   removed. Vor's `crates/vor-vault/tests/mls_determinism.rs` covers it.
   Upstream plan: propose an OpenMLS `parallel` cargo feature (on by
   default) so deterministic callers can turn rayon off without a patch.
5. Caller-selected key-package lifetime policy for incoming messages.
   `MlsGroup::process_message_with_lifetime_policy` takes a
   `LeafNodeLifetimePolicy`; `Skip` still requires each Add proposal's key
   package to carry a lifetime and keeps every other check, but does not
   compare it with the receiver's clock. `process_message` verifies as before.
   Vor's `crates/vor-vault/tests/key_package_lifetime.rs` covers it.
6. Optional NIST curves. `openmls_rust_crypto` and `openmls_basic_credential`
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
7. Member-specific proposals in leaf order. `ProposalQueue::filter_proposals`
   gathered each member's update or remove in a `HashMap` and committed them
   in its per-run iteration order, so a commit of several members' updates
   differed between equal-seed runs. A `BTreeMap` keyed by leaf fixes the
   order. Vor's `crates/vor-vault/tests/mls_determinism.rs` covers it with a
   batch of key refreshes; the vault world found it as a replay divergence
   once sweeps queued refreshes from several members into one batch.
8. `RustCrypto::fill_bytes` writes the stream's next bytes into the
   caller's buffer, with no intermediate vector; `random_array` and
   `random_vec` share it. Output is unchanged. Covered by the added
   `fill_bytes_writes_the_next_draw_into_the_callers_buffer` test.
9. Optional fast key erasure (`fast-key-erasure` feature, off by default;
   Vor turns it on). Every draw, signature key generation included, ends by
   re-keying the ChaCha20 stream from its own next 32 bytes, so the state
   left in memory cannot regenerate any earlier output. Equal seeds still
   give equal output, so seeded replay holds. The feature turns on the
   same erasure in `hpke-rs-rust-crypto` and requires `../hpke` 0003. The
   added `each_draw_rekeys_the_stream_from_its_own_output` test models the
   construction.
10. Optional wiping in `openmls_memory_storage` (`zeroize` feature, off by
    default; Vor turns it on). Values are stored as `Zeroizing<Vec<u8>>`
    (the public `StoredValue` alias), so each is wiped when overwritten,
    deleted, or dropped with the storage; lists rewritten in place are
    wiped first. Keys, which are identifiers, are not wiped. Independently
    of the feature, keys and values serialize into buffers of exactly their
    length, byte-identical to `serde_json::to_vec`. This patch is written
    against the published 0.6.0 sources (OpenMLS
    `3a3e35de3feeca8f6605143c464d5452ae584d43`, `memory_storage/`), which
    0.9.2 depends on; the package carries OpenMLS's MIT `LICENSE`.

Patches 8–10 were written against the vendored sources and not yet run in
an upstream checkout.

Controlled callers must explicitly construct group lifetimes with their provider
clock: configuration defaults continue to use system time. Standalone APIs retain
system defaults and expose clock-aware alternatives. The optional extension-draft
app-data staging API still uses system time; Vor does not enable that feature.

Validation in the isolated upstream checkout:

- `cargo test -p openmls --lib`: 297 passed, 3 ignored.
- `cargo test -p openmls --test provider_clock`: 2 passed, including exact wire
  transcripts and canonical persisted-state replay across seeded worlds.
- `cargo test -p openmls_rust_crypto --test entropy_provider`: 2 passed, covering
  stream advancement, replay, different seeds, and secure defaults.
- `cargo test -p openmls --test nested_extension_stack_overflow --test
  nested_ratchet_tree_recursion` (0.9.2's own security regressions): 4 and 4
  passed.

Use Cargo path overrides for all three patched HPKE packages when testing the
upstream checkout. The portable patch files are the durable source artifacts;
normal Vor builds use `vendor/`, never temporary checkout paths.

Vor integration tests exercise invitation expiry, restart, membership removal,
storage failures, and seeded cryptographic replay. Upstream results alone do not
prove those application contracts or the desktop walkthrough.
