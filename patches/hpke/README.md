# HPKE provider patches

Base: published hpke-rs 0.8.3, libcrux commit
`ba253df469d83ff57f7bf2b94a17547fbb49f862`.
Upstream: https://github.com/celabshq/libcrux.git, under
`crates/protocols/hpke`. Apply this series with `git am` from the stated base.

1. `bdef2afec` (local, unsigned; not pushed): random-provider injection. Adds
   `HpkeRustCryptoPrng::from_rng` and `from_seed`, for the generator that
   0.8's own `Hpke::new_with_rng` takes.
   Existing constructors retain secure entropy defaults. No test-only
   deterministic randomness feature is enabled in production. The algorithms
   are unchanged.
2. Optional curve KEMs (not yet submitted). `hpke-rs-rust-crypto` gains
   default-on `p256`, `p384`, and `k256` features. With a curve's feature
   off, `supports_kem` rejects its KEM and every operation returns the error
   it returns for an unknown KEM; DH-KEM(X25519) is always built. Vor builds
   none of them (through `openmls_rust_crypto` without `nist-curves`; see
   `../openmls`), so the elliptic-curve 0.13 stack and crypto-bigint 0.5
   leave the dependency graph. The added `kem_features` test passed with
   default features, with none, and with `p256` alone.
3. Optional fast key erasure in `HpkeRustCryptoPrng` (not yet submitted):
   a `fast-key-erasure` feature, off by default, which Vor turns on through
   `openmls_rust_crypto`'s feature of the same name. Every draw, KEM key
   generation included, ends by re-keying the ChaCha20 stream from its own
   next 32 bytes, so the state left in memory cannot regenerate an
   ephemeral secret it produced, and `Zeroize` overwrites the stream's
   key. Equal seeds still give equal output; without the feature output is
   unchanged. The added `prng_key_erasure` test models the construction;
   written against the vendored sources and not yet run in an upstream
   checkout.

The `injected_rng` integration test passed against the normalized 0.7.0 packages
with patched sources. It checks same-seed replay, advancing streams, different
seeds, and successful decryption. OpenMLS's provider replay tests also exercise
this patch through real MLS operations. This is not a claim that the whole
libcrux monorepo test suite was run.

Normal Vor builds select vendored packages through Cargo overrides. Keep this
patch independent of application policy so it can be submitted upstream.
These dependency sources retain their upstream MPL-2.0 license.
