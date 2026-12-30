# keepass hardening for untrusted files

Base: published keepass 0.18.14, keepass-rs commit
`d9f0a4d9eb33800e84193e6b2d6772e594448b41` (tag `v0.18.14`).
Upstream: https://github.com/sseemayer/keepass-rs (repository root).
Not yet submitted.

Apply with `git am` from the stated base. Each patch stands on its own as
an upstream pull request; 0005 changes public KDF types and 0006 changes public timestamp types;
each can be offered separately.

1. Refuse malformed headers, timestamps and history instead of panicking.
   Short numeric header and variant dictionary entries, short or
   out-of-range Base64 timestamps, history versions with their own UUID or
   their own history: each panicked, and each is now a typed error or, for
   history inside history, ignored. Untrusted lengths use `checked_add`.
2. Bound decompressed size and XML nesting when opening a database.
   `Database::parse_with_limits` takes `OpenLimits`: the decompressed
   payload (default 1 GiB) and XML depth (default 64, which fits a 2 MiB
   stack unoptimized) are checked before they can exhaust memory or
   overflow the stack; past either, `DatabaseOpenError::Limit`.
3. Add a `zeroize` feature that wipes key material and plaintext buffers.
   One alias, `Secret<T>` in `src/secret.rs`, is `Zeroizing<T>` with the
   feature and `T` without. Key elements, derived keys, cipher keys and
   state, the inner stream key, decrypted and decompressed buffers are
   wiped on drop; the KDBX4 XML is drained in place, the XML deserialized
   from the borrowed slice, protected values decrypted into their strings
   without a second copy, and header attachments moved instead of cloned.
4. Let applications wipe an opened database with the zeroize feature.
   `Database` and the types it holds implement `Zeroize`, reaching history
   versions, attachments, custom data, auto-type and metadata.
5. Derive Argon2 keys with RustCrypto's argon2. The working memory is the
   caller's `Secret` buffer (`hash_password_into_with_memory`), reserved
   with `try_reserve_exact`; out-of-range parameters are errors instead of
   truncated. Lanes run in turn, not in threads.

With the patches, the crate's own `cargo test --features save_kdbx4` and
`--features save_kdbx4,zeroize` pass (lib 71 tests with the feature, 69
without, plus every integration test, including those that open
KeePassXC-written Argon2d and Argon2id databases), and
`cargo clippy --lib` adds no warning. Vor enables `zeroize`, sets its own
limits (`crates/vor-app/src/keepass.rs`), and wipes each opened database on
drop. `crates/vor-app/tests/keepass.rs` imports a gzip bomb and a database
nested 80 deep, and `fuzz/fuzz_targets/keepass.rs` opens arbitrary bytes.

These dependency sources retain their upstream MIT license.

6. Replace unmaintained Chrono with Jiff civil timestamps. KDBX dates keep
   their timezone-free second precision, epoch and checked arithmetic. Explicit
   defaults retain 1970 rather than Jiff’s year-zero default. Regression tests
   cover years 1, 1970 and 9999 in both textual and binary encodings.

7. Complete default implementations for strict lint validation: the existing
   no-obfuscation default is derived, and ID defaults call their existing
   random-ID constructors. No lint suppression is added.
