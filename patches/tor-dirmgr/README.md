# Directory manager that accepts the fixed SQLCipher and can cache in memory

Base: published tor-dirmgr 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-dirmgr`).
Upstream: https://gitlab.torproject.org/tpo/core/arti. Not yet submitted.

1. Accept rusqlite 0.41 and 0.42. Arti 0.48 caps rusqlite below 0.41.
   rusqlite 0.42 (libsqlite3-sys 0.40, `sqlcipher-src` 420.0.0) is the first
   release whose bundled SQLCipher, 4.20.0, is built on SQLite 3.54.1, which
   fixes RUSTSEC-2026-0459 (SQLite commit
   `e5bf119821f25be1d7f10ef0a2edbe175289166e`). Only one `libsqlite3-sys` can
   provide the `sqlite3` link name, so Arti's directory cache links the same
   SQLCipher as Vor's stores. The cache compiles and runs unchanged against
   0.42.

2. Let the directory cache live in memory. `DirMgrConfig::cache_in_memory`
   opens the store as an in-memory SQLite database whose blobs (consensus
   documents) are kept in a map, with their save times standing in for file
   modification times. Blob reads, writes, rollbacks, expiry and the
   unreferenced-blob sweep go through one `Blobs` type for both backings.
   The in-memory store needs no lock file and writes nothing; the setting
   cannot change on a running client. Tests: `in_memory_blobs`,
   `in_memory_consensus`, `in_memory_config_writes_nothing` in
   `src/storage/sqlite.rs`. Apply after `patches/tor-hsservice` 0001.

`crates/vor-vault/src/store/tests/sqlite_engine.rs` checks the linked engine's
versions and replays the crafted page-size-mismatch WAL.

The vendored package is the published crate with the `rusqlite` bound
widened in `Cargo.toml` and `Cargo.toml.orig`, `src` replaced by the
patched upstream sources, and Arti's license files from the same commit.
Drop the first patch once a published tor-dirmgr accepts rusqlite 0.42. This dependency source retains its upstream MIT OR Apache-2.0
license.

3. Remove Humantime and unused humantime-serde dependencies. Directory retry
   delays use native Duration diagnostics and bridge downloads log their
   optional conditional-request timestamp as a structured field. HTTP request
   timestamps and scheduling are unchanged. Integrated networked application
   Clippy passes with `-D warnings`.
