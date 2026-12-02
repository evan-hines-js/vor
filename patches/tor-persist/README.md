# State that can live in memory or in the embedder's own store

Base: published tor-persist 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-persist`).
Upstream: https://gitlab.torproject.org/tpo/core/arti (towards #1186,
ephemeral operation). Not yet submitted.

Apply with `git am` from the stated base, before `patches/tor-hsservice`
0001, which uses it.

1. Let a state directory live in memory. `StateDirectory::new_ephemeral`
   keeps each instance's storage items, its lock and its modification time
   in process memory, shared by the directory's clones, and writes nothing
   to the filesystem. Purging and expiry work as on disk.
   `InstanceStateHandle::raw_subdir` returns `None` for an in-memory
   instance, so every caller states what it keeps in memory instead.

2. Add a `StateMgr` over an embedder-supplied JSON store.
   `JsonStoreStateMgr` keeps each state key (`guards`, `vanguards`,
   `circuit_timeouts`) as one JSON document in a `JsonStore` the embedding
   program provides, and writes nothing to the filesystem itself. Its lock
   excludes only its own clones; exclusive use of the store across processes
   is the embedder's. `MemoryJsonStore` keeps the documents in memory, and
   `wait_for_unlock` resolves when the last clone drops, as `FsStateMgr`'s
   does. Apply after `patches/arti-client` 0004; `patches/arti-client` 0005
   uses it. Tests are in `src/json_store.rs`.

Vor launches every onion service with an in-memory state directory, so the
introduction-point records, replay logs and proof-of-work seeds Arti keeps
for a running service never reach the disk. Its Tor adapter gives each
client a `JsonStore` that publishes guard and vanguard records to the vault,
which seals them, and keeps circuit timeouts in memory.

The vendored package is the published crate with `src` replaced by the
patched upstream sources, plus Arti's license files from the same commit.
Patch 0001's tests (`test_ephemeral_api`, `test_ephemeral_purge`) are in
`src/state_dir.rs`. This dependency source retains its upstream MIT OR
Apache-2.0 license.
