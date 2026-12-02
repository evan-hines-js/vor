# Arti client whose dormant mode builds no circuits and whose state can stay in memory

Base: published arti-client 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/arti-client`).
First written against 0.42.0 (`5ca5f44d215e06f3ec4ece47d9586f6c6f474267`);
0.48.0 still builds the pool's tasks without handing them to the dormancy
monitor, so both commits were re-applied unchanged.
Upstream: https://gitlab.torproject.org/tpo/core/arti. Not yet submitted.

Apply with `git am` from the stated base, in this order: arti-client 0001,
tor-circmgr 0001, arti-client 0002, tor-dirmgr 0001, tor-persist 0001,
tor-hsservice 0001, arti-client 0003, tor-dirmgr 0002, arti-client 0004,
tor-persist 0002, arti-client 0005, 0006 and 0007, tor-hsservice 0002–0006,
arti-client 0008 and 0009 (each from `patches/<crate>`). `vendor.patch` adds Arti's
`LICENSE-MIT` and `LICENSE-APACHE` from the same commit, since the published
package ships no license files; `scripts/verify-vendor.py` rebuilds the
vendored package from the published crate and these files and compares it
byte for byte.

1. Suspend the onion circuit pool's tasks in dormant mode.
   `TorClient::create_inner` launched the `HsCircPool` background tasks but
   discarded their task handles, so `DormantMode::Soft` never reached them
   and the pool kept building preemptive onion circuits. The handles now join
   `periodic_task_handles`.
2. Make dormant mode hold for running tasks and the onion circuit pool.
   The dormancy monitor only cancelled each task's pending firing; a task
   running at that moment rescheduled itself when it finished. It now also
   suspends the schedules, and resumes them on waking, and it tells the
   onion circuit pool, so a refill already under way stops before its next
   attempt.

3. Keep onion-service state in memory with `storage.memory_only`. The
   option gives every onion service the client launches an in-memory
   state directory (`patches/tor-persist`), so nothing is written under
   `state_dir/hss`. It cannot change on a running client. The upstream
   commit also documents the option in `crates/arti`'s example
   configuration, which is not part of this package.

4. Keep the directory cache in memory with `storage.memory_only`. The
   client opens its directory store with `DirMgrConfig::cache_in_memory`
   (`patches/tor-dirmgr` 0002), so nothing is written under `cache_dir`
   and each start downloads a fresh directory. Apply after
   `patches/tor-dirmgr` 0002.

5. Let an embedder keep the client's state in a JSON store.
   `TorClientBuilder::state_store` gives the client a
   `tor_persist::JsonStore` for its guards, vanguards and circuit timeouts
   (`patches/tor-persist` 0002) instead of `FsStateMgr`'s files; with
   `storage.memory_only` and no store, that state lives in memory. Neither
   takes `state.lock`. With `storage.memory_only` the pluggable-transport
   state directory is not created up front; `tor-ptmgr` creates a
   transport's own subdirectory when it launches one. Apply after
   `patches/tor-persist` 0002.

6. Reuse discovery credential identities across onion retries. Arti's HS
   connector keys its state by the identity of `HsClientSecretKeys`; rebuilding
   that handle on every connect discards reuse even when the secret is unchanged.
   Cache one handle per service and check its public key against the keystore on
   every lookup. Replacement or removal creates a different credential state.
   `clear_cached_service_discovery_keys` drops these additional handles when an
   embedder ends a session; it does not revoke existing streams or attempts.
   Vor separately revokes those and gives the next start fresh isolation.
   Regression `discovery_retries_keep_the_same_circuit_cache_identity` fails
   before the patch and passes after it, covering reuse, replacement, removal,
   and explicit clearing. It runs without contacting Tor. Public-Tor validation
   of the patched client is still pending; this does not explain every HSDir 400.

7. Allow a connection to disable service discovery credentials explicitly.
   The choice lives in StreamPrefs and bypasses the keystore, including after
   bootstrap waits or concurrent key installation/rotation. Checking for an
   empty keystore before connecting was insufficient because the eventual read
   happened later. The regression reproduces that schedule and verifies an
   empty credential set; normal connections retain cache reuse. Vor uses this
   policy for public invitations and external Tor connections.

8. Let an embedder wait for every key writer of a launched service.
   `launch_onion_service_tracked` and `launch_onion_service_with_hsid_tracked`
   also return the service's `KeyWriterScope` (`tor-hsservice` 0006), so an
   embedder that restarts a client on the same keystore can wait until every
   task that writes the service's keys has stopped before it exposes the new
   client. Vor's coverage is `vor-onion`'s drain tests
   (`real/drain_tests.rs`).

Vor puts a vault's Tor client into `DormantMode::Soft` when the vault locks.
With the published crate the public-Tor gate
(`crates/vor-onion/tests/tor_restart.rs`) counted 5 to 7 new circuits in the
95 s after locking; with 0001 alone, 4 (retries of a refill begun before the
lock); with the whole series, none.

This dependency source keeps its upstream MIT OR Apache-2.0 license.

9. Replace Humantime timestamp diagnostics with Jiff, falling back to the
   native SystemTime representation outside Jiff's calendar range. This keeps
   required/recommended protocol decisions independent of timestamp formatting.
   Startup retry durations use their standard debug representation, and the
   unused humantime-serde dependency is removed. Integrated networked app
   Clippy passes; both isolated protocol-status tests pass, including the
   out-of-calendar-range diagnostic regression.
