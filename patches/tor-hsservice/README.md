# Onion services in memory, ending with their service, published reliably

Base: published tor-hsservice 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-hsservice`).
Upstream: https://gitlab.torproject.org/tpo/core/arti (0001 towards #1186).
Not yet submitted.

Apply 0001–0018 in order with `git am` from the stated base, after
`patches/tor-persist` 0001 and with `patches/tor-dirclient` 0001.
`vendor.patch` holds the normalized manifest's matching feature changes and
Arti's license files; `scripts/verify-vendor.py` rebuilds the vendored
package from the published crate and these files and compares it byte for
byte.

1. Keep replay logs in memory when the state does. An instance state held
   in memory has no raw subdirectories, so introduction points and
   proof-of-work seeds use in-memory replay logs (`ReplayLog::open` picks
   the backing; the existing `ReplayLog::new_ephemeral` gains its first
   caller), the expiry of replay-log files is skipped, and descriptors that
   directories reject are logged without being dumped to disk. A relaunch
   from the same in-memory state directory restores its introduction points
   with empty replay logs. `ipt_mgr::test::test_mgr_ephemeral_state` runs the
   introduction-point manager through a restart and an expiry on in-memory
   state and checks that only the test's own keystore is on disk.

2. End the PoW request thread with its service. Under `hs-pow-full`, every
   service starts one blocking thread that accepts and verifies
   introductions and expires old ones. It reads consensus parameters as it
   needs them (defaults until a directory arrives), so a service hosted on a
   client that has not bootstrapped starts at once. It ends when the service
   drops its sender of requests. Before this patch, every service started
   two threads that waited for a directory, and the expiry thread never
   ended, so a Tokio runtime holding an unbootstrapped service hung forever
   when dropped. `pow::v1::test::test_accept_thread_ends_with_the_service_without_netdir`
   and `pow::v1::test::test_requests_accepted_without_netdir` run the PoW
   receiver with a directory provider that never has a directory: the thread
   accepts requests and ends once the sender is dropped. Both deadlock on the
   published crate.

3. End the PoW manager's main loop with its service. The request thread
   drops a oneshot sender when it returns. The main loop, which rotates
   seeds and updates the suggested effort, races its work against that
   signal and returns, whether it is waiting for a directory or sleeping
   until the next rotation. Before this patch the loop never returned: each
   service it served kept its PoW manager alive and went on rotating seeds
   and storing PoW state after the service ended, so every relaunch added a
   task. `pow::v1::test::test_pow_manager_ends_with_the_service` and its
   `_without_netdir` variant launch a full PoW manager, end its service, and
   check that nothing keeps the manager alive. Both fail without this patch.
   With `hs-pow-full`, the crate's 50 library tests pass, and 41 pass without
   it. The `time_store` doctest fails with or without the patch when the
   package is tested alone.

4. Expose publication shutdown completion. The handle becomes finished only
   after the publisher and every in-flight upload release their shared
   lifetime. Closing the service interrupts the publisher even while it
   awaits a directory. Vor reserves the identity until this completes,
   including across nickname changes. Regression coverage is in
   `vor-onion`'s real-adapter unit tests.

5. Schedule dirty descriptor rings independently of clean periods. A
   reupload timer dirties only its own ring, but the upload loop stopped at
   the first clean period, so a clean earlier ring could starve a later
   dirty one. Each period with dirty destinations now gets its own upload
   job; a clean ring produces none.
   `a_clean_period_cannot_starve_a_later_dirty_ring` and
   `only_dirty_destinations_get_upload_jobs_and_clean_periods_get_none`
   cover it.

6. Let an embedder wait for every key writer of a service. `KeyWriterScope`
   is the lifetime of every service task that can write to its key manager:
   the introduction-point manager, the publisher and its uploads. It is
   passed to the service builder before launch, so tasks of a partially
   failed launch are tracked too, and `KeyWritersShutdown` observes when all
   of them have ended. An embedder that restarts a client on the same
   keystore waits for it before exposing the new client. Holding an extra
   clone can delay shutdown, never fake it. Pairs with `arti-client` 0008;
   Vor's coverage is `vor-onion`'s drain tests (`real/drain_tests.rs`).

7. Refresh publication on late microdescriptors, not just new consensuses.
   Preserve successful uploads when directory selection changes: each lookup
   must search the entire previous selection, rather than consuming a shared
   iterator. The event-driven regression starts with a usable but incomplete
   directory, delivers the missing relay under `NewDescriptors`, and verifies
   exactly one new upload. A repeated notification causes no extra uploads.
   Before the event fix it remained at eight uploads; with only that fix it
   unnecessarily repeated all eight; with both fixes it reaches nine. This
   complements `tor-netdir` 0001. It has no real-network evidence of its own
   yet beyond Vor's Kind/Tor gate.

8. Keep per-directory results across partial upload batches. A newly
   selected directory's failure must not discard successes at unchanged
   directories and falsely report the service unreachable. Results are
   replaced by relay identity, ignoring older revision counters. The
   regression first reproduces `DegradedUnreachable` instead of
   `DegradedReachable`, then checks recovery, duplicate-free replacement and
   stale-result handling.

9. Retry exhausted transient upload batches after 60–120 seconds, without
   restarting the service or renewing successful destinations. A typed timer
   distinguishes recovery from the normal 60–120 minute refresh. At most one
   pending timer of each kind is kept per period, the earlier refresh
   deadline is preserved, and a retry is ignored once every destination has
   recovered. Fatal and internal errors do not receive this faster schedule.
   The simulated publisher first exhausts its upload budget, then restores
   the directories: the old code makes no recovery upload, while the patch
   recovers within two minutes and makes no further upload on a stale retry.
   Separate coverage checks that clean destinations stay clean during
   recovery.

10. Serialize each period's descriptor upload batches, including slow
    batches that outlive the normal publication rate limit. Changes during an
    upload stay dirty and trigger a follow-up batch. An HTTP 400 ends retries
    of that identical descriptor; the failed destination is retried with a
    fresh descriptor on the ordinary retry schedule. Tor uses this response
    for stale or equal revision counters as well as invalid descriptor
    encoding, so it is not evidence of one universal cause. Routine refresh
    scheduling preserves the current reachability state; actual failures
    still update it. Publisher regressions cover overlapping batches, changed
    state during an upload, rejection handling and refresh status.

11. Report accepted descriptors as they arrive, before slower directories
    finish retrying. A typed success event updates reachability without
    releasing the period's exclusive batch; final completion keeps
    responsibility for retry timers and queued changes. The asynchronous
    regression first reproduces a hidden success (`Bootstrapping` while other
    directories had accepted), then passes with streamed success reporting. A
    separate regression checks that reporting success cannot release a batch
    or discard a queued update.

12. Cancel obsolete upload batches when descriptor inputs change, keeping
    exclusive ownership until the upload task acknowledges cancellation. The
    replacement goes through the existing rate limit, without charging empty
    attempts that wait for cancellation. The asynchronous test changes
    introduction-point inputs while every directory is retrying and observes
    a new revision at the HTTP stream boundary before the old batch's
    five-minute retry budget.

13. Require an accepted upload at a directory current clients actually query
    before reporting current-ring reachability. The store spread includes
    extra backup directories outside the fetch spread; success only at those
    backups previously reported a reachable service that current clients
    could not find. An enum distinguishes current fetch destinations from a
    secondary period. The regression uses the real directory selection, fails
    with backup-only publication, and verifies recovery when a current fetch
    destination accepts. This changes status reporting, not Tor routing,
    retry timing or deadlines.

14. Track accepted revision ordering per directory. Descriptors for separate
    destinations are built independently and can complete out of order. A
    later revision accepted elsewhere must not leave a successful destination
    dirty and trigger needless recovery uploads. The period-wide revision
    high-water mark goes; stale-result rejection for the same destination and
    cancellation for changed descriptor inputs stay. The regression
    reproduces unnecessary retries after reversed completions and checks that
    an older result cannot clear newer work for its own directory.

15. Confirm rejected duplicates by reading back the exact descriptor through
    the same directory, inside the existing attempt timeout (with the circuit
    correction in 0016). A directory can store a descriptor but lose its
    acknowledgement, then reject the retried revision with HTTP 400.
    Read-back success requires byte-for-byte equality, not merely an equal
    revision; mismatched, missing, truncated or oversized replies keep the
    original failure and recovery schedule. The response bound is the
    uploaded descriptor's own size, and read-back puts no descriptor in logs.
    A simulated lost acknowledgement followed by rejection reproduces the
    former false failure; negative cases ensure other replies cannot
    establish publication. The manifest enables tor-dirclient's `hs-client`
    request support for this bounded verification (in `vendor.patch` for the
    normalized manifest).

16. Give read-back its own guarded download circuit. Upload circuits allow
    only eight incoming cells by default; reusing one for a full descriptor
    violates that anti-tagging budget. Read-back uses the existing
    client-directory circuit port, which applies the consensus download limit
    and a guarded stem, targeting exactly the rejecting directory. It
    launches only after a rejection and keeps the existing total attempt
    timeout; neither circuit's cell limit changes. The regression uses a
    descriptor larger than the upload allowance, separates upload and download
    tunnels, asserts that ordinary failures start no read-back circuit, and
    fails when the upload circuit is reused.

17. Match descriptor upload and duplicate-confirmation HTTP response limits
    to the existing adaptive attempt deadline. Requires `tor-dirclient` 0001.
    The backoff controller still bounds the complete attempt and the overall
    retry period; no admission or test deadline changes. The mock-runtime
    regression fails at the nested 10 s limit before this patch, then accepts
    12 s POST replies and 12 s confirmation replies inside the same 30 s
    attempt. All 28 publisher tests pass, including exact-byte confirmation
    and oversized-reply refusal.

This dependency source keeps its upstream MIT OR Apache-2.0 license.

18. Store timer reference seconds and future offsets directly as signed and
    unsigned integers in every serialization format. The old calendar and
    duration string parsers are removed, including their implicit fractional
    truncation; there is no compatibility decoder. Clock-skew and restart
    arithmetic remain unchanged. Duration diagnostics use the standard library;
    Jiff is only a development dependency for test dates. Numeric boundary and
    rejection tests accompany the existing restart/clock-skew test in
    `time_store::test`. The introduction-point identifier keeps its existing
    hex/array serialization through local implementations and its checked hex
    parser, replacing its use of the former shared string macro. The isolated
    library suite with `hs-pow-full` passes: 65 tests, 2 upstream ignored.
    Integrated networked application Clippy also passes with `-D warnings`.
