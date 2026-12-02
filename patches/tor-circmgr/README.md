# Circuit lifetime and timeout learning

Base: published tor-circmgr 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-circmgr`).
First written against 0.42.0; re-applied unchanged.
Upstream: https://gitlab.torproject.org/tpo/core/arti. Not yet submitted.

Apply with `git am` from the stated base, after `patches/arti-client` 0001;
`patches/arti-client` 0002 builds on it.

1. Let the onion circuit pool go dormant. `HsCircPool::set_dormant` stops the
   background launcher: it skips its iterations and ends a refill already
   under way before the next attempt, instead of retrying until the pool is
   full. Waking fires the launcher so the pool refills at once.

A suspended task schedule stops the launcher only between iterations, and a
refill begun before a vault locked kept retrying failed circuits. See
`patches/arti-client` for the measurements.

The vendored package is the published crate with `src/hspool.rs` replaced by
the patched upstream file, plus Arti's license files from the same commit.
This dependency source retains its upstream MIT OR Apache-2.0 license.

2. Preserve the slow tail when learning circuit build times. A fast initial
   sample can make the estimated close deadline shorter than a later usable
   circuit's build time. Destroying it before observing its completion censors
   the tail and reinforces the short estimate. Apply the consensus
   `cbtinitialtimeout` floor to the background measurement/close window, as
   required by [Tor's timeout-learning specification](https://spec.torproject.org/path-spec/learning-timeouts.html).
   The learned usage deadline returned to the caller is unchanged. Invalidate
   cached estimates when consensus parameters change so the floor follows them.
   The mock-runtime regression trains on fast circuits, times out the caller,
   then requires a slower measurement to finish and influence the next estimate.
   It fails before this patch. Separate coverage checks consensus floor changes
   and an unchanged usage deadline; all 77 circuit-manager tests pass.

Patch 0002 also modifies `src/build.rs` and `src/timeouts/pareto.rs`.

3. Use the close window for an extension of an already-established onion
   circuit stem. Fast three-hop samples can otherwise reduce the final-hop
   deadline below one second and repeatedly kill usable directory circuits.
   This follows the distinction in C Tor's `cannibalized_cutoff` (see
   [circuit_expire_building](https://gitlab.torproject.org/tpo/core/tor/-/blob/tor-0.4.9.17/src/core/or/circuituse.c)):
   a stem has already survived build-time selection. Arti's existing
   hop-count scaling remains in force. Outer descriptor and connection
   deadlines, guard selection, and concurrency are unchanged.
   A mock-runtime regression trains on fast prefixes, then requires a slow
   final extension to succeed, a permanently stalled extension to fail at the
   close deadline, and the outer timeout to cancel it earlier. It fails before
   this patch; all 78 circuit-manager tests pass afterward.
   No final-hop times are fed into the three-hop measurement distribution.

4. Remove the unused humantime-serde dependency. Duration configuration uses
   the shared tor-config derive template. No circuit-management implementation
   changes; integrated networked application Clippy passes with `-D warnings`.
