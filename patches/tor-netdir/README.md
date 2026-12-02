# Complete onion-directory rings after bootstrap

Base: published tor-netdir 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-netdir`).
Not yet submitted upstream. MIT OR Apache-2.0, like Arti.

0001 updates each onion-directory ring when a usable directory receives a
previously missing microdescriptor. Previously only bootstrap constructed
these rings, so a directory could report no missing descriptors while its
onion rings still omitted relays. The update hashes only the arriving relay
for each relevant period and preserves existing snapshots with copy-on-write.

The regression constructs the same consensus both all at once and in stages,
then compares selections for 64 blinded identities across available periods.
It also checks duplicate rejection and unchanged reader snapshots. The public
API regression is mirrored in `crates/vor-onion/tests/directory_rings.rs`.
It failed before the fix. Publisher delivery of late-descriptor notifications
is covered separately by tor-hsservice patch 0007.

These regressions demonstrate local defects, not successful real-Tor admission.
Real-network validation remains required.

0002 removes the normal Humantime dependency, which was used only by tests.
Test fixtures use Jiff as a development dependency and express fixed days as
24 elapsed hours. No production directory algorithm changes.
The isolated library suite with `hs-client,hs-service` passes all 47 tests,
including the late-microdescriptor ring regression.
