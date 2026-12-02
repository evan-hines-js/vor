# Adaptive onion descriptor deadlines

Base: published tor-dirclient 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-dirclient`).
Upstream: https://gitlab.torproject.org/tpo/core/arti. Not yet submitted.
The patch retains the upstream MIT OR Apache-2.0 license.
Apply both `tor-dirclient` and `tor-hsclient` patches together.

The HS client already bounds a descriptor request with the circuit's adaptive
round-trip estimate. The directory client's fixed ten-second header/body
limits could end that request early. Live traces reproduce a header timeout
exactly ten seconds after BEGIN_DIR on a five-hop circuit, despite a larger
caller deadline. This does not explain every circuit-extension failure.

`send_request_with_response_timeout` lets that caller supply its existing
estimate for each HTTP response phase. The outer total deadline remains in
place. Other callers retain the original ten-second default. Size limits,
encoding restrictions, authentication, relay selection and vanguards are
unchanged. No admission or test deadline increases.

The mock-runtime regression fails with DirTimeout before the change for a
12-second response inside a 30-second caller deadline. Header and body delays
both pass afterward; the default response limit and the outer total deadline
still fail closed. All 22 directory-client tests pass, including compression
and size-limit coverage. Its only real-network evidence is Vor's Kind/Tor gate
(`tests/kind/`); a unit pass does not certify real-Tor admission.

Patch 0002 gates the LZMA decoder limit with the existing `xz` feature,
keeping builds without that decoder warning-free.
