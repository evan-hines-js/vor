# Adaptive onion descriptor deadlines

Base: published tor-hsclient 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-hsclient`).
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

## 0002: rejected introduction points

A real-Tor trace fetched a descriptor whose introduction keys two relays no
longer recognized. The client retried those same keys before its bounded
refetch, spending fresh circuits and delaying recovery. During one descriptor
attempt, skip any introduction point that returned NOT_RECOGNIZED. Other
points remain eligible; the existing one-time descriptor refetch resets the
exclusion. Transient circuit failures keep their existing retry behavior.

The mock connection test now requires each of its three rejecting points to
be tried once per descriptor, then refetches. It fails before the change and
passes afterward, including directory rate limits, successful introductions
and recovery after refetch. All seven client tests and strict Clippy pass.
Attempt budgets, directory rate limits, circuit isolation and test timeouts
are unchanged. Real-network validation remains necessary.
