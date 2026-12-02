# Checked guard history and maintained duration diagnostics

Base: published tor-guardmgr 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-guardmgr`).
Upstream: https://gitlab.torproject.org/tpo/core/arti. Not yet submitted.

Apply 0001 with `git am`. The normalized manifest and Arti licenses live in
`vendor.patch`, checked against the published crate by vendor verification.

Guard history uses Serde's checked native SystemTime representation, including
nanoseconds. Nullable confirmation and unlisted timestamps still require their
fields to be present: missing history cannot silently become None. The JSON
format changes intentionally; there is no old-format decoder. Guard selection,
randomized timestamps, confirmation and expiry arithmetic are unchanged.
Jiff prints duration diagnostics; elapsed retry deadlines saturate at zero.

The isolated library suite with bridge-client, pt-client and vanguards passes
58 tests, with one upstream ignored test. This includes history round trips,
missing-field and overflow rejection, an elapsed retry deadline, and existing
guard/vanguard selection and persistence tests. Integrated networked app
Clippy passes with `-D warnings`. No lint suppression is added.

Sources retain Arti's MIT/Apache-2.0 licenses.
