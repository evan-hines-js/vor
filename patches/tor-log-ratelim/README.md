# Use maintained duration diagnostics

Base: published tor-log-ratelim 0.49.0, Arti commit
`1feb307b60d84e6e87d5477728d2465b785e2f42` (`crates/tor-log-ratelim`).
Not yet submitted upstream. MIT OR Apache-2.0, like Arti.

0001 uses Jiff for duration diagnostics and timestamp test fixtures.
Validity checking and log rate-limiting behavior are unchanged.

Validation: both library tests and all three documentation tests pass.
Existing exact-message assertions cover error and recovery diagnostics.
