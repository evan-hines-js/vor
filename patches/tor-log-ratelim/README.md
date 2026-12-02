# Use maintained duration diagnostics

Base: published tor-log-ratelim 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-log-ratelim`).
Not yet submitted upstream. MIT OR Apache-2.0, like Arti.

0001 uses Jiff for duration diagnostics and timestamp test fixtures.
Validity checking and log rate-limiting behavior are unchanged.

Validation: both library tests and all three documentation tests pass.
Existing exact-message assertions cover error and recovery diagnostics.
