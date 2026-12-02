# Use maintained duration diagnostics

Base: published tor-checkable 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-checkable`).
Not yet submitted upstream. MIT OR Apache-2.0, like Arti.

0001 uses Jiff for duration diagnostics and timestamp test fixtures.
Validity checking and log rate-limiting behavior are unchanged.

Validation: nine library tests and both documentation tests pass. The new
regression checks that both validity-error diagnostics preserve zero,
nanoseconds, multi-unit values and Duration::MAX without narrowing.
