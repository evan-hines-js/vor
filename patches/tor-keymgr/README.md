# Remove the normal time-fixture dependency

Base: published tor-keymgr 0.49.0, Arti commit
`1feb307b60d84e6e87d5477728d2465b785e2f42` (`crates/tor-keymgr`).
Not yet submitted upstream. MIT OR Apache-2.0, like Arti.

0001 removes Humantime, which was declared as a normal dependency but used
only in tests and documentation fixtures. Timestamp fixtures use Jiff as a
development dependency; fixed durations use native Duration constants.
No production parsing, validity checks or key-storage behavior changes.

Validation: all 65 library tests pass with `ephemeral-keystore` enabled.
