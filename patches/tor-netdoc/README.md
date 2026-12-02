# Remove the normal time-fixture dependency

Base: published tor-netdoc 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-netdoc`).
Not yet submitted upstream. MIT OR Apache-2.0, like Arti.

0001 removes Humantime, which was declared as a normal dependency but used
only in tests and documentation fixtures. Timestamp fixtures use Jiff as a
development dependency; fixed durations use native Duration constants.
No production parsing, validity checks or key-storage behavior changes.

Validation with `hs-client,hs-service,hs-pow-full,build_docs`: all 136 library
tests pass; 22 documentation tests pass and 48 upstream examples remain
ignored. The modified `HsDesc::parse` example runs and passes.
