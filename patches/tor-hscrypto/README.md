# Format period timestamps without calendar-range panics

Base: published tor-hscrypto 0.49.0, Arti commit
`1feb307b60d84e6e87d5477728d2465b785e2f42` (`crates/tor-hscrypto`).
Not yet submitted upstream. MIT OR Apache-2.0, like Arti.

0001 uses checked Jiff timestamps for onion-service period diagnostics.
Dates outside the calendar range fall back to native SystemTime diagnostics.
Period arithmetic and key derivation are unchanged. Test fixtures use Jiff
timestamps and native duration constants.

Validation with `hs-pow-full,ope`: 11 unit tests, 28 proof-of-work vector
tests and one documentation test pass. New diagnostics tests cover epoch,
year 10000 and period arithmetic overflow. Integrated application Clippy
also passes with warnings denied.
