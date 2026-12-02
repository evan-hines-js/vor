# Format retry timestamps without overflow

Base: published retry-error 0.14.1, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/retry-error`).
Not yet submitted upstream. MIT OR Apache-2.0, like Arti.

0001 centralizes checked Jiff timestamp diagnostics, with native SystemTime
fallback outside the supported calendar range. Retry end-time addition is
checked: overflow is reported alongside the elapsed duration and underlying
errors, rather than panicking while formatting the original failure.

Validation: all ten unit tests and four documentation tests pass. New
regressions retain the original failures when calendar conversion or retry
end-time addition cannot be represented. Integrated application Clippy passes
with warnings denied.
