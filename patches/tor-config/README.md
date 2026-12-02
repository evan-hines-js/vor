# Shared duration configuration through Jiff

Base: published tor-config 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-config`).
Upstream: https://gitlab.torproject.org/tpo/core/arti. Not yet submitted.

Apply 0001 with `git am` from the stated base. The normalized manifest and
Arti license files are carried by `vendor.patch`; vendor verification checks
that the local source is exactly the published crate plus these patches.

The generated builder's duration fields use Jiff's unsigned-duration serde
through one shared derive template. Values retain nanosecond precision and
the full unsigned range. Negative values, overflow, and calendar units are
rejected. Fixed elapsed-time settings use hours or smaller units (`24h` for
24 hours). There is no legacy parser or Humantime re-export.

The isolated library suite passes all 135 tests. New regressions exercise
the actual generated builder, including defaults, precise round trips, the
maximum unsigned seconds value, and invalid input. Existing builder,
configuration-file and file-watcher tests remain enabled.

This dependency source retains Arti's MIT/Apache-2.0 licenses.
