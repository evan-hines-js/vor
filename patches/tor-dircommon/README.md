# Remove unused human-time dependencies

Base: published tor-dircommon 0.48.0, Arti commit
`7c038125baef924a4bf287429c192c5af606f79c` (`crates/tor-dircommon`).
Upstream: https://gitlab.torproject.org/tpo/core/arti. Not yet submitted.

Patch 0001 removes unused Humantime and humantime-serde dependencies. Duration
configuration is supplied through the shared tor-config derive template.
No directory implementation changes. Apply with `git am`; the normalized
manifest and Arti licenses are in `vendor.patch`.

Integrated networked application Clippy passes with `-D warnings`. No isolated
crate-suite claim. Sources retain Arti's MIT/Apache-2.0 licenses.
