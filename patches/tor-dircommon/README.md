# Remove unused human-time dependencies

Base: published tor-dircommon 0.49.0, Arti commit
`1feb307b60d84e6e87d5477728d2465b785e2f42` (`crates/tor-dircommon`).
Upstream: https://gitlab.torproject.org/tpo/core/arti. Not yet submitted.

Patch 0001 removes unused Humantime and humantime-serde dependencies. Duration
configuration is supplied through the shared tor-config derive template.
No directory implementation changes. Apply with `git am`; the normalized
manifest and Arti licenses are in `vendor.patch`.

Integrated networked application Clippy passes with `-D warnings`. No isolated
crate-suite claim. Sources retain Arti's MIT/Apache-2.0 licenses.
