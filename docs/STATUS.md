# Where things stand

Vor v0 is early software and has not had an independent security audit.
Try it with a copy of your data and keep a separate backup. Vault formats
may change before v1. Avoid using v0 where disclosure could put someone in danger.
See the [threat model](THREAT_MODEL.md) for the assumptions behind the design.

## Before v1

V1 requires all of these release gates:

- Re-sharing with reviewed destination versions, rejection of unauthorized
  backdated writes, padded entry bodies, and authenticated streamed approval
  and key-grant bundles, with their regression tests passing.
- The full application, browser, simulation, fuzz, dependency and process
  confinement checks on the supported platforms, plus the eight-device
  real-Tor fault campaign.
- Memory checks of the application and native secret windows (Linux native
  password windows still need coverage), including the
  webview boundary, plus a local hardening week on the release candidate.
- A hands-on native walkthrough of creating, editing, sharing, locking,
  importing and restoring vaults. Browser shims do not establish native
  window or file-picker behavior.
- Frozen vault, bundle, backup and wire formats; subsequent changes need
  migrations. Final-source reproducible builds and independent rebuild
  checks must precede release signing.

These gates are not all complete. Qubes deployment is deferred. Independent
security review remains a separate limitation; passing the release checks
does not amount to an audit.

## Carry Vor on a stick

The portable Vor runs from the USB stick that holds your vaults and stores
its vault data on that stick. The host OS can retain traces of use.

```sh
cargo build -p vor-desktop --release --features portable
# or, private vault only:
cargo build -p vor-desktop --release --no-default-features --features security-keys,portable
```

Copy `target/release/vor-desktop` (`vor-desktop.exe` on Windows) into a
folder on the stick and start it from there. It starts only from a
removable drive.

- **On macOS,** start it from Terminal (`/Volumes/STICK/vor/vor-desktop`),
  since macOS records apps it shows in Finder.
- **The computer** may still note that a program ran from a stick, and
  when.
- **Someone who finds the stick** can identify Vor and try password guesses
  offline ([what the computer keeps](SECURITY.md#the-portable-build)).

## Bridges

If Tor is blocked where you are, or you'd rather your network didn't see
it, add [bridges](HOW_IT_WORKS.md#bridges) when you join a vault, or under
**⋯ › Bridges** before you go online.

---

Tor is a trademark of [The Tor Project](https://www.torproject.org). Vor is
not endorsed by, sponsored by, or affiliated with The Tor Project.
