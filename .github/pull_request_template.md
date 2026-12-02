## What this changes

<!-- One complete change, described as what it does. -->

## Checklist

- [ ] A failing test or simulation came first, and it failed for the right
      reason before the change.
- [ ] There is one way to do this: any path it replaces is deleted in this
      change.
- [ ] Library code returns typed errors: `unwrap` only in tests, and no
      `#[allow(clippy::…)]`.
- [ ] Docs describe the system as it now is.
- [ ] `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`
      and `cargo test --locked --workspace --all-features` pass.
- [ ] Vor still contacts only Tor and the networks a person chooses: no
      telemetry, analytics or update checks.

[CONTRIBUTING.md](../CONTRIBUTING.md) explains how the code is kept.
