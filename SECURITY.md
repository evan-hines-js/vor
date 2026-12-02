# Security

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: on this repository, open
**Security**, then **Report a vulnerability**. Tell us if you would like credit in the release notes.

The most helpful report is one we can run:

- a failing test, or a simulation seed and the world it fails in
  (`VOR_SIM_FIRST_SEED=<seed> VOR_SIM_SEEDS=1 cargo test -p vor-vault --test sim_world`
  and its siblings, see [how seeds replay](docs/SIMULATION.md#seeds-and-regressions));
- otherwise the version or commit, your OS, what you saw, and the steps to
  get there.

Use made-up test vaults. Please never send real secrets, real vault files,
or a log written with `VOR_DEBUG_TOR=1` (that log can identify your device).

## What Vor defends

[The threat model](docs/SECURITY.md) says what Vor protects, from whom, and
where it stops; [the privacy page](docs/PRIVACY.md) is the friendly version.
Vor hasn't had an independent audit yet.
