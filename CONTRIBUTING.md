# Contributing to Vor

Hello, and thank you for wanting to help! Vor is a community project, and
bug reports, ideas, tests and code are all welcome. This page is how the
code stays the way it is: small, checked, and easy to trust.

Found a security problem? Please report it privately, as
[SECURITY.md](SECURITY.md) describes. Everyone here follows the
[code of conduct](CODE_OF_CONDUCT.md).

## Help shape what comes next

Review and code are both welcome, and so are proposals that challenge the
current design.

One open question is
[what a locked snapshot shows](docs/ARCHITECTURE.md#what-a-locked-snapshot-shows):
comparing two snapshots of a vault still shows which pages changed. Leakage
analysis, crash simulations and padding experiments would all help.

Planning a big storage change? Open an issue first with the threat model
and the tradeoffs. A protection needs evidence before we claim it.

## Getting set up

```sh
cargo test --workspace
npm ci && npx playwright install chromium && npm run test:uat
```

The toolchain is pinned in `rust-toolchain.toml`. Building `vor-desktop` on
Linux needs the WebKitGTK development packages that
`.github/workflows/ci.yml` installs.

## How the code is kept

### One way to do each thing

Every behaviour has exactly one code path, and every security rule is
checked in one central place that all callers share. Admission lives in
`GroupSession::admit`, write permissions in
`GroupSession::authorize_author`, and so on
([the design](docs/DESIGN.md) names each owner).

When a change replaces a path, it deletes the old one in the same commit.
Before v1, formats may change in place.

### A failing test first

Every new behaviour starts as a failing test or simulation, run once to see
it fail for the right reason, then the code that makes it pass. Simulation
comes first for anything that touches the vault, membership, sync or files:
the simulators run the real logic with time, entropy, scheduling, storage
and the network under control ([SIMULATION.md](docs/SIMULATION.md)).

If a bug slips through because the simulator could not express the fault,
teaching the simulator that fault is part of the fix.

### Seeds are regressions

A failing seed is a gift. Shrink it with `vor_sim::shrink` and save it with
`vor_sim::regression` into the world's `tests/regressions/` folder, and every
later `cargo test` replays it
([how](docs/SIMULATION.md#seeds-and-regressions)). An intermittent failure is
a real race or a wrong timing assumption, so it gets investigated until it
has a seed.

### Types that tell the truth

- Decode at the boundary into validated types. Private constructors, domain
  ID newtypes and enums keep contradictory state unrepresentable.
- Missing state stays visible: no zeroes, defaults or successful responses
  standing in for it.
- Library code returns typed errors. `unwrap` lives only in tests, and
  `expect` marks an explicit structural invariant.
- Lints are fixed in the code. The workspace runs Clippy's `all` and
  `pedantic` groups as errors in CI, and the source carries no
  `#[allow(clippy::…)]`: extract a helper or group arguments into a struct
  instead.
- Secrets stay out of logs and `Debug` output.
- One MLS ciphersuite, and the cryptographic helpers in `vor-crypto` and
  `vor-keys`.
- No engine mutex is held across network I/O.

### Simple and quiet

A layer earns its place with a concrete need today. Vor contacts no server
of its own: no telemetry, no update checks, no analytics. The UI stays warm
and simple, and anything about permissions, sharing scope,
irreversible actions or errors is said plainly.

## What Vor cares about

Vor is a cosy little vault, and it stays one. A few things make it feel that
way, so every change keeps them:

- **You stay nobody in particular.** Vor never asks for a name, an email or an
  account. Each device has its own keys for each vault, so one vault can't be
  linked to another through you.
- **Your stuff stays yours.** Not one byte leaves your computer unencrypted,
  and nothing is written to disk in the clear. Saving a copy of a file is the
  one exception, and Vor warns you plainly first.
- **Warm, but never vague.** Empty screens and everyday buttons can be a little
  playful. Anything about who can see what, money, errors or things you can't
  undo is said plainly, with no cute wording or crypto jargon in the way.
- **Quiet on the network.** Vor goes online only when you ask, talks only over
  Tor, and phones nobody home: no telemetry, no update checks.

How it all fits together, from the vault's entries to joining, sync and files,
lives in [the design](docs/DESIGN.md). The tests that keep it honest are in
[the simulation notes](docs/SIMULATION.md).

## Running the suites

```sh
cargo test --locked --workspace --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
RUSTFLAGS="--cfg vor_loom" cargo test --locked --release -p vor-vault -p vor-app -p vor-desktop --lib --bins loom
npm run test:uat
scripts/fuzz.sh replay
scripts/supply-chain-check.sh
```

[Testing](docs/SIMULATION.md) explains each layer, including the tests over
public Tor (ignored by default) and the eight-client chaos gate.
[Supply chain](docs/SUPPLY_CHAIN.md) covers the dependency gates and
reproducible builds.

Two longer runs stay out of CI:

```sh
scripts/mutants.sh    # cargo mutants, with a lighter property-test sweep
VOR_UAT_TOR=1 VOR_UAT_BIN=scripts/tor-uat.sh npx playwright test tests/uat/group.spec.mjs    # the group walkthrough over real Tor
```

## Cutting v1

- Run the application, browser, simulation, fuzz, dependency and confinement
  checks on the supported platforms, including the eight-device real-Tor
  campaign. Include the regressions for re-sharing over reviewed versions,
  unauthorized backdated writes, entry padding and streamed approval and
  key-grant bundles. [Testing](docs/SIMULATION.md)
- Spend a week hardening the release candidate. Check memory in the app,
  native secret windows and web view. On each supported desktop, walk
  through creating, editing, sharing, locking, importing and restoring
  a vault with the native controls and file pickers.
- Freeze the vault, bundle, backup and wire formats. Subsequent changes
  need migrations. Build reproducibly from the final source and confirm
  the artifacts with an independent rebuild before signing the release
  checksums. [Release signing](docs/SUPPLY_CHAIN.md#release-signing)

## Dependencies and patches

New dependencies must pass `cargo deny` and `cargo vet` (`deny.toml`,
`supply-chain/`), with a GPL-3.0-compatible license. A fix to a dependency
goes in as an upstreamable patch under `patches/<crate>`, applied to the
vendored copy in `vendor/`, never as a direct edit to vendored files.
[`vendor/README.md`](vendor/README.md) lists every patched package, its
baseline and its patches.

## Commits

Each commit is one complete, reviewable change with its tests, and the
workspace builds and passes after it. Write the message as what the change
does ("Keep every entry version until the owner prunes it").

## License

Vor's own code, tests, simulations and chaos suites are free software under
the [GNU Affero General Public License, version 3 or any later
version](LICENSE) (`AGPL-3.0-or-later`), and contributions are accepted
under the same terms. Patches to third-party code under `patches/` and
`vendor/` keep their upstream project's license, so they can go back
upstream unchanged ([`vendor/README.md`](vendor/README.md)).
