# Testing

Every behaviour in Vor is tried three ways: first in a seeded simulator
that replays the tricky cases over and over, then in the real app with a
few clients, then on eight real copies over real Tor. This page walks
through each layer and what it has to show.

## Rules

- **A failing test first.** A new behaviour starts as a failing simulation
  or test, run once to see it fail for the right reason.
- **Real logic, pretend world.** Simulators run the real entry, vault, MLS,
  membership, invitation, recovery and file code. Only the surroundings are
  swapped: time, entropy, scheduling, storage faults and the network.
- **Teach the simulator.** If a bug got through because a fault couldn't be
  expressed, adding that fault is part of the fix.
- **Seeds are kept.** Every failure is shrunk to a saved regression. A
  shrink has to reproduce the original failure; a different error is a
  different bug.
- **Flakes are real.** An intermittent failure is a race or a wrong timing
  assumption, and gets investigated until it has a seed.
- **Library tests alone never count as a working app.**

## Controlled environment

| Dimension | What the simulator controls |
|---|---|
| Time | Wall and monotonic time, expiry, retries, timers, clock skew per device, a clock that can't be read |
| Entropy | Identities, MLS and HPKE randomness, nonces, request ids, sealing; one reproducible stream per device and subsystem |
| Scheduling | Explicit steps at each observable effect, with a recorded trace |
| Storage | Refused writes, rollback, crash before commit, a commit whose answer is lost, restart, corrupted input |
| Network | Partitions, one-way cuts, delay, loss, duplication, reordering, severed connections, slow links, malformed and unauthorized input |

The vendored OpenMLS and HPKE take their time and randomness from the
provider ([OpenMLS patches](../patches/openmls/README.md),
[HPKE patches](../patches/hpke/README.md)), so a seed replays a run exactly.
Tests check that it does.

### Seeds and regressions

`vor-sim` (`crates/vor-sim`) is the shared machinery. A world is a set of
typed actions drawn from a `Seed`, the real code they drive, and a check
after every step.

| Function | Does |
|---|---|
| `run` | Plays a seed and records a digest of the world after each step. |
| `replay` | Runs a trace again and requires the identical trace. |
| `shrink` | Removes actions while the same violation still reproduces, down to the smallest case. |
| `vor_sim::regression` | Saves a shrunk failure as readable JSON: world, seed, violation, remaining actions. |

Every `cargo test` replays every saved regression. One marked `fixed` must
run clean. One marked `open` must still reproduce exactly its violation.

| World | Regressions |
|---|---|
| Vault world | `crates/vor-vault/tests/regressions/` |
| Sync world | `crates/vor-gossip/tests/regressions/` |
| App world | `crates/vor-app/tests/regressions/` |
| Memory world | `crates/vor-forensics/tests/regressions/` |

- **8 seeds per run** by default. `VOR_SIM_FIRST_SEED` and `VOR_SIM_SEEDS`
  choose others.
- **48 seeds** when a world changes, and for every world weekly and before
  each release (`.github/workflows/deep-sims.yml`). Some schedules only
  turn up past the first 8.
- **`Seed::stream(label)`** gives each device and subsystem its own
  stream, so a scheduling choice never shifts a device's randomness.

### Fixtures

Every test builds its surroundings from `vor-test-fixtures`.
`provider(seed, label, &clock)` hands each component its own named stream
and a `vor_sim::Clock` starting at `BASE_TIME`. Storage faults go through
one injector, `faults::FaultPoint`, armed on a `faults::raw_store`
connection; each point fails one named statement inside a transaction.

## Simulators

### Vault world

`crates/vor-vault/tests/sim_world.rs` drives several devices through seeded
schedules. Every meeting is the production handshake, channel and sweep
(`vor_vault::sweep`), and devices meet only where the address model of
[ONION_ADDRESSES.md](ONION_ADDRESSES.md) lets them.

**What a schedule does:** writes, deletions, resolutions, invitations,
joins, removals, key refreshes, clock moves, crashes inside membership
transactions, restarts, probes by removed devices, whole-store copies taken
by an attacker, and a Byzantine member. Frames are duplicated, dropped,
reordered and held; connections are cut; membership changes land while
connections are open.

**What it checks after every step:**

| Area | Must hold |
|---|---|
| Versions | Concurrent versions and deletions are kept. A resolution replaces exactly what it saw. |
| History | Every kept version stays, a removed writer's included. After healing, everyone holds the owner's history ([history](DESIGN.md#history)). Only owner prunes and a flooder's extras leave, and nothing pruned comes back ([pruning](DESIGN.md#pruning)). |
| Contributors | No device shows a contributor's version replacing another author's, even from a forked client that signs such edits itself. |
| Membership | State, archive and receipts move forward together. |
| Invitations | A joiner decides its invitation ended only by its own clock. An expired one leaves no address. A cancelled one keeps its marker until the joiner can tell (`MarkerEvicted`), within `MAX_OPEN_INVITATIONS`. |
| Addresses | Properties R1 to R7 below, plus `RefreshMovedAddress` and `AddMovedAddress`: a key refresh or a join alone never moves an address. |
| Copies | A copied device follows commits only up to the refresh its original queued afterwards, and holds none of the later secrets. |
| Long edit chains | `Action::WriteChain`: an honest writer edits one key far past the per-author bound, and nothing counts against it. |
| One channel | Data crosses only while each end's roster lists the other. Forged versions and foreign requests (`Forge`) are refused everywhere and counted. A removed device with an open connection gets and gives nothing. Old recorded messages are refused. |
| Convergence | Once faults heal, every vault agrees and every queued refresh is settled. |

The address properties, from [ONION_ADDRESSES.md](ONION_ADDRESSES.md):

| | Property |
|---|---|
| R1 | Every current member can reach the owner while both are online. |
| R2 | An address a removed device can compute leads only to a device still at an epoch it belonged to. |
| R3 | Each device hosts its current address and a bounded number of earlier, catch-up, invitation and marker addresses. |
| R4, L1–L3 | The owner's catch-up record matches a reference model, and every honest member is at its floor or one past it. |
| R5 | Once faults heal, the owner hosts no catch-up. |
| R6 | A device knows no address from before it joined, or from its removal on. |
| R7 | A member that was reachable, or has published since, stays reachable. |

**The Byzantine member** (`Action::Byzantine`) is a current member running
a modified client over real connections. It floods versions at and past
the per-author cap, forges, duplicates, oversizes, replays, sends stale
frames, its own commits, junk, removals naming nobody and requests in
others' names. It relays versions out of order (`Attack::Reorder`) and
names versions it never sends (`Attack::Phantom`).

- Every frame no honest client would send ends its connection and changes
  nothing but the receiver's evidence.
- No honest version is lost, and no honest member is ever blamed.
- After healing every device keeps the same versions, and the owner
  removes the member the ordinary way.

Pinned by `a_byzantine_member_cannot_break_honest_devices` and
`a_byzantine_member_splitting_its_versions_at_the_cap_cannot_split_honest_devices`.

**Copied devices.** `Clone { slot }` copies a device's whole folder onto a
new machine, and `AsCopy` lets each copy act like any device.
`seeded_copied_devices_fail_closed` copies a read/write member, a read-only
member and the owner in every seed. While copies run, the checks above
still hold for everyone never copied, and these too
([a copied device](DESIGN.md#a-copied-device)):

| Violation | Rule |
|---|---|
| `CommitterSplit` | Each device archives, per epoch, a commit by the owner or one copy of it. |
| `FalseFreeze` | Only a running copy of the owner's device freezes membership. |
| `FrozenMoved` | A frozen device never moves to another epoch. |
| `ExcessVersions` | Uncopied devices show at most `MAX_AUTHOR_VERSIONS` concurrent versions per author. |
| `HonestCopied` | Only a copied device ever ends as a copy. |
| `CopyUnmarked` | A stopped copy reopens only as `Copied`. |
| `CatchUpStalled` | A catch-up meeting always moves a member forward, ends it as a copy, or meets a freeze. |
| `CopySilent` | After healing, each copy follows the owner, stopped, froze, or can reach nobody. |
| `Unbounded` | Every instance of the owner's device hosts within the bound. |

Scripted cases pin each outcome:
`a_copy_behind_the_epoch_its_twin_proved_catches_up`,
`a_moved_vault_catches_up_after_a_long_absence`,
`a_backup_older_than_its_devices_refresh_says_it_needs_a_new_invitation`,
`two_running_copies_of_the_owner_freeze_membership_wherever_both_are_seen`,
`a_restored_owner_older_than_a_removal_freezes_before_it_commits`, and
`a_copys_later_write_never_hides_its_twins_version` (neither twin's
versions are ever hidden by the other's).

**Focused suites** sit beside the world, each pinning one mechanism:

| Where | Covers |
|---|---|
| `crates/vor-vault/tests/` | `admission.rs`, `removed_author.rs`, `equivocation.rs`, `byzantine_evidence.rs`, `reordered_epochs.rs`, `membership_schedules.rs`, `writer_churn.rs`, `clock_poisoning.rs`, `invitations.rs`, `transfer.rs`, `recovery.rs`, `key_refresh.rs` and others |
| `crates/vor-gossip/tests/pacing.rs` | A member dialing flat out is answered once per window and never blamed. Honest members are never refused, a lagging one catches up at once, and a restart costs at most one refused connection. |
| `crates/vor-onion/tests/first_message.rs`, `crates/vor-gossip/tests/unproven_caller.rs`, `crates/vor-gossip/tests/listener.rs` | Unproven callers over `MockNetwork`: an oversized, trickling or long-queued first message is cut off, and a caller admitted in time sends full frames. |
| `crates/vor-vault/tests/retention.rs` | The retention period across an owner, a writer, a reader and the mailbox, each on its own clock. |

`retention.rs` shows that nothing leaves early, a current value stays
however old, a deleted entry closes everywhere and never returns, members
tidy their own history while the owner is away, a back-dated author ages
nothing, and a fast clock only affects its own device. `history::tests`
checks the one rule (`due`) by itself.

### Sync world

`crates/vor-gossip/tests/sync_world.rs` runs real listeners, services and
Sync goals on one paused runtime over `MockNetwork`. Every `select!` in the
sync path is `biased`, so a seed replays the same run. `Skew` moves one
device's clock up to six hours either way, and members still sync.

**What a schedule does:** writes, presses Sync, moves time, skews clocks,
cuts links and single directions, delays and throttles, cuts a connection
mid-stream, fails services, refuses launches, restarts devices, removes a
member and admits joiners. A final `Settle` heals everything and syncs
until done.

**What it checks:**

- No goal ends in an error.
- A device that applied a removal sends the removed device nothing more.
- `OverlappingDials`: a goal dials one peer at a time.
- `DialedAfterGoal`: no device dials outside a live goal.
- `GoalOverran`: a goal stops at its last needed exchange, two at most.
- After `Settle`, every member is at the owner's epoch, every vault holds
  the same entries, and each device hosts exactly its plan.

Focused tests hold a person's Sync to its goal: two peers and no more; two
others when the committer is offline; up to three tries and then
"unreached" when nobody answers; twenty joins in a minute settling within
three; one exchange in a vault of two.

Over real Tor a new address can take 9 to 330 seconds to be found.
`MockNetwork` draws that lag per launch, and
`an_admission_converges_while_new_addresses_spread_slowly` admits a joiner
under it with no goal ending in a timeout.

### File storage faults

Every file operation goes through the file layer's `Disk` port
(`crates/vor-files/src/transfer.rs`). `crates/vor-files/tests/agent.rs`
fails each one through `Faulty`, and `Crashing` cuts a share or a saved
copy off before each disk call.

- A sharer that can't read its copy sends nothing, and the download
  finishes once it can.
- A stored download the disk can't read is left alone, and reads whole
  once it can.
- A saved copy that fails leaves nothing readable behind.
- Leftovers from a crash stay journaled until they can be cleaned up.

Temporary names come from the vault's entropy, so a seed replays them.

### File holders

`crates/vor-files/tests/holders.rs` runs every kind of holder on one
simulated network over real vaults: a sharer, a downloader, the mailbox, a
member who may help share, and a read-only member.

| Holder | Must show |
|---|---|
| Mailbox | Fetches a file blind and serves it while the sharer is offline, holding nothing readable. Withholding or wrong bytes cost only that attempt. |
| Sharer | A cut download resumes from it, and it sends only the missing records. |
| Helper | A substitute record is caught at that record, and the helper isn't asked again for that download. It serves nothing once removed, once no current version carries the file, or once the setting is off. |
| Read-only member | Never serves, whatever its setting says. |

It also checks that facts the sharer didn't sign are refused by every
reader, that a writer can't cut the mailbox's copy short, and that turning
"Help share" on leaves the stored private copy exactly as it was.

### Interleaving models

Each shared-state primitive that threads race on has exhaustive `loom`
models beside it, with a preemption bound of 3. They build under
`--cfg vor_loom` (`--cfg loom` would also drop `tokio::net`, which Arti
needs). All of them together take about 10 seconds.

| Model | Shows |
|---|---|
| `vor-vault` `generation` | Once a publish or lock returns, no stale stream writes. |
| `vor-vault` `lifetime` | A task acts under its lease exactly while its lifetime lasts. |
| `vor-vault` `pacing` | Two goals at once still share one attempt window, and an old goal can't disturb its replacement. |
| `vor-app` `files::blocking` | Once dropping `Blocking` returns, every admitted job has finished and none can start. |
| `vor-desktop` `screen` | The backend lock never runs while the window is showing, and the window returns only after every lock, the page's clear, and the person coming back. |

These cover the production pacer under the vault's serialized-access
contract; Tokio and Tor internals are outside them. A real-session
regression separately cancels a goal mid-wait and checks for no second
dial.

### App world

`crates/vor-app/tests/app_world.rs` runs up to three real desktop
`NativeHost` clients, each with a private vault and several shared vaults,
on one paused runtime over `MockNetwork`. Each shared vault gets a network
node of its own, as it gets a Tor client of its own.

**What a schedule does:** writes, copies entries across vaults, shares
files, syncs, locks, opens, goes online and offline, flips "Go online when
I open this vault", restarts, starts and joins vaults, fills a home and
asks for one more, removes a member, and injects faults: a held launch, a
lost Tor client, refused launches, failed services, a full disk
(`FaultDisk`), a damaged file store, a network that never answers.

**What it checks after every step:**

| Violation | Rule |
|---|---|
| — | A home opens with its password, and an open home reveals every password it lists. |
| — | A locked device, or an offline vault, has no network, hosts nothing and lets Tor rest. |
| `PrivateNetwork` | Every network a device launched belonged to one of its shared vaults. |
| `PrivateLeaked` | No private entry shows in any shared vault or on another device. |
| `EntryLeaked` | Each shared vault lists only entries saved in it. |
| `DeviceShared`, `MemberLeaked` | No device key or member crosses between vaults. |
| `AddressShared` | No address is hosted for two vaults. |
| `InvitationCrossed` | Invitations into two vaults share nothing. |
| `RequestStrayed` | A request naming one vault leaves the others as they were. |
| `CapBroken` | A full home refuses a ninth vault, in plain words. |

After `Settle`, every member of each vault holds every entry and reads
ready and reachable.

Blocking jobs (a share's commit, a stored copy, a save) run on real
threads beside the seeded schedule. A seeded scheduler for those is still
to be built.

#### Several shared vaults in one home

Named scenarios drive the same properties directly:
`a_network_request_reaches_only_the_vault_it_names`,
`two_shared_vaults_of_one_home_share_no_device_address_key_or_entry`,
`locking_the_home_ends_both_networks` and
`a_home_refuses_a_ninth_shared_vault`.
`native_host::tests::each_shared_vault_has_its_own_network_and_locking_ends_every_one`
checks it at the host, and `vor_vault::home` with `tests/home.rs` check
the record, places, keys and the limit of eight.

#### Bundles between two homes

`crates/vor-app/tests/bundles.rs` runs two real homes on two computers.
They pair by carrying files, and both show one pairing code. Then a seeded
courier (`vor_sim::Seed` stream `courier`) carries six entry copies, each
with a file. It loses some, delivers some twice, reorders them, flips
bits, cuts files short, and drops, repeats or swaps records.

- A changed head is refused as it's taken in.
- A changed record fails the copy and writes nothing.
- Once everything arrives whole, each copy has applied exactly once, with
  the text and bytes that were sent.
- A bundle for a third home doesn't open there, a copy needs a compared
  pairing, and a pairing offer taken in twice applies once.

`crates/vor-bundle/tests/bundles.rs` checks the codec underneath: any
changed, cut, added, lost, repeated or moved byte or record is refused, and
QR frames arrive in any order but never mixed from two streams. The unit
tests of `vor_bundle::stream` bound memory: neither side ever holds more
than a record or two, however large the file.
`vor_app::tests::a_copy_on_one_computer_is_an_entry_copy_bundle_applied_once`
shows a copy between two vaults of one home is the very same bundle.

#### A server committer

`crates/vor-vault/tests/server_committer.rs` runs the owner's device, a
server it names committer, and a seeded number of relays between them,
with every record arriving more than once.

- The server commits nothing until the owner's approval reaches it, and
  can't approve, prune or change settings itself.
- A join it answers reaches the owner over several hops, shows the
  joiner's own code, and is admitted once.
- Replayed, stale and foreign approvals change nothing.
- A server that withholds commits is replaced by the owner naming itself.
- A join waits ten days on the server until the owner returns.

In the app, `a_server_committer_answers_a_join_the_desktop_approves` runs
a desktop, a server and a joiner as native hosts.

#### A split home

`crates/vor-app/tests/split.rs` runs an existing home, a new networked
home, a stranger's home and two joining devices on one controlled clock.
The existing home splits by the joining path and refuses to go online for
that vault again.

- The removal's approval crosses on a drive. A changed copy, or one taken
  to the stranger, changes nothing; the whole one applies once.
- Two joins cross three days later through a seeded courier
  (`vor_sim::Seed` stream `split courier`) that duplicates, changes,
  misdelivers and reorders. Each shows the joiner's own code, and both are
  admitted once.

`a_home_holding_the_authority_key_sends_nothing_across` checks that on one
computer nothing crosses, and `crates/vor-bundle/tests/bundles.rs` that an
approval opens only from a compared pairing.

### Automatic Sync

`auto_sync::tests` run the schedule on paused time: each Sync starts one
pace window (5 to 10 s in a vault of two) after the last one ends, never
while one is live, and never while the setting is off or the vault is
locked.

- `native_host::tests::automatic_sync_pulls_between_syncs_only_while_on_and_unlocked`
  runs it on real vaults over `MockNetwork`.
- `native_host::tests::one_manual_sync_ends_after_its_goal_and_dials_nothing_more`
  checks a person's Sync dials nothing after its goal.
- `crates/vor-overlay/tests` run the goal itself: the committer first,
  each peer once, done after two peers, fair coverage of the roster
  (`goal.rs`, `traversal.rs`), convergence around partitions and
  withholding peers (`convergence.rs`), and 3 to 160 members under delay
  (`latency.rs`).

### Memory world

`crates/vor-forensics/tests/memory_world.rs` hunts for secrets left in
memory. It runs the production `vor-headless`, built with no test feature,
as the unprivileged user `nobody`, and drives it over its stdio commands
([APP_API.md](APP_API.md)).

**What a schedule does:** creates and unlocks a vault, mistypes the
password, locks, restarts, adds, edits and deletes logins, reveals them,
reads 2FA codes, generates passwords, shares a file and saves a copy,
changes the password, makes a recovery code, removes old versions, reads
histories and searches.

**Canaries.** Each seed plants secrets of at least 24 random bytes:
passwords (typed, mistyped and replaced), each entry's password, note,
custom field and 2FA key, generated passwords, file contents, recovery
codes, and the master key with the keys derived from it. Each one moves
through phases:

| Phase | Begins when | May be in memory |
|---|---|---|
| Entered | the unlock, change or failed unlock that took the password answers | no |
| Saved | the save that wrote it answers, until revealed; every value starts here again at unlock | no |
| Revealed | the `reveal` of its field answers | no |
| CodeRead | the `totp` reply for its entry arrives | no |
| Shown | the reply that showed it (a generated password, a recovery code) arrives | no |
| Transferred | the share or saved copy of its file reports done | no |
| EarlierSession | the vault unlocks again after it was typed or shown | no |
| InUse | a key the unlocked vault uses | yes |
| Locked | the vault locks or the process restarts | no |

**The scan.** After every step the test, as root with `CAP_SYS_PTRACE`,
stops the process and reads every mapping through `/proc/<pid>/maps` and
`/proc/<pid>/mem`. It searches for every canary in every form at once: raw
bytes, UTF-16LE, hex, base64, base32, a JSON string and a JSON byte array.

- A canary found where its phase forbids it is a `Leak { canary, phase }`,
  reported with its encoding, mapping and offset.
- `/proc` must show a core-size limit of zero and a process that isn't
  dumpable.
- The run never passes unchecked. Memory the process could have written
  but the scan couldn't read fails the run, and so does running without
  root.
- `vor_forensics::scan` and `vor_forensics::checked` are unit-tested to
  find a planted canary in every encoding and to fail on skipped memory.

A seed runs until it passes: each new violation is shrunk, recorded, then
set aside so the seed can show the next. It needs root, so the workspace
run leaves it out and CI runs it in its own step. Locally it runs in
Docker:

```sh
scripts/memory-world.sh                      # every test of the crate
VOR_SIM_SEEDS=48 scripts/memory-world.sh seeded
VOR_MEMORY_VERBOSE=1 scripts/memory-world.sh committed  # where each regression's canary is
docker volume rm vor-memory-world            # its build cache
```

The memory world runs on Linux. Windows memory checks are done by hand.

**More worlds beside it**

| World | Run with | Shows |
|---|---|---|
| Swap | `scripts/memory-world.sh --swap` | With swap forbidden (`memory.swap.max` at 0, as Vor sets for itself), nothing reaches the swap device. A group allowed to swap must leak its planted canary, proving the test can see swap. |
| Sleep | `VOR_SLEEP_GUEST` naming a folder with `disk.qcow2` | A QEMU guest hibernates after lock; its image holds only the planted canary. The guest image isn't built by the repository yet. |
| Desktop, Linux | `scripts/memory-world.sh --desktop` | The real `vor-desktop` under Xvfb, typed into with `xdotool`. |
| Desktop, macOS | `scripts/memory-world.sh --macos` | The same checks through the Mach task and the Accessibility API. Run with `sudo` from a terminal allowed to use Accessibility. |
| Web view | `scripts/memory-world.sh --webview` with `VOR_MEMORY=1` | `tests/uat/memory.spec.mjs` over the UAT build. |

Swap and Sleep are marked `ignore`, so the crate's own run leaves them out.

**The desktop world** (`crates/vor-forensics/tests/desktop_world.rs`)
makes a vault, locks, mistypes, unlocks, types a masked field and a note
into the secure window, saves, shows, hides, copies and locks. After each
step it reads the whole memory of the app and of every web view process
(`WebKitWebProcess`, `WebKitNetworkProcess`).

- A canary may be in the app only while it's in the open secure window,
  in the slot that window filled, or on the clipboard.
- The web view may hold none, ever.
- Planted control canaries must be found, proving both scans can see.

On macOS the web view's processes are system services the Mach APIs can't
open, so the Linux world is the one that reads the web view.

**The web view spec** (`tests/uat/memory.spec.mjs`) types a login into the
editor's secure fields, shows and copies fields, edits a note, generates a
password, locks, unlocks, makes a recovery code, changes the password and
reloads. After each step it searches a V8 heap snapshot and the whole
memory of every renderer process (`vor-memory-scan`). No canary may be in
the page at any step. It runs on Linux as root when `VOR_MEMORY=1` asks,
with tracing off, and otherwise skips and says why.

It covers the page's own script in Chromium and the app's command handling
in `vor-uat`. The shim in `tests/uat/ui.mjs` stands in for the Tauri IPC
path, the system web view, the platform's secure window, the native
clipboard and the desktop process, which the desktop world covers. The
desk's own rules are unit tests of `vor_app::native_secrets`.

## Adversarial suites

These feed each trust boundary hostile input through the real code:
unauthenticated and replayed handshakes, hellos with wrong keys, frames
from non-members, commits from the wrong device, forged, backdated and
equivocating versions, forged and replayed file requests, holders serving
wrong records, and invitations past expiry.

| Suite | Pins |
|---|---|
| `crates/vor-crypto/tests/security_invariants.rs` | The MLS wrapper's epoch and ciphersuite rules. |
| `crates/vor-crypto/tests/remove_member.rs` | A removed device holds none of the next epoch's secrets. |
| `crates/vor-core/tests/sealed.rs` | A sealed version hides its name and value, verifies without a key, opens only under its own key as its own entry, and one changed byte fails the signature. |
| `crates/vor-crypto/tests/data_keys.rs` | A key grant opens only for its reader. Removing a reader starts a generation; removing the mailbox doesn't. One mailbox at most. |
| `crates/vor-vault/tests/sealed_content.rs` | Through real engines: the mailbox keeps and relays what it can't read and refuses what any member would, a removed device can't open what follows, and a later reader reads every generation. |

## Fuzzing

Every decoder at a trust boundary has a `cargo-fuzz` target in
`fuzz/fuzz_targets/`:

| Boundary | Targets |
|---|---|
| Connections | `hello`, `noise_handshake`, `noise_transport`, `framing`, `peer_frame` |
| Membership | `membership_commit`, `membership_records`, `access_request`, `access_grant`, `invitation`, `addresses`, `welcome`, `approvals`, `lag_notice` |
| Entries | `entry_version` (sealed versions, their reload, and a reader's opening), `entry_value`, `key_grant`, `prune_ask`, `prune_history` |
| Files | `descriptor`, `holdings`, `download_request`, `download_answer`, `record_open` |
| Local commands | `stdio_request`, `desk_request`, `bridges` |
| Local storage | `vault_header` |
| Imports | `keepass` |
| Private backup archives | `backup` (raw bytes and authenticated malformed inventories) |
| Bundles | `bundle` (the wire form, `receive` as a paired and an unpaired home, QR frames, kept pairings) |

Each target checks that decoding gives either a validated value or a typed
error, and that a canonical value re-encodes to the same bytes. Every
target runs under an allocation cap (`vor_fuzz::cap_allocations!`). The
corpus lives in `fuzz/corpus/`, grown from real encodings by
`fuzz/examples/seed_corpus.rs`, and every crash found is kept in
`fuzz/artifacts-regressions/<target>/`.

```sh
scripts/fuzz.sh replay            # every corpus and regression input once
scripts/fuzz.sh run --time 300    # fuzz each target from the corpus
scripts/fuzz.sh merge             # keep new inputs that add coverage
```

Fuzzing needs a nightly toolchain and `cargo-fuzz`. The main workspace
never builds `fuzz/`.

## Adapter contracts

Each port has one shared contract test that runs against both its
production and its simulated adapter
([ports and adapters](ARCHITECTURE.md#ports-and-adapters)). Real SQLCipher
crash tests, Tor store tests (`vor-onion --features tor`) and the Tor
state-on-disk scan check what the simulated adapters assume.

The tests that need public Tor (`tor_disk`, `tor_e2e`, `tor_restart` and
`tor_service_load` in `crates/vor-onion/tests/`) are ignored by default and
run on request with `--ignored`.

## Desktop scenarios

Playwright drives the real UAT binary (`vor-uat`, built with the `uat`
feature) with two or three clients over a loopback onion adapter:

```sh
npm ci && npx playwright install chromium
npm run test:uat
```

`tests/uat/` covers:

- creating and opening vaults, private backup and restore, vaults on
  drives;
- sharing, joining from a link or a QR image, groups, offline invitations;
- conflicts, members, and removal with a client closed;
- pairing two desktops by carrying bundles on a drive;
- files and save a copy, and the automatic-download warning ("Keep it off"
  leaves it off; confirming turns it on);
- going online, automatic Sync, bridges and connection status;
- the clipboard, auto-lock, and the UI contract and layout.

Every client starts with automatic downloads off, so file flows press
Download. A scenario passes only on the real app's behaviour.

## Chaos

The release gate runs in Kind (`tests/kind/`): eight independently keyed
clients, each a production image with its own durable volume, talking over
public Tor. It runs only after the desktop scenarios pass.

| Area | What the run does and checks |
|---|---|
| Vaults | A seed picks three to five overlapping vaults of five clients each, using every client (`faults.vault_groups`). Members share secrets and files; the other three are kept out. |
| Concurrent vaults | All vaults run at once, each with its own process and Tor client on every pod. The seed decides what happens; only the interleaving varies. |
| Faults | Netem partitions, delay, loss, duplication and reordering (`NetworkFault`), plus per vault a rolling restart, a kill during sync, a kill during a download, and storage taken away (`LifecyclePlan`). Each heal is checked clean. |
| Offline by default | Every create, open and reopen answers offline, then presses Go online. A join goes online by itself. An online vault answering Sync as offline fails the run. |
| Sync pacing | Clients press Sync at human pace. An early press reports `queued` with `starts_in_seconds` of at most one window (37 s) and dials when the countdown ends. |
| Access levels | A seeded reader and contributor in every vault (`faults.member_plans`). The reader is refused every write; the contributor edits only its own; nobody but the owner invites or prunes. Both screens show the same join code. |
| Join verification | In one vault a joiner waits as `awaiting_verification`, holding nothing, until the owner marks its code. |
| Files | A file downloads only on Download. A download interrupted by a deleted pod resumes by itself, and its saved copy matches. |
| History | Every member keeps the same full history. Only the owner prunes, and its prunes reach everyone. |
| Removal | A recorded pre-removal address stops answering once laggards have synced, and the removed client's Sync never completes. |
| Convergence | After faults heal: matching entries and file hashes, with conflicts, deletions and queued membership changes preserved across restarts. |
| Egress | Every pod sits behind a deny-by-default nftables wrapper allowing only Tor relays from an accepted consensus, or only the bridges (`egress.py`). Counters (`app_tor`, `app_dns`, `app_other`, `probe_*`, `unattributed_other`) must show traffic to that list and nothing else. |
| Bridges only | Two private obfs4 bridges run in the cluster (`bridges.yaml`, `bridges.py`), and a seed picks one to eight bridged clients (`faults.bridge_plan`). With every bridge down, a bridged owner reports that none answered, stays on its bridges with clean counters, and recovers when they return. |

Pods are shared between vaults, so `coordination.py` keeps faults fair:
one fault at a time, a replaced pod held until every other vault there is
back and still has its entries, and each vault's waits extended by the
time other vaults' faults cost it. Every fault a seed names must run, and
every vault a pod fault reached must be restored, or the run fails.

Each run records its seed, choices, pod events, redacted logs and
assertions. Kind scheduling and public Tor aren't deterministic, so this
gate sits on top of the simulators and never replaces them.

```sh
python3 tests/kind/run.py --kubeconfig K --seed S --summary kind-summary.json
```

**Investigating connections.** Add `--diagnostics .scratch/kind-diagnostics`
to capture each process's stderr under a private folder (0700; files
0600). Those Tor logs contain identifying network details: keep them local
and never publish them with the redacted summary. Without the option,
stderr is discarded.

**How long it takes**

| Mode | About |
|---|---|
| One vault | 1.5 to 2.5 hours, mostly Tor startup, address publication and paced Syncs |
| Five vaults at once | 2 to 3.5 hours |
| `--parallel 1` (one after another) | 5 to 10 hours |

`--parallel N` runs at most N vaults at once. Each concurrent vault adds a
Tor client to every pod, so the host needs memory for up to 40 of them.

**The summary** (`kind-summary-<run>.json` by default) is written even
when the run fails. For each vault it gives the `outcome`, its `phases`
with `seconds` and `excused_seconds`, and its `conditions`: every wait
with its `limit_seconds`. `disruptions` lists faults that reached other
vaults, `slowest_phases` the ten longest, and `widest_bounds` the ten
waits with the most slack: the ones to tighten first.

## Commands

```sh
cargo test --locked --workspace --all-features --exclude vor-forensics
scripts/memory-world.sh && scripts/memory-world.sh --webview && scripts/memory-world.sh --desktop
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
RUSTFLAGS="--cfg vor_loom" cargo test --locked --release -p vor-vault -p vor-app -p vor-desktop --lib --bins loom
npm ci --ignore-scripts && npx playwright install chromium && npm run test:uat
scripts/fuzz.sh replay
```

Use these commands to run the checks locally. The [CI workflow](../.github/workflows/ci.yml)
defines which checks run on each platform. Release builds also go through
the [supply-chain and reproducibility checks](SUPPLY_CHAIN.md).

### Native macOS breadcrumb rendering

On macOS, from the repository root:

```sh
swift tests/uat/native-crumbs.swift
```

This loads the shipped UI into a throwaway WKWebView, renders made-up
breadcrumbs through the real navigation code, and checks separators,
clipping and spacing at 1280, 980, 820 and 360 pixels. PNG snapshots go to
`test-results/native-crumbs/` (or a folder you name). It opens no vault
and runs no backend commands, so it sits beside the Chromium specs and the
full desktop scenarios.
