# Architecture

Hello! This page shows how Vor's pieces fit together, and how the main
things a person does flow through them. The rules each piece keeps are in
[Vault design](DESIGN.md), and the files it keeps are listed under
[On disk](DESIGN.md#on-disk).

## Crates

Vor is one Tauri desktop app with a Rust engine inside. The core is a
peer-to-peer key-value store over Tor. Files sit beside the core as an
extension, and reach it only through the vault's extension interface.

```mermaid
flowchart TB
    desktop["vor-desktop: Tauri shell and UI"]
    app["vor-app: command API, sessions, network launcher"]
    files["vor-files: file extension"]
    bundle["vor-bundle: bundles between homes, pairing, carriers' port"]
    gossip["vor-gossip: exchange, listener, service set"]
    vault["vor-vault: the one mutation, access and recovery path"]
    crypto["vor-crypto: MLS, Noise, invitations, admission"]
    keys["vor-keys: Argon2id, locked master key, sealing"]
    core["vor-core: entries, versions, conflicts"]
    ids["vor-ids: identifiers, device keys, signatures, onion addresses"]
    onion["vor-onion: transport ports, Tor adapter, stall rule"]
    overlay["vor-overlay: which peer to try next, with no payloads or keys"]
    authenticator["vor-authenticator: the security-key port (FIDO2)"]
    fs["vor-fs: owner-only files, free space, memory kept out of swap and dumps"]
    sim["vor-sim: seeds, schedules, replay, shrinking"]

    desktop --> app
    desktop --> authenticator
    desktop --> fs
    app --> authenticator
    app --> overlay
    app --> fs
    gossip --> overlay
    vault --> overlay
    vault --> fs
    files --> fs
    onion --> fs
    authenticator --> keys
    overlay -.-> sim
    app --> files
    app --> bundle
    bundle --> crypto
    app --> gossip
    gossip --> vault
    gossip --> onion
    files --> vault
    files --> onion
    vault --> crypto
    crypto --> keys
    crypto --> core
    core --> keys
    core --> ids
    keys --> ids
    onion --> crypto
    vault -.-> sim
    onion -.-> sim
```

Dotted lines are the simulation hooks: providers for time and entropy, and
the simulated adapters behind each port.

Two more crates serve the tests alone: `vor-test-fixtures` (shared vault and
transport fixtures) and `vor-forensics` (canaries, and a scanner that looks
for them in a running Vor's memory).

**The database stays private.** SQLCipher persistence is a private module
inside `vor-vault`; only that crate can reach its store and its mutation
methods.

**Extensions get a fenced corner.**

- Each extension has a namespace, and its tables, indexes and triggers are
  named `ext_<namespace>_…`.
- It reaches them through a connection of its own, opened while the vault
  is unlocked.
- A SQLite authorizer, installed for that connection's whole life, admits
  statements only on those tables: reads, writes, its own `CREATE
  TABLE`/`CREATE INDEX`/`CREATE TRIGGER`, its own transactions, and
  SQLite's pure built-in functions.
- File copies, holdings of copies and request journals live behind this
  fence. So does the bundle layer's record of the bundles each vault
  applied, written inside the entry write it belongs to.

**`vor-bundle` is the one interface between homes**
([bundles](DESIGN.md#bundles)): bundle keys from a home's seeds, the seal
and the one `receive`, pairings and their codes, and the `Courier` port
with its in-memory and QR-sequence adapters. It does no I/O. The drive
adapter, the record of what each vault applied, the inbox and outbox, and
what a bundle means in plain words live in `vor-app`.

*In the code:* `ExtensionHome::open`, `ExtensionStore`, `ExtensionTables`,
`ext_bundles_applied`, `Vault::write_with_extension`.

## Ports and adapters

Every effect on the outside world goes through a port, with a production
adapter and a simulated one. Shared contract tests run against both.

| Port | Production adapter | Simulated adapter |
|---|---|---|
| Dial a member's sync port (`DialPort`) | Arti onion client | `MockNetwork::dial_port` |
| Host onion services (`OnionHostPort`) | Arti onion services, in-memory keystore | `MockNetwork::host_port` with a publication delay |
| Outbound Tor streams by purpose (`TorEgressPort`) | Arti with circuit isolation | `MockNetwork::egress` |
| Time and entropy (`Provider`) | System clock and OS randomness | Seeded per device and subsystem |
| Storage | SQLCipher | SQLCipher with fault triggers |
| Carry a bundle (`vor_bundle::Courier`) | A file on a drive (`DriveFile`); an animated QR sequence (`QrSequence`) | `InMemory`, and the seeded courier of `tests/bundles.rs` that delays, loses, duplicates, reorders and changes bundles |

**`MockNetwork` is the one simulated network.** Every device is a node on
it, and every fault is a rule on it:

- cuts, and one-way cuts;
- seeded in-order delay;
- throughput limits that release a cell at a time;
- a connection cut partway through its bytes, and severed connections;
- refused launches;
- a new address that becomes dialable a seeded time after it reports
  itself reachable;
- a service that fails after it published;
- a node, or the whole network, dying.

Sync streams run the production framing over its byte links, so the stall
rule sees exactly the bytes Tor would deliver.

The desktop UAT build adds a loopback adapter for both onion ports, so
Playwright can drive several real clients on one machine.

### The membership authority

The owner's device orders every membership change through one port inside
`vor-vault`. The vault submits typed inputs, and the authority's state
machine turns each into commits with their approvals and receipts.

```mermaid
flowchart LR
    vault["Vault: settle a request, refresh keys, set the version limit"]
    port["AuthorityPort"]
    single["SingleDevice adapter"]
    decide["decide: session and store in, Decision out, nothing written"]
    apply["apply: MLS state, commit and receipts in one transaction"]
    vault -- AuthorityInput --> port
    port --> single
    single --> decide
    decide --> apply
    apply -- AuthorityOutput --> vault
```

- **One adapter today.** `SingleDevice` decides and applies each input as
  it arrives.
- **Room for a replicated one.** `decide` depends only on the state it
  reads, so a replicated adapter can order inputs in a shared log and
  apply each one on every replica through the same two functions.
- **One contract test.** `authority/tests.rs` runs one script of inputs on
  two equal vaults and checks every output, the idempotent resubmission of
  each settled request, the refusal of every commit once membership froze,
  and equal logs.

## Runtime

An open vault is offline or online. Offline, it runs only its session and
engine: no Tor client, no services. Online, it runs the parts below. Going
offline drops every network part; locking drops all of them.

**The session owns the open vault.**

- Commands run on it one at a time, and background work borrows the vault
  under leases that end with its lifetime.
- It holds two lifetimes side by side: *access* (joining, member with its
  file layer, or ended) and *the network* (offline, or online with its
  run).
- Access moves by one path after the session opens. A granted join makes
  the device a member. A vault that locked, or showed itself a copy, ends
  access and goes offline.
- Ended access stays ended. Opening the vault again makes a new session.

```mermaid
flowchart LR
    ui["UI / stdio"] --> session["Session (vor-app)"]
    session --> local["LocalVault and its engine"]
    session --> run["NetworkRun: network lifecycle task"]
    run --> tor["Tor client for this vault"]
    run --> pacer["Sync automatically"]
    pacer --> goal["Sync goal"]
    goal --> local
    goal --> tor
    tor --> services["ServiceSet: current, previous, catch-up and invitation services"]
    services --> listener["Listener: sync port"]
    services --> fileport["File port"]
    listener --> local
    fileport --> agent["File agent"]
    agent --> local
    reconcile["Reconcile task"] --> services
    local -.->|"services changed"| reconcile
```

Background tasks hold unlock-session leases, never engine handles of their
own, and no task holds an engine lock across network I/O.

**Services stay hard to find.**

- Every member service uses restricted discovery: its descriptor is
  encrypted to the discovery keys of the current members it serves, so
  only they can find it. Invitation services are the only open ones
  ([restricted discovery](ONION_ADDRESSES.md#6-restricted-discovery)).
- Every service, member or invitation, asks its introduction points to
  pass on at most 7 introductions a second in bursts of 159. That is every
  other member of a full vault pulling once per shortest pace window, or
  all arriving at once.
- Under load, every service asks callers for proof of work.

*In the code:* `vor_app::session::Session`, `Session::follow`,
`NetworkRun`, `ServiceSet`, `service_config` in
`crates/vor-onion/src/real.rs`.

## Online and offline

The session holds one state, offline or online, so a Tor client runs
exactly while the vault is online. Each request names its network effect:

| Effect | Requests | What happens |
|---|---|---|
| `Open` | `create`, `open` | Goes online only when this device's "Go online when I open this vault" setting is on. |
| `Online` | `join`, `go_online` | Goes online. |
| `Offline` | `go_offline` | Goes offline. |
| `Lock` | `lock` | Takes the same path as going offline, then locks. |
| `Restart` | Bridge settings | Restarts an online network; leaves an offline one alone. |
| `Keep` | Everything else | Leaves the network as it is. |

```mermaid
stateDiagram-v2
    [*] --> Offline: create, or open with the setting off
    [*] --> Connecting: open with the setting on, or join
    Offline --> Connecting: Go online, or yes to "go online to sync / share / download?"
    Connecting --> Ready: Tor bootstrapped, directly or through a bridge
    Connecting --> Retrying: failure tor or bridges
    Ready --> Retrying: failure lost
    Retrying --> Connecting: paced retry, same bridges
    Ready --> Interrupted: the responder ended
    Connecting --> Stopped: this device's own vault data failed
    Ready --> Stopped: this device's own vault data failed
    Stopped --> Connecting: Go online
    Connecting --> Offline: Go offline
    Retrying --> Offline: Go offline
    Ready --> Offline: Go offline
    Offline --> [*]: lock
    Ready --> [*]: lock
```

These states are the reply's `connectivity` kinds
([APP_API.md](APP_API.md#online-and-offline)). Inside `Ready`, `address`
says how far this device's current address has spread. The full startup
machine, with publishing and relaunch, is in
[network startup](DESIGN.md#network-startup).

**On an offline vault:**

- **Opening never asks.** Reading, writing, resolving and saving copies of
  stored files all work offline.
- **`sync` and `share` start nothing** and reply
  `{"kind":"offline","action":"sync | share"}`. The desktop asks "go online
  to sync?" (or to share) and goes online only on a yes.
- **`download` keeps the request,** replies with its job `paused`, and
  starts once the vault is online. The desktop asks "go online to
  download?".

Every download is scheduled in one place, keyed by the durable id of the
shared copy it receives. Its network is offline, online with its dial port
and turns, or closed with the file layer.

*In the code:* `Offline { access, rest }` and `Online { link, run }` in
`crates/vor-app/src/session.rs`, `Request::effect` in
`crates/vor-app/src/lib.rs`, `vor_files::downloads`.

## Encrypted object storage

The object store keeps file ciphertext, and nothing else. It sits below the
encryption layer and holds no keys. SQLCipher still owns the vault's
metadata.

- **Only ciphertext goes in.** The one type writes accept has a private
  constructor and immutable bytes, and only a successful record encryption
  issues it.
- **Nothing read is trusted.** Reads return untrusted bytes that the
  record layer authenticates before use.
- **The port is small:** opaque object ids, streaming readers, ciphertext
  append, tail truncation, durable publication without replacement, and
  recovery against the ids metadata still names.
- **Publish first, reference second.** Publication completes durably
  before metadata commits a reference.
- **Failures clean up.** A failed write may leave a tail, which the
  encryption layer validates and removes on resume. Recovery runs with
  exclusive access and removes abandoned stages and unreferenced objects.

**Where the records live.** Every record sits inside the vault's own
SQLCipher database, on a connection of the file layer's own that the
vault's lock closes.

- One row of `ext_files_record_bytes` per record, with `ext_files_records`
  naming which record of which object it is.
- A stage's rows carry its stage id, and publication renames them to the
  object.
- Writers commit 64 records (4 MiB) per transaction, and removal deletes
  64 per transaction from the end, so the rollback journal never holds a
  whole copy.

**Who uses it.** Imports, serving, downloads, saved-copy reads and cleanup
use this port. Explicit plaintext exports use the separate filesystem
port. Private and shared stores stay separate, and the private download
sink still owns encryption and its unlock lease. A replacement backend can
be supplied at the application's composition boundary, and an independent
in-memory adapter exercises the same contract in tests.

*In the code:* `vor_files::objects::ObjectStore`, `record::Ciphertext`,
`VaultObjects`, `FileAgent::open_with_objects`,
`StoreGate::open_with_objects`.

### What a locked snapshot shows

A stored file is no file of its own, so a locked home shows neither how
many files it stores nor their sizes or timestamps.

- **Each vault database is settled to a bucket of pages** (at least 4 MiB,
  then within an eighth). Its size shows its total volume to that bucket,
  and its timestamps show when it last changed.
- **Every stored file is padded** to a bucket of records as well.

**What still shows.** Access patterns are visible, and two snapshots are
distinguishable: comparing them shows which pages changed and which bucket
a database moved to. Deleted records become free pages that `secure_delete`
zeroed inside the encrypted file. Earlier rollback journals may remain,
encrypted, in freed disk blocks.

Tests state which observer they cover, and `vor_test_fixtures::at_rest`
accounts for every file a home may hold.

**Help wanted.** Community design reviews, alternative proposals and
prototype adapters are welcome. Useful contributions include an explicit
leakage model, snapshot-based regressions, crash and recovery simulations,
SQLCipher allocation experiments, and measurements of disk and write
amplification. Please discuss the design in an issue before a large
implementation; see [CONTRIBUTING.md](../CONTRIBUTING.md).

## Flows

### Create

```mermaid
sequenceDiagram
    actor P as Person
    participant A as vor-app
    participant H as VaultHome
    participant V as LocalVault
    P->>A: create(password, bridges?)
    A->>H: refuse a password that opens another vault
    H->>V: new random directory, Argon2id, sealed header
    V->>V: MLS group with this device as owner, bridges saved
    A-->>P: directory, connectivity offline
```

Nothing touches the network until the vault goes online. With no other
member yet, an online owner hosts no member address (`alone`); its first
Share hosts that invitation's open address.

### Join by invitation

```mermaid
sequenceDiagram
    actor J as Joiner
    participant JD as Joining device
    participant OD as Owner device
    actor O as Owner
    J->>JD: join(password, invitation, bridges?)
    JD->>JD: new identity, credential with transport keys, go online
    J->>JD: Sync
    JD->>OD: Noise IK to the invitation address under its pre-shared key, join hello
    OD->>OD: admit: answerable invitation
    JD->>OD: access request with invitation proof
    OD->>OD: record the request and its join code
    OD-->>JD: awaiting verification, no vault keys
    JD->>OD: asks again while it waits
    O->>OD: compare join codes, mark_verified
    OD->>OD: queue the admission in the same transaction
    OD->>OD: commit add, carry the current generation, archive, receipt in one transaction
    OD-->>JD: grant with Welcome for epoch J and the carried generation
    JD->>JD: join group, open the carried generation, compute addresses, host own service
    JD->>OD: hybrid Noise IK to the owner's current address, member hello
    OD-->>JD: Peers sweep: whole vault
    OD->>OD: finish invitation, withdraw its service
```

- **One code, two screens.** Both devices derive the same join code from
  the invitation contact and the exact signed access request, and each
  marks its own copy verified ([join codes](DESIGN.md#join-codes)).
- **At most 32 invitations,** open or bound, exist at once.
- **The joiner keeps its own time.** Its invitation has ended once the
  signed expiry (one day) passes, or, once the owner answered it, one
  bound lifetime (30 days) after that expiry. It then shows "This
  invitation has ended." and stops asking.

*In the code:* `JoinCode`, `MAX_OPEN_INVITATIONS`,
`invitation_answers_until`.

### Sync goal

```mermaid
sequenceDiagram
    actor P as Person
    participant Pa as Engine pacing
    participant G as Sync goal
    participant M as Member device
    P->>G: Sync
    alt pacing closed
        G-->>P: queued, starts_in_seconds counting down
        Note over P,G: further presses join the banked Sync
    end
    loop until every reachable member is done
        G->>Pa: when may this member be dialed?
        Pa-->>G: past the rest and its window
        G->>G: wait that out, then draw the member's next window (5 to 10 s, longer past 32 devices)
        G->>M: Noise IK, member hello
        M->>M: admit, then check its 25 s window for this caller
        alt inside the window, no membership progress
            M-->>G: no reply, so the goal dials again at its next window
        else accepted
            M-->>G: reply hello
            G->>M: sweep both ways from the checkpoint
        end
        alt no byte moves for one stall window
            G->>G: drop the connection, pause (1 s doubling to 2 min)
        else sweep finishes
            G->>G: member done
        end
    end
    G-->>P: synced
    G->>Pa: ended: the next window opens 5 to 10 s from now (longer past 32 devices)
```

One pacing serves your Sync and "Sync automatically" alike. Both sides
keep their windows in the engine's memory, so a restart forgets them, at
the cost of at most one refused or extra connection per member
([pacing](DESIGN.md#pacing)).

*In the code:* `vor_vault::pacing`.

### Removal and catch-up

```mermaid
sequenceDiagram
    participant O as Owner device
    participant L as Lagging member
    participant R as Removed device
    O->>O: removal commit: keep every version, record lagging rows, retain S_e
    O->>O: serve address(owner, e) with restricted discovery for lagging members
    O->>O: host address(owner, e+1)
    R->>O: dial address(owner, e)
    Note over R,O: descriptor cannot be decrypted, no connection
    L->>O: dial address(owner, e) with discovery key
    O->>O: admit: CatchUp, peer behind
    O-->>L: commit e to e+1
    L-->>O: signed acknowledgement, floor rises
    O-->>L: End Retry
    L->>L: keep the removed writer's versions it holds, move to address(L, e+1)
    L->>O: dial address(owner, e+1), Peers sweep
    O->>O: row deleted, retire address(owner, e)
```

When the owner presses Sync, it also dials lagging members at their old
addresses, so the change reaches every online device
([committer catch-up](ONION_ADDRESSES.md#5-committer-catch-up)).

### Share, download and save a copy

```mermaid
sequenceDiagram
    actor S as Sharer
    participant SD as Sharing device
    participant RD as Recipient device
    actor P as Recipient
    S->>SD: set_value(key, fields, attach: source)
    SD->>SD: encrypt once under the file's key, write the entry attaching it, commit
    P->>RD: Sync
    RD->>SD: pull finds the file value: name, size, sharer
    alt automatic downloads off (the default)
        P->>RD: download(revision)
    else automatic downloads on
        RD->>RD: the reconcile after the pull requests it
    end
    RD->>RD: record the request (requested), kept until done
    loop until stored, canceled, or no longer shared with this device
        RD->>RD: next holder: the mailbox, then the sharer and helpers, shuffled
        RD->>SD: file port, on a fresh circuit: request with fresh X25519 and ML-KEM keys and a member tag for this holder
        SD->>SD: StoreGate::authorize: some current member tagged it, a current version carries the file, this device serves it
        SD-->>RD: its stored records, each wrapped in a fresh channel key
        RD->>RD: authenticate each record under the file's key, store it as it is
        Note over RD,SD: holder away: unreachable, next holder, reconnect paced
    end
    RD->>RD: verify the whole file against its digest, flush, record stored
    P->>RD: save_copy(revision, folder)
    RD-->>P: plain warning, then an ordinary file in that folder
```

- **A download is a kept request.** Every reconcile (going online, each
  pull, each membership change) starts each requested download that isn't
  running, from its encrypted partial copy, from whichever holder answers.
- **Four things end it:** storing the file, a Cancel, no current version
  sharing the file with this device, or the loss of vault access.
- **Automatic downloads are off by default.** The desktop turns "Download
  shared files automatically" on only past a plain warning, and then every
  file shared with this device is requested after each pull
  ([files](DESIGN.md#files)).

*In the code:* `set_toggle` with `auto_download`, `StoreGate::authorize`.
