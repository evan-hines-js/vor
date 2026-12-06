# Threat model

This page says who uses Vor, who attacks it, what Vor assumes, and what an
attacker gets from each part they take over. It is written in terms of
what each adversary can achieve. The mechanisms behind it are in
[SECURITY.md](SECURITY.md), and the plain-words version is
[What Vor hides, and from whom](PRIVACY.md).

**Vor has not had an independent security audit.**

This model covers locked vaults, shared entries, device identities and
network traffic. Members can read the vaults they join. Network observers
can measure traffic timing and size. See [accepted exposures](#accepted-exposures).

## Actors

### Users

| User | What they hold | What they can do |
|---|---|---|
| **The person** at a device | The home's password; optionally security keys and a recovery code | Everything their home and their level in each vault allow |
| **Owner** (the `Admin` level, the device that started the vault) | The vault's authority key, derived from their home's root | Approve every admission, removal, prune, settings change and committer change |
| **Writing member** (read and write) | Every data-key generation since the vault began | Read everything; write any entry; share files; help share files it downloaded |
| **Contributor** | Same keys | Read everything; add entries and change only its own |
| **Read-only member** | Same keys | Read everything; relay what it holds; write nothing |
| **Committer** | A member device the roster names | Order membership changes into MLS commits; answer invitations; nothing without the authority's approval |
| **Mailbox** | MLS state and sealed versions, no data key | Keep and serve sealed versions and file records; read none of them |
| **Offline authority computer** (a split) | The authority key, offline | Approve or refuse each request carried to it as a bundle |

### Adversaries

| Adversary | Capability |
|---|---|
| **Random person on the internet** | Reach any onion service whose address they learn; send anything |
| **Invitation holder** | An invitation, used, unused or expired |
| **Local network attacker** | Watch and change everything on the person's link: Wi-Fi, ISP, a national firewall |
| **Tor relays and directories** | Run some fraction of relays, including the person's guard |
| **Global passive adversary** | Watch both ends of many Tor connections at once |
| **Current member** | Its level's keys, and a modified client |
| **Removed member** | Everything it held before removal, and its old keys |
| **Dishonest mailbox or committer** | The host of an always-on device in the vault |
| **Device seizure, locked** | The disk, any removable drive, time and hardware |
| **Device compromise, unlocked** | Code running as the person while the home is open |
| **Bundle courier** | The USB stick or a view of the screen between two paired computers |
| **Supply chain** | A dependency, the toolchain, or the binary the person downloads |

### Systems

| Part | Role |
|---|---|
| **Home** | One password; a private vault that never goes online, and up to eight shared vaults |
| **Shared vault** | MLS membership, sealed versioned entries, files; its own keys, Tor client and addresses on each device |
| **Desktop app** | Tauri shell; a web view that shows no secret, and Vor's own secure window that types and shows them |
| **Vault engine** | The one mutation and access path, its SQLCipher store, the lock lifecycle |
| **Tor** | Arti, one client per online vault, full vanguards, optional bridges |
| **Security keys** | FIDO2 hmac-secret; once a home has two keys, or a key and a recovery code, the password and one of them open it |
| **Paired computers** | Sealed bundles carried by drive or QR codes |
| **Removable drive** | A home on a USB stick, in a random 64-hex folder |

## Assumptions

Everything on this page holds only while these do. Each one that Vor
cannot check is marked ⚑ and listed again under
[where the model is open](#where-the-model-is-open).

### About the person

- They choose a password Argon2id makes expensive to guess, or add a
  security key, which makes a guess yield nothing without it.
- They compare a join code with the other person through a channel they
  trust before marking it verified. ⚑
- They lock or close Vor before leaving the device in someone else's
  hands.
- They read a warning before turning on automatic downloads, help sharing,
  or a copy into a shared vault, each of which says what it exposes.

### About members

- **Every member may read everything in the vault,** read-only members
  included, and may keep it forever. A relationship that needs its own
  secrecy gets its own vault.
- **A member may run a modified client.** Vor checks every level,
  signature, epoch and data-key generation in the core and on every
  incoming write, so a modified client gets what its level allows and
  nothing more.
- **A member may pass on what it sees,** the current addresses included.

### About the owner and the authority key

- **The authority key exists only while a person approves.** Vor derives
  it after a fresh password, or a password and security-key touch once the
  home has keys, typed into Vor's own secure window. It signs exactly the
  plan that window showed, and drops the key. An unlocked home signs
  nothing on its own.
- **Code running as the person while they approve can change what is
  signed.** On a password-only home, code that captured the password at
  unlock can approve with it. ⚑
- **In a split, the offline computer stays offline,** and its person
  compares each join code the request shows with the joining person. ⚑

### About the device

- **Locked, the device holds no key.** The vault's contents are sealed
  under SQLCipher, and the header shows a format version, a salt, a finder
  and a fixed-size slot table.
- **Unlocked, the operating system and every process running as the
  person are trusted.** ⚑
- **The operating system keeps some copies Vor does not control:** ⚑
  - the clipboard for up to 30 seconds after a copy;
  - swap and hibernation images where the computer writes them
    unencrypted (More › This computer says so on Linux, Windows and
    macOS);
  - Spotlight's metadata of Vor's encrypted files on macOS;
  - the WebView2 runtime's own files, whose browsing data every lock
    clears
    ([what the operating system keeps](SECURITY.md#what-the-operating-system-keeps)).
- **The hardware random number generator and the clock are honest
  enough** for key generation and for expiry. A rewound clock cannot
  extend an invitation past its bound lifetime.
- **Each honest device's clock is roughly right for the vault's retention
  period.** A clock running fast removes history early on that device
  alone; one running slow keeps it longer there, until the owner's signed
  prunes arrive. No device uses another device's clock. ⚑

### About the network

- Tor provides unlinkability between a client and an onion service against
  any adversary short of one who watches both ends.
- A bridge or pluggable transport hides Tor use from a local observer only
  until the bridge or transport is identified.
- Arti's onion service interfaces Vor uses (supplied keys, the in-memory
  keystore, restricted discovery) behave as specified; Arti marks them
  experimental. ⚑

### About always-on devices

- **A mailbox's host may read whatever the mailbox holds:** sealed bytes
  and metadata. When the mailbox also holds the committer's role, add
  every queued request (a joining device's signed access request and join
  code, each removal asked for) and when each joiner polls. ⚑
- **A reading member that holds the committer's role reads everything a
  member reads.** Vor recommends the mailbox for an always-on server and
  says so when a reading member is made committer.
- **Either may withhold.** Withholding costs availability, never
  integrity: members sync with each other without them.

### About cryptography

- X25519, Ed25519, ML-KEM-768, ChaCha20-Poly1305, AES-256-GCM, BLAKE2s,
  SHA-256, HKDF, Argon2id and MLS (RFC 9420) are sound as used.
- Vor's own construction, the epoch blinding of onion addresses, is sound;
  it has test vectors and a differential test against Tor, and no
  independent review. ⚑
- Authentication is classical: a future quantum computer able to forge
  Ed25519 or X25519 in real time could impersonate a device. Recorded
  traffic stays sealed against it, except a join's first message.

### About the build

- The binary the person runs is built from this source with the pinned
  dependencies and the vendored patches. Builds are reproducible and
  published with checksums ([SUPPLY_CHAIN.md](SUPPLY_CHAIN.md)); Vor never
  updates itself. ⚑
- The vendored patches to Arti and OpenMLS do what they say. ⚑

## Assets

| Asset | Where it lives |
|---|---|
| Entry values and file contents | Sealed in the vault and its file store; in Vor's own memory while shown in its secure window, never in the web view |
| The password, master key and root | The person's head; locked memory while unlocked |
| Security keys and the recovery code | The person's keychain and paper; each key's secret never leaves the key |
| The authority key of each vault | Derived from the home's root per vault during a freshly authenticated approval; or on the offline computer of a split |
| Who wrote what | Signed entry versions, readable by members |
| Membership | The MLS group, shared with members |
| A device's network location | Hidden behind Tor from members and the public alike |
| Which vaults a device belongs to | Separate keys, Tor client and addresses per vault |
| That a home exists on a drive | A random 64-hex folder and a fixed-size header |

## What each compromise gives an attacker

### A locked device, seized

- **The disk.** ⚑
  - Vault databases under SQLCipher, each to its bucket of pages (at
    least 4 MiB, then within an eighth).
  - The encrypted records of every stored file sit inside them, so the
    number, sizes and times of stored files show only in each database's
    bucket.
  - The databases' timestamps, each vault's local database, and how many
    shared vaults the home holds, one database each.
- **Offline guesses at the password,** each costing one Argon2id run. With
  a security key enrolled, a right guess yields the key slots' names and
  nothing inside.
- **Copies the person saved with Save a copy,** which are ordinary files.
- **Whatever the operating system kept:** swap, a hibernation image,
  indexing metadata. ⚑

### An unlocked device, or code running as the person

- **Everything the person can see and do:** every vault the home holds,
  every authority key it derives, every action under the person's levels.
  With a retention period set, history means current versions plus the
  last N days, and on a locked device seized the same as of the last time
  Vor ran there.
- **A compromised page alone gets names and structure.** The web view
  never holds a secret; it reads a value only through the secure window,
  as the person would.
- **What the secure window types and shows stays in Vor's own process.**
  The system's text controls keep short-lived copies there, freed without
  wiping, so code that can read Vor's memory reads them, as it reads the
  open vault itself. The note field checks no spelling and changes nothing
  typed, so its text goes to no system spelling service.

### Someone who takes over Vor through what it reads

A memory-safety flaw reached by peer, bundle, invitation, drive or Tor
input gets the keys Vor holds: the open vault's data keys, this device's
MLS and Noise keys, and the master key while unlocked.

What stands in the way:

- Every crate that decodes such input forbids `unsafe` in its own
  `lib.rs`, and every decoder has a fuzz target.
- One registry in `tools/invariant-audit` fails CI when a decoder is
  unregistered or lacks either.
- Registered decode modules must deny the specified panic,
  unchecked-index, arithmetic and conversion lints; missing enforcement
  fails the registry check, with no queued exemption.
- Release builds abort on any panic.

What that does not show: these lints do not prove that dependencies or
every reachable operation cannot panic, and a registered fuzz target does
not establish completed fuzz coverage.

Beyond the keys, the operating system's walls around Vor's process
(`vor_fs::sandbox`, named on *This computer*) limit what it reaches:

| System | Walls |
|---|---|
| **macOS** (App Sandbox) | Only Vor's container, files the person picked this launch and `/Volumes`. No other program can be run outside the walls, no other process debugged, no login item or launch agent written. |
| **Linux** (Landlock and seccomp, as far as the kernel supports them) | Writes only to Vor's folder, the drive folders, Downloads and the session's runtime folder; reads the person's home; runs only WebKit's helpers and the bundled transports. Tracing other processes, kernel modules, BPF, `io_uring` and raw sockets end the process or are refused. Before Landlock ABI 9 the session bus stays reachable, and on X11 any client controls other windows. |
| **Windows** (process mitigations and a job object) | No new executable memory, only Microsoft-signed DLLs, no window messages to other apps, no system settings. Files stay open to it. |

Everywhere, outbound connections stay open: Tor needs any TCP port, so
what the exploit holds can be sent anywhere.

### A host examiner after the portable build ran

- No file Vor or its web view wrote, outside RAM, when the portable build
  ran from a stick: homes stay on the stick and framework folders in its
  scratch ([the portable build](SECURITY.md#the-portable-build)).
- The operating system's own records that a program ran from a removable
  drive, and when; on Windows its name, size and hash. ⚑
- On the stick: that it carries Vor. The homes stay neutral and
  unopenable.

### A random person on the internet

- Silence from a member address: it is discoverable only with a current
  member's discovery key, and an unauthenticated caller gets nothing.
- From an answerable invitation address: that the owner's device is
  online, while the invitation answers.
- A first message bounded in size and time, then the connection closes.
- Circuit work on the device's service: introduction points cap the rate
  vault-wide, with proof of work under load.

### An invitation holder

- One join, within the invitation's lifetime, held until the authority's
  person compares the join code and approves it.
- The invitation's own address and the committer's Noise key while it
  answers; never a member address.

### A local network attacker

- That the person uses Tor, or a connection to their bridge; when and how
  much.
- Nothing of whom they talk to or what the vault holds.

### Tor relays, the person's guard included

- The guard: the person's IP address, volume and timing.
- Other relays and directories: encrypted cells and blinded descriptors.

### A global passive adversary

- **Start, stop, volume and timing of each connection,** which it can
  match end to end to link two devices that talked.
- **A Sync's volume shows only to its bucket:** at least about 62 KiB,
  then within an eighth. Every sync message has one size and each
  direction of a Sync totals a bucket of cells. The count and rhythm of
  its messages show by timing.
- **A file's size shows only to its bucket:** at least 1 MiB, then within
  an eighth. A download moves its file's padded records.

### A current member

- Everything in the vault, its members, who wrote what and when, and when
  each device syncs with it. With a retention period set, an honest
  member's app holds earlier versions and deleted entries for N days; a
  modified one may keep them forever.
- A joiner receives current versions and what the period has not removed
  yet, plus every prune record: identifiers and the version graph, no
  content.
- The current addresses of every member, until the next removal.
- Writes within its level, each signed under its own key.
- Circuit work on each member's service, at most one answered sync per
  25 seconds.

### A removed member

- What it held before removal, forever.
- Nothing written after: every removal starts a new data-key generation
  and new addresses.
- A connection to a device that has not applied the removal yet, until it
  does; every member sees which devices lag behind which removals, from
  the committer's signed lag notice, one sync behind the committer. ⚑
- Re-admission only under a new approval, which the approving person sees
  as a returning device.

### A dishonest mailbox

- **What it sees:** ⚑
  - the members, and how many entries and versions the vault holds;
  - which device wrote each version, and at which epoch;
  - the ids and sharers of shared files, and each file's size to its
    bucket;
  - when each member syncs with it;
  - that some current member fetched which file and when. In a vault of
    the sharer and one other reader, that member is the other reader.
- **With a retention period set,** sealed bytes of the last N days and the
  prune markers, which it erases by its own clock and the owner's records.
- **Nothing it can read:** it never holds a data key or a file key.
- **Sizes to a bucket.** Entry bodies reveal a Padme size bucket, at least
  1 KiB, rather than their exact name/value length. Public version
  metadata and activity remain visible.
- **Withholding,** which members route around.

### A dishonest committer at the mailbox level

- What a dishonest mailbox gets, plus every queued request with its join
  code. ⚑
- Nothing it can read: it never holds a data key or a file key.
- Ordering, delay and withholding of every membership change.
- No admission, removal, prune or settings change without the authority's
  approval of exactly that action.

### The owner's home, unlocked by an attacker

- **No approval without the person.** Every admission, removal, committer
  change, setting and prune waits for a fresh password (and a security-key
  touch once the home has keys) in Vor's own secure window.
- **Code that reads the process's memory still holds the home's root,**
  from which the authority key derives, until a separate approval root
  lands. ⚑
- **In a split:** none of that from the networked computer, which holds no
  authority key; the offline computer holds it.

### A bundle courier

- That a bundle exists, and its size to its bucket (at least 8 KiB, then
  within an eighth); a pairing offer's public key.
- Nothing it carries: each bundle is sealed to one home and signed by the
  other, and applies at most once.

### The supply chain

- Whatever the compromised component can reach. Dependencies are pinned
  and audited ([SUPPLY_CHAIN.md](SUPPLY_CHAIN.md)); builds are
  reproducible, so anyone can check a published binary against the
  source. ⚑

## Accepted exposures

These are part of the design, and stay:

- Members see everything in the vault, and when you sync with them.
- An observer of both ends can match timing; sizes show only to a bucket.
- Whoever serves you a file knows that some current member downloaded it,
  and when; in a two-person vault that member is you. Timing can link a
  download to the sync that came just before it.
- Plaintext a member already saw, and revocations a device has not yet
  applied, cannot be taken back.
- A device compromised while unlocked sees what the person sees.

## Where the model is open

Each ⚑ above is an assumption Vor relies on and does not itself check.
These are where work closes the model, most important first:

1. **Unreviewed constructions and patches.** The epoch blinding, the
   hybrid Noise handshake, the experimental Arti interfaces and the
   vendored Arti and OpenMLS patches have no independent review. A flaw in
   any of them reaches every vault.
2. **The unlocked root can derive authority keys.** Each approval requires
   fresh authentication, and the authority key is dropped after signing.
   The unlocked home still holds the root from which those keys derive,
   so an attacker reading its memory can derive them too. A separate
   approval root remains to be built. The opt-in split keeps authority
   on the offline computer.
3. **What the mailbox sees.** The mailbox learns only that some current
   member fetched a file, and when, which in a two-person vault names the
   other person, and as committer every queued request. For a newsroom it
   is a likely deployment.
4. **What the operating system keeps, and memory.** Secrets can reach
   swap, hibernation images and the clipboard. Spotlight can retain
   metadata on macOS. The desktop memory tests exercise the Linux and
   macOS secret windows. Windows needs a separate check, as do Arti’s
   online keys and MLS group secrets. [Memory checks](SIMULATION.md#memory-world)
5. **What a seized disk shows.** Each vault database's bucket and
   timestamps show its volume and when it last changed, and the number of
   databases shows how many shared vaults a home holds; stored files hide
   inside their vault's database.
6. **Release integrity in practice.** For a particular download, check
   its checksum against the signed release list and the independent
   rebuilder’s signed list. Each list identifies the artifacts its signer
   confirmed. [Checking a download](SUPPLY_CHAIN.md#release-signing)
7. **Human steps.** A join code compared over a channel the adversary
   controls, or a split's offline computer taken online, undoes what each
   protects. Both are shown plainly; neither can be checked by Vor.
8. **Walls around the process.** Linux confinement depends on the
   running kernel. **This computer** shows which protections are active.
   On Windows, process mitigations leave filesystem access under the
   user’s account permissions. All registered decoder modules enforce
   the required lints. Dependencies can still panic, and Vor’s fuzz
   targets do not cover Arti’s own parsers.
9. **Revocation lag.** A device that has not applied a removal still
   accepts the removed member. Every member sees which ones, as the
   committer reports them, and the gap closes when each syncs. The report
   is the committer's word: a dishonest committer can hide lag a member
   did not see for itself.
10. **The source's footprint.** An installed app on a source's computer is
    evidence in itself.
11. **One authority.** One owner's key decides every membership change;
    losing it, or having it taken, decides the vault.
12. **Parsing untrusted input in the app's own address space.** Every
    decoder of peer, bundle and invitation input runs in the process that
    holds the keys; a memory-safety flaw in a dependency's decoder reaches
    them.
