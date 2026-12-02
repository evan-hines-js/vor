# Security

Hello! This is the security reference: what protects your vault, which
attacks each protection answers, and where the protection stops.
[Privacy](PRIVACY.md) is the short version of who sees what, and the
[threat model](THREAT_MODEL.md) says who the attackers are.

**Vor has not had an independent security audit.**

## Overview

Vor encrypts vault contents on disk, authenticates member devices and
verifies signatures on shared changes. Devices connect through Tor onion
services. Timing and shared content can still identify participants.

- Members with reading access can read the whole shared vault.
- Members see when you sync with them.
- Network observers can see traffic timing and sizes. An observer at both
  ends may be able to link a connection.
- The operating system may keep things outside Vor's control
  ([what the operating system keeps](#what-the-operating-system-keeps)).

## Who and what

The [threat model](THREAT_MODEL.md) describes the people who use Vor, the
attackers, the parts Vor relies on, and what an attacker gains from taking
over each part. The sections below are the protections that hold those
lines.

## Trust boundaries

```mermaid
flowchart LR
    subgraph device["This device (trusted while unlocked)"]
        ui["Desktop UI / stdio API"]
        app["vor-app"]
        engine["Vault engine"]
        disk[("Encrypted vault directory")]
        ui --> app --> engine --> disk
    end
    subgraph tor["Tor network (untrusted)"]
        relays["Relays, bridges, onion directories"]
    end
    peers["Other members' devices (trusted with vault contents)"]
    outsiders["Outsiders, removed devices, invitation holders"]
    pts["Pluggable transport programs (trusted, chosen by path)"]
    app -->|"Noise IK inside onion circuits"| relays
    app -->|"starts"| pts
    pts --> relays
    relays --> peers
    outsiders -.->|"reach onion services, get silence"| relays
```

- Vor validates incoming protocol messages. The test suite exercises
  decoders with [fuzz inputs](SIMULATION.md#fuzzing).
- **Vor starts very few programs.** Pluggable transports, at the full path
  you typed, and the file cleaner if you turned one on.

## Layers

| Layer | How | What it protects |
|---|---|---|
| Vault at rest | An encrypted database (SQLCipher), keyed from a master key sealed in the header under Argon2id of your password, plus a security key or recovery code once you add one ([key slots](#key-slots-password--security-key)) | A locked vault's contents and metadata |
| Neutral storage | Random folder names; a header that looks the same for every vault; the vault's id sealed inside | Which vaults are which, how many have security keys, and matching two seized devices to one vault |
| Membership | MLS (RFC 9420). The committer orders changes; the vault's authority key approves each one, only after a fresh password or security-key touch; every member checks every commit | The roster, its secrets and addresses, and removal |
| Identity scoping | Every device key made per vault and per device; one Tor client per vault | Linking one device's vaults to each other |
| Peer channel | A Noise handshake whose every key comes from X25519 and ML-KEM-768 together, admitted against the roster; silence for anyone else ([recorded traffic](#recorded-traffic-and-quantum-computers)) | Member traffic recorded in transit |
| Authorship | Each version signed by its author's device; every write checked, locally and on arrival | Who wrote what, and permissions against a modified client |
| Addresses | Each device's onion address changes with the membership, and only current members can find it ([onion addresses](ONION_ADDRESSES.md)) | Both ends' IP addresses; reachability by removed devices and by anyone who learns an address |
| Tor hardening | Full vanguards; member traffic and external services on separate circuits; introductions limited to 7 a second in bursts of 159, with proof of work under load | Guard discovery; mixing member traffic with anything else |
| Sync pacing | Each device dials a member at most once per window (5 to 10 s in a vault of up to 32 devices, up to 25 to 30 s when full). A responder gives an earlier connection no reply ([pacing](DESIGN.md#pacing)). A member can still make a small vault's devices build a rendezvous circuit once every 5 s; full vanguards keep those circuits off the guard | Guard discovery by a member asking for circuits as fast as it likes |
| Downloads | A shared file downloads only when you press Download, unless you turn on automatic downloads past a plain warning | A member placing content on others' devices by sharing it |
| Entry to Tor | Optional bridges and pluggable transports, set before first contact | That you use Tor, unless the transport or bridge is identified |
| Files | Encrypted once under the file's own key, which only readers hold; every record and the whole file checked, whoever sent it; a fresh hybrid key per download; **Save a copy** is the only readable write | File contents in transit and on disk, and a holder serving wrong bytes |
| Network behaviour | A vault opens offline until you go online; sync is pulled ([sync](DESIGN.md#sync)); no telemetry, no update checks | Background beacons |
| Key refresh | Each device refreshes its own MLS keys about daily | What's written afterwards, from someone who copied the device's earlier keys |
| Unlocked session | Auto-lock on sleep, screen lock and inactivity; clipboard cleared after 30 seconds and kept out of clipboard history; screen capture restrictions where supported; core dumps off | Secrets left on an unattended screen, in the clipboard, or in a crash dump |
| Decoders and walls | Decoders without `unsafe`, each with a fuzz target; release builds abort on panic; the process walled in by the system ([Vor's walls](#vors-walls)) | How far a flaw in reading untrusted bytes can reach |

*In the code:* `ApprovalPolicy::accepts`, `GroupSession::admit`,
`GroupSession::authorize_author`.

## Recorded traffic and quantum computers

Member connections and file downloads derive channel keys from both X25519
and ML-KEM-768. This is intended to protect recorded content if one of the
two key agreements is later compromised. The first invitation message uses
a different construction, described below.

| What | How it's protected |
|---|---|
| Member connections | Hybrid from the very first message, with a fresh ML-KEM exchange on top, so the keys survive a later theft of a long-term ML-KEM secret too. |
| Joins | Hybrid after the first message. See the limit below. |
| Downloads | The file is sealed under its own 256-bit key. Each download's channel key mixes a fresh X25519 and a fresh ML-KEM-768 agreement. |
| Stored versions | Sealed with AES-256-GCM under a 256-bit data key, on devices and on the mailbox alike. |
| Key grants | Wrapped to each reader with fresh X25519 and fresh ML-KEM-768. |
| Bundles | Sealed the same hybrid way ([bundles](#bundles-between-computers)). |

The limits:

- **A join's first message is the one exception.** An invitation carries
  no ML-KEM key, so it stays small enough for a QR code. That one message
  is protected by the invitation's secret plus X25519. Someone who records
  it, later gets hold of the invitation, and breaks X25519 learns the
  invitation's id and the joiner's transport key for that one join.
  Everything after it is hybrid.
- **Authentication stays classical, by design.** X25519 and Ed25519 prove
  who is on each end. Pretending to be someone has to happen during the
  handshake, and a later quantum computer can't reach back into one that
  already finished.
- **Tor itself stays classical.** Someone who records a Tor link and later
  breaks its X25519 learns which onion services a device reached and when,
  as Tor's own analysis says, and reads none of the Vor channel inside.
  MLS's own internal encryption is classical too, and travels inside the
  hybrid channel.
- **Sizes and timing still show.** Entry names and values are padded to a
  size bucket (at least 1 KiB) before sealing. A version's public facts
  and its timing remain visible.
- **Which key a ciphertext was made for.** Published proofs (Grubbs, Maram
  and Paterson, Eurocrypt 2022; Maram and Xagawa, PKC 2023) show Kyber's
  ciphertexts don't reveal the key they were made for. ML-KEM keeps that
  ciphertext. We know of no such proof stated for the final FIPS 203 text
  itself. The key in question is also known only to current members.

*In the code:* `Noise_IKpsk0+hfs_25519+MLKEM768_ChaChaPoly_BLAKE2s`,
`vor_keys::padding`, `vor_crypto::keys::KeyGrant`.

## At rest: not one plaintext byte

Every byte Vor writes to disk is encrypted, with one exception: a copy you
save with **Save a copy**, after a plain warning. The full layout is in
[the design](DESIGN.md#on-disk). In short:

- **The home.** One header and one sealed record. Each of its vaults,
  private and shared, keeps its own encrypted database beside them.
- **The vault.** Entries, membership, settings and stored files all live
  in the vault's one database. Inside it each version is sealed again, so
  even the database's own memory cache holds only sealed values. A value
  is readable just while one request reads it, in a buffer wiped
  afterwards ([versions](DESIGN.md#versions-and-conflicts)).
- **The database file** is created owner-only, sorts in memory, and writes
  only encrypted pages, journal included.
- **Neutral names.** A home's folder is 64 random hex characters, and
  every name inside is a digit or two. Nothing says Vor, vault or files.
- **Tor.** Onion keys and Tor's working state stay in memory. Guard
  choices are sealed inside the vault. A bridge helper's folder exists
  only while it runs.
- **The window.** The web view keeps its data in memory, with the page
  built into the program, so it writes no cache, cookie or local storage.
- **Cleaned files** pass to the cleaner and back through pipes and memory
  only ([residual risks](#residual-risks)).
- **Diagnostics** go to standard error. Enabling `VOR_DEBUG_TOR=1` can expose identifying network details.

*In the code:* `every_byte_a_device_stores_is_encrypted` checks every
stored file against `vor_test_fixtures::at_rest`;
`nothing_tor_keeps_reaches_the_disk`, `crates/vor-onion/tests/tor_disk.rs`,
`crates/vor-desktop/tests/shell.rs`.

### A seized device

| State | What it shows |
|---|---|
| Locked | How many homes there are, their sizes and modification times; each database's size in steps (at least 4 MiB); whether a home has shared vaults; and any saved copies, which are ordinary files. Stored files are rows inside a database, so their number and sizes show only in that step. |
| Locked, password known, no security keys | Everything in that home, every vault. |
| Locked, password known, security keys on | The names of its keys and whether it has a recovery code. Nothing inside without a key or the code. |
| Unlocked | Everything in the open home, every vault, including an owner's kept membership secrets. Auto-lock limits how long a device stays this way. |

A deleted file's records are zeroed inside the encrypted database. Older
encrypted journals may linger in freed blocks of the disk.

### The private vault and the shared vaults

- **The private vault never connects to anything.** A network request has
  to name a shared vault, and the private one can't be named that way
  ([a home](DESIGN.md#a-home)).
- **Keys are kept apart.** The private vault's key is the home's root.
  Each shared vault has its own random key, wrapped under that root. A
  leaked shared key reveals neither the root nor any other vault's key.
- **Private backups leave shared keys out.** Recovering a shared vault
  starts an empty database and catches up through membership, so a
  removed device stays out.
- **Vaults are apart on the network.** Each has its own device keys, onion
  addresses, Tor client and guards. Members of one learn nothing of
  another.

The limits:

- **Several vaults online can be counted.** Each runs its own Tor client,
  and someone watching your connection to Tor can count them
  ([privacy](PRIVACY.md)).
- **One password opens every vault in a home, by design.** If someone
  could make you unlock, keep the vault they mustn't see in a home of its
  own, under its own password.
- **A seized home shows how many shared vaults it holds,** by its number
  of databases, and nothing more about them.

### Bundles between computers

A home's bundles go only to computers you paired with, by comparing one
pairing code on both screens ([bundles](DESIGN.md#bundles)).

- **Signed and sealed.** Each bundle is signed by the sending home and
  sealed to the receiving one with X25519 and ML-KEM-768 together. Its
  signature is classical, like the rest of Vor's authentication.
- **Refused:** a bundle for another home, one changed on the way, one
  signed for another home and passed on, and an entry copy from a computer
  whose code you didn't compare.
- **Applied once.** A copy made on a drive changes nothing the second
  time.
- **A pairing offer travels in the clear** and carries only a public key.
  Whoever swaps it on the way holds a different key on each side, and the
  two screens then show different codes.

A home that never touches the network reaches another computer only this
way.

### The authority key on an offline computer

After a [split](DESIGN.md#split-the-authority-offline-the-vault-networked),
the offline computer holds the root, the private vault and every authority
key, and is no longer a member. The networked computer has its own
password and holds the member device, with no authority key.

- **A seized networked computer gives up** what a member reads, and the
  committer's power to order, delay or withhold changes.
- **It can't admit, remove or prune.** Each needs an approval only the
  offline computer signs.
- **Requests and approvals cross only as bundles,** between paired
  computers.
- **The offline computer checks each request itself** and works out a
  join's code from the request. You compare that code with the person
  joining, by a route you choose.
- **A forged request can only ask.** A fake join shows a code the joining
  person never sees, and a removal asks for what any member may ask.

Copying an entry into a shared vault shows it to every member, and to
every device that joins later. Deleting the copy afterwards takes nothing
back from a member who already has it, and the app says so first.

### Key slots: password + security key

The password finds the vault. Once the vault has a second way in, a
security key or the recovery code unlocks it.

1. Argon2id (64 MiB, 3 passes, 4 lanes) stretches the password.
2. That splits into a **finder**, kept in the header, and a **password
   secret**, kept only in memory. The finder is compared in constant time
   and opens nothing.
3. The password secret opens the slot table, which is the same size for
   every vault.
4. **Password only:** one slot seals the master key under the password
   secret.
5. **With keys:** once there are two security keys, or a key and a
   recovery code, the password-only slot is gone. Opening the master key
   now needs the password *and* one factor.

What each thing gets an attacker:

| They have | They get |
|---|---|
| A copied header | Password guesses, each at Argon2id's cost. A matching finder proves nothing about who owns the vault. |
| The password, on a keyed vault | The key names and whether a recovery code exists. Nothing inside. |
| The password and an old header that still lists a removed key, plus that key | That older copy. Removing a key changes the current header only. |

- **No vault is one lost key from gone.** The rule is two or more keys, or
  a key and the recovery code, and at most five keys.
- **The recovery code** is 50 symbols (250 bits), shown once as ten groups
  of five. It stands in for a lost key, never for the password. A
  forgotten password cannot be recovered.
- **Changing the password** needs no key. Adding or removing a key, or
  making a new recovery code, needs the current password.
- **Every change replaces the header whole,** so a crash leaves the old
  one or the new one.
- **Keys talk to Vor directly** over USB, never through the web view.
  Nothing is stored on the key. A key added with its PIN asks for the PIN
  at every use.

A security key protects against someone who learns your password, and
against guessing on a copied vault. It does not protect against someone
forcing you to unlock, or against a device that is unlocked or taken over.

*In the code:* `crates/vor-keys/src/header.rs`, `FactorSet`,
`crates/vor-authenticator`,
`a_crash_at_any_step_of_adding_a_key_leaves_the_old_header_or_the_new`.

### Forgetting a home

"Forget this vault on this device" asks for the home's password and erases
it. Afterwards that password answers exactly as a wrong one does.

1. The headers are overwritten with zeros and synced. From here nothing
   opens the home: no password, key or recovery code.
2. A journal lists the neutral names left in the folder.
3. The zeroed headers are removed.
4. In the background, everything in the journal goes, then the journal
   and the folder.

- **Every step can be repeated safely.** A half-erased home never opens,
  and Vor finishes any interrupted erasure at every start, every unlock
  and every new home, on every mounted drive.
- **Only the header is overwritten.** The rest is ciphertext under keys
  only the header held. An SSD or a copy-on-write file system would keep
  old blocks of any overwrite anyway.
- **An erasure can't reach a copy** someone already made.

*In the code:* `crates/vor-vault/src/erasure.rs`,
`an_erasure_stopped_after_any_step_opens_nothing_and_finishes_on_the_next_start`,
`a_new_host_finishes_an_interrupted_erasure_as_it_starts`.

### Vaults on removable drives

A vault can live at the top of a mounted drive, in a folder named by 64
random hex characters. Nothing on the drive names Vor, and nothing on the
computer records that the vault exists.

- **Unlock looks in one way:** at Vor's own folder and the top of every
  mounted drive, only at 64-hex folders holding a header-sized file.
  Read-only volumes are skipped.
- **A password that would open two vaults opens neither,** and a new
  password already in use is refused.
- **Folder names are random, never made from the password.** A derived
  name would let a seized drive be tested against a password list, and
  would link the vaults one password made.

Each folder is one of two kinds, decided when Vor opens it:

| Kind | When | What it means |
|---|---|---|
| Private | The file system records owner-only permissions | The folder must be yours alone, or Vor refuses it. Vor's own folder is always private. |
| Removable | The file system can't record them (FAT and exFAT sticks; macOS volumes that ignore ownership) | Contents stay encrypted and authenticated exactly the same. |

**What a removable drive can't do** is stop another account on the same
computer from changing its files. Someone with that computer could swap in
an older copy (rolling back entries, membership or settings), delete the
vault, or damage it. Vor says so on every removable vault: "This vault is
on a drive that can't keep other people on this computer from changing its
files. Its contents stay encrypted, but someone with this computer could
swap in an older copy."

Pull the drive out while the vault is open and the next command locks it:
keys dropped, network stopped, nothing written anywhere else.

*In the code:* `crates/vor-vault/tests/drives.rs`,
`crates/vor-app/tests/drives.rs`,
`crates/vor-vault/tests/password_race.rs`.

## In memory

Vor wipes secrets when it's done with them, so a later look at its memory
finds as little as possible.

- **Keys** sit in wiped memory, and the master key is pinned so it stays
  out of swap. The password is stretched in a buffer Vor owns and wipes.
- **Random numbers.** The random stream re-keys itself after every draw,
  so its state gives away nothing it already handed out.
- **Membership and connection secrets** are wiped when replaced or
  dropped, in MLS and in Noise alike (patched in `vendor/`).
- **Encodings** are written into one buffer of exactly their size, so no
  half-copy is left behind.
- **Security keys.** What a key returns is wiped as soon as it's used.
- **No secret in the web view.** Every secret is typed and shown in a
  small native window made by Vor's own process: passwords, PINs,
  recovery codes, hidden fields of the editor, revealed hidden values,
  2FA codes and generated passwords. For these, the page only hears whether
  something was entered. Fields marked visible, including usernames and
  URLs by default, are typed and displayed in the web view; their text can
  remain in browser memory. Mark a field hidden before entering sensitive
  text. Hiding previously visible text cannot erase earlier browser copies.
  One checkpoint refuses any page request that carries a secret, and any
  whose reply would.
- **The window at lock.** Every lock destroys the window and its web view
  and opens a fresh one, so the web view's processes end.
- **Locking before sleep.** Sleep waits for the lock on Linux, macOS and
  Windows. If the lock outlasts the system's patience (about 30 seconds on
  macOS, about two on Windows), the next unlock says "Your computer went
  to sleep before Vor finished locking."

Some copies sit outside Vor's reach:

- **The secure window's own controls** keep copies of the text while it's
  open. They stay in Vor's process, never the web view. On Linux freed
  memory is overwritten; on Windows the system frees without wiping.
- **Keystrokes on Linux and Windows.** Nothing like macOS's secure
  keyboard entry keeps other programs in the same session from reading
  them. On Linux the secure window also can't be kept out of screen
  capture.
- **What the page shows openly** (entry names, field names, an invitation)
  lives in the web engine until the lock replaces it.
- **The clipboard.** A copied value belongs to the operating system until
  something replaces it.
- **Dependencies.** The security-key library keeps the PIN and its session
  secrets in plain buffers while a request runs. One hash state in the
  Noise library is not wiped. Arti and the curve library leave short-lived
  copies of some keys on the stack.

*In the code:* `vor_app::native_secrets::Desk`,
`vor_app::native_secrets::NativeSecrets`.

## Vor's walls

Before anything else starts, Vor shuts its own process behind the walls
the system offers. **This computer** names the result in one line: full,
partial (with what's missing), or none.

| System | The wall |
|---|---|
| macOS | The App Sandbox, from the signed build ([signing](SUPPLY_CHAIN.md#macos-signing-and-notarization)). An unsigned development build has none. |
| Linux | Landlock, as far as the kernel supports: Vor's folder and drives writable, Downloads for saving, the rest read-only, and only a short list of helper programs runnable, each inside the same walls. Seccomp filters end the process on dangerous system calls (tracing, kernel modules, BPF and the like) and refuse unusual socket types. |
| Windows | Process mitigations (no new executable memory, only signed local DLLs) and a job object that limits what the window can touch. Files stay open; a tighter container waits on a check of the web view host. |

The rules depend only on paths known before unlock: Vor's folder, drives,
Downloads, bundled transports and file cleaners.

*In the code:* `vor_fs::sandbox::confine`, `vor_app::diagnostics::harden`.

## The portable build

`--features portable` builds a Vor that runs from the USB stick holding
its homes.

- **It starts only from a mounted drive.**
- **Homes live on the stick alone.** It never reads or creates `~/.vor/`.
- **Scratch files are swept.** Every folder a framework wants points into
  a scratch folder emptied at every start and exit: in memory on Linux, on
  the stick on macOS and Windows.
- **No system file picker,** since each keeps recent-item traces. Choosing
  files from the portable build is not available yet.

What the computer still keeps, which an ordinary program can't prevent:

| System | Traces |
|---|---|
| Windows | Prefetch, BAM, ShimCache, Amcache, SRUM, USBSTOR; and from Explorer, UserAssist, MuiCache and ShellBags. |
| macOS | The unified log, the Terminal command in shell history, and whatever WebKit's services and Metal cache write (not yet measured). Crash reports are not yet stopped. |
| Linux | A journal line for a neutrally named scope, shell history, and access times of files read. |

Swap, the paging file and hibernation apply as below.

*In the code:* `vor-desktop/src/footprint.rs`, `location::Roots::Stick`.

## What the operating system keeps

The operating system copies memory to disk by itself: swap, hibernation
images and crash dumps. Vor keeps its memory out of each as far as the
computer allows, and tells you plainly where the computer still writes it
unencrypted.

- **Swap.** On Linux Vor puts itself in a group that never swaps, or
  locks its memory, or at least pins its keys. On Windows it keeps a
  minimum of its memory resident. macOS encrypts swap with a key it
  throws away at every boot.
- **Hibernation and sleep images** hold everything in memory. Sleep waits
  for Vor's lock ([in memory](#in-memory)), so the image holds a locked
  vault.
- **Crash dumps.** Vor writes no core file, stays out of Windows Error
  Reporting, and turns off the web view's crash reporter.
- **Windows WebView2** keeps runtime files in a folder of its own. The
  page's data stays in memory, and every lock clears the profile.
- **Pictures of the window.** Vor requests screen capture protection where the OS supports it.
  Other applications on Linux can capture native password windows. macOS saves no Vor window for restoring,
  though it remembers the folder last chosen in a file panel.
- **File indexing.** Windows Search and the usual Linux indexers skip
  Vor's folder. Spotlight may record that the folder and its files exist,
  with names, sizes and dates; the files hold only encrypted bytes under
  neutral names.

**This computer** (More › This computer, or `computer_check` on a server)
reads local settings only and needs no administrator rights. It looks at
swap, hibernation and disk encryption. On Windows, BitLocker's details
need an administrator to read, and Vor says so.

When a vault opens on a computer that can write Vor's memory to disk
unencrypted, a banner says so and what to change, for example "This
computer can write Vor's memory to its disk unencrypted. Turn on BitLocker
with a PIN, or encrypt the paging file, and turn off hibernation."
Otherwise: "Vor's memory stays out of swap on this computer."

The [memory tests](SIMULATION.md) plant a marker secret, then search swap
and the web view's whole memory for it after every step of the real app.
They find none, and a marker left in an ordinary input field proves the
search works.

**Full-disk encryption** (FileVault, BitLocker with a PIN, or LUKS) keeps
all of this encrypted too, and is the recommended setup.

## Who sees what

| Observer | Sees | Kept from them |
|---|---|---|
| Local network or ISP, no bridges | That you use Tor, plus volume and timing | Peers, vaults, content |
| Local network or ISP, with bridges | A connection to the bridge, shaped by its transport, plus volume and timing | That it is Tor, unless the transport or bridge is identified |
| Your guard relay | Your IP, volume and timing | Which services you reach, content |
| Other relays, onion directories | Encrypted cells, blinded descriptors | Either party's IP, addresses, content |
| A member of the same vault | The whole vault, its members, who wrote what and when, file sizes, current addresses, when you sync with them | Your IP, your other vaults, addresses from before it joined |
| The vault's mailbox | The members; how many entries and versions; which device wrote each version; the ids, sharers and rough sizes of files; when each member syncs with it; that *some* current member fetched which file and when. In a vault of the sharer and one other reader, that member is the other reader | Every name, value and file, deleted ones included; your IP; your other vaults |
| A device holding a file (its sharer, or a member who helps share) | That some current member downloaded the file from it, and when. In a vault of the sharer and one other reader, that is the other reader | The downloader's IP |
| Every member, of a member who helps share | Which files that member serves | Your IP |
| A removed member | What it held before removal; devices that haven't applied the removal yet | Anything written after, and every new address |
| The mailbox as committer | What the mailbox sees, plus every queued request: each joiner's signed request and join code, each removal asked for | Every name, value and file; your IP; every approval it would need |
| A reading member as committer | What any member sees, plus every queued request | Your IP; every approval it would need |
| A member relaying approval records | Which joins and removals are waiting and which were approved: a joiner's device key, access and join code, a removal's target | Your IP; the authority key |
| An invitation holder | The invitation's own address and the committer's connection key, while the invitation answers | Every member address |
| An observer of both ends | Start, stop, volume and timing of a connection | Content |
| Whoever carries a bundle, or sees its QR codes | That a bundle exists, and its rough size (at least 8 KiB); a pairing offer's public key | What it carries, which home sealed it and for which |
| The networked computer in a split | What any member sees, the committer's view of queued requests, and each approval carried back | The root, the private vault, every authority key |

## Attacks

✅ resisted · ⚠️ partly resisted · ❌ accepted

| Attack | Sync | File download |
|---|---|---|
| A peer learns your IP | ✅ Peers see onion addresses | ✅ Same |
| A local observer learns whom you talk to | ✅ Only a Tor or bridge connection shows | ✅ Same |
| Someone links two of your vaults by address | ✅ Separate keys and Tor client per vault | ✅ Same service as sync |
| Content read in transit | ✅ Noise channel admitted against the roster | ✅ Fresh channel key, sealed records |
| Recorded traffic decrypted by a later quantum computer | ✅ Every member key mixes X25519 and ML-KEM-768 from the first message. ⚠️ A join's first message (invitation id, the joiner's one-join transport key) mixes X25519 with the invitation secret; the rest of a join is hybrid | ✅ The channel key mixes X25519 and ML-KEM-768 |
| A captured handshake replayed | ✅ Only the responder reads a first message, and only its sender can finish the handshake | ✅ A request is made for one holder; a replay gets records wrapped under a key only the real sender has |
| A scanner confirms what a device is | ⚠️ A member address can't be found without a member's key, and strangers get silence. An invitation address is open, and shows the owner is online while it answers | ✅ Files are served only at member addresses |
| An observer tells when you sync | ❌ Activity shows on your Tor link | ❌ A burst shows on your Tor link |
| An observer measures how much | ⚠️ Each direction of a sync is padded to a bucket: within an eighth, at least about 62 KiB. How many messages it took still shows by timing | ⚠️ Files are padded to a bucket: within an eighth, at least 1 MiB |
| End-to-end timing correlation | ❌ Tor does not mix | ❌ Same; automatic downloads follow syncs |
| A member links sync times to you | ❌ Members see when you sync with them | ❌ A holder sees when a file is fetched; the mailbox sees it for every file it serves |
| A removed device reads new data | ✅ Removal changes the keys, the addresses and admission | ✅ Every holder requires proof of current membership, and checks before every record |
| A removed device follows you | ⚠️ It can work out no new address and is refused everywhere that applied the removal. Devices that haven't applied it yet still accept it | ✅ Files are served only at the current address |
| A member makes your service build circuits on demand | ⚠️ One sync per member per pace window is answered (5 s in a small vault, 25 s in a full one); earlier ones get no reply; Tor drops introductions past the limit. Each connection, answered or refused, still costs one rendezvous circuit | ⚠️ Same service and limits |
| A removed writer's versions spread | ✅ The removed device never connects again. What it wrote as a member stays, passed on by current members within their own level ([removal](DESIGN.md#removal)) | ⚠️ A current member working with it can add versions under its name, within that member's own level, and backdated. Each device labels them: "Arrived after Device N was removed — anyone still in the vault could have sent it in their name." |
| A member exceeds its permission | ✅ Checked at the core and on every incoming write | ✅ A read-only member can't publish files; a contributor replaces only its own |
| A compromised committer admits, removes, prunes or changes settings | ✅ Every member applies a commit only when each action in it carries the authority's approval of exactly that action, and an approval works once. The committer can order, delay or withhold, and reads what a member reads | ✅ Holders serve the roster the approved commits make |
| A seized or compromised server committer | ⚠️ It sees every queued request and can delay or withhold every change. The owner names a new committer, and approvals already made apply there. A mailbox committer holds no data or file key | ✅ Same as a member |
| A forged approval request shown to the authority | ✅ The authority's device checks the committer's signature and works out the join code itself, the same code the joining device shows | ✅ Same |
| A committer keeps a removed reader on the old data key | ✅ Every device checks that removing a reader starts a new key generation, and refuses a version sealed under the wrong one | ✅ Same |
| A seized or dishonest mailbox reads the vault | ✅ It holds sealed versions and no data key. It sees the metadata above and can withhold or fail to pass things on, which costs only availability | ✅ It holds records and no file key. A record it withholds, cuts short or changes costs that attempt only, and the downloader asks the next holder |
| A holder serves a file after its entry is deleted, or after it stops helping | ✅ A file is served only while a current version carries it, checked before every record | ✅ Same |
| A forged or replayed approval | ✅ Approvals verify under the authority key fixed when the vault began, and each names the state it applies to. A removed device returns only under a new approval, shown as a returning device | ✅ Same |
| A seized or compromised networked computer in a split | ⚠️ It reads what a member reads and orders, delays or withholds changes. Its forged requests show the offline computer codes the joining person never sees. It holds no authority key, root or private vault | ✅ Same as a member |
| First contact reveals Tor despite bridges | ✅ Bridges are given with create, join or open | ✅ Same |

## Attack surface

Everything Vor reads from someone else, and what checks it:

| Input | From | Checked by |
|---|---|---|
| First message and hello | Anyone who reaches an onion service | `GroupSession::admit`, with one time window for an unproven caller |
| Sync frames, commits, entry versions | Admitted members and the committer | `PeerFrame::decode`, `Vault::authorize_peer_frame`, `ApprovalPolicy::accepts`, `authorize_author`, size bounds |
| Approval requests and approvals | Any member relaying them; in a split, the paired computer | `AuthorityRecord::decode`, `Vault::keep_record`: approvals against the vault's authority key, requests against the current committer; a bounded number kept |
| File requests and records | Members; every holder, the mailbox included | Requests prove current membership and name no device; fixed-size sealed records, each checked |
| Holdings entries | Members that write | `Held::of`: strict decode, signed by the device it names, a current writer; fuzzed |
| Invitations and QR images | Whoever sends an invitation | Signed, typed decode; the bundled jsQR decoder |
| Bundles: files on a drive, QR frames | Your other computer, and whoever handled the drive or saw the screen | `vor_bundle::receive`: bounded strict decode, hybrid seal, sender's signature, addressee and pairing; applied once; fuzzed |
| Bridge lines and transport paths | You | `TorEntry` decode; full paths only |
| Pluggable transport programs | Programs you chose | Run as child processes by Arti |
| File names | Members | Visible-text and single-component validation |
| Desktop UI and stdio commands | The local user | Strict command decode; read-only mode; minimal Tauri capabilities; secrets only through `native_secrets::Desk` |
| Dependencies | Upstream authors | The [supply chain](SUPPLY_CHAIN.md) gates |

## Residual risks

These are part of the design as built, stated plainly.

**The people in your vault**

- **Members see everything in the vault,** and when you sync with them.
  Every level but the mailbox reads. A server is best made the mailbox
  and committer, since it then holds no data key; a reading member made
  committer holds the content as every member does.
- **Whoever you download a file from knows some current member fetched
  it, and when.** The request names no device and rides a circuit of its
  own. In a vault of the sharer and one other reader, that member can only
  be the other reader, and a download right after a sync can be linked to
  it by time.
- **Members see which files a member helps share.**
- **A shared file carries its own details.** A photo's location or a
  document's author reaches every member unless you turned on the file
  cleaner. The cleaner removes hidden metadata, never what the file shows
  (faces, text, revision history). It is a program you choose and is
  trusted with the file: Vor gives it a bare environment and refuses the
  share if it fails, stalls for 30 seconds or returns nothing, but cannot
  stop a cleaner that writes its own copies.
- **What was disclosed stays disclosed.** What a member already saw can't
  be taken back.
- **Old values stay in history for as long as the owner chose.** A changed
  password stays readable to every member until the owner removes old
  versions or the retention period ends
  ([pruning](DESIGN.md#pruning)). A modified app, a saved copy or a copied
  password keeps whatever it likes. Removed versions leave contentless
  markers behind. A device whose clock runs fast removes history early on
  itself alone.

**The network**

- **Timing and size.** Someone watching both ends of a connection can
  match a sync or a download, and sizes show on the wire.
- **Onion services answer while the vault is online.** A current member,
  or anyone holding a live invitation, can tell whether this device is
  online.
- **Removals show as Tor activity:** every device publishes a new address
  around the same time. A join shows as every device republishing the one
  it has.
- **A current member can pass on your address** until the next removal.
  The address alone finds nothing; a member who also hands over its own
  discovery key lets someone find the service.
- **Pacing limits the work a member causes, and no more.** A member still
  makes a responder build one rendezvous circuit per connection it opens.
  Real membership progress lets a connection through early, at most twice
  per commit, and a restart of the responder allows one extra connection
  per member.

**Removal and membership**

- **Removal lands device by device.** Until a device applies it, that
  device keeps its old address and still accepts the removed member. The
  members list shows who's behind, from the committer's signed notice
  ([who a lagging member exposes](ONION_ADDRESSES.md#55-who-a-lagging-member-exposes)).
  That notice is the committer's word, and arrives at the next sync.
- **The owner is the meeting point after a removal.** A device that missed
  it reaches the others only after it has reached the owner.
- **A removed device is never told.** It sees only when it last reached
  anyone.
- **A backup older than its device's last key refresh can never sync
  again,** and says so: "This copy is older than its device's last key
  refresh, so it needs a new invitation." One older than a removal can't
  tell that apart from everyone being offline. After two weeks of dialing
  with no answer it says: "No one in this vault has answered since
  <date>. If this is an older copy of your device, it needs a new
  invitation; otherwise the others may simply be offline."
- **A copied committer's device freezes membership** on every device that
  sees both copies act. Entries keep syncing, and the answer is a new
  vault.
- **Losing the committer's device.** The vault keeps working, and the
  owner names a new committer. A member that applied commits the lost one
  made after the handover meets the replacement as a fork.
- **A server committer can withhold.** It changes nothing by itself, but
  it can leave every change waiting. The owner sees each request and names
  a committer again.
- **A split vault keeps its committer.** If its networked computer is
  lost, it needs a new vault.
- **An approval nobody applied lapses** after 31 days, and is made again.
- **The authority key is as strong as the root.** Whoever unlocks the home
  can approve for every vault that home started.

**Your device**

- **Malware, or an attacker in control while unlocked,** sees what you
  see.
- **A weak password** on a seized locked device costs only what Argon2id
  costs, unless the vault has security keys.
- **Losing every security key and the recovery code,** or forgetting the
  password, loses the vault on that device for good.
- **A removed key still opens an older copy of the header,** together
  with the password.
- **An erasure can't reach a copy** someone already made, or blocks an SSD
  kept.
- **Saved copies are ordinary files.** Vor warns before writing one and
  never deletes it. macOS and Windows mark it as a file from elsewhere so
  their own checks apply. FAT and exFAT drives keep no mark, and Linux
  desktops check none.

**Still to be reviewed**

- **The address blinding is Vor's own construction,** built on Tor's
  arithmetic and tested against Tor
  ([blinding](ONION_ADDRESSES.md#13-blinding)). It needs independent
  cryptographic review. Known-answer vectors for it live in
  `crates/vor-crypto/tests/vectors/`.
- **Experimental Arti interfaces.** Onion services with supplied keys, the
  in-memory keystore and restricted discovery are marked experimental by
  Arti. Every Arti crate is pinned to an exact version, and every
  patch to them is listed in [patched dependencies](../vendor/README.md).

*In the code:* `vor_app::cleaner`, `vor_fs::mark_from_elsewhere`,
`APPROVAL_RECORD_LIFETIME`.

## Checking a download

A release is trustworthy only if the file you run is the one built from
the published source.

- **Signed twice over.** `SHA256SUMS` lists every file's hash, signed
  offline by the release key. A second build of the same tag on fresh
  machines lists what it reproduced in `REBUILD-SHA256SUMS`, signed by the
  rebuilder's own key. A file in both lists was built from that tag twice,
  independently.
- **The strongest check is rebuilding it yourself, offline.** The source
  and its dependencies are release files too.
- **Vor never updates itself,** so check each version as you download it.

The commands are in the [README](../README.md#check-your-download), and
the details in [supply chain](SUPPLY_CHAIN.md#release-signing).

## Limits

- A vault holds at most 160 devices, the owner's included.
- At most 32 invitations are open at once.

## Not part of v1

- An independent security audit.
- A defence against an observer of both ends of a connection. Today's
  mailbox holds sealed data and no data key, and members still connect to
  it, and to each other, directly ([not yet](DESIGN.md#not-yet)).

## Reporting a vulnerability

Please report security problems privately through GitHub's private
vulnerability reporting: on the repository, open **Security**, then
**Report a vulnerability**. A failing test or a simulation seed makes a
report easy to act on. The [security policy](../SECURITY.md#reporting-a-vulnerability)
says what to include and what never to send. Thank you for looking after
the people who use Vor. ♡

### Approvals and old versions

No open vault holds its authority key. A change that needs it (a join, a
removal, a new committer, a setting, removing old versions) becomes a
*plan*: exactly what is to be approved, under a fingerprint.

- **Vor shows the plan in its own secure window.** The page never carries
  the password.
- **Only a fresh proof signs it:** the password, plus a security-key touch
  or the recovery code once the home has keys. The home derives the
  authority key, signs that one plan, and drops the key.
- **Anything off approves nothing:** a changed plan, a wrong password, or
  a lock in between.

Old versions that come due leave each device on schedule, except the
committer's, which keeps them and asks the owner. The owner sees how many
are due and approves the batch with one fresh proof. Only then are they
removed from every device, the mailbox included.
