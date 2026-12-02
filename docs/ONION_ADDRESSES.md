# Onion addresses

Every device in a vault answers at an onion address that only the vault's
current members can work out. Nobody sends it and nobody stores it: each
member computes it from the device's key in the roster and a secret of the
current membership.

- **When a device is removed, every address moves,** and the removed
  device holds nothing that leads to the new ones.
- **When a device joins, every address stays.** The committer hands the
  joiner the current secret, so it computes the addresses everyone already
  uses.

This page is the full reference: the keys, the arithmetic, how a device
moves between addresses without leaving anyone behind, and what Arti is
asked to do. The friendly version is in
[How Vor works](HOW_IT_WORKS.md#getting-around), and the
[threat model](SECURITY.md) puts it next to everything else.

```mermaid
flowchart LR
    master["Master key<br/>(one per vault, on this device)"]
    secrets["DeviceSecrets<br/>Noise key · ML-KEM key · long-term onion key · discovery key"]
    credential["MLS credential<br/>public halves, signed into the tree"]
    generation["Address generation<br/>MLS exporter secret of the epoch that started it"]
    factor["Blinding factor<br/>HMAC(secret, vault ‖ epoch ‖ device ‖ key)"]
    address["Onion address<br/>k·A"]
    master --> secrets --> credential
    credential --> factor
    generation --> factor --> address
```

## 1. Keys and blinding

Every label below is registered once in `vor_ids::sign`. A framed input,
`frame(domain, parts…)`, is each field, the domain first, preceded by its
length as an unsigned 64-bit big-endian integer.

Notation:

| Symbol | Meaning |
|---|---|
| `G` | The vault's group id (32 bytes) |
| `D` | The device id, its MLS Ed25519 signature key (32 bytes) |
| `e` | An epoch, 8 bytes big-endian |
| `B` | The Ed25519 base point |

*In the code:* `crates/vor-keys/src/lib.rs` (from the master key),
`crates/vor-crypto/src/device.rs` (transport keys),
`crates/vor-crypto/src/onion.rs` (blinding),
`crates/vor-crypto/src/addresses.rs` (generations).

### 1.1 Three keys per device and vault

One call makes a device's transport keys for a vault. Each seed is
HKDF-SHA256 over the master key, no salt, `info = frame(domain, G, D)`:

| Key | Domain | Use |
|---|---|---|
| Noise static key | `vor.noise.static.v2` | Every peer handshake (`Noise_IKpsk0+hfs_25519+MLKEM768_ChaChaPoly_BLAKE2s`) |
| ML-KEM static key | `vor.kem.static.v1` | The pre-shared key of a member's first message, encapsulated to it by the caller |
| Long-term onion key `A` | `vor.onion.identity.v2` | The base every address of this device blinds |
| Discovery key | `vor.onion.discovery.v2` | An X25519 key that decrypts restricted descriptors ([section 6](#6-restricted-discovery)) |

- **The onion seed expands the standard Ed25519 way.** `SHA-512(seed)`
  gives a clamped scalar `a` and a nonce prefix `r`, and `A = a·B`.
- **Derived again at every unlock,** and never written anywhere.
- **Nothing to compare across vaults.** `G` and `D` are in every
  derivation, so one device's keys in two vaults share nothing.
- **`A` is never an address.** It appears only inside the MLS credential
  ([section 2](#2-keys-in-the-credential)).

*In the code:* `DeviceSecrets::derive(master, G, D)`.

### 1.2 The generation secret

An **address generation** is the run of epochs between two removals.

| Commit | Generation |
|---|---|
| Creates the vault | Starts the first |
| Removes a device (alone, or with an add) | Starts a new one |
| Only adds devices | Keeps it, and every address |
| Only refreshes keys | Keeps it, and every address |

So after a removal a removed device cannot compute any member's address,
or watch when members are online. A joiner learns the roster and every
current address as it joins.

The generation's secret is the MLS exporter output of its first epoch:

```text
S_g = MLS-Exporter("vor.onion.epoch.v2", context = G, length = 32)
```

Every member of that epoch gets the same 32 bytes, nobody outside it can,
and they reveal nothing about the keys protecting content. A later epoch's
exporter differs, so the secret is captured when the generation starts and
kept as `AddressGeneration { epoch, secret }` in the `address_generations`
table, inside the encrypted vault.

*In the code:* `GroupSession::removes_from`, `Vault::commit_staged`,
`GroupSession::start_address_generation`.

#### Carrying the generation to a joiner

A joiner arrives at epoch `J`, at or after the epoch `g` that started the
current generation, so it cannot compute `S_g` itself. The committer seals
it inside the joiner's signed access grant:

```text
K     = MLS-Exporter("vor.onion.carry.v1", context = G ‖ D_joiner, length = 32)   of epoch J
carry = ChaCha20-Poly1305(K, nonce = 0,
                          plaintext = g ‖ S_g,
                          aad = frame("vor.onion.carry.v1", G, J, D_joiner))
```

- **Built with the add commit,** at `J`, and stored in the admission
  receipt, so a grant fetched again later carries the same bytes. The
  signed grant includes it beside the Welcome.
- **Opened after the Welcome.** The joiner opens the carry at its own
  epoch and device, refuses a `g` after `J`, and stores the generation
  with the membership it installs.
- **One key, one carry.** `K` is new for every epoch and every joiner, so
  the fixed nonce is used once.
- **Nothing extra leaks.** Every member of `J` could open it, and each
  already holds `S_g`. A removed device is never in `J`. The joiner learns
  exactly the current addresses and nothing of earlier generations.

The known-answer vector in `crates/vor-crypto/tests/vectors/onion_carry.txt`
was computed with an independent ChaCha20-Poly1305 implementation.

*In the code:* `GroupSession::carry_generation`,
`GroupSession::open_carried_generation`, `MembershipTransition::Added`,
`GrantBody`, `JoinAttempt::accept`.

### 1.3 Blinding

For device `D` with long-term key `A` in generation `g` (the epoch that
started it):

```text
h  = HMAC-SHA256(key = S_g, frame("vor.onion.blind.v2", G, g, D, A))
k  = Scalar::from_bytes_mod_order(clamp(h))        Tor's clamp, rend-spec-v3 A.2
A' = k·A                                            the onion address
a' = k·a mod ℓ                                      its secret scalar
r' = SHA-512(frame("vor.onion.prefix.v2", r, h))[0..32]   its nonce prefix
```

- **Every member computes `A'`** for every other member, from public data
  plus the factor.
- **Only the device computes `(a', r')`,** after checking its secrets
  match its roster entry.
- **A zero scalar or an identity point is a typed error,** never an
  address.

What this gives:

| Property | Why |
|---|---|
| Only the device can host its address | A member holds `A` and `k`. Producing `a'` with `a'·B = k·A` would give `a = a'·k⁻¹`, the discrete log of `A`. |
| Generations are unlinkable | Without `S_g`, `k` is a PRF output under an unknown key, so `k·A` looks random even to someone holding `A`, such as a removed device. A peer's onion key is accepted only once it decodes torsion-free, so `A'` has no small-order part. |
| Devices and vaults are unlinkable | `h` binds `D` and `A`, and `A` binds `G` through the master-key derivation. |
| Signatures under related keys reveal nothing | `r'` is bound to `h`, so the blindings of one key share no nonce prefix. |
| Tor's directories learn nothing extra | Arti publishes descriptors under its own time-period blinding of `A'`, as for any onion service. |

The arithmetic is exactly Tor's, and tests pin it three ways: a
differential test against `tor_llcrypto::pk::keymanip::blind_pubkey`
(`epoch_blinding_matches_tor_key_blinding`), an independent reference
implementation with known-answer vectors
(`crates/vor-crypto/tests/onion_blinding.rs`,
`tests/vectors/onion_blinding.json`), and Arti's own `HsId`/`HsIdKeypair`
types with strict Ed25519 verification.

*In the code:* `OnionKey::blind`, `HostedKey::blind`,
`GroupSession::contact_in`, `GroupSession::own_service_in`.

### 1.4 Invitation addresses

An invitation gets an address of its own, unrelated to any member's.

- The committer draws a 32-byte seed with the invitation and stores it in
  the invitation's row.
- The service key comes from
  `frame("vor.onion.invitation.v2", G, D_committer, seed)` with the same
  HKDF.
- The address is written into the signed invitation, so nobody else needs
  to compute it, and it has no algebraic relation to the committer's onion
  key.

*In the code:* `InvitationSeed`, `DeviceSecrets::invitation_service`.

## 2. Keys in the credential

Each device's MLS credential is exactly its four public transport keys:

```text
"vor.device.v2\0" ‖ Noise public (32) ‖ onion key A (32) ‖ discovery key (32)
  ‖ ML-KEM-768 encapsulation key (1184)
```

- **Nobody can change another device's keys.** The credential sits in the
  device's leaf, signed by its own MLS key and covered by the tree hash.
  That holds for the committer too.
- **Joining teaches every key.** A joiner receives the whole tree in its
  Welcome.
- **One source for key grants.** The authority wraps each data-key
  generation to these same Noise and ML-KEM keys. The mailbox has an
  address and a credential like every member, and is never granted a data
  key.
- **One decoder, strict.** It refuses a wrong tag or length; an onion key
  that is non-canonical, small-order or the identity; a discovery key that
  is low-order, on the twist or non-canonical; and an ML-KEM key that
  fails FIPS 203's encapsulation-key check. A roster that would hold an
  undecodable member fails the commit or join that would produce it.

*In the code:* `TransportKeys::from_credential`,
`vor_crypto::keys::KeyGrant`.

## 3. Admission and meetings

Every connection is one hybrid Noise IK handshake carrying a typed hello.
The caller always knows the device it is dialing, from the roster or the
invitation, so it knows that device's keys in advance.

One admission check serves both directions:

1. The hello names a device other than this one, and it is the device the
   caller meant to reach.
2. That device is in the current roster, and its roster Noise key is the
   static key the handshake proved. This is the only binding of a Noise
   key to an MLS device.
3. The two epochs decide the meeting:

| Hello's epoch | Condition | Meeting |
|---|---|---|
| equal | same commit chain | `Peers`: the full two-way sweep |
| equal | different chain | refused as a fork |
| lower | this device is the committer | `CatchUp(Behind::Peer)`: the committer sends commits |
| higher | the hello is from a current member | `CatchUp(Behind::Local)`: this device takes commits |
| anything else | | refused |

- **Only the committer serves a member behind it.** A member behind takes
  commits from whichever member ahead serves it, and each commit passes
  the vault's approval policy as it applies.
- **Silence until admitted.** A caller that is not a current member hears
  nothing.
- **Checked again before every operation.** Peers stay peers only at the
  epoch they met. A commit applied mid-sweep ends the connection, and the
  Sync reconnects at the new addresses.
- **The service matters too.** A join hello is answered only on its own
  invitation's address. A member hello on an invitation address is
  answered only from the device that invitation admitted
  ([section 7](#7-invitation-addresses)).
- **Meetings are recorded** in one transaction with, on the committer, the
  epoch the member proved. A member proves an epoch below the committer's
  only with that epoch's retained commit-chain fingerprint.

*In the code:* `GroupSession::admit(hello, remote, expected)` in
`crates/vor-crypto/src/connection.rs`, `GroupSession::authorize_connection`,
`Vault::answer`, `Vault::invitation_admits`, `Vault::admitted`.

## 4. Moving to a new address

A device launches its address in a new generation the moment it applies
the commit that starts it. Peers compute the same address as soon as they
apply the same commit.

Members don't all apply a commit at once, so for a while some still dial
the old address. Each device keeps hosting the earlier addresses its
members may still use, and only those.

### 4.1 Meeting records

Each device keeps one row per current member in `members_met`:

| Column | Meaning |
|---|---|
| `dialed` | The generation in which it last reached that member's address |
| `admitted` | The generation of its own address at which that member last reached it |

- A new member starts with both at the generation current when it was
  added, in the same transaction as the commit. A departed device's row
  goes in that transaction too.
- A joiner starts its own rows at the generation it was carried.
- Values only rise.
- A responder records before it replies, so a dialer never records a
  meeting its responder lacks.

*In the code:* `follow_roster` in
`crates/vor-vault/src/store/vault/membership.rs`.

### 4.2 The switch

The switch is what a device hosts beside its current address: its address
in every kept generation where some current member last reached it,
discoverable only by the current members who belonged to that generation.

- **A device that has met every member at its current address** hosts only
  that one.
- **A device alone in its vault** hosts no member address at all, and its
  status reads `alone`.
- **Nothing retires on a timer.** An earlier address retires when the last
  member whose record points at it meets this device in a later
  generation.

*In the code:* `Vault::switch` (`crates/vor-vault/src/plan.rs`),
`Switch::Settled`, `ServicePlan::is_alone`.

### 4.3 Kept generations

A device keeps exactly:

- the current generation;
- every generation since the oldest `dialed` or `admitted` value among
  current members, so both sides of every pair keep finding each other;
- on the committer, every generation a retained epoch belongs to
  ([section 5](#5-committer-catch-up)).

A device that joined keeps nothing older than the generation current at
its join. A removed device never receives the secret of the generation
that removed it.

*In the code:* `prune` in `crates/vor-vault/src/store/vault/membership.rs`.

### 4.4 Dialing

A Sync dials one address per attempt, newest generation first. It attempts
a member at most once; the next attempt at that member, in a later Sync,
moves on to the next candidate. An address nobody hosts costs that one
attempt.

| Who dials | Candidates |
|---|---|
| A member | The device's address in every kept generation it belonged to, plus the current one. Among them is where the two last met. |
| The committer, for a lagging member | The addresses of the epochs it may still hold ([section 5.4](#54-the-committer-dials-lagging-members)). |
| A device that joined | Also, last, the committer at the invitation it joined through. |

An empty list means the device has left the roster.

*In the code:* `Vault::dial_candidates(device)`, `Route` in
`vor_vault::pacing`.

### 4.5 One device's addresses over time

```mermaid
stateDiagram-v2
    [*] --> Current: removal starts a generation
    Current --> Current: an add widens its discovery in place
    Current --> Previous: next removal applied
    Previous --> Previous: a current member still last met it here
    Previous --> Retired: every member met this device later
    Previous --> Relaunched: a removed device could discover it
    Relaunched --> Previous
    Retired --> [*]
```

## 5. Committer catch-up

Only the committer commits, and only the committer delivers commits. A
member that missed a removal can compute only the old generation's
addresses, and members who moved on no longer meet it there as peers. The
committer is the one device that meets it across the gap. On a vault
started on this computer, that is the owner's device.

### 5.1 The record

The committer keeps two tables, written only inside existing transactions:

| Table | Holds |
|---|---|
| `lagging_members (device, floor)` | A current member other than the committer, and the highest epoch it has proved |
| `retained_epochs (epoch, chain, generation)` | Each epoch from the lowest floor up to the one before the current, with its commit-chain fingerprint and generation |

- **At every commit** the committer makes, or receives naming it
  committer, it deletes rows of departed devices, gives every continuing
  member without a row the floor of the epoch it is leaving, and retains
  that epoch when any row exists.
- **A floor rises** on an admitted hello that proves a later epoch, and on
  the member's signed acknowledgement of each commit in a catch-up.
  Proving the current epoch deletes the row.
- **Retained epochs below the lowest floor are dropped,** or all of them
  when nobody lags.
- **A replaced committer drops its record.** A device that applies a
  commit as a member keeps neither table and no open invitation.

Floors count epochs because they guard commit delivery: the committer
sends only the commits after the member's proved floor. A member applies
the commit `j → j+1` only from epoch `j`, so it is always at its floor or
one past it, even when an acknowledgement was lost. The simulator checks
this against a reference model.

*In the code:* `record_rotation`, `Vault::checkpoint_peer_transfer`,
`Vault::member_reached`, `prune`; `check_catch_up_record` in
`crates/vor-vault/tests/sim_world.rs`.

### 5.2 Which addresses the committer hosts

For each lagging member at floor `f`, the committer maps `f` and `f+1`
(capped at the current epoch) to their generations. Every such generation
other than the current one and the switch's gets one catch-up address,
restricted to the discovery keys of the lagging members who need it.

- **At most two catch-up addresses per lagging member,** however many
  epochs passed.
- **A member that missed only adds and key refreshes needs none.** It
  holds the current generation and takes those commits at the committer's
  current address. Its row still records its floor, and it is exposed to
  nobody, since no device left.

*In the code:* `Vault::generation_at`, the one mapping from an epoch to
its generation.

### 5.3 How a lagging member comes back

It needs nothing new. It dials the committer's address in its own
generation, which the committer hosts. The hellos show the committer
ahead, so the meeting is a catch-up: the committer sends one commit at a
time, the member acknowledges each, and the committer ends with `Retry`.
The member then computes the committer's current address, and its next
attempt is an ordinary sweep between peers.

```mermaid
sequenceDiagram
    participant O as Committer
    participant L as Lagging member
    participant R as Removed device
    O->>O: commit removes R, L lags at floor e, epoch e retained
    O->>O: host address(O, e+1) and keep address(O, e) for L only
    R--xO: address(O, e), a descriptor it cannot decrypt
    L->>O: dial address(O, e) with its discovery key
    O->>L: CatchUp, commit e → e+1
    L->>O: signed acknowledgement, floor rises, row deleted
    O->>L: End, Retry
    L->>O: dial address(O, e+1) for a Peers sweep
    O->>O: retire address(O, e)
```

### 5.4 The committer dials lagging members

Sync is pulled, and a Sync completes after exchanges with two distinct
members, one attempt at a time ([DESIGN.md](DESIGN.md#sync)).

- When the committer's Sync attempts a lagging member, its candidates
  include the addresses of `f+1` and `f`, where that member may still
  answer. Other candidates wait for later Syncs, never raced.
- Every other device tries the committer first in each Sync.
- Repeated Syncs bring membership changes to reachable devices without
  one Sync contacting every member. Offline devices keep the exposure
  described below.

See [the protocol](../PROTOCOL.md#quiet-sync-rather-than-a-vault-wide-roll-call).

### 5.5 Who a lagging member exposes

A removed device holds the secrets of the generations it belonged to. A
device that hasn't applied the removal yet still hosts its address in such
a generation, and still treats the removed device as a member there. That
is MLS offline revocation, and nobody can shorten it except by reaching
that device.

A device that joined later in the same generation was carried its secret,
so it computes the lagging device's address too. Once removed, it cannot
discover that service, since the lagging device's descriptor lists only
the roster it holds. It can still see that the descriptor is published
while the lagging device is online.

The committer lists each lagging member with `exposed_to`: every device
that held the generation of its floor or floor + 1 and is no longer a
member. The owner's members view and the `members` command
([APP_API.md](APP_API.md)) show it, so the owner can wait, or remove the
lagging device too.

*In the code:* `Vault::lagging_members`
(`crates/vor-vault/src/members.rs`),
`GroupSession::departed_from_generation`.

## 6. Restricted discovery

Every onion service is published open or restricted. Every member address
is restricted to the current members it serves; only invitation addresses
are open:

| Service | Discovery |
|---|---|
| A device's current address | Restricted to every other current member |
| An earlier address of the switch | Restricted to current members who belonged to its generation |
| A committer's catch-up address | Restricted to the lagging members who need it |
| An invitation address | Open: the joiner has no discovery key in the roster yet |

- **A leaked address leads nowhere.** A restricted descriptor is encrypted
  to the listed discovery keys, so someone who learns an address, a
  removed device included, cannot even read where to connect.
- **The current list only grows.** Every removal starts a new generation,
  so an add puts the joiner's key on the list in place: the descriptor
  republishes while the service, its address and its introduction points
  stay.
- **Every list fits.** Arti's ceiling for one service is 160 keys, the
  most that fit a descriptor, and a vault holds at most 160 devices.

**A removal relaunches.** A device can cache a descriptor it fetched while
it could still decrypt it. So each running service remembers every
discovery key that could reach it since its launch. When a key would leave
a restricted list and its device has left the roster, the service is torn
down and launched again with fresh introduction points, and the cached
descriptor leads nowhere. Every other change (a wider list, a narrower
list of current members, closing the file port, moving from current to
previous) is applied in place, so the address keeps answering throughout.

*In the code:* `Discovery` in `crates/vor-crypto/src/onion.rs`,
`MAX_RESTRICTED_DISCOVERY_CLIENTS`, `MAX_MEMBERS`
(`crates/vor-crypto/src/permissions.rs`), `ServiceSet` and
`Running::relaunches_for` in `crates/vor-gossip/src/services.rs`.

## 7. Invitation addresses

The committer hosts one address per answerable invitation, sync port only.

| Invitation is | Answerable |
|---|---|
| Open | Until its signed expiry |
| Claimed by a request | While that device may still ask for its grant, up to 30 days |
| Run out | Leaves no address behind. The joiner tells by its own clock. |
| Ended early by the committer | Leaves an ended marker: the address stays up until the joiner's own clock would tell it, and answers only the refused request, and only that the invitation ended ([DESIGN.md](DESIGN.md#joining)). |

At most 32 invitations exist at once, and up to as many markers besides. A
new invitation never takes a marker's place.

**The joiner's way back in.** A joiner's first syncs may arrive before the
committer's republished descriptor lists its discovery key. So the joiner
keeps the invitation contact as its last dial candidate for the committer,
and the committer answers a member hello there from exactly that device.
The address is already the joiner's own, so this reveals nothing new. The
first time the joiner reaches any of the committer's generation addresses,
the invitation finishes and its address goes away.

*In the code:* `crates/vor-vault/src/store/vault/invitations.rs`,
`BOUND_INVITATION_LIFETIME`, `MAX_OPEN_INVITATIONS`,
`invitation_answers_until`, `GroupSession::joined_through`,
`finish_invitation_of`.

## 8. Hosting on Tor

### 8.1 The plan

What a device hosts is a pure function of its stored vault state and the
vault's clock: the current address, the switch, and on the committer the
catch-up and invitation addresses. A restart at any point resumes exactly
the right set.

- **The plan changes by itself only at an invitation's expiry.**
- **Reconcile makes the running set equal the plan.** It launches what is
  planned and missing, drops what runs unplanned, changes in place what
  can, and relaunches what must start afresh. A repeated or missed notice
  is harmless once the next one comes.
- **Every relevant change signals it:** each commit, admission and
  invitation change, and a failed service.
- **Only the current address carries the file port.** Every other service
  carries sync alone.
- **Old addresses can't crowd out current peers.** The listener bounds
  each class separately: 8 current, 4 previous, 4 invitation.

The sync world checks that each device hosts exactly its plan once things
settle ([SIMULATION.md](SIMULATION.md#sync-world)).

*In the code:* `Vault::service_plan`, `ServicePlan::next_change`,
`ServiceSet::reconcile`, `Capacities` in
`crates/vor-gossip/src/listener.rs`.

### 8.2 Arti

One file talks to Arti, with every Arti crate pinned to an exact version
(`=0.48.0`).

- **One client per vault,** for the life of the process, so vaults share
  no guards or circuits.
- **Keys in memory.** The keystore is ephemeral. A service starts from the
  64-byte expanded key `a' ‖ r'`, and Vor checks that Arti's address
  equals the one it computed. Service nicknames are a counter (`s1`, `s2`,
  …), unrelated to any address.
- **State in memory.** Introduction-point records, replay logs,
  proof-of-work seeds, the directory cache and circuit timeouts stay in
  memory, through patched Arti crates in `vendor/`. Guard and vanguard
  choices are sealed into the vault as a device setting, never a file.
- **Full vanguards.** Second- and third-hop relays are pinned on onion
  circuits, the standard defence for long-lived onion services against
  guard discovery. They stay the same across generations, so a membership
  change gives nobody a fresh draw of this device's relays.
- **Circuits isolated by destination.** A member (sync and downloads,
  which that member sees together anyway) and an external service never
  share a circuit.
- **Introduction limits.** Every hosted service asks its introduction
  points to pass on at most 7 introductions a second in bursts of 159:
  every other member of a full vault pulling once per shortest 25 s pace
  window, or all of them arriving at once after a removal. Introduction
  points drop the rest before this device builds any rendezvous circuit.
  Under load the service asks callers for proof of work.
- **Rest while locked or offline.** Opening a vault starts no service.
  Locking or going offline withdraws every service, empties the in-memory
  keystore and puts the client into soft dormancy. A pluggable transport's
  state directory, the vault's `<vault file>.d/1`, is removed at every
  start and rest.

*In the code:* `crates/vor-onion/src/real.rs` (`tor_config`, `TorClients`,
`TorClients::rest`, `launch_onion_service_with_hsid_tracked`,
`storage.memory_only`, `VanguardMode::Full`, `rate_limit_at_intro`,
`enable_pow`, `tor_state_dir`), `crates/vor-app/src/tor_relays.rs`,
`crates/vor-onion/src/egress.rs`; the test
`every_service_limits_introductions_and_asks_for_proof_of_work`.

### 8.3 Publication

Publication follows Arti's service state.

- **Bootstrapped alone is not Online.** The app stays connecting while its
  address is publishing or recovering.
- **Reachability needs evidence:** a reachable service state, or an
  authenticated arrival through the service. Even then, the next circuit
  carries no guarantee.
- **Time alone never relaunches a service or restarts Tor.** A failed
  service is retried with pacing; one Arti is still publishing or
  recovering is left to recover.
- **Removal is a separate reason to relaunch,** to invalidate cached
  introduction points ([section 6](#6-restricted-discovery)).

*In the code:* `crates/vor-gossip/src/services.rs` and its
slow-publication, recovery and removal tests.

## 9. Who can do what

| Party | Holds | Can |
|---|---|---|
| Outsider | Nothing | Cannot derive member addresses without generation secrets. A leaked member address alone does not decrypt its restricted descriptor |
| Tor directory operator | Blinded descriptors | Observe descriptor publication. Blinding is not a guarantee against timing or infrastructure correlation |
| Invitation holder | The invitation's address, the committer's device id and Noise key | Reach that one address while the invitation answers, and see whether the committer is online then |
| Current member | Every current address and its own discovery key | Dial current addresses, paced to once per pace window ([DESIGN.md](DESIGN.md#sync)); pass on an address, which alone does not decrypt its descriptor; cannot host another device's address |
| Removed device | Its own private keys, roster public keys and known generation secrets | Cannot derive later generations from old secrets alone. May reach devices that have not applied removal (`exposed_to`); updated devices reject it, while historical address knowledge remains |
| Seized locked device | The vault directory | Encrypted state and visible filesystem metadata; unlocking or compromising the vault may expose retained routing state |
| Seized unlocked device | Memory | Everything of that vault, including a committer's retained epochs |

**Retained routes.** Catch-up routes have no age limit by default, and
retire when no current member needs them. Owners should remove devices
that no longer belong. Retention means historical onion identities are not
forward-secret against later compromise of the retained generation state.
The distinctions between channel secrecy, membership exclusion and address
privacy are in [PROTOCOL.md](../PROTOCOL.md).

Plain consequences, as built:

- A removed device is never told. It sees only when it last reached
  anyone.
- After a removal, a device that missed it syncs with those who moved only
  after it has reached the committer. Members at the same epoch sync with
  each other without the committer.
- A device restored from a backup older than the last removal may find
  nobody, and needs a new invitation.
- Every device of a vault publishes a new service after each removal,
  which shows as Tor activity at about the same time. After a join, each
  device republishes the descriptor of the address it already has.

## 10. Tests

| Where | What it checks |
|---|---|
| `crates/vor-crypto/src/onion.rs`, `tests/onion_blinding.rs` | The blinding arithmetic, Tor equivalence and known-answer vectors |
| `crates/vor-crypto/tests/epoch_addresses.rs` | Members agree on every address; a removed member computes no new one; a joiner computes the others' addresses from its carried generation; a hosted key is the address members compute and never the long-term key |
| `crates/vor-crypto/src/addresses.rs` | The carry's known-answer vector and its refusals: another vault, epoch or joiner; a generation after the join epoch; any altered byte |
| `crates/vor-crypto/tests/transport_keys.rs`, `device.rs` | The credential and its decoder |
| `crates/vor-vault/tests/sim_world.rs` | Address properties R1 to R7, and that neither an add nor a key refresh alone moves an address, over seeded schedules ([SIMULATION.md](SIMULATION.md#vault-world)) |
| `crates/vor-vault/tests/catch_up_record.rs`, `invitations.rs`, `admission.rs` | The committer's record, invitation addresses and admission |
| `crates/vor-gossip/tests/services.rs`, `sync_world.rs` | Reconcile, in-place changes, a join that relaunches nothing, relaunch on removal and slow publication |
| `crates/vor-onion/src/real.rs`, `crates/vor-onion/tests/tor_disk.rs` | `nothing_tor_keeps_reaches_the_disk`, `resting_leaves_no_key_in_the_clients_keystore`, `onion_circuits_use_full_vanguards`, and the disk check over public Tor |
