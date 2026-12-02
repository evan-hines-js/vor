# The Vor protocol

Vor is a little vault for secrets and files. The owner keeps the guest list;
MLS keeps the membership keys; Tor carries the conversations. Members can go
away and come back without needing a fresh invitation every morning.

**A vault needs looking after.** Keeping someone on the guest list can mean
keeping an old way back into the vault for them. Owners should remove devices
that no longer belong, including abandoned devices. Catch-up is a kindness to
absent members, not a reason to keep an unwanted member forever.

This page describes the network protocol as built, and its limits. A
“member” means a device in one shared vault, so a person with two devices
has two memberships. The private vault stays out of this network.

## Three different promises

“Forward secrecy” is easy to stretch into a promise it does not make. Vor
keeps three properties apart:

| Property | What Vor provides | What it does not mean |
|---|---|---|
| Session forward secrecy | Completed peer channels use ephemeral hybrid key agreement; later theft of long-term keys alone should not recover their protected application traffic, assuming ephemeral secrets were erased. | A seized device cannot read its stored copies. It can, if the attacker can unlock it. |
| Exclusion after removal | A device excluded by an applied MLS removal does not receive that epoch's new secrets or derive the new generation's addresses from its old state. | Every offline device has already learned the removal, or the removed member forgot earlier data. |
| Separation before joining | A new member starts with its joining state and the generation current at its join, not the secrets of earlier address generations. | Old entries are hidden from it. Vor deliberately replicates retained vault history to authorized members. |

- **Backward secrecy** here means the third property: joining reveals no
  earlier generation secrets. It is not a promise that joining hides the
  vault's history.
- **Post-compromise recovery** is separate. It needs fresh secrets the
  attacker does not obtain; a clock ticking is not recovery.

These terms follow
[MLS, RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html#section-16.6).

**The channel.** Peers speak
`Noise_IKpsk0+hfs_25519+MLKEM768_ChaChaPoly_BLAKE2s`. Its completed
transport keys incorporate ephemeral X25519 and ML-KEM exchanges. The first
message of a handshake has less protection against later static-key
compromise:

- A member's first message uses a PSK encapsulated to the responder's
  static ML-KEM key.
- An invitation's first message uses the invitation secret. Recording a
  join, later obtaining its invitation secret and breaking X25519 can
  expose that first message.
- Authentication remains classical.

The
[recorded-traffic threat model](docs/SECURITY.md#recorded-traffic-and-quantum-computers)
spells out these boundaries.

## Membership and addresses

Each vault has one designated owner device, which serializes MLS membership
commits. Other devices may request changes; none can grant itself
membership or extra permissions. Membership state, its archive and durable
responses advance together, in one transaction.

An MLS epoch and an onion address generation are different things:

| Event | Addresses |
|---|---|
| Removing a member | A new generation starts, and every address moves |
| Adding a member | Stay. The owner seals the current generation's secret into the joiner's access grant |
| Refreshing MLS keys | Stay |
| Editing an entry, downloading a file, pressing Sync | Stay |

**How an address is made.** Each generation has a secret derived from the
MLS exporter at the epoch that started it. A device's address is its
vault-specific onion public key blinded with that secret, bound to the
vault, generation and device.

- Current members can compute each other's addresses.
- Only the device holding the matching private key can host its service.
- Knowing an address is never an authorization to read the vault.

The construction is in
[the address reference](docs/ONION_ADDRESSES.md#1-keys-and-blinding).

**What this proves, and what it doesn't.** Generations are cryptographically
separate for an attacker who knows one secret and not another. That is not
proof that an observer cannot link their traffic. Vor's address construction
also needs independent cryptographic review; tests and matching Tor's point
arithmetic are not that review.

## An old door stays until nobody needs it

When a device applies a removal, it starts publishing its new address and
keeps the earlier ones that current members may still use.

- **Overlap addresses** let devices move without the whole vault
  reconnecting at once. They retire when the relevant members meet at
  later addresses, or cease to be members.
- **Catch-up addresses** are the owner's, for current members that have
  not proved the latest membership state. The owner records the highest
  epoch each member has proved. A commit may have arrived while its
  acknowledgement was lost, so the owner accounts for that epoch and the
  next one, and hosts the routes those two need.

**“Indefinite catch-up” means no age limit by default,** not an infinite
number of running services. There are at most two candidate catch-up
generations per lagging member, plus the ordinary overlap routes. The
retained commit archive and generation state can grow across many changes
while a member stays behind. Services run only while the owning device's
vault is unlocked and online.

**The catch-up window.** The owner can set one in Security: 1–65535 days,
or off (the default).

- A superseded address closes when that many days have passed since this
  device applied the membership change that replaced it.
- Restarting does not reset that time.
- A closed address stays closed, even if the clock moves back or the owner
  turns the window off.
- It closes routes. It does not remove anyone from MLS membership or erase
  their stored entries.
- A member who misses the window may need a fresh invitation.

Keep curating: remove members who should no longer belong, rather than
relying on a timer.

**Coming back.** A returning member authenticates to the owner at an
address it still knows. The owner checks current membership and the
member's proved state, then sends missing commits in order. Signed
acknowledgements advance the owner's record, and normal data exchange
follows once their membership states agree. Other members do not replace
the owner as the authority for this catch-up.

**There is no promise that an arbitrary old backup can return.** If the
real device already caught up, its old route may have retired. A snapshot
missing its device's later fresh leaf keys may also be unable to advance.
Keeping absent members welcome is different from keeping every historical
copy usable.

## Owner housekeeping: mind the guest list

Vor is not a set-it-and-forget-it public vault. The owner should review who
belongs, who is behind, and which lagging devices are still exposed to a
removed member. A lost laptop is not made safe by leaving its chair
reserved. Remove devices that should no longer participate. A returning
friend can always be invited again.

Removal uses the normal authenticated membership protocol. As it reaches
the remaining devices, they:

- stop authorizing that member;
- move to the new generation;
- stop retaining routes kept solely for it.

Catch-up and meeting records are pruned when no current member needs them.
A route another member still needs remains. There is no separate promise to
erase all old routes with one cleanup click.

This is what “close their onions” means: **the remaining devices close the
old ways in that they were keeping for that membership**. Vor cannot turn
off the expelled device's own onion service, delete its backups, or make it
forget anything. Security must hold even if it runs a modified client.

## What an old address can still reveal

Every member service uses restricted discovery: its descriptor is encrypted
for the discovery keys of the members it serves.

| Service | Who can discover it |
|---|---|
| A member's current address | Current members |
| An earlier overlap address | Current members that belonged to that generation |
| An owner catch-up address | The lagging members that need it |
| An invitation address | Whoever holds the invitation, and the handshake still requires the invitation proof |

**Holding an invitation only lets a device ask to join.** Every request
waits without vault keys until the owner compares its join code with the
person through a separate trusted channel and approves it. There is no
automatic-admission mode. The comparison is a human check; software cannot
tell whether the owner actually made it.

**A cached descriptor is dealt with.** Removing a discovery key from future
descriptors cannot unteach a cached one. On removal, Vor therefore also
relaunches affected retained services with fresh introduction points, and
application authentication independently rejects the removed device. This
is why a retained old address is not an open back door.

**But an old address is still an old address.** A former member may
remember it, retain old descriptors, share its credentials, or compare what
it observed before and after removal. Continued publication and traffic may
be correlated by an observer with suitable visibility. Restricted discovery
reduces access; it does not make historical address knowledge disappear or
promise that every probe is unobservable.

**Nor does removal travel backwards in time.** A device that has not
applied the removal still has the old roster and can accept the removed
member. The owner shows this exposure. Catching that device up, or removing
its membership too, closes the corresponding authorization in the updated
vault. It cannot remotely rewrite an offline device's state.

## The price of letting people catch up

Indefinite catch-up and complete erasure of old routing secrets cannot both
be promised. Vor deliberately keeps the state needed by current members.

| An attacker obtains… | Consequence |
|---|---|
| Only an old onion address | It does not obtain current membership, discovery credentials or new generation secrets. |
| A removed member's old state | It knows the generations that member held and may reach peers that have not applied removal. It cannot derive later generations merely from those old secrets. |
| A new member's joining state | It learns the generation current at its join and the current roster, not the secrets of earlier generations. It may receive retained entry history through legitimate sync. |
| An unlocked owner's retained state | It can recover the historical addresses derivable from retained generation secrets and roster information, as well as the owner's current capabilities. |
| A copied current device | It has real credentials. Vor cannot cryptographically distinguish identical copies until their state diverges; a hostile copy can race an update. |

Accordingly:

- **Vor does not claim forward secrecy for historical onion identities**
  against later compromise of retained routing state.
- **Routing secrets and channel keys are separate,** with separate
  lifetimes. Keeping an old routing secret does not by itself retain an
  ephemeral peer-channel key. Conversely, forward-secure channels do not
  hide the historical addresses still reconstructible from a seized vault.
- **An MLS key refresh does not heal a leaked address-generation secret.**
  Addresses deliberately stay stable through a refresh, and through an
  add. A removal starts another generation, but protection requires that
  the attacker is excluded from its secrets. Removing a compromised device
  is not a cure if another currently authorized device keeps handing the
  attacker keys.
- **Automatic pruning is not secure erasure.** It removes state the
  protocol no longer needs. It gives no guarantee for SSDs, snapshots or
  backups, and it cannot erase an observer's recording.

## Quiet sync, rather than a vault-wide roll call

Vor uses sampled anti-entropy, not SWIM membership or an all-to-all sync:

- **Two members is enough.** A Sync completes once it has exchanged with
  two distinct members, or with every other member when there are fewer.
  Each attempt dials one member; attempts are serial and separated by the
  pacing window. A failed attempt moves on to the next member, never back
  to the same one in that Sync, and a Sync that tried every member ends
  there.
- **The owner first.** Data peers come from a private shuffled traversal.
  Non-owner devices try the owner first in every Sync, and it counts as
  one of the two. Stale membership is discovered without a membership
  event launching an extra wave of connections.
- **Both ways.** A successful exchange works in both directions. Matching
  authenticated inventory summaries skip the detailed sweep; differing
  state is reconciled under the usual authorship, version and permission
  checks.
- **No cascade.** An incoming pull does not cause the receiver to dial its
  neighbors first.
- **Manual and automatic.** A manual Sync ends when complete, stopped,
  offline or locked. Opt-in automatic sync starts the next Sync 5 to 10 s
  after the previous one ends, longer in a vault of more than 32 devices
  (25 to 30 s when full).
- **Other conversations.** Admission has its own paced conversation with
  the owner; a file download contacts a holder of that file.

What this does and doesn't give:

- It limits the ordinary client's connection fanout and avoids a
  request-driven cascade.
- It does not guarantee a convergence deadline through arbitrary outages
  or withholding peers.
- “Synced” reports the exchange that actually happened, not knowledge of
  every member's latest state.
- A modified client can ignore its own scheduler; responder-side
  authentication and admission limits remain necessary.

**“Online” waits for evidence.** Publishing, recovering or merely
bootstrapped Tor is not “Online”: the UI waits for evidence that the member
address is reachable. Slow publication alone is not a reason to repeatedly
restart a healthy service. Even a reachable service is not a promise that
the next Tor circuit will succeed.

## What the network still sees

Vor uses Tor onion services, full vanguards, persistent sealed guard
choices and no direct-network fallback. Per-vault keys avoid a shared
public account identifier. These choices reduce exposure; they do not
supply constant-rate traffic, a mixnet or a global-observer anonymity
proof.

- **Members know their vault's roster** and the peers they exchange with.
- **Whoever serves a file knows that some current member fetched it,** and
  when.
- **Timing, volume, online periods and membership-related publication**
  remain possible signals. An observer watching both endpoints can
  correlate them; observing parts of Tor infrastructure may also provide
  useful evidence.
- **Fewer connections and fewer unnecessary restarts reduce
  opportunities,** rather than making those signals vanish. Overlap is a
  continuity mechanism, not a claim that address changes are invisible.

Vor also makes no blanket plausible-deniability promise. Signed versions
provide authorship evidence inside the vault; members can disclose their
own state.

## Implementation map

| Concern | Source |
|---|---|
| Generation derivation, the removal rule and the joiner's carry | [addresses.rs](crates/vor-crypto/src/addresses.rs) |
| Overlap, owner catch-up and restricted discovery plans | [plan.rs](crates/vor-vault/src/plan.rs) |
| Transactional floors, meeting records and pruning | [membership.rs](crates/vor-vault/src/store/vault/membership.rs) |
| Connection authentication | [connection.rs](crates/vor-crypto/src/connection.rs) |
| Service reconciliation and removal of cached-descriptor routes | [services.rs](crates/vor-gossip/src/services.rs) |
| Peer selection and endpoint budget | [pacing.rs](crates/vor-vault/src/pacing.rs), [goal.rs](crates/vor-gossip/src/goal.rs) |

Address separation is exercised by
[epoch-address tests](crates/vor-crypto/tests/epoch_addresses.rs). Retained
services and cached-descriptor removal have
[service tests](crates/vor-gossip/tests/services.rs); catch-up and churn
also run through the
[vault simulator](crates/vor-vault/tests/sim_world.rs). These are
implementation evidence, not an independent proof of cryptographic security
or traffic-analysis resistance. See [SECURITY.md](docs/SECURITY.md) and
[SIMULATION.md](docs/SIMULATION.md) for the wider threat model and test
scope.
