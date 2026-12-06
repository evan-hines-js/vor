# Vault design

Hello! This page is one step down from [the friendly tour](HOW_IT_WORKS.md).
It says what the vault engine promises, in plain words, so you can read the
code knowing what to expect. How the pieces fit together is in
[Architecture](ARCHITECTURE.md), and what it all defends against is in
[Security](SECURITY.md).

Two things to know before you start:

- **Every rule has one owner in the code.** Every caller goes through that
  owner, and the tests check the rule there. Each section ends with an
  *In the code* line naming it.
- **The exact bytes live in the code.** Key labels, field widths and table
  columns are a search away from the names given here.

## Entries

A vault is a tree of keys, like `Work/Email/GitHub`. Folders appear by
themselves, and a folder can be a key too.

- **Names** are at most 256 bytes and have one visible spelling: every
  character shows, and nothing invisible hides inside.
- **Values** are at most 64 KiB. The engine never looks inside one. The
  app keeps a small document there: text fields and attachments.

*In the code:* `vor_core::text::VisibleText`, `MAX_SECRET_NAME_BYTES`,
`MAX_VALUE_BYTES`.

### Sealed versions

Every version of an entry is sealed, its name included. Beside the seal sit
the few facts a device needs to check it without opening it: who wrote it,
which entry it belongs to, what it replaces, and which files it carries.
The author signs both. So every device, the mailbox included, can check
who wrote a version and whether they were allowed to, without reading a
word.

- **Each version gets its own key,** made from the vault's data key and
  fresh random bytes, so no key ever seals two things.
- **An entry has one identifier for life:** a keyed hash of its name. A
  reader refuses a version whose name doesn't match its identifier.
- **Each version signs the files it carries:** their id, size and digest.

**Data keys and generations.** The vault's data keys come from its root, on
the computer that holds the authority key. Removing someone who could read
starts a new *generation* with a new key. Everything written afterwards is
sealed under it, so a removed reader holds no key to anything new.

**Key grants.** The authority wraps the keys to each reader, with X25519
and ML-KEM-768 together, and signs the wrap. Grants travel with the
approval that changes who reads:

| When | Who gets a grant | Of what |
|---|---|---|
| Someone is admitted | The new reader | Every generation so far, so they read the whole history |
| A reader is removed | Everyone who stays | The new generation |

The mailbox and removed devices are never owed one. The committer carries
the grants with the approval, so nobody waits for the owner's computer to
come online.

**Before the key arrives.** A reader stores only what it can open. A
version it has no key for yet is offered again at the next sync, and grants
are sent first.

**KeePass import** saves through the same path a person does, so the same
checks apply. It never writes over a key the vault has: the newcomer goes
to `<key> (from KeePass)`. The file is opened only in memory
([how import works](APP_API.md#keepass-import)).

*In the code:* `vor_core::vault::SealedVersion`, `EntryVersion::open`,
`GroupSession::authorize_author`, `vor_keys::DataKeys`,
`vor_crypto::keys::KeyGrant`, `ApprovalPolicy::accepts`,
`vor_vault::custody::Custody::sign`, `vor_app::keepass`.

### Versions and conflicts

Every save is a signed version that names its *parents*: exactly the
versions the person was looking at. A version replaces what it names, and
everything those replaced before it.

- **Written apart, kept together.** Versions written without seeing each
  other all stay current. Deletions count; they are versions too.
- **Same content agrees.** If every current version says the same thing,
  the entry shows it once.
- **Different content is a conflict,** and stays one until a later save
  names every version in it. Two people resolving it differently is still
  a conflict.
- **A save must name everything current,** agreeing versions included.
  Naming only the one on screen is a stale review, and is refused.
- **One author, at most 8 current versions of a key.** An honest device
  holds one. Past the limit the author is flooding: the extras are left
  out, and it counts as [evidence](#evidence-against-a-member). Sync
  carries on either way.
- **A version names at most 4096 parents,** enough for one resolution to
  name every current version in a full vault.

**At rest,** each version is sealed twice: once under the vault's data key,
as every member holds it, and once more under this device's own store key.
A few plain columns sit beside it (identifier, revision, author) so the
store can sort, sync and prune without opening anything. A read decrypts
into a buffer that is wiped afterwards. Deleting a row removes its only
copy.

**Drafts** live only in the UI, with their text in the secure window. If
the saved versions change underneath one, Vor keeps the draft and asks you
to review. A draft is never saved just because it went stale.

*In the code:* `VersionClock::names`, `Vault::write`, `Selection::Agreed`,
`VaultView::displaced`, `MAX_AUTHOR_VERSIONS`, `MAX_PARENTS`.

### History

Every saved version is kept and synced until the owner prunes it. An edit
or a delete adds a version and removes none. So an old password stays in
its entry's history, readable by every member, until the owner lets it go.

- **History** lists every kept version oldest first: who saved it, when,
  and what it replaced.
- **The list of entries** reads current versions only, so a long history
  costs it nothing.
- **A parent that hasn't arrived yet** is a known gap. Any member holding
  it will bring it. A gap may show an old version again for a while; it
  never hides one.
- **A device that loses versions** changes only itself, and the next sync
  offers them back.

*In the code:* `VaultAccess::history`, `VaultAccess::directory`,
`VaultAccess::generation`.

### Pruning

Pruning is the owner's decision, applied the same way on every device. The
authority key signs a *prune record* naming each version to go. Every
device checks it, applies it, passes it on, and never takes a pruned
version back.

The owner has three controls:

| Control | Default | What it does |
|---|---|---|
| Remove old versions | — | Removes chosen versions that are no longer current. |
| Versions kept per entry | All | Older ones beyond the limit leave. |
| How long history stays | Forever | 1 to 3650 days; replaced versions and deleted entries leave afterwards. |

The two settings live with the vault's membership and change only under
the authority's approval.

- **A current value always stays.**
- **Your own clock decides what's due.** A version is due N days after
  *this device* saw it replaced. The author's save time ages nothing, so
  back-dating gets nobody anywhere.
- **The rules hold while the owner is away.** The owner's device signs
  prune records for what's due. Every other device erases what's due from
  itself, and the owner's record later makes it official, counted once.
- **Nothing is erased too early.** A device erases only what it saw
  replaced before its last completed sync, so a change made offline
  reaches someone else first.
- **No device shows less than it can prove.** One still showing a pruned
  version as current keeps it until the replacement arrives.
- **Downloads outlive their shared version.** A finished download is your
  own private attachment, and pruning the shared entry leaves it be.

*In the code:* `vor_core::prune::PruneRecord`, `vor_vault::history::due`,
`Vault::remove_versions`, `Vault::settle_history`, `vor_crypto::Retention`.

### Erasing from one device

Any member can erase any entry, or any older version, from their own
device alone. A current version leaves only with its whole entry, so an
entry never shows less than the device holds.

- **It's a private prune.** The row is deleted, and a small marker takes
  its place so the history still lines up. The marker never leaves the
  device.
- **It stays gone.** The device tells its peers it has that version, so
  nobody sends it again.
- **Everyone else keeps theirs.** Vault-wide removal stays the owner's
  call.
- **Files follow the same idea.** Erasing a shared entry leaves your
  private download alone.

*In the code:* `Vault::erase`, `Erase::Entry`, `Erase::Past`.

### Deletion notices

When someone else deletes an entry, you see a notice until you decide:
erase your copy, or keep its history. A new deletion is a new notice. Your
own deletions never raise one.

*In the code:* `directory::delete_notice`, `Vault::keep_history`.

## Signatures and derivation domains

Every signature, derived key and hash in Vor names its purpose with a
versioned tag, `vor.<purpose>.vN`, kept in one registry. A signature made
for one purpose can't be replayed for another.

- **Checked at the door.** A signed message is verified once, where it
  arrives, and the proof travels on as a type the rest of the code
  requires.
- **Checked again where it's used.** Current membership, epoch and
  freshness are decided at the point of use.
- **Receipts are specific.** Each one is bound to its purpose, its exact
  transcript, its signer and its connection. A transfer moves forward only
  after a matching receipt verifies.

*In the code:* `vor_ids::sign::{SignDomain, DeriveDomain, HashDomain}`,
`Statement`, `Verified::try_from`, `Vault::checkpoint_peer_transfer`.

## Membership

Each vault is one MLS group ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)).
Every device has its own signing key, so any one device can be removed by
itself.

Two roles keep a vault in order:

| Role | Does | Lives |
|---|---|---|
| **Authority key** | Approves: joins, removals, settings, prunes | On the owner's home, derived from its root. It never changes, and it is as recoverable as the home itself. |
| **Committer** | Orders: turns approved changes into commits, answers invitations, helps lagging members catch up | On one member device named in the roster. It can be an always-on server. |

Whoever is online orders; whoever holds the authority key approves. On a
vault you start yourself, your device does both.

**Approvals**

- **The authority approves actions:** one admission, one removal, one
  settings change, one new committer, one prune.
- **A fresh proof every time.** An approval is signed only after the
  person proves themselves again. An open vault never holds the authority
  key ([how that goes](#approvals-as-built)).
- **Approvals travel through the vault.** The committer signs a request,
  the authority answers, and every device checks both, keeps them and
  passes them on ahead of everything else. An approval can cross any
  number of hops to reach the committer.
- **One check for every commit.** The current committer framed it, the
  authority key is unchanged, and every action in it carries an approval
  of exactly that action. Anything else is refused, and the device stays
  where it was.
- **Each approval works once.** It names the state it applies to, so a
  replay changes nothing and a later change leaves older approvals stale.
- **A removed device can come back only by a new admission,** shown as a
  returning device: "This device was removed from the vault before.
  Letting it back in gives it everything the vault holds."

**The committer**

- **The role moves by approval.** The new committer makes the next commit,
  and the old one keeps nothing.
- **A lost committer freezes nothing.** While the authority key is at
  hand, the owner names itself or another member and carries on.
- **The committer is never removed.** Name another first.
- **Its decisions are repeatable.** The same state and the same inputs
  always give the same commits.

**Access levels**

| Level | May |
|---|---|
| Admin | Everything. It belongs to the device that started the vault; no invitation grants it. |
| Read and write | Read, add, edit and delete any entry. |
| Contributor | Read, add entries, edit or delete the versions it wrote. |
| Read-only | Read. |
| Mailbox | Keep and pass along sealed versions. It reads nothing. |

One check applies this table to every local save and every incoming one,
so a modified client gains nothing. Being able to write never lets a
device change membership.

**The mailbox** is an optional member that holds everything and reads
none of it. It is never given a data key. It checks every version as any
member does, and refuses a forged one just the same. A vault has at most
one. It is a peer: members sync with each other with or without it.

**Smaller rules**

- **Key refresh.** Once a day a device asks to refresh its own MLS keys,
  and the committer commits the batch. A refresh removes nobody, so
  [addresses stay put](ONION_ADDRESSES.md#12-the-generation-secret).
- **Settings** sit beside the roster and change only in an approved
  commit.
- **All or nothing.** Membership state, its archive and its receipts
  commit in one database transaction.
- **Reads need current membership.** Lists of entries carry names and
  dates only.
- **No global identity.** A device's keys in a vault come from that
  vault's master key, and reveal no account
  ([keys in the credential](ONION_ADDRESSES.md#2-keys-in-the-credential)).

*In the code:* `ApprovalPolicy::accepts`, `Vault::keep_record`,
`Vault::act_on_approvals`, `Vault::awaiting_approval`,
`Vault::name_committer`, `vor_vault::authority` (`decide`, `apply`,
`AuthorityPort`), `AccessLevel::allows`,
`GroupSession::authorize_author`, `GroupSession::relays`,
`EntryStore::commit_membership`.

### Joining

Joining is by invitation only. An invitation is a signed note naming the
committer's device, an address used for that invitation alone, and a
one-use secret. The joining device proves it holds the invitation without
ever sending the secret.

The committer answers invitations, and every admission still needs the
authority's approval of that exact request. There is no automatic
admission, anywhere.

An invitation's life:

| Stage | Lasts | What happens |
|---|---|---|
| Open | 1 day | Anyone holding it may ask. |
| Bound | Up to 30 days | The first valid request claims it. From then on it answers only that device. |
| Ended | — | The device joined, left, was cancelled by the owner, or time ran out. |

- **The joiner knows when it's over** by its own clock, with nobody
  online, and says "This invitation has ended."
- **At most 32 invitations** are open or bound at once.
- **A vault holds at most 160 devices,** the owner's included. That is
  how many members one onion service can admit
  ([restricted discovery](ONION_ADDRESSES.md#6-restricted-discovery)).
- **Each invitation carries its access level.**
- **Serving a file never grants membership.**

*In the code:* `invitation_answers_until`, `BOUND_INVITATION_LIFETIME`,
`MAX_OPEN_INVITATIONS`, `MAX_MEMBERS`.

#### Join codes

Both devices work out the same join code from the two things only they
share: the committer's identity in the invitation, and the joiner's exact
signed request. Someone in the middle has to use their own keys on each
side, so the two real screens show different codes.

- **It reads as six groups of four digits,** about 80 bits.
- **Each device keeps the code with its own mark,** unverified until its
  person compares it. The marks are private; neither device learns the
  other's.
- **Marking it verified on the owner's device signs the approval.** Until
  then the joiner waits outside, holding no vault keys.

*In the code:* `JoinCode`, `ContactIdentity`, `VerificationStatus`.

### Removal

A removal is a commit the committer makes under the authority's approval.
A removed device reads nothing written afterwards, and no restart or
replay brings it back.

- **It takes effect device by device,** as each one applies the commit.
  Offline devices apply it when they next catch up.
- **A removed device is never told.** It refuses the commit that removes
  it, and its own screen shows when it last reached anyone.
- **Nothing vouched for disappears.** What a removed device wrote while it
  was a member stays, once a member able to vouch for it has it. A member
  passes such versions on only within its own level, so a read-only member
  or a mailbox can't vouch.
- **Said plainly.** A current member working with a removed device could
  add versions under that device's name, within the member's own level.
  That is no more than the member could write itself, and the history
  shows it.
- **Late arrivals are labelled.** "Arrived after Device N was removed —
  anyone still in the vault could have sent it in their name."
- **Everyone sees who's behind.** The committer signs a notice of which
  devices haven't caught up with a removal, and each member shows it.
- **Nobody comes back by accident.** Every device checks each new roster
  against every roster it has held. A committer restored from a backup
  older than a removal [freezes](#the-committers-device-twice) before it
  commits anything.
- **Offline pruning keeps the same rule.** A history export for an offline
  approval computer is signed by the member that made it and checked like
  any synced version. A mailbox can't vouch for a departed author's
  versions, so those stay unpruned until a current writer exports them.

*In the code:* `GroupSession::authorize_author`, `Arrival`,
`vor_crypto::lag::LagNotice`, `Vault::revocation_lag`,
`GroupSession::snapshot_current_roster`.

### Evidence against a member

A member holds a real key, so a modified client can send anything.
Whatever arrives is checked as untrusted. Things only a modified or copied
client would send are refused, end that connection, and are counted
against the member:

| Kind | What it is |
|---|---|
| Forged | Junk, a bad signature, an entry for another vault, or an entry from a read-only member. |
| Membership change | A receipt or commit from a device with no business sending one. |
| Foreign request | A membership request in another device's name. |
| Past the cap | More than 8 current versions of one key by one author. |

Honest traffic that merely arrives at an awkward moment is refused without
counting. The members list shows each device's count as a reason to
consider removing it.

**Vor never removes a device on evidence.** Automatic removal would itself
be a way to push honest members out.

*In the code:* `vor_vault::evidence`, `Vault::authorize_peer_frame`.

### A copied device

A vault folder copied to another machine, or restored from a backup, is
the same device twice. Nothing tells the copies apart, so both follow the
vault as one member, for a while.

- **A key refresh settles it.** Only the copy that asked for the refresh
  holds the new keys. The other sees a refresh it never asked for, marks
  itself a copy and stops: "This copy is older than its device's last key
  refresh, so it needs a new invitation." Its entries stay on the device.
- **That happens within about a day** of copying.
- **Nothing is lost meanwhile.** Each copy's saves show beside its twin's
  until a later save names both.
- **A copy left far behind** catches up from wherever it was, as long as
  someone still answers an address it knows. After two weeks of no
  answers, Vor says so plainly: an older copy needs a new invitation,
  while offline friends need only time.

*In the code:* `Vault::refreshes_another_copy`, `CryptoState::Copied`,
`Vault::catch_up_start`, `vor_vault::unanswered`.

#### The committer's device twice

The committer signs exactly one commit for each step of the vault's
history. Two copies of the committer's device hold the same key, and no
rule could pick the real one that a thief with the keys couldn't also
pass. So Vor names no winner.

- **Two different commits for one step are proof** the committer runs
  twice. A device holding that proof freezes its membership for good, and
  passes the proof along with every hello, so the freeze spreads.
- **Entries keep syncing.** Only membership stops: "The owner's device has
  been copied. No one can be added or removed until the owner starts a new
  vault."
- **A copy that finds itself overtaken** freezes itself before committing
  anything, and the rest of the vault carries on with the other.
- **Branches that never meet** each follow their own copy. Their first
  meeting freezes both.

*In the code:* `vor_crypto::split::CommitAttestation`, `CommitterSplit`,
`vor_vault::frozen`, `Frozen::Overtaken`.

## Connections

Every connection between devices is one Noise handshake and then sealed
frames inside it. The caller always knows whom it is dialing, from the
roster or from the invitation.

- **Two kinds of key, together.** Every session key depends on X25519 and
  ML-KEM-768, so recorded traffic stays sealed against a future quantum
  computer. Authentication is X25519's
  ([the details](SECURITY.md#recorded-traffic-and-quantum-computers)).
- **One admission check** ties the caller's key to a device in the roster
  and decides what kind of meeting this is: two members at the same point
  sync, and a member behind the committer catches up
  ([meetings](ONION_ADDRESSES.md#3-admission-and-meetings)).
- **Silence for strangers.** A caller that can't prove itself gets no
  reply at all.
- **Strangers get one small message.** Until admitted, a connection may
  send a single first message of about 10 KiB within one time window.
  Trickling bytes earns no extra time.
- **No clocks in the hello.** Members sync whatever their clocks say.
- **Noise protects the wire; signatures protect the content.** Each entry
  carries its author's signature and each commit its approvals, so both
  stay checkable when passed on later.
- **Every frame is checked against the live roster,** each time, so a
  connection stops being useful the moment its member leaves.
- **Sizes say little.** Every message is a whole number of fixed cells
  (1 992 bytes), and each direction of a sync is padded up to a size
  bucket of at least 32 cells, about 62 KiB. An observer sees roughly how
  much moved and when ([threat model](SECURITY.md)).
- **No I/O in the logic.** The handshake, the channel and the sync sweep
  are plain state machines, so the simulator runs the very same code.

*In the code:* `GroupSession::admit`, `Vault::respond`,
`Vault::authorize_peer_frame`, `noise::Sender::seal`,
`noise::Receiver::open`, `vor_vault::sweep`.

## Sync

Sync is pulled. A device reaches out only when someone presses **Sync**
(or automatic sync does) on an online vault. Otherwise it only answers. An
offline vault starts nothing ([network startup](#network-startup)).

- **What crosses.** Membership requests, key grants, prune records, and
  every version the device keeps, old ones and deletions included. Grants
  go first, so a reader can open what follows.
- **Only what's missing.** Each side offers what it has by identifier, a
  few at a time, and sends only what the other lacks. A new device gets
  the whole history this way.
- **Quick agreement.** Peers first compare one fingerprint of everything
  they hold. If it matches, they're done. That is agreement with *that
  peer*, and makes no claim about the rest of the vault.
- **A Sync's goal** is a finished exchange with two different members, or
  with everyone when there are fewer. It tries at most three, one after
  another, in an order shuffled privately.
- **The committer first.** A member always tries the committer first,
  since an out-of-date device can't know what it's missing. An offline
  committer costs one attempt.
- **Sync automatically** is a per-vault setting, off by default. It waits
  one pace window after each Sync and starts the next, down the same path
  as the button.

*In the code:* `vor_vault::sweep`, `vor_overlay::Goal`,
`vor_overlay::ATTEMPTS`, `INVENTORY_WINDOW`, `vor_app::auto_sync::run`.

### Pacing

Any member could ask another to sync as often as it liked, and every
connection makes the answering device build a fresh Tor circuit. Too many
of those help someone hunting for where a device is. So syncs are paced,
in three places:

| Where | Rule |
|---|---|
| The caller | Dials each member at most once per window. |
| The responder | Accepts one connection per member per window. An early one gets no reply and counts for nothing. |
| Tor | Limits introductions and asks for proof of work under load ([how](ONION_ADDRESSES.md#82-arti)). |

- **The window grows with the vault:** 5 to 10 seconds up to 32 devices,
  rising to 25 to 30 seconds in a full one.
- **Real progress may jump the queue.** A device whose membership just
  moved forward is let through early, so catching up is never slowed.
- **A restart costs at most one refused connection** per member.
- **Said plainly.** The responder's check comes after the circuit exists,
  so it limits the work a member can cause and leaves circuit-building to
  Tor's own limits. Full vanguards keep those circuits away from the
  guard.

A connection counts as dead when no byte has moved either way for a whole
window: 60 seconds at first, doubling up to 16 minutes. A slow connection
that keeps moving lives. Locking ends every background exchange at once.

```mermaid
stateDiagram-v2
    [*] --> Waiting: Sync while connecting
    [*] --> Running: Sync while ready
    [*] --> Asking: Sync on a joining device
    Waiting --> Running: network ready
    Asking --> AwaitingVerification: owner answered, held for its join code
    Asking --> Running: admitted
    AwaitingVerification --> Running: code verified
    Running --> Running: attempt ended, next peer after the rest
    Running --> Synced: two distinct peers, or every other member, completed
    Running --> Checked: three peers or every other member tried, too few completed
    Running --> Unreached: three peers or every other member tried, none answered
    Checked --> [*]
    Unreached --> [*]
    Waiting --> [*]: cancel, offline or lock
    Asking --> [*]: cancel, offline or lock
    AwaitingVerification --> [*]: cancel, offline or lock
    Running --> [*]: cancel, offline or lock
    Synced --> [*]
```

A Sync's report says only what it tried. No status claims to have checked
every member, or to know about changes that reached neither side.

*In the code:* `vor_vault::pacing::Pace`, `Vault::answer`,
`vor_gossip::goal::run`, `Vault::finished_since`,
`vor_onion::stall::StallRule`.

### Network startup

An open vault is offline or online. Opening one starts nothing: it reads,
writes and saves copies with no Tor client at all. You go online per vault
with **Go online**, or with "Go online when I open this vault". Joining
always goes online.

- **Tor runs exactly while the vault is online.** Going offline and
  locking take the same path down: services first, then the network.
- **No deadlines.** A failed step is retried at a steady, bounded rate.
- **Bridges, if set, are the only way out.** A vault that wants bridges
  never reaches Tor directly, and retries the same bridges if none answer.
- **Hard to find, by default.** Full vanguards protect every onion
  circuit.
- **Slow is fine; broken is replaced.** An address that takes a long time
  to publish is left to finish. Only when Tor reports the service failed
  does Vor launch a paced replacement
  ([publication](ONION_ADDRESSES.md#83-publication)).

```mermaid
stateDiagram-v2
    [*] --> Offline: open
    Offline --> Tor: go online, no bridges saved
    Offline --> Bridge: go online, bridges saved
    Tor --> Online: bootstrapped
    Bridge --> Online: bootstrapped through a bridge
    state Online {
        Publishing --> Reachable: descriptor uploaded or a member arrived
        Reachable --> Publishing: a removal starts a new address
        Publishing --> Updating: a previous address still answers meanwhile
        Updating --> Reachable: descriptor uploaded or a member arrived
        Publishing --> Unavailable: the address could not be hosted
        Unavailable --> Publishing: tried again
        Publishing --> Relaunched: Tor reported the service failed
        Reachable --> Relaunched: Tor reported the service failed
        Relaunched --> Reachable: descriptor uploaded or a member arrived
    }
    Tor --> Retrying: failure tor
    Bridge --> Retrying: failure bridges
    Online --> Retrying: failure lost
    Retrying --> Tor: no bridges saved
    Retrying --> Bridge: bridges saved
    Online --> Offline: go offline, or this device's own failure
    Online --> [*]: lock
    Offline --> [*]: lock
```

*Reachable* is about others reaching you. Your own syncs work in every
online state, and while publishing the status line says so: "others may
not reach this device yet · your syncs still work".

*In the code:* `NetworkRun`, `TorClients`, `tor_config`,
`vor_gossip::services::run`, `Request::effect().network()`.

## Files

Files sit beside the vault as an extension. A file is an attachment on an
entry, shared with every current member. Vor never opens, previews or runs
what's inside one.

**Sharing**

- **Encrypted once.** A share encrypts its file a single time, in
  fixed-size records under a key of its own. Every copy anywhere holds
  exactly those records.
- **Padded.** Extra records round the file up to a size bucket (at least
  1 MiB), so a copy shows only roughly how big the file is.
- **Signed by the sharer.** The sharer signs the file's facts, including a
  commitment to every record. Any holder can check that signature without
  the key.
- **Kept apart.** What a vault serves lives in that shared vault's store.
  Your own files and your downloads live in your private vault.

**Who serves a file**

| Device | Serves |
|---|---|
| The sharer | What it shared. |
| A member who helps share | What it downloaded, while "Help share" is on. Everyone can see which files. |
| The mailbox | Every file in the vault, fetched after each sync, unable to open any. |
| A read-only member | Nothing. |

Before every record it sends, a holder checks that a current entry still
carries that exact file. Stop sharing, and serving stops with it.

**Downloading**

- **Only when asked.** A file downloads when you press **Download**.
  Otherwise anyone could place content on every member's device just by
  sharing it.
- **A request is kept.** It survives restarts and resumes from its
  encrypted partial copy, one holder at a time, until the file is stored,
  you cancel, or it is no longer shared with you.
- **The request carries no name.** It proves only that *some* current
  member is asking, and travels on a Tor circuit of its own. A removed
  device can't make one.
- **Every record is checked as it lands,** against the sharer's
  commitment, and the whole file against its digest. A holder that sends
  something else is caught at that record and skipped from then on.
- **Stored sealed.** File contents are never written in the clear, and a
  download pauses while less than 256 MiB of disk is free.

**Save a copy** is the one place Vor writes a readable file. It goes into
a folder you choose, under a new name, never replacing anything, and
marked as a file from elsewhere on macOS and Windows.

Two per-vault settings, both off by default and each behind a plain
warning:

- **Download shared files automatically** saves every file anyone shares,
  before you've seen it.
- **Help share files I've downloaded** passes along what others shared,
  with the legal risk that carries.

```mermaid
stateDiagram-v2
    [*] --> Queued: pull finds a file shared with this device
    Queued --> Starting
    Starting --> Running: the stored records are counted
    Starting --> Unreachable: no holder answers
    Running --> Unreachable: the holder went away
    Unreachable --> Running: a holder answers
    Running --> Running: each record stored, or a stall resumed at the next holder
    Running --> Downloaded: verified and stored
    Running --> Waiting: records add up to another file, or disk reserve reached
    Waiting --> Starting: the next reconcile
    Queued --> Canceled: cancel or lock
    Starting --> Canceled: cancel or lock
    Running --> Canceled: cancel or lock
    Unreachable --> Canceled: cancel
    Downloaded --> [*]
    Canceled --> [*]
```

*In the code:* `vor-files`; `Held::descriptors`, `FileAgent::publish`,
`FileAgent::reconcile`, `FileAgent::announce`,
`transfer::carries_current`, `StoreGate` (`Gatekeeper`),
`VaultAccess::verify_member_tag`, `RecordsRoot::admits`,
`transfer::save_copy`.

## A home

One password opens a *home*: your private vault, and up to eight shared
vaults you started or joined. A server running `vor-headless` makes the
same home.

- **The private vault has no network at all.** Any request that touches
  the network must name a shared vault, and the private one can't be named
  that way. The tests check this after every step.
- **Each shared vault stands alone.** Its own database, keys, onion
  addresses and Tor client. Nothing on the network links two vaults of one
  home.
- **One unlock opens everything.** The private vault's key is the root,
  and each shared vault's key is wrapped under it. A password change, a
  security key or a recovery code applies to all of them at once.
- **A shared vault begins when you share or join.** A new home has none,
  and politely refuses a ninth.
- **Copies across are honest.** Copying an entry between vaults makes a
  new, separate entry with no link back. Copying into a shared vault can't
  be taken back, and the app says so first.
- **Locking locks everything.**

*In the code:* `vor_app::VaultName`, `vor_app::SharedRef`,
`vor_app::private::PrivateVault`, `vor_vault::home::MAX_SHARED_VAULTS`,
`copy_entry`.

## Bundles

A bundle is how one home hands something to another, or to itself: a copy
of an entry, or a pairing. It is signed by the sender and sealed to the
receiver, and it is the only way an entry leaves its vault for another.

- **Each home has its own bundle keys,** derived from its root.
- **Sealed to one home.** A bundle opens only under the receiver's keys.
  One sealed to someone else, or passed along from elsewhere, is refused.
- **Files stream through.** Attachments ride as the same encrypted records
  files use at rest. One record is in memory at a time, and nothing
  readable touches the disk.
- **Padded.** A bundle rounds up to a size bucket (at least 8 KiB), so
  whoever carries it learns only roughly how big it is.
- **Applied at most once.** Each vault remembers the bundles it has taken
  in, in the same transaction that writes the entry. A duplicate changes
  nothing.
- **Nothing in a bundle runs.**

**Pairing.** Two homes swap keys once and both show a pairing code, six
groups of four digits, made the way join codes are. Each person compares
them, names the other computer, and marks it paired. Until then, nothing
is accepted from it. A home pairs with up to four computers.

**Carrying.** On one computer a bundle passes in memory. Between two, it
is a file on a drive, or for small ones (up to 24 KiB) a run of QR codes
read in any order. The carrier never reads what's inside.

**Inbox and outbox.** A bundle you receive waits in the inbox, described
in plain words ("A copy of “Work/GitHub”, with 1 file, from office
laptop."), until you apply or discard it. One you made waits in the
outbox.

*In the code:* `vor-bundle`; `vor_bundle::receive`, `Signed::stream`,
`vor_bundle::Courier`, `QrSequence`, `MAX_PAIRINGS`.

### Split: the authority offline, the vault networked

You can keep the root, your private vault and every authority key on a
computer that never goes online, and run the shared vaults on a networked
one. Splitting reuses joining, so no device is ever copied:

1. Pair the existing home with a new home on the networked computer.
2. Invite that home into the shared vault and approve it, like any join.
3. Name the new device (or a server) committer, and sync until it holds
   the role.
4. Choose to keep approvals here. This home approves its own device's
   removal, takes the vault offline, and puts that approval in the outbox
   to carry across.

From then on the offline home keeps the copy it had and receives nothing
newer. It refuses to take that vault online again.

Requests and approvals now cross as bundles, one each:

- **The networked side** puts each waiting request in the outbox once, and
  shows it as waiting on the other computer. An approval that comes back
  is checked under the vault's authority key and acted on like any other.
- **The offline side** takes a request only for a vault it keeps approvals
  for, from the computer that runs it. For a join it works out the join
  code from the request itself and shows it. Applying the request is
  approving it.

A lost approval is simply made again from a fresh request. The offline
side approves joins and removals; changing the committer or the settings
needs the live roster, so a split vault keeps the committer it had.

*In the code:* `keep_approvals`, `Vault::approve_own_removal`,
`Vault::take_approval`, `send_approval_requests`, `Home::authority`;
simulated in `crates/vor-app/tests/split.rs` and
`tests/uat/split.spec.mjs`.

## On disk

Each home is a folder named by 64 random hex characters, in `~/.vor/` or at
the top of a drive. Inside, every file has a neutral name:

```text
<64 hex>/
  0                 the header: format version, salt, finder, sealed key slots
  1                 a staged header, only while one is being installed
  2                 the private vault's encrypted database
  2.d/              the private vault's state
  30 … 37           each shared vault's encrypted database
  30.d/ … 37.d/     each shared vault's state: a lock, and a small local database
  4                 the home's record, sealed: its shared vaults, pairings, settings
  5                 a staged record, only while it changes
  6                 the home's lock while open
  7, 8              the erasure journal, only while the home is being erased
  9, a              a kept catch-up checkpoint, and its replacement
```

**What a locked home shows**

- **Random names, never made from the password.** A name derived from a
  password would let a seized drive be tested against a password list.
- **Nothing lists vaults before unlock.** The readable parts of a header
  are its version, its salt and its finder. The vault's id is sealed
  inside, so two seized devices can't be matched to one vault.
- **A header looks the same with or without security keys.**
- **Files are rows.** A stored file's encrypted records live inside its
  vault's database, so a locked home shows neither how many files it holds
  nor their sizes.
- **Databases come in size steps** (at least 4 MiB), and never shrink.
- **How many shared vaults a home holds does show,** by the number of
  databases. Nothing else about them does.

**Opening**

- **The password finds the home; its keys unlock it.** Unlock tries every
  64-hex folder holding a header-sized file. A password that would open
  two homes opens neither, and a new password already in use is refused.
- **Keys.** Argon2id (64 MiB) turns the password into a finder and a
  secret that opens the key slots. With security keys, the rule is two
  keys, or a key and a recovery code, so no vault is ever one lost key
  from gone
  ([key slots](SECURITY.md#key-slots-password--security-key)).
- **The master key** stays in locked memory while the vault is open, and
  every device key in the vault comes from it.
- **Changing the password or keys** rewrites the header in one atomic
  step. The master key stays the same, so no address changes.
- **One process at a time** per home, and per vault.

**While it runs**

- **Encrypted pages only.** No write-ahead log or plain index file sits
  beside a database. The one readable write is a copy you choose to save.
- **Tor keeps its state in memory.** Onion keys come from the master key.
  Guard choices are the one thing that outlives the process, sealed inside
  the vault.
- **The web view never holds a secret.** Every secret is typed and shown
  in a small native window. Fields marked visible are typed and displayed
  in the web view; usernames and URLs start visible. Hidden fields use the
  native window, with screen-capture protection where the platform supports it.
- **The clipboard** is cleared after 30 seconds and at every lock, and
  kept out of clipboard history.
- **Memory stays out of swap** where the system allows, and core dumps are
  off. If the computer could write Vor's memory to disk unencrypted, a
  banner says so
  ([what the operating system keeps](SECURITY.md#what-the-operating-system-keeps)).

**Locking and forgetting**

- **Lock** withdraws the onion services, drops the keys, closes the secure
  window and replaces the main window with a fresh one. A vault locks on
  sleep, on screen lock, and after 10 quiet minutes by default. Sleep
  waits for the lock.
- **Forget this vault on this device** asks for the password, zeroes the
  headers first, then removes the rest. Afterwards the password answers
  exactly like a wrong one
  ([forgetting a home](SECURITY.md#forgetting-a-home)).

Vaults on a stick, and the portable build, are covered in
[removable drives](SECURITY.md#vaults-on-removable-drives) and
[the portable build](SECURITY.md#the-portable-build).

Before v1, vault formats may change in place. Keep a separate backup
when upgrading.

*In the code:* `vor_vault::layout`, `location::Roots`, `Homes`,
`Homes::rewrite`, `Homes::forget`, `vor_keys::header::FactorSet`,
`vor_vault::store::database`, `vor_files::objects::VaultObjects`,
`vor_app::native_secrets::NativeSecrets`, `TorClients::rest`.

## Not yet

What comes after today's Vor:

- **Android.** Vor runs on macOS, Linux and Windows desktops. Platform
  code sits behind `vor-fs` and the system-events boundary, ready for it.
- **A replicated committer.** Today one device orders membership changes,
  through a port built to take a replicated one later.
- **Mixing traffic.** Sync and downloads go straight between members'
  onion services. Hiding timing from an observer of both ends comes later.

## Approvals (as built)

Every approval goes one way, in four steps:

1. **Plan.** The vault lays out exactly what is to be approved.
2. **Prove.** The home checks a fresh password, plus a security key or
   recovery code if it has them.
3. **Sign.** The home derives the authority key for that one plan, signs
   it, and drops the key.
4. **Publish.** The vault takes the signed approvals in, checking them as
   it would ones received from anyone.

The app approves only the plan it showed. If the plan changed in the
meantime, it asks again. The secure window shows the plan and takes the
proof; a request from the page carrying an approval is refused.

**Prunes that come due.** The committer asks the authority to prune what
the history rules call due, and keeps those versions until it does. Every
other device erases them from itself on schedule. The owner's one approval
then signs the whole batch.

*In the code:* `Vault::plan`, `ApprovalPlan`, `Home::confirm`,
`Home::approve`, `ApprovalPlan::sign`, `Vault::publish`, `Desk::approve`,
`Ask::DuePrunes`.
