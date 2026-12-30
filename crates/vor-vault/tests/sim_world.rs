//! Seeded multi-device vault world. Up to five devices run the real vault,
//! MLS, and `SQLCipher` code with per-device skewed clocks, seeded entropy,
//! directional partitions, offline periods, restarts, and SQL-trigger storage faults at named statements
//! inside durable transactions, optionally followed by a crash. A removed
//! device keeps its signing key and relays backdated versions through a
//! colluding current writer, and removed slots return as new devices, so a
//! vault churns through any number of writers. Contributors join beside
//! read/write members, add and edit their own entries, try every other
//! edit through the vault, and, forked, sign edits of other authors'
//! versions and send them to every device.
//!
//! Devices meet only where the real service plans and dial candidates let
//! them: reachability is modelled, the derivation and planning are not.
//! Every meeting is the production handshake, record channel and sweep;
//! the world moves each frame across a connection as one step, and
//! duplicates, drops, reorders and holds frames inside it, severs it, or
//! changes membership while it is open. A
//! reference model of each lagging member's floor, kept from what the
//! simulator observed, checks the owner's catch-up record and every member's
//! durable epoch. Removed devices probe every address and descriptor they
//! ever learned.
//!
//! Devices refresh their MLS keys as the real vault decides: members queue
//! refreshes, the owner batches them into one commit at most daily. An
//! attacker copies a device's whole store and key at any step; the copy
//! follows every commit until the first refresh commit that applies a
//! refresh the device queued after the copy, and then holds no later epoch's secrets.
//!
//! Invariants run after every step. Failing seeds shrink to a minimal action
//! list written to `tests/regressions/`; every committed regression replays on
//! each run.
use rand::RngExt;
use rand_chacha::ChaCha20Rng;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cell::{OnceCell, RefCell},
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use vor_core::{
    vault::{EntryValue, EntryVersion, MemberAccess, RevisionId},
    version::WriteSequence,
    EpochId,
};
use vor_crypto::connection::{Behind, ConnectionError, ExchangeOutcome, Meeting};
use vor_crypto::device::DeviceSecrets;
use vor_crypto::membership::{
    MembershipAction, MembershipOutcome, MembershipReceipt, MembershipRequest, MembershipRequestId,
};
use vor_crypto::{
    pairing::{DispatchWindow, InvitationId, JoinAttempt, SignedAccessGrant},
    AuthorRefusal, GroupSession, MembershipCommit, Provider,
};
use vor_ids::OnionAddress;
use vor_ids::{DeviceKey, GroupId};
use vor_sim::{regression::Regressions, replay, run, Clock, Seed, World};
use vor_test_fixtures::{
    faults::{self, FaultPoint},
    link::{
        copy, data_frame, entry_payload, removal_payload, request_payload, End, Ends, Item, Link,
        COMMIT_PAYLOAD,
    },
    RevealAllForTest, BASE_TIME,
};
use vor_vault::{
    connection::{Connection, Payload, PeerError, PeerFrame, Responded},
    evidence::Refusal,
    local::LocalVault,
    pairing::AccessPoll,
    plan::{Served, Switch},
    refresh::{Refreshed, KEY_REFRESH_INTERVAL_SECONDS},
    Vault, VaultError,
};

const WORLD: &str = "sim_world";
const SLOTS: u8 = 5;
const INITIAL_MEMBERS: u8 = 3;
const OWNER: usize = 0;
const KEYS: u8 = 3;
const GROUP: GroupId = GroupId::from_bytes([91; 32]);
const MAX_SKEW: u64 = 600;
const HEAL_ROUNDS: usize = 64;
/// Longer than any descriptor publication takes.
const PUBLICATION_SECONDS: u64 = 120;

/// The statements the world fails inside its durable transactions.
const FAULT_POINTS: [FaultPoint; 22] = [
    FaultPoint::EntryDelete,
    FaultPoint::EntryInsert,
    FaultPoint::Generation,
    FaultPoint::MembershipState,
    FaultPoint::CommitArchive,
    FaultPoint::RequestInsert,
    FaultPoint::RequestReceipt,
    FaultPoint::LaggingRow,
    FaultPoint::RetainedEpoch,
    FaultPoint::LaggingFloor,
    FaultPoint::LaggingEnd,
    FaultPoint::RetainedPrune,
    FaultPoint::RefreshRecord,
    FaultPoint::InvitationInsert,
    FaultPoint::InvitationDelete,
    FaultPoint::EndedInsert,
    FaultPoint::AccessRequestInsert,
    FaultPoint::ReachedRecord,
    FaultPoint::PrunedInsert,
    FaultPoint::PruneRecordInsert,
    FaultPoint::AuthorFrontier,
    FaultPoint::AuthorFrontierUpdate,
];

/// How much of a device's request queue a failed step must leave as it was.
#[derive(Clone, Copy)]
enum Queues {
    None,
    /// The queue, but not the state generation an approval's kept key
    /// grants advance.
    AllButGeneration,
    All,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FaultOp {
    FinishTransfer {
        member: u8,
    },
    RevokeInvitation {
        target: u8,
    },
    Write {
        key: u8,
        value: Option<u8>,
    },
    /// Carry frames on a connection of the faulted device until the next
    /// one bound for it carries data, and deliver that one.
    Deliver {
        pick: u16,
    },
    /// Owner processes its first queued membership change.
    Approve,
    /// Queue a removal of `target` from the faulted device.
    RequestRemoval {
        target: u8,
    },
    /// Owner admits outsider `target` through the access-request path.
    Admit {
        target: u8,
    },
    /// Member `member` and the owner meet, which may prove the member's epoch.
    Connect {
        member: u8,
    },
    /// Carry frames between `member` and the owner until the member's next
    /// durable commit progress proof, and deliver it to the owner.
    Acknowledge {
        member: u8,
    },
    /// The faulted device evaluates its key refresh.
    Refresh,
    /// The owner removes every old version of `key` it keeps.
    RemoveOld {
        key: u8,
    },
    /// The faulted device erases `key` from itself (`Action::Erase`).
    Erase {
        key: u8,
        whole: bool,
    },
    /// Joiner `target` installs the grant it collected.
    Join {
        target: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Write {
        slot: u8,
        key: u8,
        value: Option<u8>,
    },
    /// `slot` edits `key` `count` times in a row, each edit replacing what
    /// it shows: one honest writer's long history of one key.
    WriteChain {
        slot: u8,
        key: u8,
        count: u8,
    },
    Resolve {
        slot: u8,
        key: u8,
        pick: u8,
    },
    Restart {
        slot: u8,
    },
    /// Open a connection where `from` and `to` can reach each other.
    Transfer {
        from: u8,
        to: u8,
    },
    /// A meeting of the owner and `slot` that ends, as a dead stream ends
    /// it, once `slot` holds its key grant: a meeting carries key grants
    /// before any entry, so `slot` reads and writes without having seen
    /// the vault's entries.
    KeysOnly {
        slot: u8,
    },
    /// One Noise handshake with admission on both sides, `from` dialing `to`.
    Connect {
        from: u8,
        to: u8,
    },
    /// A removed device tries every address it can still compute.
    Probe {
        slot: u8,
    },
    /// Every service `slot` hosts finishes publishing its descriptor.
    Publish {
        slot: u8,
    },
    /// Deliver the next frame waiting at one connection end.
    Deliver {
        pick: u16,
    },
    /// Deliver a copy of the next frame and keep it waiting.
    Duplicate {
        pick: u16,
    },
    /// Lose the next frame.
    Drop {
        pick: u16,
    },
    /// Hold the next frame behind the one after it.
    Hold {
        pick: u16,
    },
    /// Deliver every waiting frame of every connection in order.
    ReleaseAll,
    /// End one connection, as a dead stream ends it.
    Sever {
        pick: u16,
    },
    Partition {
        from: u8,
        to: u8,
    },
    Reconnect {
        from: u8,
        to: u8,
    },
    Offline {
        slot: u8,
    },
    Online {
        slot: u8,
    },
    AdvanceClock {
        slot: u8,
        seconds: u32,
    },
    RewindClock {
        slot: u8,
        seconds: u32,
    },
    Admit {
        slot: u8,
    },
    Join {
        slot: u8,
    },
    RequestRemoval {
        requester: u8,
        target: u8,
    },
    Approve,
    /// `holder` writes `key`, `writer` edits that version and the edit reaches
    /// `holder`, and the owner, having seen neither, removes `writer`.
    UnrecordedEdit {
        holder: u8,
        writer: u8,
        key: u8,
    },
    /// Removed device `removed` signs a version of `key` that reuses its first
    /// write sequence and claims an epoch inside its tenure; current writer
    /// `colluder` relays it to every other device.
    Backdate {
        removed: u8,
        colluder: u8,
        key: u8,
    },
    /// Current member `forger` sends, inside its own admitted connection to
    /// every other device, `author`'s version of `key` with altered content
    /// and a removal request naming `author` as its requester.
    Forge {
        forger: u8,
        author: u8,
        key: u8,
    },
    /// A removed slot returns as a new device with a fresh key and store.
    Reincarnate {
        slot: u8,
    },
    /// The owner invites `slot` as a contributor, which joins.
    AdmitContributor {
        slot: u8,
    },
    /// A forked contributor signs an edit of `key` observing every version
    /// it holds, another author's among them, and sends it to every device.
    Overreach {
        contributor: u8,
        key: u8,
    },
    /// The owner removes every old version of `key` it keeps.
    RemoveOld {
        key: u8,
    },
    /// The owner keeps at most `limit` versions of each entry, or every
    /// version.
    LimitVersions {
        limit: Option<u8>,
    },
    /// Member `slot` erases `key` from its own device alone: the whole
    /// entry, current versions and deletions included, or every earlier
    /// version it keeps, its own and other authors' alike. The owner's
    /// device never erases here, so its history stays the vault's whole
    /// history every member's view is checked against.
    Erase {
        slot: u8,
        key: u8,
        whole: bool,
    },
    Fault {
        slot: u8,
        point: FaultPoint,
        abort: bool,
        op: FaultOp,
    },
    /// The device evaluates its key refresh: a member may queue one, the
    /// owner may commit a batch.
    Refresh {
        slot: u8,
    },
    /// An attacker copies the device's whole store with its key.
    Capture {
        slot: u8,
    },
    /// Current member `slot` runs a modified client and sends `attack` to
    /// `to` over a real connection.
    Byzantine {
        slot: u8,
        to: u8,
        attack: Attack,
    },
    Heal,
    /// `slot`'s whole vault directory is copied onto a new machine with its
    /// own clock and endpoint, as a restored backup or a shared challenge
    /// device; both copies run on from there.
    Clone {
        slot: u8,
    },
    /// Copy number `copy` (of those made so far) performs `op`.
    AsCopy {
        copy: u8,
        op: CopyOp,
    },
}

/// What a Byzantine member sends one peer. Each is well formed on the wire
/// and sealed under the member's own current session unless it says
/// otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Attack {
    /// `count` versions of `key` at the member's next write sequence, each
    /// with its own value: the first half to the peer, the rest to `twin`.
    Equivocate { key: u8, count: u8, twin: u8 },
    /// A version of `key` whose clock carries `forgery`.
    Forge { key: u8, forgery: Forgery },
    /// A payload that decodes to nothing.
    Junk,
    /// The newest membership commit the member holds, which the owner sealed.
    Replay,
    /// A version of `key` sealed under the session the member joined with.
    StaleEpoch { key: u8 },
    /// An MLS commit of the member's own.
    MemberCommit,
    /// Every version of `key` the member keeps, honest authors' among them,
    /// relayed in revision order, which follows no version's parents.
    Reorder { key: u8 },
    /// `count` concurrent versions of `key`, each naming a version of the
    /// member's that it never sends: the first `count` of them to the peer
    /// and the last `count`, four of them different, to `twin`.
    Phantom { key: u8, count: u8, twin: u8 },
    /// A removal request naming no device.
    NoDevice,
    /// A removal of `target` in the name of member `requester`.
    Impersonate { requester: u8, target: u8 },
}

impl Attack {
    /// Whether the attack signs versions of its own, which takes the
    /// member's writer grant.
    fn signs(self) -> bool {
        matches!(
            self,
            Self::Equivocate { .. }
                | Self::Forge { .. }
                | Self::StaleEpoch { .. }
                | Self::Phantom { .. }
        )
    }
}

/// How a forged clock differs from the one the member would sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Forgery {
    /// The member's own claim signature, changed.
    Signature,
    /// The first past group encoded twice.
    Duplicate,
    /// More parents than one version names.
    Overfull,
    /// The author's own count raised to the last write sequence.
    Exhausted,
}

/// What a receiver must do with a Byzantine frame.
#[derive(Clone, Copy)]
enum Verdict {
    /// End the connection and change no durable state but the evidence:
    /// at the receiver's own epoch, one more `Refusal` against the sender.
    Refuse(Option<Refusal>),
    /// Whatever vault policy decides; the audit checks the outcome.
    Policy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Violation {
    Harness(&'static str),
    /// Code under test or the harness panicked during this step.
    Panicked,
    Unexpected {
        slot: usize,
        op: &'static str,
    },
    EpochRegressed {
        slot: usize,
    },
    UnknownEpoch {
        slot: usize,
    },
    MembershipDisagrees {
        slot: usize,
    },
    AccessLost {
        slot: usize,
    },
    /// A device holds an epoch whose roster leaves it out: it applied its
    /// own removal, which no device is ever sent.
    AppliedOwnRemoval {
        slot: usize,
    },
    /// A device that cannot read an entry could still write it.
    WriteWithoutAccess {
        slot: usize,
    },
    Unauthorized {
        slot: usize,
    },
    /// A device shows a contributor's version superseding a version by
    /// another author.
    ContributorOverreach {
        slot: usize,
    },
    /// A device shows a forked contributor's edit of another author's
    /// version.
    ForgedShown {
        slot: usize,
    },
    /// The vault refused a write that superseded no other author's version,
    /// or refused it for a device that is not a contributor.
    WrongRefusal {
        slot: usize,
    },
    /// A device other than the owner's holds the vault's authority key, as
    /// no member's home derives it.
    MemberHoldsAuthority {
        slot: usize,
    },
    /// A device holds a prune record the owner never approved.
    PrunedUnapproved {
        slot: usize,
    },
    /// After the world healed, an honest device still keeps a version the
    /// owner approved pruning.
    ApprovedPruneKept {
        slot: usize,
    },
    /// A version a device kept left its history.
    VersionLost {
        slot: usize,
    },
    /// A device lost the record of a version it erased.
    ErasureLost {
        slot: usize,
    },
    /// A version a device erased is back in its history.
    ErasedReturned {
        slot: usize,
    },
    /// A device recorded a version as erased that is neither one it
    /// erased nor one an erased version names.
    ErasedUnasked {
        slot: usize,
    },
    SupersededUnobserved {
        slot: usize,
    },
    ObservedNotSuperseded {
        slot: usize,
    },
    ResolvedWrongValue {
        slot: usize,
    },
    RestartFailed {
        slot: usize,
    },
    JoinFailed {
        slot: usize,
    },
    NotAtomic {
        slot: usize,
        point: FaultPoint,
    },
    NotRetryable {
        slot: usize,
        point: FaultPoint,
    },
    NotConverged {
        slot: usize,
    },
    Diverged {
        slot: usize,
    },
    /// A member keeps a different history than the owner after healing.
    HistoryDiverged {
        slot: usize,
    },
    NotCovered {
        slot: usize,
    },
    QueueStuck {
        slot: usize,
    },
    /// The owner's catch-up record names a device outside its roster, the
    /// owner itself, or a floor at or above the owner's epoch (L1).
    LaggingRecord,
    /// The owner retains other epochs than the lowest floor through the
    /// epoch below its own (L2).
    RetainedEpochs,
    /// A member's durable epoch is neither the floor the reference model
    /// derived for it nor the epoch after, or it is behind the owner while the
    /// model keeps no floor for it (L3).
    BeyondFloor {
        slot: usize,
    },
    /// The owner's recorded floors differ from those the reference model
    /// derived from every rotation, admitted hello and acknowledgement.
    FloorRecord,
    /// A device advertises an epoch other than the one it committed durably.
    AdvertisedUndurable {
        slot: usize,
    },
    /// The owner hosts an invitation address after its joiner was admitted
    /// as a member, left the roster, or the unused invitation expired.
    InvitationLeft {
        slot: usize,
    },
    /// The owner answered a joiner it admitted, or one whose invitation
    /// never ended, that its invitation ended; or a joiner concluded so
    /// before its own clock reached the invitation's signed expiry.
    EndedWrongly {
        slot: usize,
    },
    /// The owner stopped hosting the marker of an invitation it cancelled
    /// before the joiner's own clock could tell the joiner it ended.
    MarkerEvicted {
        slot: usize,
    },
    /// A current member cannot reach the owner while both are online (R1).
    Stranded {
        slot: usize,
    },
    /// A removed device can reach a device past every epoch it belonged to
    /// (R2).
    RemovedReaches {
        slot: usize,
    },
    /// The owner hosts an address a removed device knows without naming that
    /// device in its lagging members (R2).
    Unprompted,
    /// The owner hosts more than its bound, or a member other than one (R3):
    /// `hosted` addresses on `slot`.
    Unbounded {
        slot: usize,
        hosted: usize,
    },
    /// A removed device was admitted by a device that applied its removal.
    ProbeAdmitted {
        slot: usize,
    },
    /// After healing, the owner still records or hosts catch-up (R5).
    CatchUpLeft,
    /// A device that joined at epoch J knows an address of a generation
    /// before the one current at J, or a restricted service of the owner in
    /// such a generation admits it (R6).
    PreJoinAddress {
        slot: usize,
    },
    /// A device removed at epoch R knows an address of epoch R or later, or
    /// a restricted service of the owner still admits it (R6).
    PostRemovalAddress {
        slot: usize,
    },
    /// A queued request that can no longer apply and never completes.
    StrandedRequest {
        slot: usize,
    },
    /// A device's address moved across epochs with one roster, as a key
    /// refresh alone makes.
    RefreshMovedAddress {
        slot: usize,
    },
    /// A device's address moved across epochs whose commits added devices
    /// and removed none.
    AddMovedAddress {
        slot: usize,
    },
    /// Current member `from` cannot reach current member `slot` at the same
    /// epoch through any published service, although `slot` was reachable
    /// before its last commit or has published since (R7).
    Unreachable {
        slot: usize,
        from: usize,
    },
    /// A copy of a device taken before a refresh follows a commit that
    /// applies the refresh, or reads content written after it.
    PostCompromise {
        slot: usize,
    },
    /// A copy of a member stopped following commits before the refresh
    /// commit that shuts it out.
    CaptureStalled {
        slot: usize,
    },
    /// A frame every receiver must refuse left its connection open.
    ForgeryAccepted {
        slot: usize,
    },
    /// A refused frame changed the receiver's durable state.
    RefusalChanged {
        slot: usize,
    },
    /// A device shows a version by a device outside the roster of its epoch.
    UnauthorizedWrite {
        slot: usize,
    },
    /// A device holds evidence against a member that sent nothing Byzantine.
    FalseAccusation {
        slot: usize,
    },
    /// A device's refusal counts differ from the forgeries it refused.
    EvidenceMissing {
        slot: usize,
    },
    /// A device archived a membership commit that neither the owner nor
    /// any running copy of the owner's device made for that epoch.
    CommitterSplit {
        slot: usize,
    },
    /// A device froze its membership although no copy of the owner's device
    /// ever ran.
    FalseFreeze {
        slot: usize,
    },
    /// A device whose membership froze moved to another epoch.
    FrozenMoved {
        slot: usize,
    },
    /// The owner or a member that was not copied shows more concurrent
    /// versions of one key by one author than `MAX_AUTHOR_VERSIONS`.
    ExcessVersions {
        slot: usize,
    },
    /// After healing, a copied device that can still reach someone neither
    /// follows the vault nor stopped in a durable typed state.
    CopySilent {
        slot: usize,
    },
    /// A catch-up meeting with a member behind the owner neither moved the
    /// member nor ended it in a durable typed state, so its Sync would meet
    /// the owner the same way again and again.
    CatchUpStalled {
        slot: usize,
    },
    /// The owner or a member that was never copied ended as a copy.
    HonestCopied {
        slot: usize,
    },
    /// A copy's engine ended as a copy without the durable mark, or the
    /// mark opens as anything but a copy.
    CopyUnmarked {
        slot: usize,
    },
    /// A device kept a version or a membership request that another member
    /// forged in another device's name.
    ForgedAccepted {
        slot: usize,
    },
    /// Data crossed a connection although one end's roster no longer lists
    /// the other.
    OutsideRoster {
        slot: usize,
    },
}

/// An attacker's copy of one device's MLS state and key, taken at one step.
/// It is fed every commit the owner archives.
struct Capture {
    slot: usize,
    device: DeviceKey,
    session: GroupSession,
    /// Refresh batches the owner had committed when the copy was taken.
    batches_seen: usize,
    /// Refreshes the device had queued when the copy was taken.
    before: BTreeSet<MembershipRequestId>,
    /// Refreshes the device queued after the copy was taken.
    queued_after: BTreeSet<MembershipRequestId>,
    /// The copy refused a commit; it follows nothing more.
    stopped: bool,
}

struct Slot {
    path: PathBuf,
    clock: Arc<Clock>,
    provider: Provider,
    vault: Option<Vault>,
    /// This device's pending join, persisted before it first polls.
    joining: Option<LocalVault>,
    grant: Option<SignedAccessGrant>,
    /// The owner bound this device's invitation to its request at this time.
    bound_at: Option<u64>,
    device: Option<DeviceKey>,
    held: BTreeMap<RevisionId, EntryVersion>,
    /// The versions this device erased itself, as the world asked.
    erased: BTreeSet<RevisionId>,
    /// Kept versions that named, directly or not, a version this device
    /// lacked as of the last audit: the author bound may let them go until
    /// a later sync brings them again.
    unrooted: BTreeSet<RevisionId>,
    /// Current revisions as of the last audit, which ends every step.
    visible: BTreeSet<RevisionId>,
    last_epoch: u64,
    joined_epoch: u64,
    /// This device's sealed MLS session as it joined, which it keeps after a
    /// removal and can still sign with.
    stale: Option<vor_crypto::SealedState>,
    /// How many earlier devices this slot held.
    generation: u32,
    /// Every address this device computed while it was a member, with any
    /// descriptor it fetched for them, which it keeps after a removal.
    cached: BTreeSet<OnionAddress>,
    /// The invitation the owner issued this slot's current device.
    invitation: Option<HeldInvitation>,
    /// The access the owner invites this slot's current device with.
    access: MemberAccess,
    /// The owner admitted this device as a member on an epoch address.
    met_owner: bool,
    /// Hosted addresses whose descriptors are published, so others reach
    /// them now; a service just launched is still publishing.
    published: BTreeSet<OnionAddress>,
    /// This device's own address at its epoch as of the last audit.
    own: Option<(u64, OnionAddress)>,
    /// The device was reachable at the epoch it last left: its address there
    /// was published when it applied the commit to its current epoch.
    carried: bool,
    /// The last audit's read of this slot's entries.
    reads: Option<EntryReads>,
}

impl Slot {
    /// A slot whose device has not joined yet, storing at `path`.
    fn empty(path: PathBuf, provider: Provider, clock: Arc<Clock>) -> Self {
        Self {
            path,
            clock,
            provider,
            vault: None,
            joining: None,
            grant: None,
            bound_at: None,
            device: None,
            held: BTreeMap::new(),
            erased: BTreeSet::new(),
            unrooted: BTreeSet::new(),
            visible: BTreeSet::new(),
            last_epoch: 0,
            joined_epoch: 0,
            stale: None,
            generation: 0,
            cached: BTreeSet::new(),
            invitation: None,
            access: MemberAccess::ReadWrite,
            met_owner: false,
            published: BTreeSet::new(),
            own: None,
            carried: false,
            reads: None,
        }
    }
}

/// The tables `current` and `kept` read, through `MemberAccess::directory`,
/// `history` and `reveal`. Every slot's store seals under the one master
/// key, so the two reads are functions of these tables' rows alone.
const ENTRY_TABLES: [&str; 3] = ["entries", "pruned", "entry_parents"];

/// `current` and `kept` of one store, with the digest of every row of
/// `ENTRY_TABLES` they were read from.
struct EntryReads {
    digest: [u8; 32],
    current: Vec<EntryVersion>,
    kept: Vec<EntryVersion>,
}

/// A joiner's first message to the owner, the service it arrives on, and
/// the request it sends once answered.
struct JoinMessage {
    first: Vec<u8>,
    served: Served,
    request: vor_crypto::pairing::SignedAccessRequest,
}

struct HeldInvitation {
    id: InvitationId,
    address: OnionAddress,
    expires_at: u64,
    /// The owner cancelled it after binding it to this device's request: its
    /// marker must answer that it ended until this time on the owner's clock.
    marker_until: Option<u64>,
    /// The owner answered this device's join hello at least once.
    answered: bool,
}

/// The test's own account of catch-up, independent of the production code
/// that records and reads floors. It follows the owner's commits from the
/// rosters before and after, and raises a floor only on what the simulator
/// itself observed: an owner admitting a truthful hello, and the owner
/// accepting a signed acknowledgement. The audit compares it with the
/// owner's table and with each member's durable epoch read from its store.
#[derive(Default)]
struct FloorModel {
    /// The owner epoch the model has followed rotations up to.
    epoch: u64,
    floors: BTreeMap<DeviceKey, u64>,
}

impl FloorModel {
    /// The owner left epoch `left`: devices in both rosters other than the
    /// owner keep their floor or start at `left`; departed devices drop out.
    fn rotate(
        &mut self,
        left: u64,
        before: &BTreeSet<DeviceKey>,
        after: &BTreeSet<DeviceKey>,
        owner: DeviceKey,
    ) {
        self.floors.retain(|device, _| after.contains(device));
        for device in before.intersection(after) {
            if *device != owner {
                self.floors.entry(*device).or_insert(left);
            }
        }
        self.epoch = left + 1;
    }

    /// The owner accepted proof that `device` holds `epoch`.
    fn proved(&mut self, device: DeviceKey, epoch: u64) {
        let Some(floor) = self.floors.get_mut(&device) else {
            return;
        };
        if epoch >= self.epoch {
            self.floors.remove(&device);
        } else if epoch > *floor {
            *floor = epoch;
        }
    }
}

/// A hello one side's admission accepted, as the model sees it.
struct Claim {
    /// The slot whose hello was admitted.
    slot: usize,
    /// The slot that admitted it.
    by: usize,
    epoch: u64,
    /// The service of `by` the slot dialed, when `by` was the responder.
    arrived_at: Option<Served>,
    /// The hello carried the slot's durable epoch and its own fingerprint.
    truthful: bool,
}

/// How a caller builds its first message.
#[derive(Clone, Copy)]
enum Caller {
    /// The production initiation from the caller's vault.
    Honest,
    /// By hand from the caller's stored state and keys, as a removed device
    /// or a liar does, with `claim` replacing its epoch.
    HandBuilt { claim: Option<u64> },
}

/// One handshake's outcome on each side, and the hellos admitted.
struct Handshake {
    /// The caller's connection to the responder and the responder's to the
    /// caller.
    connections: Result<(Connection, Connection), PeerError>,
    responder_admitted: bool,
    claims: Vec<Claim>,
}

/// An admitted meeting: who dialed whom, and each side's connection.
struct Met {
    dialer: usize,
    responder: usize,
    connections: (Connection, Connection),
}

/// One open connection between two slots: `a` dialed `b`.
struct SimLink {
    a: usize,
    b: usize,
    link: Link,
    /// The epoch the owner's last catch-up commit on this connection moves
    /// the member to, until the member's progress proof for it arrives.
    commit: Option<u64>,
    /// The member's epoch when the owner opened this connection to bring it
    /// across, for a catch-up meeting that only the sweeps drive: a frame a
    /// modified client sends into it clears this, since the refusal that
    /// ends the meeting then is the sender's doing.
    catch_up: Option<u64>,
    /// Independent observation of whole payloads split across wire frames.
    observed: [ObservedPayload; 2],
}

#[derive(Default)]
enum ObservedPayload {
    #[default]
    Idle,
    Receiving(zeroize::Zeroizing<Vec<u8>>),
}

// Decode the fragment's wire representation rather than reading the vault's
// assembly state. The oracle only credits the final, accepted payload and its
// later progress proof; partial-fragment receipts prove no membership advance.
#[derive(borsh::BorshDeserialize)]
enum FragmentWire {
    More(Vec<u8>),
    Last(Vec<u8>),
}

impl ObservedPayload {
    fn take(&mut self, frame: &PeerFrame) -> Option<Payload> {
        match frame {
            PeerFrame::Data(_) => match copy(frame) {
                PeerFrame::Data(payload) => Some(payload),
                _ => unreachable!("copy preserves a Data frame"),
            },
            PeerFrame::Fragment(fragment) => {
                let wire = borsh::to_vec(fragment).ok()?;
                let part: FragmentWire = borsh::from_slice(&wire).ok()?;
                let (last, bytes) = match part {
                    FragmentWire::More(bytes) => (false, bytes),
                    FragmentWire::Last(bytes) => (true, bytes),
                };
                let mut accumulated = match std::mem::take(self) {
                    Self::Idle if last => return None,
                    Self::Idle => zeroize::Zeroizing::new(Vec::new()),
                    Self::Receiving(bytes) => bytes,
                };
                if accumulated.len() + bytes.len() > vor_crypto::noise::MAX_FRAME_BYTES {
                    return None;
                }
                accumulated.extend_from_slice(&bytes);
                if last {
                    match PeerFrame::decode(&accumulated).ok()? {
                        PeerFrame::Data(payload) => Some(payload),
                        _ => None,
                    }
                } else {
                    *self = Self::Receiving(accumulated);
                    None
                }
            }
            _ => None,
        }
    }
}

/// Who may discover one hosted address, and what it serves there.
type Hosted = (OnionAddress, vor_crypto::onion::Discovery, Served);

/// The parts of one vault's service plan the address checks read.
struct PlanFacts {
    current: OnionAddress,
    /// The switch's earlier addresses, oldest first.
    switch: Vec<OnionAddress>,
    /// How many catch-up services an authority's plan holds.
    catch_up: Option<usize>,
}

/// One vault's service plan, read once.
struct PlanRead {
    served: Vec<Hosted>,
    facts: Option<PlanFacts>,
}

/// What every slot's vault hosts and dials, each read at most once while
/// this borrows the slots. The reads are of one world: a vault changes only
/// through `&mut`, which the borrow excludes, and no address check moves a
/// clock or writes a store.
struct Addresses<'a> {
    slots: &'a [Slot],
    plans: Vec<OnceCell<PlanRead>>,
    discovery: Vec<OnceCell<Option<vor_crypto::onion::DiscoveryKey>>>,
    devices: Vec<OnceCell<Option<DeviceKey>>>,
    candidates: RefCell<BTreeMap<(usize, DeviceKey), Vec<OnionAddress>>>,
}

impl<'a> Addresses<'a> {
    fn of(slots: &'a [Slot]) -> Self {
        Self {
            slots,
            plans: slots.iter().map(|_| OnceCell::new()).collect(),
            discovery: slots.iter().map(|_| OnceCell::new()).collect(),
            devices: slots.iter().map(|_| OnceCell::new()).collect(),
            candidates: RefCell::default(),
        }
    }

    fn plan(&self, slot: usize) -> &PlanRead {
        self.plans[slot].get_or_init(|| {
            let plan = self.slots[slot]
                .vault
                .as_ref()
                .and_then(|vault| vault.access().and_then(|grant| grant.service_plan()).ok());
            PlanRead {
                served: plan.as_ref().map_or_default(vor_test_fixtures::served_by),
                facts: plan.map(|plan| PlanFacts {
                    current: plan.current().address(),
                    switch: plan
                        .switch()
                        .previous()
                        .iter()
                        .map(vor_vault::plan::EpochService::address)
                        .collect(),
                    catch_up: plan.catch_up().map(<[_]>::len),
                }),
            }
        })
    }

    /// `vor_test_fixtures::served` of `slot`'s vault; empty without one.
    fn served(&self, slot: usize) -> &[Hosted] {
        &self.plan(slot).served
    }

    fn facts(&self, slot: usize) -> Option<&PlanFacts> {
        self.plan(slot).facts.as_ref()
    }

    /// The public discovery key of `slot`'s vault.
    fn discovery(&self, slot: usize) -> Option<vor_crypto::onion::DiscoveryKey> {
        *self.discovery[slot].get_or_init(|| {
            self.slots[slot]
                .vault
                .as_ref()
                .map(|vault| vault.discovery_secret().public())
        })
    }

    /// The device `slot`'s vault says it is.
    fn device(&self, slot: usize) -> Option<DeviceKey> {
        *self.devices[slot].get_or_init(|| {
            self.slots[slot]
                .vault
                .as_ref()
                .and_then(|vault| vault.device_id().ok())
        })
    }

    /// The addresses of `slot`'s dial candidates for `device`, empty when
    /// it has none or no vault.
    fn candidates(&self, slot: usize, device: DeviceKey) -> Vec<OnionAddress> {
        if let Some(found) = self.candidates.borrow().get(&(slot, device)) {
            return found.clone();
        }
        let found: Vec<OnionAddress> = self.slots[slot].vault.as_ref().map_or_default(|vault| {
            vault
                .access()
                .and_then(|grant| grant.dial_candidates(device))
                .unwrap_or_default()
                .iter()
                .map(vor_crypto::device::Contact::address)
                .collect()
        });
        self.candidates
            .borrow_mut()
            .insert((slot, device), found.clone());
        found
    }

    /// `vor_test_fixtures::reach` between the vaults of two slots.
    fn reach(&self, dialer: usize, target: usize) -> Option<Served> {
        let device = self.device(target)?;
        let key = self.discovery(dialer)?;
        let hosted = self.served(target);
        self.candidates(dialer, device)
            .iter()
            .find_map(|candidate| {
                hosted
                    .iter()
                    .find(|(address, discovery, _)| address == candidate && discovery.admits(&key))
                    .map(|(_, _, served)| *served)
            })
    }
}

struct Sim {
    seed: Seed,
    _directory: vor_test_fixtures::TemporaryStorageDir,
    key: Arc<vor_keys::MasterKey>,
    slots: Vec<Slot>,
    links: Vec<SimLink>,
    members_at: BTreeMap<u64, BTreeSet<DeviceKey>>,
    /// The epoch of every address a device has hosted or dialed, with the
    /// authority whose history that device followed (`branch`).
    address_epochs: BTreeMap<vor_ids::OnionAddress, (u64, usize)>,
    cut: BTreeSet<(u8, u8)>,
    offline: BTreeSet<u8>,
    output: Sha256,
    faults_fired: usize,
    model: FloorModel,
    /// Members that lie to the owner; L3 and reachability exempt them, and
    /// their scenarios check what the lie costs instead.
    malicious: BTreeSet<usize>,
    /// Every fault point that fired, in order.
    fired: Vec<FaultPoint>,
    /// Handshakes a removed device attempted on a device that applied its
    /// removal.
    probes_refused: usize,
    /// Connections reach only published services, so a slow publication
    /// delays every meeting at a new address.
    publication_gates: bool,
    /// Every refresh commit, in order: its epoch and the refreshes it applied.
    batches: Vec<(u64, BTreeSet<MembershipRequestId>)>,
    /// The owner's clock at its last refresh commit, or at creation.
    last_batch_at: Option<u64>,
    captures: Vec<Capture>,
    /// Every device that joined as a contributor.
    contributors: BTreeSet<DeviceKey>,
    /// Forked contributors' edits of other authors' versions.
    forged: BTreeSet<RevisionId>,
    /// Byzantine frames a receiver refused as it must.
    forgeries_refused: usize,
    /// Devices that sent Byzantine traffic; every other device is honest.
    byzantine: BTreeSet<DeviceKey>,
    /// Refusals each slot's device must count against each sender: one for
    /// each forgery it refused at its own epoch, plus every count its store
    /// held when it was copied from another slot's.
    refusals: BTreeMap<(usize, DeviceKey), BTreeMap<Refusal, u64>>,
    copies: Copies,
    /// Forged frames sent by `Forge` actions.
    forgeries: usize,
    /// The owner's sealed stored session, by digest, and the epoch
    /// authenticator it loads with.
    owner_secrets: Option<([u8; 32], Vec<u8>)>,
}

fn name(key: u8) -> String {
    format!("secret-{key}")
}

fn slot_index(slot: u8) -> usize {
    usize::from(slot % SLOTS)
}

/// Encode an original or cloned slot without truncation.
fn slot_byte(index: usize) -> u8 {
    assert!(
        index < usize::from(SLOTS) + MAX_COPIES,
        "index belongs to this world"
    );
    u8::try_from(index).expect("original slots and bounded copies fit in a byte")
}

fn current(vault: &Vault) -> Result<Vec<EntryVersion>, VaultError> {
    vault.access()?.reveal_all_for_test()
}

/// Whether `error` is a reader's answer that it holds no key yet.
fn missing_key(error: &VaultError) -> bool {
    matches!(
        error,
        VaultError::Storage(vor_vault::StoreError::Vault(
            vor_core::vault::VaultError::MissingKey
        ))
    )
}

/// Whether `vault` reads its vault and holds no key to read it with yet:
/// a reader whose admission's grant has not reached it.
fn awaiting_keys(vault: &Vault) -> bool {
    vault
        .access_level()
        .is_ok_and(vor_core::vault::AccessLevel::reads)
        && vault.access().is_ok_and(|access| !access.reads_now())
}

/// Every version `vault` keeps in its entries' histories, current or not.
fn kept(vault: &Vault) -> Result<Vec<EntryVersion>, VaultError> {
    let access = vault.access()?;
    let mut versions = Vec::new();
    for row in access.directory()? {
        for version in access.history(row.name())?.versions {
            versions.push(access.reveal(version.revision)?);
        }
    }
    Ok(versions)
}

/// Whether `newer` supersedes `older` over the version graph `registry`
/// holds: `older` is reachable from `newer` through the parents each
/// version names, each under the writer that signed it.
fn reaches(
    registry: &BTreeMap<RevisionId, EntryVersion>,
    newer: &EntryVersion,
    older: &EntryVersion,
) -> bool {
    let target = older.revision();
    let mut seen = BTreeSet::new();
    let mut frontier = vec![newer.clone()];
    while let Some(version) = frontier.pop() {
        for (parent, writer) in version.clock().parents() {
            if parent == target && writer == older.author() {
                return true;
            }
            if let Some(next) = registry.get(&parent) {
                if next.author() == writer && seen.insert(parent) {
                    frontier.push(next.clone());
                }
            }
        }
    }
    false
}

/// Every revision, under the writer that signed it, that a parent of one of
/// `versions` names.
fn named<'a>(
    versions: impl IntoIterator<Item = &'a EntryVersion>,
) -> BTreeSet<(RevisionId, DeviceKey)> {
    versions
        .into_iter()
        .flat_map(|version| version.clock().parents())
        .collect()
}

fn revisions_of(vault: &Vault, entry: &str) -> Result<BTreeSet<RevisionId>, VaultError> {
    Ok(vault
        .access()?
        .directory()?
        .into_iter()
        .find(|row| row.name() == entry)
        .map_or_default(|row| row.revisions()))
}

/// `hello` with its epoch replaced and everything else, the fingerprint
/// included, kept.
fn forge_epoch(hello: &[u8], epoch: u64) -> Result<Vec<u8>, Violation> {
    let mut value: serde_json::Value =
        serde_json::from_slice(hello).map_err(|_| Violation::Harness("hello json"))?;
    let field = value
        .get_mut("epoch")
        .ok_or(Violation::Harness("hello epoch"))?;
    *field = serde_json::Value::from(epoch);
    serde_json::to_vec(&value).map_err(|_| Violation::Harness("hello json"))
}

/// Two slots' vaults, in the order asked.
fn pair(slots: &mut [Slot], a: usize, b: usize) -> Option<(&mut Vault, &mut Vault)> {
    if a == b {
        return None;
    }
    let (low, high) = (a.min(b), a.max(b));
    let (left, right) = slots.split_at_mut(high);
    let (first, second) = (left[low].vault.as_mut()?, right[0].vault.as_mut()?);
    Some(if a < b {
        (first, second)
    } else {
        (second, first)
    })
}

/// The refresh requests `device` queued that `vault` still holds.
/// The bytes a digest takes of membership request `id`.
fn id_bytes(id: MembershipRequestId) -> Vec<u8> {
    borsh::to_vec(&id).unwrap()
}

fn own_refreshes(vault: &Vault, device: DeviceKey) -> BTreeSet<MembershipRequestId> {
    vault
        .access()
        .and_then(|grant| grant.pending_membership())
        .unwrap_or_default()
        .into_iter()
        .filter(|request| {
            request.requester() == device
                && matches!(request.action(), MembershipAction::Refresh(_))
        })
        .map(|request| request.id())
        .collect()
}

/// Where a version lays out its clock: the entry format tag and the 96-byte
/// scope come first, then the parent count and its parents, then the
/// author's key, grant and count, and the claim signature last.
const PARENT_COUNT: usize = 1 + 96;
const FIRST_PARENT: usize = PARENT_COUNT + 2;
/// One parent: its revision and the device that signed it.
const PARENT_BYTES: usize = 32 + 32;
/// `encoded` with `forgery` applied, or `None` where its clock has nothing
/// the forgery changes.
fn forge(encoded: &[u8], forgery: Forgery) -> Option<Vec<u8>> {
    let mut forged = encoded.to_vec();
    let count = u16::from_le_bytes(forged.get(PARENT_COUNT..FIRST_PARENT)?.try_into().ok()?);
    match forgery {
        Forgery::Signature => *forged.last_mut()? ^= 1,
        Forgery::Duplicate => {
            if count == 0 {
                return None;
            }
            let parent = forged
                .get(FIRST_PARENT..FIRST_PARENT + PARENT_BYTES)?
                .to_vec();
            forged[PARENT_COUNT..FIRST_PARENT].copy_from_slice(&(count + 1).to_le_bytes());
            forged.splice(FIRST_PARENT..FIRST_PARENT, parent);
        }
        Forgery::Overfull => {
            let extra = vor_core::version::MAX_PARENTS + 1 - usize::from(count);
            let mut invented = Vec::new();
            for index in 0..extra {
                let mut revision = [0; 32];
                revision[..8].copy_from_slice(&(index as u64).to_be_bytes());
                invented.extend(revision);
                invented.extend([7; 32]);
            }
            forged[PARENT_COUNT..FIRST_PARENT].copy_from_slice(
                &u16::try_from(vor_core::version::MAX_PARENTS + 1)
                    .ok()?
                    .to_le_bytes(),
            );
            forged.splice(FIRST_PARENT..FIRST_PARENT, invented);
        }
        Forgery::Exhausted => {
            // The author's key and grant follow the parents, then its count.
            let count = FIRST_PARENT + usize::from(count) * PARENT_BYTES + 32 + 64;
            forged
                .get_mut(count..count + 8)?
                .copy_from_slice(&vor_core::version::MAX_SEQUENCE.to_le_bytes());
        }
    }
    Some(forged)
}

/// The encoded data frames carrying the entry version encoded as `version`
/// and `request`, as a member's own client could build them by hand.
fn forged_frames(version: &[u8], request: &MembershipRequest) -> Result<Vec<Vec<u8>>, Violation> {
    let request = borsh::to_vec(request).map_err(|_| Violation::Harness("encode"))?;
    Ok(vec![
        data_frame(&entry_payload(version)),
        data_frame(&request_payload(&request)),
    ])
}

/// Apply one archived commit as a vault does. Returns whether it applied.
fn apply_commit(session: &mut GroupSession, commit: &MembershipCommit) -> bool {
    commit.apply(session).is_ok()
}

/// The outcome of a step outside a fault step, where no fault is armed: a
/// fault reported there is a harness defect.
fn outside_fault_step(outcome: Result<(), String>) -> Result<(), Violation> {
    outcome.map_err(|_| Violation::Harness("fault outside fault step"))
}

impl Sim {
    fn provider(seed: Seed, index: usize, generation: u32, clock: &Arc<Clock>) -> Provider {
        let label = if generation == 0 {
            format!("device-{index}")
        } else {
            format!("device-{index}-{generation}")
        };
        vor_test_fixtures::provider(seed.0, &label, clock)
    }

    /// A Byzantine member's versions of one key past the per-author cap
    /// leave every device but its lowest revisions; no other version may go
    /// that way.
    fn displaceable(&self, version: &EntryVersion) -> bool {
        self.byzantine.contains(&version.author())
    }

    /// What each member device holds against the members of its roster:
    /// nothing against a member that sent nothing Byzantine, and exactly the
    /// forgeries it refused at its own epoch.
    fn check_evidence(&self) -> Result<(), Violation> {
        for (slot, entry) in self.slots.iter().enumerate() {
            let Some(vault) = &entry.vault else {
                continue;
            };
            if vault.access().is_err() {
                continue;
            }
            let roster = self
                .members_of(slot, vault.epoch().get())?
                .ok_or(Violation::UnknownEpoch { slot })?;
            for member in roster {
                let evidence = vault
                    .access()
                    .and_then(|grant| grant.evidence(*member))
                    .map_err(|_| Violation::AccessLost { slot })?;
                if !self.byzantine.contains(member) {
                    if !evidence.is_empty() {
                        return Err(Violation::FalseAccusation { slot });
                    }
                    continue;
                }
                let expected = self.refusals.get(&(slot, *member));
                for refusal in [
                    Refusal::Forged,
                    Refusal::MembershipChange,
                    Refusal::ForeignRequest,
                ] {
                    let counted = evidence.refused(refusal).map_or(0, std::num::NonZero::get);
                    let sent = expected
                        .and_then(|counts| counts.get(&refusal))
                        .copied()
                        .unwrap_or(0);
                    if counted != sent {
                        return Err(Violation::EvidenceMissing { slot });
                    }
                }
            }
        }
        Ok(())
    }

    fn new(seed: Seed) -> Self {
        Self::founded(seed, |_| Ok(()))
    }

    /// A world the owner founded with its initial members, and whatever
    /// `admit_more` admits beside them, all caught up and published.
    fn founded(seed: Seed, admit_more: fn(&mut Self) -> Result<(), Violation>) -> Self {
        let directory = vor_test_fixtures::vault_directory();
        let key = vor_test_fixtures::test_master_key_arc();
        let mut skews = seed.stream("clock-skew");
        let slots = (0..SLOTS)
            .map(|index| {
                let clock = Arc::new(Clock::new(
                    vor_core::UnixSeconds::new(
                        BASE_TIME - MAX_SKEW + skews.random_range(0..=2 * MAX_SKEW),
                    )
                    .unwrap(),
                ));
                Slot::empty(
                    directory.path().join(format!("{index}.db")),
                    Self::provider(seed, index.into(), 0, &clock),
                    clock,
                )
            })
            .collect();
        let mut sim = Self {
            seed,
            _directory: directory,
            key,
            slots,
            links: Vec::new(),
            members_at: BTreeMap::new(),
            address_epochs: BTreeMap::new(),
            cut: BTreeSet::new(),
            offline: BTreeSet::new(),
            output: Sha256::new(),
            faults_fired: 0,
            model: FloorModel::default(),
            malicious: BTreeSet::new(),
            fired: Vec::new(),
            probes_refused: 0,
            publication_gates: false,
            batches: Vec::new(),
            last_batch_at: None,
            captures: Vec::new(),
            contributors: BTreeSet::new(),
            forged: BTreeSet::new(),
            forgeries_refused: 0,
            byzantine: BTreeSet::new(),
            refusals: BTreeMap::new(),
            copies: Copies::default(),
            forgeries: 0,
            owner_secrets: None,
        };
        let owner = &mut sim.slots[OWNER];
        let identity = vor_test_fixtures::identity(GROUP, owner.provider.fresh_storage());
        let vault = Vault::create(
            &owner.path,
            sim.key.clone(),
            identity,
            vor_test_fixtures::authority_root(),
        )
        .expect("create vault");
        owner.device = Some(vault.device_id().expect("owner device"));
        sim.model.epoch = vault.epoch().get();
        owner.vault = Some(vault);
        sim.last_batch_at = Some(sim.slots[OWNER].clock.now().as_secs());
        sim.record_owner_membership().expect("owner membership");
        // Initial members join and start from the same membership epoch,
        // whatever their clocks read: a joiner's hello must be fresh on the
        // owner's clock, so setup admits each and meets the owner with the
        // clocks briefly agreeing. Each clock then moves forward to its skew
        // against the others, so no device's clock reads earlier than the
        // moment it joined.
        let moved = sim.align_clocks().expect("aligned clocks");
        for slot in 1..INITIAL_MEMBERS {
            sim.execute(Action::Admit { slot }).expect("initial admit");
            sim.execute(Action::Join { slot }).expect("initial join");
            assert!(
                sim.slots[usize::from(slot)].vault.is_some(),
                "initial member {slot} joined"
            );
        }
        admit_more(&mut sim).expect("initial admission");
        // A member a later admission left behind crosses to the owner's
        // epoch first; its next meeting there carries its key grant.
        for _ in 0..2 {
            for slot in 1..sim.slots.len() {
                sim.sync_pair(OWNER, slot).expect("initial catch-up");
            }
        }
        let most = moved.iter().max().copied().unwrap_or_default();
        for (slot, moved) in sim.slots.iter().zip(moved) {
            assert!(
                slot.clock
                    .advance(most.checked_sub(moved).expect("the most is the largest")),
                "skewed clock"
            );
        }
        // The initial members' services were published long ago.
        for slot in 0..sim.slots.len() {
            sim.publish(slot);
        }
        sim.audit().expect("initial audit");
        sim
    }

    /// A world whose clocks agree, for scripts that need devices to meet.
    fn aligned(seed: Seed) -> Self {
        let mut sim = Self::new(seed);
        sim.align_clocks().expect("aligned clocks");
        sim
    }

    /// Skewed clocks heal: devices meet only within the freshness window,
    /// and only meetings bring a member across.
    /// Returns how far each clock moved.
    fn align_clocks(&mut self) -> Result<Vec<Duration>, Violation> {
        let latest = self
            .slots
            .iter()
            .map(|slot| slot.clock.now())
            .max()
            .ok_or(Violation::Harness("no slots"))?;
        let mut moved = Vec::new();
        for index in 0..self.slots.len() {
            let by = self.slots[index]
                .clock
                .now()
                .duration_until(latest)
                .ok_or(Violation::Harness("clock"))?;
            if !self.pass(index, by) {
                return Err(Violation::Harness("clock"));
            }
            moved.push(by);
        }
        Ok(moved)
    }

    /// Let `by` pass on `slot`'s clock, the one way time moves forward in
    /// this world. Tor publishes a descriptor within
    /// [`PUBLICATION_SECONDS`], so once that long has passed every service
    /// the device hosts is published. Whether the clock could move.
    fn pass(&mut self, slot: usize, by: Duration) -> bool {
        let moved = self.slots[slot].clock.advance(by);
        if moved && by >= Duration::from_secs(PUBLICATION_SECONDS) {
            self.publish(slot);
        }
        moved
    }

    fn owner(&self) -> Result<&Vault, Violation> {
        self.slots[OWNER]
            .vault
            .as_ref()
            .ok_or(Violation::Harness("owner absent"))
    }

    fn owner_mut(&mut self) -> Result<&mut Vault, Violation> {
        self.slots[OWNER]
            .vault
            .as_mut()
            .ok_or(Violation::Harness("owner absent"))
    }

    fn record_owner_membership(&mut self) -> Result<(), Violation> {
        let owner = self.owner()?;
        let epoch = owner.epoch().get();
        let members: BTreeSet<_> = owner
            .membership_view()
            .map_err(|_| Violation::Unexpected {
                slot: OWNER,
                op: "membership view",
            })?
            .members
            .into_iter()
            .map(|member| member.device)
            .collect();
        match self.members_at.get(&epoch) {
            Some(known) if *known != members => Err(Violation::MembershipDisagrees { slot: OWNER }),
            _ => {
                self.members_at.insert(epoch, members);
                Ok(())
            }
        }
    }

    /// End every connection a cut direction or an offline device crosses.
    fn apply_partitions(&mut self) {
        let (cut, offline) = (&self.cut, &self.offline);
        let blocked = |a: usize, b: usize| {
            let (a, b) = (slot_byte(a), slot_byte(b));
            cut.contains(&(a, b))
                || cut.contains(&(b, a))
                || offline.contains(&a)
                || offline.contains(&b)
        };
        self.links.retain(|link| !blocked(link.a, link.b));
    }

    /// The root of the home `slot` runs in: the owner's, for the owner's
    /// device and every copy of it, and a member's own otherwise, which
    /// derives no authority key for this vault.
    fn home_root(&self, slot: usize) -> vor_keys::AuthorityRoot<'static> {
        let device = self.slots[slot].device;
        if slot == OWNER || (device.is_some() && device == self.slots[OWNER].device) {
            vor_test_fixtures::authority_root()
        } else {
            vor_test_fixtures::member_root()
        }
    }

    /// Whether the home `slot` runs in signs what its vault plans of the
    /// vault's due prunes: true only of the owner's home.
    fn home_signs(&self, slot: usize) -> bool {
        let Some(vault) = self.slots[slot].vault.as_ref() else {
            return false;
        };
        let Ok(Some(plan)) = vault.plan(&[vor_vault::approve::Ask::DuePrunes]) else {
            return false;
        };
        let signer = vor_crypto::approvals::AuthoritySigner::derive(self.home_root(slot), GROUP);
        plan.sign(&signer, &self.slots[slot].provider.fresh_storage())
            .is_ok()
    }

    fn restart(&mut self, slot: usize) -> Result<(), Violation> {
        let copied = self.copied_member(slot);
        self.sever(slot);
        let entry = &mut self.slots[slot];
        if entry.joining.take().is_some() {
            let mut joining = LocalVault::at(&entry.path, GROUP);
            joining
                .state()
                .locked()
                .ok_or(Violation::RestartFailed { slot })?
                .unlock(self.key.clone(), entry.provider.fresh_storage())
                .map_err(|_| Violation::RestartFailed { slot })?;
            entry.joining = Some(joining);
            return Ok(());
        }
        if entry.vault.take().is_none() {
            return Ok(());
        }
        // Every service is launched again and publishes from the start.
        entry.published.clear();
        entry.carried = false;
        match Vault::open(
            &entry.path,
            GROUP,
            self.key.clone(),
            entry.provider.fresh_storage(),
        ) {
            Ok(vault) => entry.vault = Some(vault),
            Err(VaultError::Copied) if copied => {}
            Err(_) => return Err(Violation::RestartFailed { slot }),
        }
        Ok(())
    }

    /// Every version this write or resolution supersedes must have been
    /// observed: reviewed directly or causally behind a reviewed version.
    fn check_supersession(
        &self,
        slot: usize,
        revision: RevisionId,
        expected: &BTreeSet<RevisionId>,
        selected: Option<&EntryVersion>,
    ) -> Result<(), Violation> {
        let vault = self.slots[slot]
            .vault
            .as_ref()
            .ok_or(Violation::Harness("writer absent"))?;
        let written = vault
            .access()
            .and_then(|access| access.reveal(revision))
            .map_err(|_| Violation::Unexpected {
                slot,
                op: "reveal written",
            })?;
        if let Some(selected) = selected {
            if selected.content().value().map(EntryValue::as_bytes)
                != written.content().value().map(EntryValue::as_bytes)
            {
                return Err(Violation::ResolvedWrongValue { slot });
            }
        }
        let registry = self.registry();
        let reviewed: Vec<_> = expected
            .iter()
            .map(|revision| {
                registry
                    .get(revision)
                    .ok_or(Violation::Harness("unrecorded review"))
            })
            .collect::<Result<_, _>>()?;
        for (other, version) in &registry {
            if *other == revision || version.name() != written.name() {
                continue;
            }
            let observed = expected.contains(other)
                || reviewed
                    .iter()
                    .any(|seen| reaches(&registry, seen, version));
            let superseded = reaches(&registry, &written, version);
            match (observed, superseded) {
                (false, true) => return Err(Violation::SupersededUnobserved { slot }),
                (true, false) => return Err(Violation::ObservedNotSuperseded { slot }),
                _ => {}
            }
        }
        Ok(())
    }

    /// No version a device shows by contributor B supersedes a version by
    /// an author A other than B, and no forked contributor's edit is shown.
    fn check_contributions(&self, slot: usize, versions: &[EntryVersion]) -> Result<(), Violation> {
        for version in versions {
            if self.forged.contains(&version.revision()) {
                return Err(Violation::ForgedShown { slot });
            }
            if !self.contributors.contains(&version.author()) {
                continue;
            }
            if version
                .clock()
                .parents()
                .any(|(_, writer)| writer != version.author())
            {
                return Err(Violation::ContributorOverreach { slot });
            }
        }
        Ok(())
    }

    fn registry(&self) -> BTreeMap<RevisionId, EntryVersion> {
        self.slots
            .iter()
            .flat_map(|slot| slot.held.iter().map(|(id, version)| (*id, version.clone())))
            .collect()
    }

    fn write(
        &mut self,
        slot: usize,
        key: u8,
        value: Option<u8>,
    ) -> Result<Result<(), String>, Violation> {
        let Some(vault) = self.slots[slot].vault.as_mut() else {
            return Ok(Ok(()));
        };
        let entry = name(key);
        let Ok(expected) = revisions_of(vault, &entry) else {
            return if vault
                .write(
                    &vor_test_fixtures::clock::path(&entry),
                    vor_core::vault::EntryContent::Tombstone,
                    &BTreeSet::new(),
                )
                .is_err()
            {
                Ok(Ok(()))
            } else {
                Err(Violation::WriteWithoutAccess { slot })
            };
        };
        if vault.access_level().ok()
            == Some(vor_core::vault::AccessLevel::Member(
                vor_core::vault::MemberAccess::ReadOnly,
            ))
        {
            return match vault.write(
                &vor_test_fixtures::clock::path(&entry),
                vor_core::vault::EntryContent::Tombstone,
                &expected,
            ) {
                Err(VaultError::ReadOnly) => Ok(Ok(())),
                _ => Err(Violation::Unexpected {
                    slot,
                    op: "read-only write",
                }),
            };
        }
        let value = value
            .map(|byte| EntryValue::new(vec![byte, key, slot_byte(slot)]))
            .transpose()
            .map_err(|_| Violation::Harness("value"))?;
        match vault.write(
            &vor_test_fixtures::clock::path(&entry),
            vor_test_fixtures::clock::content(value),
            &expected,
        ) {
            Ok(revision) => {
                self.output.update(revision.as_bytes());
                self.check_supersession(slot, revision, &expected, None)?;
                Ok(Ok(()))
            }
            Err(VaultError::Refused(AuthorRefusal::OthersVersion)) => {
                self.check_refusal(slot, &expected).map(Ok)
            }
            Err(error) if faults::injected(&error) => Ok(Err(error.to_string())),
            Err(_) => Err(Violation::Unexpected { slot, op: "write" }),
        }
    }

    fn resolve(&mut self, slot: usize, key: u8, pick: u8) -> Result<(), Violation> {
        let Some(vault) = self.slots[slot].vault.as_mut() else {
            return Ok(());
        };
        let entry = name(key);
        let Ok(expected) = revisions_of(vault, &entry) else {
            return Ok(());
        };
        if expected.len() < 2
            || vault.access_level().ok()
                == Some(vor_core::vault::AccessLevel::Member(
                    vor_core::vault::MemberAccess::ReadOnly,
                ))
        {
            return Ok(());
        }
        let chosen = *expected
            .iter()
            .nth(usize::from(pick) % expected.len())
            .ok_or(Violation::Harness("pick"))?;
        let selected = vault
            .access()
            .and_then(|access| access.reveal(chosen))
            .map_err(|_| Violation::Unexpected { slot, op: "reveal" })?;
        let revision =
            match vault.resolve(&vor_test_fixtures::clock::path(&entry), chosen, &expected) {
                Ok(revision) => revision,
                Err(VaultError::Refused(AuthorRefusal::OthersVersion)) => {
                    return self.check_refusal(slot, &expected)
                }
                Err(_) => {
                    return Err(Violation::Unexpected {
                        slot,
                        op: "resolve",
                    })
                }
            };
        self.output.update(revision.as_bytes());
        self.check_supersession(slot, revision, &expected, Some(&selected))
    }

    /// A refused write by `slot` reviewing `expected`: only a contributor's,
    /// and only when it would supersede a version by another author, one
    /// reviewed or named by a reviewed version.
    fn check_refusal(&self, slot: usize, expected: &BTreeSet<RevisionId>) -> Result<(), Violation> {
        let device = self.slots[slot]
            .device
            .ok_or(Violation::Harness("refused device"))?;
        if !self.contributors.contains(&device) {
            return Err(Violation::WrongRefusal { slot });
        }
        let registry = self.registry();
        let reviewed: Vec<_> = expected
            .iter()
            .map(|revision| {
                registry
                    .get(revision)
                    .ok_or(Violation::Harness("unrecorded review"))
            })
            .collect::<Result<_, _>>()?;
        let others = reviewed.iter().any(|version| version.author() != device);
        if others {
            Ok(())
        } else {
            Err(Violation::WrongRefusal { slot })
        }
    }

    /// The owner removes every old version of `key` it keeps from every
    /// device's history.
    fn remove_old(&mut self, key: u8) -> Result<Result<(), String>, Violation> {
        let entry = vor_test_fixtures::clock::path(&name(key));
        let owner = self.owner_mut()?;
        let Ok(access) = owner.access() else {
            return Ok(Ok(()));
        };
        let old: BTreeSet<RevisionId> = access
            .history(&entry)
            .map_err(|_| Violation::AccessLost { slot: OWNER })?
            .versions
            .iter()
            .filter(|version| version.state == vor_vault::history::RowState::Superseded)
            .map(|version| version.revision)
            .collect();
        if old.is_empty() {
            return Ok(Ok(()));
        }
        match vor_test_fixtures::approve_in(
            owner,
            &[vor_vault::approve::Ask::Prune {
                name: entry.clone(),
                revisions: old.clone(),
            }],
        ) {
            Ok(()) => Ok(Ok(())),
            Err(error) if faults::injected(&error) => Ok(Err(error.to_string())),
            Err(_) => Err(Violation::Unexpected {
                slot: OWNER,
                op: "remove old versions",
            }),
        }
    }

    /// Member `slot` erases `key` from itself (`Action::Erase`).
    fn erase(
        &mut self,
        slot: usize,
        key: u8,
        whole: bool,
    ) -> Result<Result<(), String>, Violation> {
        let entry = vor_test_fixtures::clock::path(&name(key));
        let Some(vault) = self.slots[slot].vault.as_mut().filter(|_| slot != OWNER) else {
            return Ok(Ok(()));
        };
        let Ok(history) = vault.access().and_then(|grant| grant.history(&entry)) else {
            return Ok(Ok(()));
        };
        let rows = |state| -> BTreeSet<RevisionId> {
            history
                .versions
                .iter()
                .filter(|version| version.state == state)
                .map(|version| version.revision)
                .collect()
        };
        let (erase, chosen) = if whole {
            let reviewed = rows(vor_vault::history::RowState::Current);
            let all = history
                .versions
                .iter()
                .map(|version| version.revision)
                .collect();
            (vor_vault::history::Erase::Entry { reviewed }, all)
        } else {
            let past = rows(vor_vault::history::RowState::Superseded);
            (vor_vault::history::Erase::Past(past.clone()), past)
        };
        if chosen.is_empty() {
            return Ok(Ok(()));
        }
        match vault.erase(&entry, &erase) {
            Ok(()) => {
                self.slots[slot].erased.extend(chosen);
                Ok(Ok(()))
            }
            Err(error) if faults::injected(&error) => Ok(Err(error.to_string())),
            Err(_) => Err(Violation::Unexpected { slot, op: "erase" }),
        }
    }

    /// What `slot` erased stays erased: the store records every version
    /// the world asked it to erase, keeps none of them, and records no
    /// other version as erased but one that an erased version names, which
    /// arrived behind its erasure.
    fn check_erasures(&self, slot: usize, keeps: &BTreeSet<RevisionId>) -> Result<(), Violation> {
        let recorded = self.erased_in(slot)?;
        if !self.slots[slot].erased.is_subset(&recorded) {
            return Err(Violation::ErasureLost { slot });
        }
        if !recorded.is_disjoint(keeps) {
            return Err(Violation::ErasedReturned { slot });
        }
        let named: BTreeSet<RevisionId> = self
            .registry()
            .values()
            .filter(|version| recorded.contains(&version.revision()))
            .flat_map(|version| version.clock().parents().map(|(parent, _)| parent))
            .collect();
        if recorded.iter().any(|revision| {
            !self.slots[slot].erased.contains(revision) && !named.contains(revision)
        }) {
            return Err(Violation::ErasedUnasked { slot });
        }
        Ok(())
    }

    /// The owner sets how many versions each entry keeps, in its own
    /// settings commit.
    fn limit_versions(&mut self, limit: Option<u8>) -> Result<(), Violation> {
        let limit = limit
            .and_then(|limit| std::num::NonZeroU16::new(u16::from(limit)))
            .map_or(vor_crypto::VersionLimit::Unlimited, |limit| {
                vor_crypto::VersionLimit::AtMost(limit)
            });
        let owner = self.owner_mut()?;
        if owner.access().is_err() {
            return Ok(());
        }
        vor_test_fixtures::approve_in(
            owner,
            &[vor_vault::approve::Ask::Settings(
                vor_crypto::approvals::SettingsChange::VersionLimit(limit),
            )],
        )
        .map_err(|_| Violation::Unexpected {
            slot: OWNER,
            op: "set version limit",
        })?;
        self.record_owner_membership()
    }

    /// The owner's person approves, in its session, the prune records of
    /// what the vault's history rules call due now: what waits for the
    /// authority's approval before it leaves every device.
    ///
    /// A frozen owner approves nothing: its approval fails as frozen.
    fn prune_due(&mut self) -> Result<(), Violation> {
        let frozen = self.frozen(OWNER);
        let owner = self.owner_mut()?;
        if owner.access().is_err() {
            return Ok(());
        }
        match vor_test_fixtures::approve_in(owner, &[vor_vault::approve::Ask::DuePrunes]) {
            Ok(()) | Err(VaultError::MembershipFrozen) if frozen => Ok(()),
            Ok(()) => Ok(()),
            Err(_) => Err(Violation::Unexpected {
                slot: OWNER,
                op: "approve due prunes",
            }),
        }
    }

    /// Every revision the owner's prune records, as `slot` holds them,
    /// removed from history.
    fn pruned_by(&self, slot: usize) -> Result<BTreeSet<RevisionId>, Violation> {
        self.pruned_rows(slot, "authority = 1")
    }

    /// Every revision `slot` records as erased from itself.
    fn erased_in(&self, slot: usize) -> Result<BTreeSet<RevisionId>, Violation> {
        self.pruned_rows(slot, "erased = 1")
    }

    fn pruned_rows(&self, slot: usize, filter: &str) -> Result<BTreeSet<RevisionId>, Violation> {
        self.fault_connection(&self.slots[slot].path)?
            .prepare(&format!("SELECT revision FROM pruned WHERE {filter}"))
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| row.get::<_, Vec<u8>>(0))?
                    .map(|revision| {
                        revision.map(|bytes| {
                            let mut id = [0; 32];
                            id.copy_from_slice(&bytes);
                            RevisionId::from_bytes(id)
                        })
                    })
                    .collect()
            })
            .map_err(|_| Violation::Harness("pruned rows"))
    }

    /// The owner invites `slot` as a contributor and the slot joins.
    fn admit_contributor(&mut self, slot: usize) -> Result<Result<(), String>, Violation> {
        let entry = &mut self.slots[slot];
        if slot == OWNER || entry.vault.is_some() {
            return Ok(Ok(()));
        }
        if entry.joining.is_none() {
            entry.access = MemberAccess::Contributor;
        }
        if let Err(fault) = self.admit(slot)? {
            return Ok(Err(fault));
        }
        self.join(slot)
    }

    /// A forked contributor signs an edit of `key` that observes every
    /// version of it the contributor holds, at least one by another author,
    /// and sends it, sealed under its own stored session, to every device.
    fn overreach(&mut self, contributor: usize, key: u8) -> Result<(), Violation> {
        let slot = &self.slots[contributor];
        let (Some(device), Some(vault)) = (slot.device, slot.vault.as_ref()) else {
            return Ok(());
        };
        if !self.contributors.contains(&device) {
            return Ok(());
        }
        let entry = name(key);
        let Ok(held) = current(vault) else {
            return Ok(());
        };
        let observed: Vec<_> = held
            .into_iter()
            .filter(|version| *version.name() == entry)
            .collect();
        if observed.iter().all(|version| version.author() == device) {
            return Ok(());
        }
        let session = self.stored_session(contributor)?;
        let Ok(signer) = session.entry_signer() else {
            return Ok(());
        };
        let Ok(clock) = vor_test_fixtures::clock::next(
            &signer,
            &vor_test_fixtures::clock::path(&entry),
            &observed,
            None,
        ) else {
            return Ok(());
        };
        let value = EntryValue::new(vec![0xCC, key, slot_byte(contributor)])
            .map_err(|_| Violation::Harness("value"))?;
        let forged = vor_test_fixtures::clock::seal(
            clock,
            vor_core::vault::EntryContent::Value(value),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .map_err(|_| Violation::Harness("forge"))?;
        self.output.update(forged.revision().as_bytes());
        self.forged.insert(forged.revision());
        for slot in 0..self.slots.len() {
            if slot != contributor {
                let frame = PeerFrame::Data(Payload::Entry(Box::new(forged.sealed().clone())));
                self.inject(contributor, slot, frame)?;
            }
        }
        Ok(())
    }

    /// Open a connection between `from` and `to` where the address model
    /// lets one reach the other, and start both sweeps. A pair holds one
    /// connection at a time; its frames cross only as delivery actions move
    /// them.
    fn transfer(&mut self, from: usize, to: usize) -> Result<(), Violation> {
        if from == to || self.link_index(from, to).is_some() || !self.linked(from, to) {
            return Ok(());
        }
        let Ok(met) = self.meet(from, to)? else {
            return Ok(());
        };
        let (Some(a), Some(b)) = (
            &self.slots[met.dialer].vault,
            &self.slots[met.responder].vault,
        ) else {
            return Ok(());
        };
        match Link::new(a, b, met.connections) {
            Ok(link) => {
                self.links.push(SimLink {
                    a: met.dialer,
                    b: met.responder,
                    link,
                    commit: None,
                    catch_up: None,
                    observed: Default::default(),
                });
                let index = self.links.len() - 1;
                if self.catching_up(index) {
                    let member = if met.dialer == OWNER {
                        met.responder
                    } else {
                        met.dialer
                    };
                    self.links[index].catch_up = self.slots[member]
                        .vault
                        .as_ref()
                        .map(|vault| vault.epoch().get());
                }
            }
            Err(error) if faults::injected(&error) => {
                return Err(Violation::Harness("fault outside fault step"))
            }
            Err(_) => {}
        }
        Ok(())
    }

    fn link_index(&self, a: usize, b: usize) -> Option<usize> {
        self.links
            .iter()
            .position(|link| (link.a, link.b) == (a, b) || (link.a, link.b) == (b, a))
    }

    /// End link `index` as its sweeps ended it: finished, or failed with
    /// `failed`. A catch-up meeting the sweeps ended moves its member at
    /// least one epoch or ends it as a copy (`CatchUpStalled`). A storage
    /// fault, or a network that ends a connection, decides nothing about the
    /// meeting.
    fn close_link(&mut self, index: usize, failed: Option<&PeerError>) -> Result<(), Violation> {
        let link = self.links.remove(index);
        let Some(before) = link.catch_up else {
            return Ok(());
        };
        let decided = match failed {
            None => true,
            Some(error) => matches!(error, PeerError::Vault(_)) && !faults::injected(error),
        };
        if !decided {
            return Ok(());
        }
        let member = if link.a == OWNER { link.b } else { link.a };
        self.check_catch_up_progress(member, before)
    }

    /// The slot at `end` of link `index`.
    fn end_slot(&self, index: usize, end: End) -> usize {
        match end {
            End::A => self.links[index].a,
            End::B => self.links[index].b,
        }
    }

    /// Whether link `index` is the owner bringing a member across.
    fn catching_up(&self, index: usize) -> bool {
        let link = &self.links[index].link;
        let owner_side = if self.links[index].a == OWNER {
            &link.a
        } else if self.links[index].b == OWNER {
            &link.b
        } else {
            return false;
        };
        owner_side.meeting() == Meeting::CatchUp(Behind::Peer)
    }

    /// Every running copy of the owner's device commits a due refresh batch
    /// when a sweep with it finishes, as well as on its own refresh step:
    /// follow every commit each one made. The owner's commits are followed
    /// with the refreshes each applied, read from its receipts.
    fn observe_commits(&mut self) -> Result<(), Violation> {
        for slot in self.authorities() {
            if slot != OWNER && self.slots[slot].vault.is_some() {
                self.record_copy_membership(slot)?;
            }
        }
        let Some(owner) = &self.slots[OWNER].vault else {
            return Ok(());
        };
        let epoch = owner.epoch().get();
        if self.members_at.contains_key(&epoch) {
            return Ok(());
        }
        self.record_owner_membership()?;
        let connection = self.fault_connection(&self.slots[OWNER].path)?;
        let mut statement = connection
            .prepare(
                "SELECT encoded, receipt FROM membership_requests WHERE kind = 2 AND outcome = 0",
            )
            .map_err(|_| Violation::Harness("receipt query"))?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|_| Violation::Harness("receipt rows"))?;
        let mut applied = BTreeSet::new();
        for row in rows {
            let (request, receipt) = row.map_err(|_| Violation::Harness("receipt row"))?;
            let request: MembershipRequest =
                borsh::from_slice(&request).map_err(|_| Violation::Harness("stored request"))?;
            let receipt: MembershipReceipt =
                borsh::from_slice(&receipt).map_err(|_| Violation::Harness("stored receipt"))?;
            if matches!(request.action(), MembershipAction::Refresh(_))
                && matches!(receipt.outcome(), MembershipOutcome::Applied(applied) if applied.epoch().get() == epoch)
            {
                applied.insert(request.id());
            }
        }
        self.batches.push((epoch, applied));
        self.last_batch_at = Some(self.slots[OWNER].clock.now().as_secs());
        Ok(())
    }

    /// Let every sweep run until it waits for its peer. A sweep that fails
    /// ends its connection.
    fn poll_links(&mut self) -> Result<(), Violation> {
        let mut index = 0;
        while index < self.links.len() {
            let (a, b) = (self.links[index].a, self.links[index].b);
            let polled = match pair(&mut self.slots, a, b) {
                Some((a, b)) => self.links[index].link.poll(&mut Ends { a, b }),
                None => Err(PeerError::Protocol),
            };
            match polled {
                Ok(()) => index += 1,
                Err(error) if faults::injected(&error) => {
                    return Err(Violation::Harness("fault outside fault step"))
                }
                Err(error) => self.close_link(index, Some(&error))?,
            }
            self.note_refreshes(a);
            self.note_refreshes(b);
            self.observe_commits()?;
        }
        Ok(())
    }

    /// Carry `item` over link `index` from `from` through the real channel.
    /// A failure ends the connection, as a refusing peer or a dead stream
    /// does; an injected storage fault is returned for the fault step. A
    /// finished connection closes.
    fn carry(
        &mut self,
        index: usize,
        from: End,
        item: &Item,
    ) -> Result<Result<(), String>, Violation> {
        let (sender, receiver) = (
            self.end_slot(index, from),
            self.end_slot(index, from.other()),
        );
        match item {
            Item::Frame(frame) | Item::Last(frame) => self
                .output
                .update(frame.encode().map_err(|_| Violation::Harness("encode"))?),
            Item::Bytes(bytes) => self.output.update(bytes),
        }
        let observed = match item {
            Item::Frame(frame) | Item::Last(frame) => self.links[index].observed[match from {
                End::A => 0,
                End::B => 1,
            }]
            .take(frame),
            Item::Bytes(_) => None,
        };
        let commit = match &observed {
            Some(Payload::MembershipCommit(commit))
                if sender == OWNER && self.catching_up(index) =>
            {
                Some(commit.epoch().get() + 1)
            }
            _ => None,
        };
        let progress = receiver == OWNER
            && matches!(item, Item::Frame(frame) if matches!(**frame, PeerFrame::Progress(_)));
        // A commit crosses at the epoch it leaves; everything else at the
        // epoch the sender holds, which its connection was admitted at.
        let delivered = match (&observed, item) {
            (Some(payload), _) => match payload {
                Payload::MembershipCommit(commit) => Some(commit.epoch().get()),
                _ => self.slots[sender]
                    .vault
                    .as_ref()
                    .map(|vault| vault.epoch().get()),
            },
            (_, Item::Bytes(_)) => self.slots[sender]
                .vault
                .as_ref()
                .map(|vault| vault.epoch().get()),
            _ => None,
        };
        let (a, b) = (self.links[index].a, self.links[index].b);
        let carried = match pair(&mut self.slots, a, b) {
            Some((a, b)) => self.links[index].link.carry(&mut Ends { a, b }, from, item),
            None => Err(PeerError::Protocol),
        };
        if matches!(carried, Err(PeerError::Vault(VaultError::Copied))) {
            self.end_copy(receiver)?;
        }
        self.note_refreshes(a);
        self.note_refreshes(b);
        self.observe_commits()?;
        match carried {
            Ok(()) => {
                // Data crosses only while each end's roster lists the other.
                if delivered.is_some() {
                    for (at, other) in [(sender, receiver), (receiver, sender)] {
                        if !self.lists(at, other) {
                            return Err(Violation::OutsideRoster { slot: receiver });
                        }
                    }
                }
                // Acceptance requires that the recipient belongs to the
                // membership of the epoch the data crossed at.
                if let Some(epoch) = delivered {
                    let device = self.slots[receiver]
                        .device
                        .ok_or(Violation::Harness("device"))?;
                    let authorized = self
                        .members_of(receiver, epoch)?
                        .is_some_and(|members| members.contains(&device));
                    if !authorized {
                        return Err(Violation::Unauthorized { slot: receiver });
                    }
                }
                if commit.is_some() {
                    self.links[index].commit = commit;
                }
                if progress {
                    if let Some(epoch) = self.links[index].commit.take() {
                        self.record_acknowledgement(sender, epoch)?;
                    }
                }
                let link = &self.links[index].link;
                if link.a.outcome().is_some() && link.b.outcome().is_some() {
                    if link.a.outcome() != link.b.outcome() {
                        return Err(Violation::Harness("sweeps disagree"));
                    }
                    self.close_link(index, None)?;
                }
                Ok(Ok(()))
            }
            Err(error) => {
                self.close_link(index, Some(&error))?;
                Ok(if faults::injected(&error) {
                    Err(error.to_string())
                } else {
                    Ok(())
                })
            }
        }
    }

    /// Every connection end with a frame waiting, in a fixed order.
    fn waiting(&self) -> Vec<(usize, End)> {
        let mut waiting = Vec::new();
        for (index, link) in self.links.iter().enumerate() {
            for (end, side) in [(End::A, &link.link.a), (End::B, &link.link.b)] {
                if !side.queue.is_empty() {
                    waiting.push((index, end));
                }
            }
        }
        waiting
    }

    fn pick(&mut self, pick: u16) -> Result<Option<(usize, End)>, Violation> {
        self.poll_links()?;
        let waiting = self.waiting();
        Ok((!waiting.is_empty()).then(|| waiting[usize::from(pick) % waiting.len()]))
    }

    /// Deliver the next frame waiting at one connection end.
    fn deliver(&mut self, pick: u16) -> Result<Result<(), String>, Violation> {
        let Some((index, end)) = self.pick(pick)? else {
            return Ok(Ok(()));
        };
        let Some(item) = self.links[index].link.side(end).queue.pop_front() else {
            return Ok(Ok(()));
        };
        self.carry(index, end, &item)
    }

    /// Run connection `index` to its end with every frame in order. Returns
    /// the outcome both sweeps agreed on, or `None` once the connection
    /// failed or stalled with nothing left to send.
    fn flush_link(&mut self, index: usize) -> Result<Option<ExchangeOutcome>, Violation> {
        self.flush_link_until(index, |_| false)
    }

    /// [`Self::flush_link`], ending the connection as soon as `done` holds
    /// between two frames.
    fn flush_link_until(
        &mut self,
        index: usize,
        done: impl Fn(&Self) -> bool,
    ) -> Result<Option<ExchangeOutcome>, Violation> {
        loop {
            if done(self) {
                self.links.remove(index);
                return Ok(None);
            }
            let (a, b) = (self.links[index].a, self.links[index].b);
            let polled = match pair(&mut self.slots, a, b) {
                Some((a, b)) => self.links[index].link.poll(&mut Ends { a, b }),
                None => Err(PeerError::Protocol),
            };
            self.observe_commits()?;
            if let Err(error) = polled {
                if faults::injected(&error) {
                    self.links.remove(index);
                    return Err(Violation::Harness("fault outside fault step"));
                }
                self.close_link(index, Some(&error))?;
                return Ok(None);
            }
            let link = &self.links[index].link;
            if let (Some(outcome), Some(_)) = (link.a.outcome(), link.b.outcome()) {
                self.close_link(index, None)?;
                return Ok(Some(outcome));
            }
            let end = if !link.a.queue.is_empty() {
                End::A
            } else if !link.b.queue.is_empty() {
                End::B
            } else {
                // A dropped frame leaves both sides waiting: the stall rule
                // ends such a connection.
                self.links.remove(index);
                return Ok(None);
            };
            let Some(item) = self.links[index].link.side(end).queue.pop_front() else {
                return Err(Violation::Harness("queued frame"));
            };
            let open = self.links.len();
            if self.carry(index, end, &item)?.is_err() {
                return Err(Violation::Harness("fault outside fault step"));
            }
            if self.links.len() < open {
                // The connection finished or failed in that carry.
                return Ok(None);
            }
        }
    }

    /// `slot` meets the owner, dialing it, until `slot` holds its key
    /// grant, then the meeting ends. A meeting that ends before the grant,
    /// as one carrying only commits does, is followed by another, at most
    /// three.
    fn keys_only(&mut self, slot: usize) -> Result<(), Violation> {
        let waiting = |sim: &Self| sim.slots[slot].vault.as_ref().is_some_and(awaiting_keys);
        for _ in 0..3 {
            if !waiting(self) {
                return Ok(());
            }
            if let Some(index) = self.link_index(slot, OWNER) {
                self.links.remove(index);
            }
            self.transfer(slot, OWNER)?;
            let Some(index) = self.link_index(slot, OWNER) else {
                return Ok(());
            };
            self.flush_link_until(index, |sim| !waiting(sim))?;
        }
        Ok(())
    }

    /// Deliver every waiting frame of every connection in order.
    fn flush(&mut self) -> Result<(), Violation> {
        while !self.links.is_empty() {
            self.flush_link(0)?;
        }
        self.audit()
    }

    /// Sweep `a` and `b` over fresh connections until a sweep finishes:
    /// a member behind the owner crosses one commit per meeting.
    fn sync_pair(&mut self, a: usize, b: usize) -> Result<(), Violation> {
        let (Some(first), Some(second)) = (&self.slots[a].vault, &self.slots[b].vault) else {
            return Ok(());
        };
        let rounds = first.epoch().get().abs_diff(second.epoch().get()) + 2;
        for _ in 0..rounds {
            if let Some(index) = self.link_index(a, b) {
                self.links.remove(index);
            }
            self.transfer(a, b)?;
            let Some(index) = self.link_index(a, b) else {
                return Ok(());
            };
            if self.flush_link(index)? != Some(ExchangeOutcome::Retry) {
                return Ok(());
            }
        }
        Ok(())
    }

    /// End every connection with an end at `slot`.
    fn sever(&mut self, slot: usize) {
        self.links.retain(|link| link.a != slot && link.b != slot);
    }

    /// Carry frames on a connection of `slot`, with `peer` when given, until
    /// the next frame bound for `slot` matches `wanted`. Returns where that
    /// frame waits, or `None` when no such frame comes.
    fn prepare(
        &mut self,
        slot: usize,
        peer: Option<usize>,
        pick: u16,
        wanted: fn(&Item, Option<u64>) -> bool,
    ) -> Result<Option<(usize, End)>, Violation> {
        self.poll_links()?;
        let candidates: Vec<usize> = (0..self.links.len())
            .rev()
            .filter(|index| {
                let link = &self.links[*index];
                (link.a == slot || link.b == slot)
                    && peer.is_none_or(|peer| link.a == peer || link.b == peer)
            })
            .collect();
        let Some(index) =
            (!candidates.is_empty()).then(|| candidates[usize::from(pick) % candidates.len()])
        else {
            return Ok(None);
        };
        let (a, b) = (self.links[index].a, self.links[index].b);
        let toward = if self.links[index].a == slot {
            End::B
        } else {
            End::A
        };
        loop {
            let Some(index) = self.link_index(a, b) else {
                return Ok(None);
            };
            let commit = self.links[index].commit;
            if self.links[index]
                .link
                .side(toward)
                .queue
                .front()
                .is_some_and(|item| wanted(item, commit))
            {
                return Ok(Some((index, toward)));
            }
            let end = if self.links[index].link.side(toward).queue.is_empty() {
                toward.other()
            } else {
                toward
            };
            let Some(item) = self.links[index].link.side(end).queue.pop_front() else {
                return Ok(None);
            };
            if self.carry(index, end, &item)?.is_err() {
                return Err(Violation::Harness("fault outside fault step"));
            }
        }
    }

    /// Admission may refuse a skewed clock, a removed device, or a fork; only
    /// what it proved to the owner is audited.
    fn connect(&mut self, from: usize, to: usize) -> Result<Result<(), String>, Violation> {
        match self.meet(from, to)? {
            Err(error) if faults::injected(&error) => Ok(Err(error.to_string())),
            _ => Ok(Ok(())),
        }
    }

    fn online(&self, slot: usize) -> bool {
        !self.offline.contains(&slot_byte(slot)) && self.slots[slot].vault.is_some()
    }

    /// Whether either device can reach the other: both are online, no cut
    /// lies between them in either direction, and one dials an address the
    /// other hosts, has published where publication gates meetings, and lets
    /// it discover.
    fn linked(&self, a: usize, b: usize) -> bool {
        let (x, y) = (slot_byte(a), slot_byte(b));
        self.online(a)
            && self.online(b)
            && !self.cut.contains(&(x, y))
            && !self.cut.contains(&(y, x))
            && (self.reach(a, b).is_some() || self.reach(b, a).is_some())
    }

    /// The service of `target` that `dialer` reaches: by the plans alone, or,
    /// where the world models publication delays in connections, only at a
    /// service that has published.
    fn reach(&self, dialer: usize, target: usize) -> Option<Served> {
        let addresses = Addresses::of(&self.slots);
        if self.publication_gates {
            return self.reach_published(&addresses, dialer, target);
        }
        if self.slots[dialer].vault.is_none() || self.slots[target].vault.is_none() {
            return None;
        }
        addresses.reach(dialer, target)
    }

    /// The epoch `slot` committed durably, read from its store.
    fn durable_epoch(&self, slot: usize) -> Result<u64, Violation> {
        self.fault_connection(&self.slots[slot].path)?
            .query_row(
                "SELECT epoch FROM membership WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|_| Violation::Harness("durable epoch"))
    }

    /// Follow every commit the owner made since the model last looked, from
    /// the rosters the owner showed before and after each.
    fn follow_rotations(&mut self) -> Result<(), Violation> {
        let (Some(owner), Some(device)) = (&self.slots[OWNER].vault, self.slots[OWNER].device)
        else {
            return Ok(());
        };
        let target = owner.epoch().get();
        while self.model.epoch < target {
            let left = self.model.epoch;
            let (Some(before), Some(after)) =
                (self.members_at.get(&left), self.members_at.get(&(left + 1)))
            else {
                return Err(Violation::UnknownEpoch { slot: OWNER });
            };
            self.model.rotate(left, before, after, device);
        }
        Ok(())
    }

    /// Record in the model what the owner's admissions proved. A hello
    /// proves its epoch only when it is the device's durable epoch with its
    /// own fingerprint; the owner's admission of it at the owner's
    /// current address ends the invitation that admitted the device.
    fn record_claims(&mut self, claims: &[Claim]) -> Result<(), Violation> {
        self.follow_rotations()?;
        let current = self.slots[OWNER]
            .vault
            .as_ref()
            .and_then(|owner| {
                owner
                    .access()
                    .and_then(|grant| grant.address_generation())
                    .ok()
            })
            .map(Served::Generation);
        for claim in claims.iter().filter(|claim| claim.by == OWNER) {
            if current.is_some() && claim.arrived_at == current {
                self.slots[claim.slot].met_owner = true;
            }
            let device = self.slots[claim.slot]
                .device
                .ok_or(Violation::Harness("device"))?;
            if claim.truthful {
                self.model.proved(device, claim.epoch);
            }
        }
        Ok(())
    }

    /// The owner accepted `slot`'s signed acknowledgement of the commit into
    /// `epoch`; the owner cannot tell whether the member applied it.
    fn record_acknowledgement(&mut self, slot: usize, epoch: u64) -> Result<(), Violation> {
        self.follow_rotations()?;
        let device = self.slots[slot]
            .device
            .ok_or(Violation::Harness("device"))?;
        self.model.proved(device, epoch);
        Ok(())
    }

    /// `slot`'s MLS session as its store holds it.
    fn stored_session(&self, slot: usize) -> Result<GroupSession, Violation> {
        self.session_of(slot, &self.stored_sealed(slot)?)
    }

    /// `slot`'s sealed MLS session as its store holds it.
    fn stored_sealed(&self, slot: usize) -> Result<vor_crypto::SealedState, Violation> {
        faults::stored_sealed(&self.slots[slot].path, &self.key, GROUP)
            .map_err(|_| Violation::Harness("stored state"))
    }

    /// The MLS session `sealed` holds, loaded as `slot`'s device loads it.
    fn session_of(
        &self,
        slot: usize,
        sealed: &vor_crypto::SealedState,
    ) -> Result<GroupSession, Violation> {
        faults::member_session(&self.key, sealed, self.slots[slot].provider.fresh_storage())
            .map_err(|_| Violation::Harness("stored session"))
    }

    /// A first message built by hand: the hello `caller`'s store holds, its
    /// epoch replaced by `claim` when given, under the caller's own Noise key
    /// and addressed to `responder`'s, keyed as the service it arrives on
    /// expects: the responder's static ML-KEM key at a member address, the
    /// pre-shared key of the invitation the caller joined through at an
    /// invitation address. Nothing here asks whether the caller still
    /// belongs: a removed device keeps its keys.
    fn hand_built_first(
        &self,
        caller: usize,
        responder: usize,
        claim: Option<u64>,
        served: Served,
    ) -> Result<Vec<u8>, Violation> {
        let (Some(device), Some(remote)) =
            (self.slots[caller].device, self.slots[responder].device)
        else {
            return Err(Violation::Harness("handshake devices"));
        };
        let session = self.stored_session(caller)?;
        let hello = session
            .member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
            .map_err(|_| Violation::Harness("stored hello"))?;
        let hello = match claim {
            Some(epoch) => forge_epoch(&hello, epoch)?,
            None => hello,
        };
        let local = DeviceSecrets::derive(&self.key, GROUP, device);
        let remote = DeviceSecrets::derive(&self.key, GROUP, remote).public();
        let seed = self.slots[caller]
            .provider
            .random_array()
            .map_err(|_| Violation::Harness("handshake entropy"))?;
        let joined = session.joined_through().map(|(_, contact)| contact.clone());
        let keyed = match (served, &joined) {
            (Served::Invitation(_), Some(contact)) => contact.responder(),
            _ => vor_crypto::noise::Responder::Member(remote.kem()),
        };
        let (first, _) =
            vor_crypto::noise::initiate(local.noise(), remote.noise(), keyed, &hello, seed)
                .map_err(|_| Violation::Harness("noise initiate"))?;
        Ok(first)
    }

    /// `caller` dials `responder` and arrives on `served`. An honest caller
    /// runs the production handshake on both sides; a hand-built caller
    /// sends `hand_built_first`, and only the responder's verdict counts.
    /// Nothing here asks whether the address is discoverable: a caller that
    /// cached a descriptor needs no discovery.
    fn handshake(
        &mut self,
        caller: usize,
        responder: usize,
        served: Served,
        hello: Caller,
    ) -> Result<Handshake, Violation> {
        let durable = (self.durable_epoch(caller)?, self.durable_epoch(responder)?);
        let device = self.slots[responder]
            .device
            .ok_or(Violation::Harness("device"))?;
        let hand_built = match hello {
            Caller::HandBuilt { claim } => Some((
                self.hand_built_first(caller, responder, claim, served)?,
                claim,
            )),
            Caller::Honest => None,
        };
        let [a, b] = self
            .slots
            .get_disjoint_mut([caller, responder])
            .map_err(|_| Violation::Harness("distinct peers"))?;
        let (Some(a), Some(b)) = (&mut a.vault, &mut b.vault) else {
            return Err(Violation::Harness("handshake without vaults"));
        };
        let mut outcome = Handshake {
            connections: Err(ConnectionError::Unauthorized.into()),
            responder_admitted: false,
            claims: Vec::new(),
        };
        let (first, dialing, claimed, truthful) = if let Some((first, claim)) = hand_built {
            (first, None, claim.unwrap_or(durable.0), claim.is_none())
        } else {
            {
                // The caller dials the address of the service the first
                // message arrives on.
                let arrives_at = vor_test_fixtures::served(b)
                    .into_iter()
                    .find(|(_, _, hosted)| *hosted == served)
                    .map(|(address, _, _)| address);
                let Some(contact) = a
                    .access()
                    .and_then(|grant| grant.dial_candidates(device))
                    .ok()
                    .and_then(|candidates| {
                        candidates
                            .into_iter()
                            .find(|contact| Some(contact.address()) == arrives_at)
                    })
                else {
                    return Ok(outcome);
                };
                match a.initiate(contact) {
                    Ok((first, dialing)) => (
                        first,
                        Some(dialing),
                        a.epoch().get(),
                        a.epoch().get() == durable.0,
                    ),
                    Err(error) => {
                        outcome.connections = Err(error);
                        return Ok(outcome);
                    }
                }
            }
        };
        let answered = b.respond(&first, served, vor_test_fixtures::unpaced_moment());
        let (reply, b_view) = match answered {
            Ok(Responded::Member { reply, connection }) => (reply, connection),
            Ok(Responded::Join { .. }) => return Err(Violation::Harness("join arrival")),
            Err(error) => {
                outcome.connections = Err(error);
                return Ok(outcome);
            }
        };
        outcome.responder_admitted = true;
        outcome.claims.push(Claim {
            slot: caller,
            by: responder,
            epoch: claimed,
            arrived_at: Some(served),
            truthful,
        });
        let Some(dialing) = dialing else {
            return Ok(outcome);
        };
        let reply = match reply.release() {
            Ok(message) => message,
            Err(error) => {
                outcome.connections = Err(error);
                return Ok(outcome);
            }
        };
        match dialing.complete(a, &reply) {
            Ok(a_view) => {
                outcome.claims.push(Claim {
                    slot: responder,
                    by: caller,
                    epoch: b.epoch().get(),
                    arrived_at: None,
                    truthful: b.epoch().get() == durable.1,
                });
                outcome.connections = Ok((a_view, b_view));
            }
            Err(error) => outcome.connections = Err(error),
        }
        Ok(outcome)
    }

    /// Two devices meet when either reaches the other: the one that can
    /// dials, as `vor_test_fixtures::connect` chooses. The model records
    /// what the meeting proved.
    fn meet(&mut self, a: usize, b: usize) -> Result<Result<Met, PeerError>, Violation> {
        let refused = || Ok(Err(ConnectionError::Unauthorized.into()));
        if a == b || !self.linked(a, b) {
            return refused();
        }
        let (dialer, responder, served) = if let Some(served) = self.reach(a, b) {
            (a, b, served)
        } else if let Some(served) = self.reach(b, a) {
            (b, a, served)
        } else {
            return refused();
        };
        let handshake = self.handshake(dialer, responder, served, Caller::Honest)?;
        if handshake.responder_admitted {
            self.arrived(responder, served);
        }
        self.record_claims(&handshake.claims)?;
        Ok(handshake.connections.map(|connections| Met {
            dialer,
            responder,
            connections,
        }))
    }

    /// Every address removed device `slot` can still compute, from its own
    /// last roster and epoch.
    fn computable(&self, addresses: &Addresses, slot: usize) -> BTreeSet<vor_ids::OnionAddress> {
        if self.slots[slot].vault.is_none() {
            return BTreeSet::new();
        }
        self.slots
            .iter()
            .filter_map(|other| other.device)
            .flat_map(|device| addresses.candidates(slot, device))
            .collect()
    }

    /// Every address removed device `slot` knows: what it computes now and
    /// what it computed while a member, invitation addresses included.
    fn known(&self, addresses: &Addresses, slot: usize) -> BTreeSet<OnionAddress> {
        let mut known = self.computable(addresses, slot);
        known.extend(self.slots[slot].cached.iter().copied());
        known
    }

    /// While a member, a device learns every address it can compute, and
    /// keeps them, with their descriptors, after any removal
    /// (`cache_addresses`). Each slot's invitation address, and what it
    /// computes now while a member.
    fn learned(&self, addresses: &Addresses) -> Vec<BTreeSet<OnionAddress>> {
        (0..self.slots.len())
            .map(|slot| {
                let mut learned: BTreeSet<OnionAddress> = self.slots[slot]
                    .invitation
                    .iter()
                    .map(|invitation| invitation.address)
                    .collect();
                if self.slots[slot].vault.is_some() && !self.removed(slot) {
                    learned.extend(self.computable(addresses, slot));
                }
                learned
            })
            .collect()
    }

    /// Each slot keeps what it `learned`.
    fn cache_addresses(&mut self, learned: Vec<BTreeSet<OnionAddress>>) {
        for (slot, learned) in self.slots.iter_mut().zip(learned) {
            slot.cached.extend(learned);
        }
    }

    /// A removed device tries every address it knows that some online device
    /// hosts, with the descriptor it cached while a member, so discovery
    /// stops nothing; and with the epoch claimed in its hello raised past
    /// anything it holds. A device that applied the removal never admits it.
    fn probe(&mut self, slot: usize) -> Result<(), Violation> {
        if !self.removed(slot) || !self.online(slot) || self.slots[slot].vault.is_none() {
            return Ok(());
        }
        let known = self.known(&Addresses::of(&self.slots), slot);
        let device = self.slots[slot]
            .device
            .ok_or(Violation::Harness("device"))?;
        for target in 0..self.slots.len() {
            if target == slot || !self.online(target) {
                continue;
            }
            let Some(vault) = &self.slots[target].vault else {
                continue;
            };
            let applied = !self
                .members_of(target, vault.epoch().get())?
                .is_some_and(|members| members.contains(&device));
            let services: Vec<Served> = vor_test_fixtures::served(vault)
                .into_iter()
                .filter(|(address, _, _)| known.contains(address))
                .map(|(_, _, served)| served)
                .collect();
            let epoch = vault.epoch().get();
            for served in services {
                for claim in [None, Some(epoch), Some(epoch + 1)] {
                    let handshake =
                        self.handshake(slot, target, served, Caller::HandBuilt { claim })?;
                    if applied {
                        if handshake.responder_admitted {
                            return Err(Violation::ProbeAdmitted { slot: target });
                        }
                        self.probes_refused += 1;
                    }
                    self.record_claims(&handshake.claims)?;
                }
            }
        }
        Ok(())
    }

    /// R1-R3: every current member can reach the owner; an address a removed
    /// device can compute is reachable only at a device still at an epoch it
    /// belonged to, and visible on the owner only while the owner says so;
    /// every device hosts its current address and at most one earlier one
    /// per other current member, and the owner besides at most two catch-up
    /// addresses per lagging member and one per open invitation.
    /// What one running instance of the owner's device hosts: one current
    /// address, at most one earlier address per other current member, two
    /// catch-up addresses per lagging member, at most `MAX_OPEN_INVITATIONS`
    /// invitation addresses and as many ended markers.
    fn check_authority_hosting(&self, addresses: &Addresses, slot: usize) -> Result<(), Violation> {
        let Some(vault) = &self.slots[slot].vault else {
            return Ok(());
        };
        let (Ok(lagging), Ok(view)) = (
            vault.access().and_then(|grant| grant.lagging_members()),
            vault.membership_view(),
        ) else {
            return Ok(());
        };
        let others = view.members.len().saturating_sub(1) as u64;
        let hosted = addresses.served(slot);
        let invitations = hosted
            .iter()
            .filter(|(_, _, served)| matches!(served, Served::Invitation(_)))
            .count() as u64;
        let invitation_bound = 2 * vor_vault::pairing::MAX_OPEN_INVITATIONS;
        if invitations > invitation_bound
            || hosted.len() as u64 > 1 + others + 2 * lagging.len() as u64 + invitation_bound
        {
            return Err(Violation::Unbounded {
                slot,
                hosted: hosted.len(),
            });
        }
        Ok(())
    }

    fn check_reachability(&self) -> Result<(), Violation> {
        let addresses = Addresses::of(&self.slots);
        for authority in self.authorities() {
            self.check_authority_hosting(&addresses, authority)?;
        }
        let Some(owner) = &self.slots[OWNER].vault else {
            return Ok(());
        };
        let lagging = owner
            .access()
            .and_then(|grant| grant.lagging_members())
            .map_err(|_| Violation::AccessLost { slot: OWNER })?;
        // Catch-up addresses count address generations, not epochs: only a
        // member behind on a removal needs one, and at most two.
        let current = self.generation_of(owner.epoch().get());
        let behind = lagging
            .iter()
            .filter(|member| self.generation_of(member.floor.get()) < current)
            .count();
        if let Some(previous) = addresses.facts(OWNER).and_then(|plan| plan.catch_up) {
            if previous > 2 * behind {
                return Err(Violation::Unbounded {
                    slot: OWNER,
                    hosted: previous,
                });
            }
        }
        let members = self
            .members_at
            .get(&owner.epoch().get())
            .ok_or(Violation::UnknownEpoch { slot: OWNER })?;
        for (index, slot) in self.slots.iter().enumerate() {
            let (Some(_), Some(device)) = (&slot.vault, slot.device) else {
                continue;
            };
            if index == OWNER || self.owner_copy(index) {
                continue;
            }
            // The current address, and at most one earlier address per
            // other current member.
            let bound = members.len();
            let hosted = addresses.served(index).len();
            if !self.removed(index) && (hosted > bound.max(1) || (hosted == 0 && bound > 0)) {
                return Err(Violation::Unbounded {
                    slot: index,
                    hosted,
                });
            }
            // A member reaches the running instance of the owner's device
            // whose history it follows, and that instance's roster names it.
            let authority = self.branch(index)?;
            let Some(epoch) = self.slots[authority]
                .vault
                .as_ref()
                .map(|vault| vault.epoch().get())
            else {
                continue;
            };
            if self
                .roster_in(authority, epoch)?
                .is_some_and(|roster| roster.contains(&device))
                && !self.malicious.contains(&index)
                && !self.copied_member(index)
                && self.online(index)
                && self.online(authority)
                && addresses.reach(index, authority).is_none()
            {
                return Err(Violation::Stranded { slot: index });
            }
        }
        self.check_removed_reach(&addresses, &lagging)
    }

    /// R2: an address a removed device can compute is reachable only at a
    /// device still at an epoch it belonged to, and visible on the owner
    /// only while the owner names it among `lagging` members' exposures.
    fn check_removed_reach(
        &self,
        addresses: &Addresses,
        lagging: &[vor_vault::members::LaggingMember],
    ) -> Result<(), Violation> {
        for removed in (0..self.slots.len()).filter(|slot| self.removed(*slot)) {
            let Some(key) = addresses.discovery(removed) else {
                continue;
            };
            let device = self.slots[removed]
                .device
                .ok_or(Violation::Harness("device"))?;
            let computable = self.known(addresses, removed);
            for (index, slot) in self.slots.iter().enumerate() {
                let Some(vault) = &slot.vault else {
                    continue;
                };
                if index == removed {
                    continue;
                }
                // A copy of the owner's device answers lagging members from
                // its own catch-up record.
                let own_lagging;
                let host_lagging = if self.owner_copy(index) {
                    own_lagging = vault
                        .access()
                        .and_then(|grant| grant.lagging_members())
                        .unwrap_or_default();
                    own_lagging.as_slice()
                } else {
                    lagging
                };
                // A device's own earlier addresses while it moves admit only
                // members of both generations, and retire on their own.
                let moving: &[OnionAddress] = addresses
                    .facts(index)
                    .map_or(&[], |plan| plan.switch.as_slice());
                // The removed device belonged at the epoch this host holds:
                // the host has not applied the removal.
                let belonged = self
                    .members_of(index, vault.epoch().get())?
                    .is_some_and(|members| members.contains(&device));
                // A copy of the removed device that has not applied its
                // removal hosts its own address, discoverable by its
                // generation's other members; the prober holds every secret
                // of that same device, so it learns only its own liveness.
                let own = slot.device == Some(device) && belonged;
                // A lagging member still hosts the address of the generation
                // it last caught up in. A device that joined in that
                // generation after it lagged computes the address from the
                // generation it was carried, and the owner names it among
                // that member's exposures.
                let named_for_host = lagging.iter().any(|member| {
                    slot.device == Some(member.device) && member.exposed_to.contains(&device)
                });
                // R2 guards current members. A device removed too still hosts
                // the address of the generation it was removed from, which
                // another device removed from that generation computes; that
                // shows only one removed device's liveness to another.
                let host_removed = self.removed(index);
                // A stale copy of a member still hosts the address of the
                // generation its twin left. A device that joined in that
                // generation computes it from the generation it was carried;
                // no device knows the copy exists to name the exposure.
                let host_copy = self.copied_member(index);
                for (address, discovery, _) in addresses.served(index) {
                    if !computable.contains(address) {
                        continue;
                    }
                    if discovery.admits(&key) {
                        if !belonged {
                            return Err(Violation::RemovedReaches { slot: index });
                        }
                    } else if !own
                        && !named_for_host
                        && !host_removed
                        && !host_copy
                        && !moving.contains(address)
                        && ((index != OWNER && !self.owner_copy(index))
                            || !host_lagging
                                .iter()
                                .any(|member| member.exposed_to.contains(&device)))
                    {
                        return Err(Violation::Unprompted);
                    }
                }
            }
        }
        Ok(())
    }

    /// Every service `slot` hosts is published now. Publication alone proves
    /// nothing to the device; only an admitted member does.
    fn publish(&mut self, slot: usize) {
        let Some(vault) = &self.slots[slot].vault else {
            return;
        };
        let hosted = vor_test_fixtures::served(vault);
        self.slots[slot]
            .published
            .extend(hosted.into_iter().map(|(address, _, _)| address));
    }

    /// Someone was admitted at `slot`'s service `served`, which shows that
    /// others reach it.
    fn arrived(&mut self, slot: usize, served: Served) {
        let Some(vault) = &self.slots[slot].vault else {
            return;
        };
        let address = vor_test_fixtures::served(vault)
            .into_iter()
            .find(|(_, _, hosted)| *hosted == served)
            .map(|(address, _, _)| address);
        self.slots[slot].published.extend(address);
    }

    /// Every device's services publish and every pair of members meets at
    /// their current addresses, twice, so each previous address retires
    /// once every member met its device in the current generation.
    fn settle_switches(&mut self) -> Result<(), Violation> {
        for wait in [PUBLICATION_SECONDS, PUBLICATION_SECONDS] {
            for slot in 0..self.slots.len() {
                if !self.pass(slot, Duration::from_secs(wait + 1)) {
                    return Err(Violation::Harness("clock"));
                }
            }
            self.audit()?;
            // Members meet at the new addresses, which proves them dialable.
            for a in 0..self.slots.len() {
                for b in 0..self.slots.len() {
                    if a != b && !self.removed(a) && !self.removed(b) {
                        // A refusal leaves that pair for the next round.
                        let _ = self.meet(a, b)?;
                    }
                }
            }
            self.audit()?;
        }
        Ok(())
    }

    /// Follow each device's publication across the step: a service no longer
    /// hosted is gone, and a device that moved one epoch notes whether its
    /// address at the epoch it left was published.
    ///
    /// A device's address moves only with a removal: across epochs whose
    /// rosters all agree, as after key refreshes alone, it stays, and across
    /// epochs whose commits only added devices it stays too.
    fn track_publication(&mut self) -> Result<(), Violation> {
        for index in 0..self.slots.len() {
            // The rosters of the history this slot follows: a copy of the
            // owner's device can commit a different change at an epoch.
            let removals = |from: u64, to: u64| -> Result<usize, Violation> {
                let mut count = 0;
                for epoch in from + 1..=to {
                    if let (Some(before), Some(after)) = (
                        self.members_of(index, epoch - 1)?,
                        self.members_of(index, epoch)?,
                    ) {
                        count += usize::from(!before.is_subset(after));
                    }
                }
                Ok(count)
            };
            let changes = |from: u64, to: u64| -> Result<usize, Violation> {
                let mut count = 0;
                for epoch in from + 1..=to {
                    count += usize::from(
                        self.members_of(index, epoch)? != self.members_of(index, epoch - 1)?,
                    );
                }
                Ok(count)
            };
            let slot = &self.slots[index];
            let Some(vault) = &slot.vault else {
                self.slots[index].published.clear();
                continue;
            };
            let Ok(plan) = vault.access().and_then(|grant| grant.service_plan()) else {
                self.slots[index].published.clear();
                self.slots[index].carried = false;
                continue;
            };
            let epoch = vault.epoch().get();
            let address = plan.current().address();
            let mut carried = slot.carried;
            if let Some((left, held)) = slot.own {
                // A device restored from an older copy moves back; only a
                // forward move can be a refresh.
                if left < epoch {
                    let moves = removals(left, epoch)?;
                    if moves == 0 && held != address {
                        return Err(if changes(left, epoch)? == 0 {
                            Violation::RefreshMovedAddress { slot: index }
                        } else {
                            Violation::AddMovedAddress { slot: index }
                        });
                    }
                    if held != address {
                        carried = moves == 1 && slot.published.contains(&held);
                    }
                }
            }
            let hosted: BTreeSet<OnionAddress> = plan
                .services()
                .into_iter()
                .map(|service| service.secret().address())
                .collect();
            drop(plan);
            let slot = &mut self.slots[index];
            slot.carried = carried;
            slot.own = Some((epoch, address));
            slot.published.retain(|address| hosted.contains(address));
        }
        Ok(())
    }

    /// The published service of `target` that `dialer` reaches: the first of
    /// its candidates that `target` hosts, has published, and lets `dialer`
    /// discover.
    fn reach_published(
        &self,
        addresses: &Addresses,
        dialer: usize,
        target: usize,
    ) -> Option<Served> {
        let (Some(_), Some(_), Some(device)) = (
            &self.slots[dialer].vault,
            &self.slots[target].vault,
            self.slots[target].device,
        ) else {
            return None;
        };
        let key = addresses.discovery(dialer)?;
        let hosted = addresses.served(target);
        addresses
            .candidates(dialer, device)
            .iter()
            .find_map(|candidate| {
                hosted
                    .iter()
                    .find(|(address, discovery, _)| {
                        address == candidate
                            && discovery.admits(&key)
                            && self.slots[target].published.contains(address)
                    })
                    .map(|(_, _, served)| *served)
            })
    }

    /// R7: a current member that was reachable before its last commit, or
    /// has published since its current address or an earlier one the dialer
    /// discovers, stays reachable through a published service: every other
    /// online current member at its epoch reaches the owner, and any other
    /// pair reaches each other in at least one direction. A device that
    /// joined in that generation computes no earlier address, so it needs
    /// only the owner, which it reaches at its invitation's address while the
    /// owner's new address is not up.
    fn check_switch_reachability(&self, addresses: &Addresses) -> Result<(), Violation> {
        let current_member = |index: usize| {
            let slot = &self.slots[index];
            let (Some(vault), Some(device)) = (&slot.vault, slot.device) else {
                return None;
            };
            // Devices that follow another copy of the owner's device meet
            // this history only to freeze.
            let member = self.follows(index, OWNER).unwrap_or(false)
                && self
                    .members_at
                    .get(&vault.epoch().get())
                    .is_some_and(|members| members.contains(&device));
            (member
                && !self.removed(index)
                && self.online(index)
                && !self.malicious.contains(&index))
            .then(|| vault.epoch().get())
        };
        for target in 0..self.slots.len() {
            let Some(epoch) = current_member(target) else {
                continue;
            };
            let slot = &self.slots[target];
            if slot.vault.is_none() {
                continue;
            }
            let Some(plan) = addresses.facts(target) else {
                continue;
            };
            let current_up = slot.published.contains(&plan.current);
            // An earlier address is up for the members of its generation
            // alone: only they discover it.
            let previous_up = |dialer: usize| {
                addresses.discovery(dialer).is_some_and(|key| {
                    addresses
                        .served(target)
                        .iter()
                        .any(|(address, discovery, _)| {
                            plan.switch.contains(address)
                                && discovery.admits(&key)
                                && slot.published.contains(address)
                        })
                })
            };
            for dialer in 0..self.slots.len() {
                // One device never meets itself, on whichever machines it
                // runs.
                if self.slots[dialer].device == slot.device || current_member(dialer) != Some(epoch)
                {
                    continue;
                }
                // A device that joined in this generation holds no earlier
                // address: it needs the target's current one, or the
                // owner's invitation address while the owner's descriptor
                // does not yet list it.
                let joined_here = self.generation_of(self.slots[dialer].joined_epoch)
                    == self.generation_of(epoch);
                if joined_here && target != OWNER {
                    continue;
                }
                let up = if joined_here {
                    current_up
                } else {
                    current_up || previous_up(dialer)
                };
                if !slot.carried && !up {
                    continue;
                }
                // Every member reaches the owner, the rendezvous; other
                // pairs reach each other in at least one direction, which a
                // pull from either side carries both ways.
                let reached = self.reach_published(addresses, dialer, target).is_some()
                    || (target != OWNER
                        && self.reach_published(addresses, target, dialer).is_some());
                if !reached {
                    return Err(Violation::Unreachable {
                        slot: target,
                        from: dialer,
                    });
                }
            }
        }
        Ok(())
    }

    /// The epoch that started the address generation `epoch` belongs to, by
    /// the rosters the owner showed: the last at or before it whose commit
    /// removed a device, or the vault's creation.
    fn generation_of(&self, epoch: u64) -> u64 {
        (1..=epoch)
            .rev()
            .find(|at| removes(&self.members_at, *at))
            .unwrap_or(0)
    }

    /// `slot`'s current roster lists `other`'s device.
    fn lists(&self, slot: usize, other: usize) -> bool {
        let (Some(vault), Some(device)) = (&self.slots[slot].vault, self.slots[other].device)
        else {
            return false;
        };
        vault
            .membership_view()
            .is_ok_and(|view| view.members.iter().any(|member| member.device == device))
    }

    /// Removed per the owner's current roster: the device may not know it.
    fn removed(&self, slot: usize) -> bool {
        let (Some(device), Some(owner)) = (self.slots[slot].device, &self.slots[OWNER].vault)
        else {
            return false;
        };
        slot != OWNER
            && self
                .members_at
                .get(&owner.epoch().get())
                .is_some_and(|members| !members.contains(&device))
    }

    /// Owner admission of an outsider through the access-request path: the
    /// owner's invitation, the joiner's persisted join attempt, and its
    /// access poll. A retry reuses the same identity and request.
    fn admit(&mut self, slot: usize) -> Result<Result<(), String>, Violation> {
        let result = self.request_join(slot)?;
        if result.is_err() {
            return Ok(result);
        }
        let Some(invitation) = self.slots[slot].invitation.as_ref().map(|held| held.id) else {
            return Ok(Ok(()));
        };
        let held = self
            .owner()?
            .access()
            .unwrap()
            .open_invitations()
            .unwrap()
            .into_iter()
            .find(|open| open.id == invitation)
            .and_then(|open| open.held);
        if let Some(device) = held {
            let code = self.slots[slot]
                .joining
                .as_ref()
                .unwrap()
                .view()
                .joining()
                .unwrap()
                .join_code()
                .unwrap();
            assert_eq!(
                self.owner()?
                    .access()
                    .unwrap()
                    .join_verification(device)
                    .unwrap()
                    .unwrap()
                    .code,
                code
            );
            match vor_test_fixtures::verify_join(self.owner_mut()?, device) {
                Ok(()) => {
                    self.record_owner_membership()?;
                }
                Err(error) if faults::injected(&error) => return Ok(Err(error.to_string())),
                Err(_) => return Ok(Ok(())),
            }
        }
        self.poll_owner(slot)
    }

    fn request_join(&mut self, slot: usize) -> Result<Result<(), String>, Violation> {
        if slot == OWNER || self.slots[slot].vault.is_some() || self.slots[slot].grant.is_some() {
            return Ok(Ok(()));
        }
        if self.slots[slot].joining.is_none() {
            let policy = vor_test_fixtures::policy(self.slots[slot].access);
            let invitation = match self.owner_mut()?.create_invitation(&policy) {
                Ok(invitation) => invitation,
                Err(error) if faults::injected(&error) => return Ok(Err(error.to_string())),
                Err(_) => return Ok(Ok(())),
            };
            self.slots[slot].invitation = Some(HeldInvitation {
                id: invitation.id(),
                address: invitation.committer().address(),
                expires_at: invitation.expires_at().as_secs(),
                marker_until: None,
                answered: false,
            });
            let provider = self.slots[slot].provider.fresh_storage();
            let Ok(attempt) = JoinAttempt::from_invitation(
                &invitation,
                DispatchWindow::IMMEDIATE,
                vor_test_fixtures::test_master_key(),
                provider,
            ) else {
                return Ok(Ok(()));
            };
            let joining =
                LocalVault::from_join_attempt(&self.slots[slot].path, self.key.clone(), attempt)
                    .map_err(|_| Violation::JoinFailed { slot })?;
            self.slots[slot].joining = Some(joining);
        }
        self.poll_owner(slot)
    }

    /// The joiner's first message on its invitation's service, fresh for
    /// each call, if the owner is reachable there.
    fn join_message(&self, slot: usize) -> Result<Option<JoinMessage>, Violation> {
        let Some(joining) = &self.slots[slot].joining else {
            return Ok(None);
        };
        let lease = joining
            .join_lease()
            .map_err(|_| Violation::Harness("join lease"))?;
        let vor_vault::local::PollPlan::Ready(dial) = joining
            .pending_poll_for(&lease)
            .map_err(|_| Violation::Harness("join poll"))?
        else {
            return Ok(None);
        };
        let (request, first, _) = dial.into_exchange();
        // A joiner reaches the owner only at the invitation's own address,
        // which the owner hosts while the invitation is answerable.
        let served = Served::Invitation(request.invitation().id());
        let hosted = vor_test_fixtures::served(self.owner()?)
            .into_iter()
            .any(|(_, _, hosted)| hosted == served);
        if !hosted || !self.online(OWNER) {
            return Ok(None);
        }
        Ok(Some(JoinMessage {
            first,
            served,
            request,
        }))
    }

    /// Whether `slot`'s pending join concluded on its own clock that its
    /// invitation ended, with no owner involved; its join goal ends there,
    /// as the gossip adapter's does. It may conclude so only once its own
    /// clock reached the invitation's signed expiry, or one bound lifetime
    /// after it once the owner answered it.
    fn ended_on_own_clock(&mut self, slot: usize) -> Result<bool, Violation> {
        let entry = &self.slots[slot];
        let Some(joining) = &entry.joining else {
            return Ok(false);
        };
        let lease = joining
            .join_lease()
            .map_err(|_| Violation::Harness("join lease"))?;
        let plan = joining
            .pending_poll_for(&lease)
            .map_err(|_| Violation::Harness("join poll"))?;
        if !matches!(plan, vor_vault::local::PollPlan::Ended) {
            return Ok(false);
        }
        let now = entry.clock.now().as_secs();
        let lifetime = vor_vault::pairing::BOUND_INVITATION_LIFETIME.as_secs();
        if entry.invitation.as_ref().is_none_or(|invitation| {
            now < invitation.expires_at + if invitation.answered { lifetime } else { 0 }
        }) {
            return Err(Violation::EndedWrongly { slot });
        }
        self.start_over(slot);
        Ok(true)
    }

    /// A join that heard its invitation ended stops; the person starts over
    /// with a new invitation, as a new device with a store of its own.
    fn start_over(&mut self, slot: usize) {
        let entry = &mut self.slots[slot];
        entry.joining = None;
        entry.invitation = None;
        entry.bound_at = None;
        entry.generation += 1;
        entry.path = entry
            .path
            .with_file_name(format!("{slot}-{}.db", entry.generation));
        entry.provider = Self::provider(self.seed, slot, entry.generation, &entry.clock);
    }

    /// The owner answers one first message from a pending join.
    fn answer_join(
        &mut self,
        first: &[u8],
        served: Served,
    ) -> Result<Result<vor_crypto::connection::JoinAdmission, PeerError>, Violation> {
        Ok(
            match self
                .owner_mut()?
                .respond(first, served, vor_test_fixtures::unpaced_moment())
            {
                Ok(Responded::Join { admission, .. }) => Ok(admission),
                Ok(Responded::Member { .. }) => return Err(Violation::Harness("member arrival")),
                Err(error) => Err(error),
            },
        )
    }

    /// One access poll by `slot`'s pending join: the owner's answer and
    /// `answer_access`, as the gossip adapter makes them.
    fn poll_owner(&mut self, slot: usize) -> Result<Result<(), String>, Violation> {
        if self.slots[slot].grant.is_some() {
            return Ok(Ok(()));
        }
        if self.ended_on_own_clock(slot)? {
            return Ok(Ok(()));
        }
        let Some(message) = self.join_message(slot)? else {
            return Ok(Ok(()));
        };
        self.arrived(OWNER, message.served);
        let admission = match self.answer_join(&message.first, message.served)? {
            Ok(admission) => admission,
            Err(error) if faults::injected(&error) => return Ok(Err(error.to_string())),
            // An expired invitation answers nobody.
            Err(_) => return Ok(Ok(())),
        };
        // The joiner records the owner's answer before it sends its request.
        if let Some(joining) = self.slots[slot].joining.as_mut() {
            let lease = joining
                .join_lease()
                .map_err(|_| Violation::Harness("join lease"))?;
            match joining.answered_for(&lease) {
                Ok(()) => {}
                Err(error) if faults::injected(&error) => return Ok(Err(error.to_string())),
                Err(_) => return Err(Violation::Harness("join answer")),
            }
        }
        if let Some(invitation) = self.slots[slot].invitation.as_mut() {
            invitation.answered = true;
        }
        let request = message.request.id();
        let polled = self
            .owner_mut()?
            .answer_access(&admission, &message.request);
        let now = self.slots[OWNER].clock.now().as_secs();
        if self.slots[slot].bound_at.is_none()
            && self
                .owner()?
                .access()
                .and_then(|grant| grant.access_requests())
                .is_ok_and(|requests| requests.iter().any(|state| state.request().id() == request))
        {
            self.slots[slot].bound_at = Some(now);
        }
        match polled {
            Ok(AccessPoll::Granted(grant)) => {
                self.output.update(grant.id().as_bytes());
                self.slots[slot].grant = Some(*grant);
                self.record_owner_membership().map(Ok)
            }
            // Only a request the owner refused before admission hears that
            // its invitation ended; its join goal ends there.
            Ok(AccessPoll::Ended) => {
                let refused = self.slots[slot].bound_at.is_some()
                    && self
                        .owner()?
                        .access()
                        .and_then(|grant| grant.access_requests())
                        .is_ok_and(|requests| {
                            requests.iter().all(|state| state.request().id() != request)
                        });
                if !refused {
                    return Err(Violation::EndedWrongly { slot });
                }
                self.start_over(slot);
                Ok(Ok(()))
            }
            Err(error) if faults::injected(&error) => Ok(Err(error.to_string())),
            // A skewed owner clock may legitimately reject the key package
            // lifetime.
            Ok(_) | Err(_) => Ok(Ok(())),
        }
    }

    /// The joiner installs the grant it collected and opens its vault.
    fn join(&mut self, slot: usize) -> Result<Result<(), String>, Violation> {
        let entry = &mut self.slots[slot];
        let (Some(grant), Some(joining)) = (&entry.grant, entry.joining.as_mut()) else {
            return Ok(Ok(()));
        };
        let lease = joining
            .join_lease()
            .map_err(|_| Violation::Harness("join lease"))?;
        match joining.install_access_for(&lease, grant) {
            Ok(()) => {}
            Err(error) if faults::injected(&error) => return Ok(Err(error.to_string())),
            Err(_) => return Err(Violation::JoinFailed { slot }),
        }
        entry.grant = None;
        entry.joining = None;
        let vault = Vault::open(
            &entry.path,
            GROUP,
            self.key.clone(),
            entry.provider.fresh_storage(),
        )
        .map_err(|_| Violation::JoinFailed { slot })?;
        entry.device = Some(
            vault
                .device_id()
                .map_err(|_| Violation::JoinFailed { slot })?,
        );
        entry.last_epoch = vault.epoch().get();
        entry.joined_epoch = vault.epoch().get();
        entry.vault = Some(vault);
        if entry.access == MemberAccess::Contributor {
            self.contributors.extend(entry.device);
        }
        self.slots[slot].stale = Some(
            self.stored_sealed(slot)
                .map_err(|_| Violation::Harness("joined state"))?,
        );
        Ok(Ok(()))
    }

    /// A fault inside the joiner's installation of its grant, optionally
    /// followed by a crash: the pending join stays exactly retryable.
    fn fault_join(&mut self, slot: usize, point: FaultPoint, abort: bool) -> Result<(), Violation> {
        if self.slots[slot].joining.is_none() || self.slots[slot].grant.is_none() {
            return Ok(());
        }
        let before = self.durable_digest(slot, Queues::All)?;
        let connection = self.fault_connection(&self.slots[slot].path.clone())?;
        point
            .arm(&connection)
            .map_err(|_| Violation::Harness("install trigger"))?;
        let outcome = self.join(slot)?;
        point
            .disarm(&connection)
            .map_err(|_| Violation::Harness("drop trigger"))?;
        if outcome.is_ok() {
            if abort {
                self.restart(slot)?;
            }
            return Ok(());
        }
        if abort {
            self.restart(slot)?;
        }
        self.faults_fired += 1;
        self.fired.push(point);
        if self.durable_digest(slot, Queues::All)? != before {
            return Err(Violation::NotAtomic { slot, point });
        }
        match self.join(slot)? {
            Ok(()) => Ok(()),
            Err(_) => Err(Violation::NotRetryable { slot, point }),
        }
    }

    fn request_removal(
        &mut self,
        requester: usize,
        target: usize,
    ) -> Result<Result<(), String>, Violation> {
        let Some(device) = self.slots[target].device else {
            return Ok(Ok(()));
        };
        if target == OWNER {
            return self.crafted_owner_removal(requester, device).map(Ok);
        }
        let Some(vault) = self.slots[requester].vault.as_mut() else {
            return Ok(Ok(()));
        };
        Ok(match vault.request_removal(device) {
            Ok(id) => {
                self.output.update(id.to_bytes());
                Ok(())
            }
            Err(error) if faults::injected(&error) => Err(error.to_string()),
            Err(_) => Ok(()),
        })
    }

    /// The owner is no removal candidate in the UI; a modified client signs
    /// a request to remove it with its own session and sends it to the owner.
    fn crafted_owner_removal(
        &mut self,
        requester: usize,
        owner: DeviceKey,
    ) -> Result<(), Violation> {
        if requester == OWNER || self.slots[requester].vault.is_none() || self.removed(requester) {
            return Ok(());
        }
        let session = self
            .stored_session(requester)
            .map_err(|_| Violation::Harness("requester session"))?;
        let requester_device = session
            .device_id()
            .map_err(|_| Violation::Harness("requester device"))?;
        let request = MembershipRequest::new(requester_device, MembershipAction::Remove(owner));
        self.output.update(id_bytes(request.id()));
        let frame = PeerFrame::Data(Payload::MembershipRequest(request));
        self.inject(requester, OWNER, frame)
    }

    /// Bring `from`'s versions of `key` to `to` in one sweep between them,
    /// which no other device takes part in.
    fn relay_key(&mut self, from: usize, to: usize, _key: u8) -> Result<(), Violation> {
        self.sync_pair(from, to)
    }

    /// A writer edits a version only `holder` had, the edit reaches `holder`,
    /// and the owner, which recorded neither, removes the writer. Audits in
    /// between record what each device showed.
    fn unrecorded_edit(&mut self, holder: u8, writer: u8, key: u8) -> Result<(), Violation> {
        let (holder, writer, key) = (slot_index(holder), slot_index(writer), key % KEYS);
        let usable = |slot: usize| slot != OWNER && self.slots[slot].vault.is_some();
        if holder == writer || !usable(holder) || !usable(writer) {
            return Ok(());
        }
        for (slot, byte) in [(holder, 0xA0), (writer, 0xB0)] {
            if self.write(slot, key, Some(byte))?.is_err() {
                return Err(Violation::Harness("fault outside fault step"));
            }
            self.audit()?;
            let other = if slot == holder { writer } else { holder };
            self.relay_key(slot, other, key)?;
            self.audit()?;
        }
        if self.request_removal(OWNER, writer)?.is_err() || self.approve(usize::MAX)?.is_err() {
            return Err(Violation::Harness("fault outside fault step"));
        }
        Ok(())
    }

    /// A removed device signs a version of `key` reusing its first write
    /// sequence and claiming its joining epoch, and a current writer relays it,
    /// sealed under its own current session, to every other device.
    fn backdate(&mut self, removed: usize, colluder: usize, key: u8) -> Result<(), Violation> {
        let current_writer = |slot: usize| {
            !self.removed(slot)
                && self.slots[slot]
                    .vault
                    .as_ref()
                    .and_then(|vault| vault.access_level().ok())
                    .is_some_and(vor_core::vault::AccessLevel::writes)
        };
        if removed == colluder
            || removed == OWNER
            || !self.removed(removed)
            || !current_writer(colluder)
        {
            return Ok(());
        }
        let Some(stale) = &self.slots[removed].stale else {
            return Ok(());
        };
        let stale = faults::member_session(
            &self.key,
            stale,
            self.slots[removed].provider.fresh_storage(),
        )
        .map_err(|_| Violation::Harness("stale session"))?;
        let Ok(signer) = stale.entry_signer_at(EpochId::new(self.slots[removed].joined_epoch))
        else {
            return Ok(());
        };
        let entry = name(key);
        let Ok(clock) = vor_test_fixtures::clock::next(
            &signer,
            &vor_test_fixtures::clock::path(&entry),
            [],
            WriteSequence::new(0),
        ) else {
            return Ok(());
        };
        let value = EntryValue::new(vec![0xEE, key, slot_byte(removed)])
            .map_err(|_| Violation::Harness("value"))?;
        let forged = vor_test_fixtures::clock::seal(
            clock,
            vor_core::vault::EntryContent::Value(value),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .map_err(|_| Violation::Harness("forge"))?;
        self.output.update(forged.revision().as_bytes());
        for slot in 0..self.slots.len() {
            if slot == colluder || slot == removed {
                continue;
            }
            let frame = PeerFrame::Data(Payload::Entry(Box::new(forged.sealed().clone())));
            self.inject(colluder, slot, frame)?;
        }
        Ok(())
    }

    /// `forger` sends, inside its own connection to every other device,
    /// `author`'s version of `key` with altered content and a removal request
    /// naming `author` as its requester. A frame that does not decode is
    /// refused where the receiving channel decodes it. No device keeps
    /// either.
    fn forge(&mut self, forger: usize, author: usize, key: u8) -> Result<(), Violation> {
        let usable = |slot: usize| !self.removed(slot) && self.slots[slot].vault.is_some();
        let (Some(vault), Some(author_device), Some(forger_device)) = (
            &self.slots[forger].vault,
            self.slots[author].device,
            self.slots[forger].device,
        ) else {
            return Ok(());
        };
        if forger == author || !usable(forger) {
            return Ok(());
        }
        let Some(version) = current(vault)
            .map_err(|_| Violation::Harness("forger versions"))?
            .into_iter()
            .find(|version| {
                *version.name() == name(key)
                    && version.author() == author_device
                    && matches!(version.content(), vor_core::vault::EntryContent::Value(_))
            })
        else {
            return Ok(());
        };
        let mut altered = version.sealed().encode();
        let last_value_byte = altered.len() - 65;
        altered[last_value_byte] ^= 0x5A;
        let request =
            MembershipRequest::new(author_device, MembershipAction::Remove(forger_device));
        let (kind, id) = request.id().parts();
        let [version_frame, request_frame] = &forged_frames(&altered, &request)?[..] else {
            return Err(Violation::Harness("two forged frames"));
        };
        let receivers: Vec<_> = (0..self.slots.len())
            .filter(|slot| *slot != forger && usable(*slot))
            .collect();
        self.output.update(&altered);
        self.forgeries += 1;
        self.byzantine.insert(forger_device);
        // The author may have asked the same removal itself: only a request
        // the forged frame added is a forgery kept.
        let holds_request = |sim: &Self, slot: usize| -> Result<bool, Violation> {
            sim.fault_connection(&sim.slots[slot].path)?
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM membership_requests WHERE kind = ? AND id = ?)",
                    rusqlite::params![kind, id.as_slice()],
                    |row| row.get(0),
                )
                .map_err(|_| Violation::Harness("receiver requests"))
        };
        for slot in receivers {
            let held_before = holds_request(self, slot)?;
            // The altered version decodes to no frame; the request names
            // another device as its requester.
            self.deliver_forged(
                forger,
                slot,
                std::slice::from_ref(version_frame),
                Verdict::Refuse(Some(Refusal::Forged)),
            )?;
            self.deliver_forged(
                forger,
                slot,
                std::slice::from_ref(request_frame),
                Verdict::Refuse(Some(Refusal::ForeignRequest)),
            )?;
            let Some(vault) = &self.slots[slot].vault else {
                continue;
            };
            let kept_version = current(vault)
                .map_err(|_| Violation::Harness("receiver versions"))?
                .iter()
                .any(|version| version.sealed().encode() == altered);
            let kept_request = !held_before && holds_request(self, slot)?;
            if kept_version || kept_request {
                return Err(Violation::ForgedAccepted { slot });
            }
        }
        Ok(())
    }

    /// `from` sends `frame` inside a fresh connection to `to`, then the
    /// connection ends.
    fn inject(&mut self, from: usize, to: usize, frame: PeerFrame) -> Result<(), Violation> {
        if let Some(index) = self.link_index(from, to) {
            self.links.remove(index);
        }
        self.transfer(from, to)?;
        let Some(index) = self.link_index(from, to) else {
            return Ok(());
        };
        let end = if self.links[index].a == from {
            End::A
        } else {
            End::B
        };
        self.links[index].catch_up = None;
        let frame = Item::Frame(Box::new(frame));
        if self.carry(index, end, &frame)?.is_err() {
            return Err(Violation::Harness("fault outside fault step"));
        }
        if let Some(index) = self.link_index(from, to) {
            self.links.remove(index);
        }
        Ok(())
    }

    /// `from` sends the encoded frames `frames`, in order, inside a fresh
    /// connection to `to`, then the connection ends. Each crosses `from`'s
    /// channel as the bytes it is, so one that does not decode ends the
    /// connection where `to`'s channel decodes it. A frame `to` must refuse
    /// ends the connection and leaves `to`'s durable state as it was.
    fn deliver_forged(
        &mut self,
        from: usize,
        to: usize,
        frames: &[Vec<u8>],
        verdict: Verdict,
    ) -> Result<(), Violation> {
        if let Some(index) = self.link_index(from, to) {
            self.links.remove(index);
        }
        self.transfer(from, to)?;
        for bytes in frames {
            let Some(index) = self.link_index(from, to) else {
                return Ok(());
            };
            let end = if self.links[index].a == from {
                End::A
            } else {
                End::B
            };
            let before = self.durable_digest(to, Queues::All)?;
            self.links[index].catch_up = None;
            let frame = Item::Bytes(bytes.clone());
            if self.carry(index, end, &frame)?.is_err() {
                return Err(Violation::Harness("fault outside fault step"));
            }
            if let Verdict::Refuse(refusal) = verdict {
                if self.link_index(from, to).is_some() {
                    return Err(Violation::ForgeryAccepted { slot: to });
                }
                if self.durable_digest(to, Queues::All)? != before {
                    return Err(Violation::RefusalChanged { slot: to });
                }
                self.forgeries_refused += 1;
                if let Some(refusal) = refusal {
                    let sender = self.slots[from]
                        .device
                        .ok_or(Violation::Harness("device"))?;
                    *self
                        .refusals
                        .entry((to, sender))
                        .or_default()
                        .entry(refusal)
                        .or_default() += 1;
                }
            }
        }
        if let Some(index) = self.link_index(from, to) {
            self.links.remove(index);
        }
        Ok(())
    }

    /// The highest write sequence `slot`'s store holds for its own device.
    fn own_frontier(&self, slot: usize) -> Result<Option<WriteSequence>, Violation> {
        let device = self.slots[slot]
            .device
            .ok_or(Violation::Harness("device"))?;
        let sequence: Option<u64> = self
            .fault_connection(&self.slots[slot].path)?
            .query_row(
                "SELECT sequence FROM author_frontier WHERE author = ?",
                [device.as_bytes().to_vec()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| Violation::Harness("author frontier"))?;
        Ok(sequence.and_then(WriteSequence::new))
    }

    /// Versions of `key` that `slot` signs with `session` at its next write
    /// sequence, observing every version of `key` it shows, one for each of
    /// `values`.
    fn sign_versions(
        &self,
        slot: usize,
        session: &GroupSession,
        key: u8,
        values: &[u8],
    ) -> Result<Vec<EntryVersion>, Violation> {
        let vault = self.slots[slot]
            .vault
            .as_ref()
            .ok_or(Violation::Harness("byzantine vault"))?;
        let path = vor_test_fixtures::clock::path(&name(key));
        let observed: Vec<EntryVersion> = current(vault)
            .map_err(|_| Violation::AccessLost { slot })?
            .into_iter()
            .filter(|version| version.name() == &path)
            .collect();
        let written = self.own_frontier(slot)?;
        let signer = session
            .entry_signer()
            .map_err(|_| Violation::Harness("byzantine signer"))?;
        values
            .iter()
            .map(|byte| {
                let draft = vor_test_fixtures::clock::next(&signer, &path, &observed, written)
                    .map_err(|_| Violation::Harness("byzantine clock"))?;
                let value = EntryValue::new(vec![*byte, key, slot_byte(slot)])
                    .map_err(|_| Violation::Harness("value"))?;
                vor_test_fixtures::clock::seal(
                    draft,
                    vor_core::vault::EntryContent::Value(value),
                    vor_core::time::UnixSeconds::EPOCH,
                )
                .map_err(|_| Violation::Harness("byzantine version"))
            })
            .collect()
    }

    /// Current member `slot`, running a modified client, sends `attack` to
    /// `to` over a real connection. Every frame it sends must leave honest
    /// devices' properties intact; frames no honest client sends must be
    /// refused.
    /// `slot` signs `count` versions of `key` at one write sequence, and
    /// sends half to `to` and the rest to `twin`, or to `to` as well.
    fn equivocate(
        &mut self,
        slot: usize,
        to: usize,
        session: &GroupSession,
        (key, count, twin): (u8, u8, u8),
    ) -> Result<(), Violation> {
        let most = u8::try_from(vor_core::vault::MAX_AUTHOR_VERSIONS + 2).unwrap_or(u8::MAX);
        let values: Vec<u8> = (0..count.clamp(2, most))
            .map(|index| 0xE0 + index)
            .collect();
        let versions = self.sign_versions(slot, session, key % KEYS, &values)?;
        let mut sealed = Vec::new();
        for version in &versions {
            self.output.update(version.revision().as_bytes());
            sealed.push(data_frame(&entry_payload(&version.sealed().encode())));
        }
        let twin = slot_index(twin);
        let half = sealed.len().div_ceil(2);
        let (first, rest) = sealed.split_at(half);
        self.deliver_forged(slot, to, first, Verdict::Policy)?;
        if twin == slot || twin == to {
            self.deliver_forged(slot, to, rest, Verdict::Policy)?;
        } else if self.slots[twin].vault.is_some() {
            self.deliver_forged(slot, twin, rest, Verdict::Policy)?;
        }
        Ok(())
    }

    /// `slot` signs, for each of `count` + 4 versions of `key` it never
    /// sends, a version naming only it, and sends the first `count` of these
    /// to `to` and the last `count` to `twin`: no device ever holds what
    /// they name.
    fn phantom(
        &mut self,
        slot: usize,
        to: usize,
        session: &GroupSession,
        (key, count, twin): (u8, u8, u8),
    ) -> Result<(), Violation> {
        let count = usize::from(count.clamp(9, 18));
        let key = key % KEYS;
        let values: Vec<u8> = (0..count + 4)
            .map(|index| 0xA0 + u8::try_from(index).expect("at most 22 phantom versions"))
            .collect();
        let unsent = self.sign_versions(slot, session, key, &values)?;
        let path = vor_test_fixtures::clock::path(&name(key));
        let written = self.own_frontier(slot)?;
        let signer = session
            .entry_signer()
            .map_err(|_| Violation::Harness("byzantine signer"))?;
        let mut sealed = Vec::new();
        for (index, parent) in unsent.iter().enumerate() {
            let draft = vor_test_fixtures::clock::next(&signer, &path, [parent], written)
                .map_err(|_| Violation::Harness("byzantine clock"))?;
            let value = EntryValue::new(vec![
                0xB0 + u8::try_from(index).expect("at most 22 phantom versions"),
                key,
                slot_byte(slot),
            ])
            .map_err(|_| Violation::Harness("value"))?;
            let version = vor_test_fixtures::clock::seal(
                draft,
                vor_core::vault::EntryContent::Value(value),
                vor_core::time::UnixSeconds::EPOCH,
            )
            .map_err(|_| Violation::Harness("byzantine version"))?;
            self.output.update(version.revision().as_bytes());
            sealed.push(data_frame(&entry_payload(&version.sealed().encode())));
        }
        let twin = slot_index(twin);
        self.deliver_forged(slot, to, &sealed[..count], Verdict::Policy)?;
        let other = if twin == slot || self.slots[twin].vault.is_none() {
            to
        } else {
            twin
        };
        self.deliver_forged(
            slot,
            other,
            &sealed[sealed.len() - count..],
            Verdict::Policy,
        )
    }

    /// The frames carrying every version of `key` that `slot` keeps, in
    /// revision order.
    fn reordered(&self, slot: usize, key: u8) -> Result<Vec<Vec<u8>>, Violation> {
        let vault = self.slots[slot]
            .vault
            .as_ref()
            .ok_or(Violation::Harness("byzantine vault"))?;
        let path = vor_test_fixtures::clock::path(&name(key));
        let mut versions: Vec<EntryVersion> = kept(vault)
            .map_err(|_| Violation::AccessLost { slot })?
            .into_iter()
            .filter(|version| version.name() == &path)
            .collect();
        versions.sort_by_key(EntryVersion::revision);
        Ok(versions
            .iter()
            .map(|version| data_frame(&entry_payload(&version.sealed().encode())))
            .collect())
    }

    /// The commit payload of the newest commit `slot` archived, in its wire
    /// form, if it holds one.
    fn newest_commit_payload(&self, slot: usize) -> Result<Option<Vec<u8>>, Violation> {
        let newest: Option<Vec<u8>> = self
            .fault_connection(&self.slots[slot].path)?
            .query_row(
                "SELECT encoded FROM membership_commits ORDER BY epoch DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| Violation::Harness("archived commit"))?;
        let Some(newest) = newest else {
            return Ok(None);
        };
        // The archive holds each commit in its stored encoding; the payload
        // carries its wire form.
        let newest: MembershipCommit =
            borsh::from_slice(&newest).map_err(|_| Violation::Harness("archived commit"))?;
        borsh::to_vec(&(COMMIT_PAYLOAD, newest.encode()))
            .map(Some)
            .map_err(|_| Violation::Harness("encode"))
    }

    /// A frame carrying `slot`'s version of `key` sealed under the session
    /// it joined with, when that session is behind `session`.
    fn stale_version_frame(
        &mut self,
        slot: usize,
        session: &GroupSession,
        key: u8,
    ) -> Result<Option<Vec<u8>>, Violation> {
        let Some(stale) = &self.slots[slot].stale else {
            return Ok(None);
        };
        let stale =
            faults::member_session(&self.key, stale, self.slots[slot].provider.fresh_storage())
                .map_err(|_| Violation::Harness("stale session"))?;
        if stale.epoch() >= session.epoch() {
            return Ok(None);
        }
        let [version] = &self.sign_versions(slot, &stale, key % KEYS, &[0xD0])?[..] else {
            return Err(Violation::Harness("one stale version"));
        };
        Ok(Some(data_frame(&entry_payload(&version.sealed().encode()))))
    }

    fn byzantine(&mut self, slot: usize, to: usize, attack: Attack) -> Result<(), Violation> {
        let member =
            |sim: &Self, slot: usize| sim.slots[slot].vault.is_some() && !sim.removed(slot);
        if slot == OWNER || slot == to || !member(self, slot) || self.slots[to].vault.is_none() {
            return Ok(());
        }
        let session = self.stored_session(slot)?;
        // A version needs the author's writer grant, which only the
        // authority issues: a member without one has nothing to sign with,
        // and its unsigned bytes are the junk and forgery attacks.
        if attack.signs() && session.entry_signer().is_err() {
            return Ok(());
        }
        self.byzantine.insert(
            self.slots[slot]
                .device
                .ok_or(Violation::Harness("device"))?,
        );
        let (frames, verdict) = match attack {
            Attack::Equivocate { key, count, twin } => {
                return self.equivocate(slot, to, &session, (key, count, twin));
            }
            Attack::Forge { key, forgery } => {
                let [version] = &self.sign_versions(slot, &session, key % KEYS, &[0xF0])?[..]
                else {
                    return Err(Violation::Harness("one forged version"));
                };
                let Some(forged) = forge(&version.sealed().encode(), forgery) else {
                    return Ok(());
                };
                (
                    vec![data_frame(&entry_payload(&forged))],
                    Verdict::Refuse(Some(Refusal::Forged)),
                )
            }
            Attack::Junk => (
                vec![data_frame(&[0xFF; 16])],
                Verdict::Refuse(Some(Refusal::Forged)),
            ),
            Attack::Replay => {
                let Some(payload) = self.newest_commit_payload(slot)? else {
                    return Ok(());
                };
                (
                    vec![data_frame(&payload)],
                    Verdict::Refuse(Some(Refusal::MembershipChange)),
                )
            }
            Attack::StaleEpoch { key } => {
                let Some(frame) = self.stale_version_frame(slot, &session, key)? else {
                    return Ok(());
                };
                (vec![frame], Verdict::Policy)
            }
            Attack::Reorder { key } => (self.reordered(slot, key % KEYS)?, Verdict::Policy),
            Attack::Phantom { key, count, twin } => {
                return self.phantom(slot, to, &session, (key, count, twin));
            }
            Attack::MemberCommit => {
                let commit = self
                    .stored_session(slot)?
                    .member_commit(&[])
                    .map_err(|_| Violation::Harness("member commit"))?;
                let payload = borsh::to_vec(&(COMMIT_PAYLOAD, commit))
                    .map_err(|_| Violation::Harness("encode"))?;
                (
                    vec![data_frame(&payload)],
                    Verdict::Refuse(Some(Refusal::MembershipChange)),
                )
            }
            Attack::NoDevice => {
                let device = self.slots[slot]
                    .device
                    .ok_or(Violation::Harness("device"))?;
                (
                    vec![data_frame(&removal_payload(device.to_bytes(), [0; 32]))],
                    Verdict::Refuse(Some(Refusal::Forged)),
                )
            }
            Attack::Impersonate { requester, target } => {
                let (requester, target) = (slot_index(requester), slot_index(target));
                let (Some(requester), Some(target)) =
                    (self.slots[requester].device, self.slots[target].device)
                else {
                    return Ok(());
                };
                if Some(requester) == self.slots[slot].device {
                    return Ok(());
                }
                let request = MembershipRequest::new(requester, MembershipAction::Remove(target));
                let payload = request_payload(
                    &borsh::to_vec(&request).map_err(|_| Violation::Harness("encode"))?,
                );
                (
                    vec![data_frame(&payload)],
                    Verdict::Refuse(Some(Refusal::ForeignRequest)),
                )
            }
        };
        self.deliver_forged(slot, to, &frames, verdict)
    }

    /// A removed slot returns as a new device: fresh key, fresh store.
    fn reincarnate(&mut self, slot: usize) {
        if !self.removed(slot) {
            return;
        }
        self.sever(slot);
        self.refusals.retain(|(holder, _), _| *holder != slot);
        let entry = &mut self.slots[slot];
        entry.vault = None;
        entry.generation += 1;
        entry.path = entry
            .path
            .with_file_name(format!("{slot}-{}.db", entry.generation));
        entry.provider = Self::provider(self.seed, slot, entry.generation, &entry.clock);
        entry.joining = None;
        entry.grant = None;
        entry.bound_at = None;
        entry.device = None;
        entry.held.clear();
        entry.erased.clear();
        entry.unrooted.clear();
        entry.visible.clear();
        entry.last_epoch = 0;
        entry.joined_epoch = 0;
        entry.stale = None;
        entry.cached.clear();
        entry.invitation = None;
        entry.access = MemberAccess::ReadWrite;
        entry.met_owner = false;
        entry.published.clear();
        entry.own = None;
        entry.carried = false;
    }

    /// Every bound joiner polls again, which admits it once its approval
    /// commits; then the owner processes each queued removal.
    fn approve(&mut self, limit: usize) -> Result<Result<(), String>, Violation> {
        for slot in 1..usize::from(SLOTS) {
            if self.slots[slot].bound_at.is_none() {
                continue;
            }
            if let Err(fault) = self.poll_owner(slot)? {
                return Ok(Err(fault));
            }
        }
        let Ok(pending) = self
            .owner()?
            .access()
            .and_then(|grant| grant.pending_membership())
        else {
            return Ok(Ok(()));
        };
        for request in pending.into_iter().take(limit) {
            let MembershipAction::Remove(_) = request.action() else {
                continue;
            };
            let MembershipRequestId::Removal(removal) = request.id() else {
                continue;
            };
            match vor_test_fixtures::approve_in(
                self.owner_mut()?,
                &[vor_vault::approve::Ask::Removal(removal)],
            ) {
                Ok(()) => self.record_owner_membership()?,
                Err(error) if faults::injected(&error) => return Ok(Err(error.to_string())),
                Err(_) => {}
            }
        }
        Ok(Ok(()))
    }

    /// Durable and in-memory state that a failed transaction must not change.
    /// With `queues`, also the request queue and state generation. Admission
    /// durably records the approved request before its membership transaction,
    /// by design, so only the transition itself must stay unchanged there.
    /// The key grants an approval owes are kept as it is signed, before any
    /// commit carries it, as the approval itself is: like it, they are the
    /// authority's records and stay for the commit that is retried, and the
    /// state generation they advance stays advanced
    /// ([`Queues::AllButGeneration`]).
    fn durable_digest(&self, slot: usize, queues: Queues) -> Result<[u8; 32], Violation> {
        let entry = &self.slots[slot];
        let mut hash = Sha256::new();
        if let Some(vault) = &entry.vault {
            hash.update(vault.epoch().get().to_le_bytes());
        }
        let connection = self.fault_connection(&entry.path)?;
        let transition = [
            "SELECT quote(revision) || quote(current) FROM entries ORDER BY revision",
            "SELECT quote(entry) || quote(parent) || quote(writer) || quote(child) || quote(pruned) FROM entry_parents ORDER BY entry, parent, writer, child, pruned",
            "SELECT quote(revision) || quote(authority) || quote(erased) FROM pruned ORDER BY revision",
            "SELECT id FROM prune_records ORDER BY id",
            "SELECT quote(epoch) || quote(sealed) FROM membership",
            "SELECT epoch FROM membership_commits ORDER BY epoch",
            "SELECT quote(device) || quote(floor) FROM lagging_members ORDER BY device",
            "SELECT quote(epoch) || quote(chain) || quote(generation) FROM retained_epochs ORDER BY epoch",
            "SELECT quote(generation) || quote(secret) FROM address_generations ORDER BY generation",
            "SELECT quote(device) || quote(dialed) || quote(admitted) FROM members_met ORDER BY device",

            "SELECT quote(seconds) || quote(request) FROM key_refresh",
            "SELECT quote(author) || quote(sequence) FROM author_frontier ORDER BY author",
            "SELECT seconds FROM last_reached",
        ];
        let queue = [
            "SELECT quote(id) || quote(request) || quote(device) || quote(secret) FROM invitations ORDER BY id",
            "SELECT quote(id) || quote(encoded) FROM access_requests ORDER BY id",
            "SELECT quote(id) || quote(receipt IS NULL) FROM membership_requests ORDER BY id",
            "SELECT value FROM state_generation",
        ];
        let queries = transition.iter().chain(queue.iter().take(match queues {
            Queues::None => 0,
            Queues::AllButGeneration => queue.len() - 1,
            Queues::All => queue.len(),
        }));
        for query in queries {
            let mut statement = connection
                .prepare(query)
                .map_err(|_| Violation::Harness("digest query"))?;
            let mut rows = statement
                .query([])
                .map_err(|_| Violation::Harness("digest rows"))?;
            while let Some(row) = rows.next().map_err(|_| Violation::Harness("digest row"))? {
                let value: rusqlite::types::Value =
                    row.get(0).map_err(|_| Violation::Harness("digest value"))?;
                hash.update(format!("{value:?}").as_bytes());
            }
        }
        Ok(hash.finalize().into())
    }

    /// The digest of every row of `ENTRY_TABLES` in the store `connection`
    /// opens, each value with its type.
    fn entry_digest(connection: &rusqlite::Connection) -> Result<[u8; 32], Violation> {
        let mut hash = Sha256::new();
        for table in ENTRY_TABLES {
            hash.update(table.as_bytes());
            let mut statement = connection
                .prepare(&format!("SELECT * FROM {table}"))
                .map_err(|_| Violation::Harness("entry digest query"))?;
            let columns = statement.column_count();
            let mut rows = statement
                .query([])
                .map_err(|_| Violation::Harness("entry digest rows"))?;
            while let Some(row) = rows
                .next()
                .map_err(|_| Violation::Harness("entry digest row"))?
            {
                hash.update([0xFF]);
                for column in 0..columns {
                    let value = row
                        .get_ref(column)
                        .map_err(|_| Violation::Harness("entry digest value"))?;
                    let (tag, bytes) = match value {
                        rusqlite::types::ValueRef::Null => (0, Vec::new()),
                        rusqlite::types::ValueRef::Integer(value) => {
                            (1, value.to_le_bytes().to_vec())
                        }
                        rusqlite::types::ValueRef::Real(value) => (2, value.to_le_bytes().to_vec()),
                        rusqlite::types::ValueRef::Text(bytes) => (3, bytes.to_vec()),
                        rusqlite::types::ValueRef::Blob(bytes) => (4, bytes.to_vec()),
                    };
                    hash.update([tag]);
                    hash.update((bytes.len() as u64).to_le_bytes());
                    hash.update(&bytes);
                }
            }
        }
        Ok(hash.finalize().into())
    }

    /// `current` and `kept` of `slot`'s vault, read again only when a row
    /// of `ENTRY_TABLES` in its store, which `connection` opens, changed
    /// since the last read.
    fn entry_reads(
        &mut self,
        slot: usize,
        connection: &rusqlite::Connection,
    ) -> Result<(Vec<EntryVersion>, Vec<EntryVersion>), Violation> {
        let digest = Self::entry_digest(connection)?;
        let entry = &mut self.slots[slot];
        let vault = entry.vault.as_ref().ok_or(Violation::Harness("vault"))?;
        // A reader admitted moments ago holds no key until its admission's
        // grant reaches it, and keeps nothing it cannot open meanwhile: it
        // waits for keys (`awaiting_keys`), which every sync settles, and
        // a healed world holds no reader still waiting.
        let read = |read: Result<Vec<EntryVersion>, VaultError>| match read {
            Err(error) if missing_key(&error) => Ok(None),
            Err(_) => Err(Violation::AccessLost { slot }),
            Ok(versions) => Ok(Some(versions)),
        };
        let reads = match entry.reads.take() {
            Some(reads) if reads.digest == digest => Some(reads),
            _ => match (read(current(vault))?, read(kept(vault))?) {
                (Some(current), Some(kept)) => Some(EntryReads {
                    digest,
                    current,
                    kept,
                }),
                _ => None,
            },
        };
        let Some(reads) = reads else {
            return Ok((Vec::new(), Vec::new()));
        };
        let read = (reads.current.clone(), reads.kept.clone());
        entry.reads = Some(reads);
        Ok(read)
    }

    /// The kept versions of the store `connection` opens that are not
    /// rooted there.
    fn unrooted_of(connection: &rusqlite::Connection) -> Result<BTreeSet<RevisionId>, Violation> {
        let mut statement = connection
            .prepare(
                "SELECT revision FROM entries
                 WHERE NOT EXISTS(SELECT 1 FROM rooted WHERE rooted.revision = entries.revision)",
            )
            .map_err(|_| Violation::Harness("unrooted rows"))?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|_| Violation::Harness("unrooted rows"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Violation::Harness("unrooted rows"))?;
        rows.into_iter()
            .map(|bytes| {
                bytes
                    .try_into()
                    .map(RevisionId::from_bytes)
                    .map_err(|_| Violation::Harness("unrooted revision"))
            })
            .collect()
    }

    fn fault_connection(&self, path: &Path) -> Result<rusqlite::Connection, Violation> {
        faults::raw_store(path, &self.key, GROUP).map_err(|_| Violation::Harness("fault open"))
    }

    fn fault_op(
        &mut self,
        slot: usize,
        op: FaultOp,
        prepared: Option<(usize, End)>,
    ) -> Result<Result<(), String>, Violation> {
        Ok(match op {
            FaultOp::Join { target } => self.join(slot_index(target))?,
            FaultOp::RevokeInvitation { target } => {
                let Some(invitation) = self.slots[slot_index(target)].invitation.as_ref() else {
                    return Ok(Ok(()));
                };
                let id = invitation.id;
                let expires_at = invitation.expires_at;
                match self
                    .owner_mut()?
                    .access_mut()
                    .and_then(|grant| grant.cancel_invitation(id))
                {
                    Ok(()) => {
                        // A request it was bound to was refused: its joiner,
                        // whom the owner answered, hears so from the marker
                        // until its own clock tells it.
                        let target = &mut self.slots[slot_index(target)];
                        if target.bound_at.is_some() {
                            if let Some(invitation) = target.invitation.as_mut() {
                                invitation.marker_until = Some(
                                    expires_at
                                        + vor_vault::pairing::BOUND_INVITATION_LIFETIME.as_secs(),
                                );
                            }
                        }
                        Ok(())
                    }
                    Err(error) if faults::injected(&error) => Err(error.to_string()),
                    // An admitted request's invitation ends only through its
                    // member's removal, rather than invitation cancellation.
                    Err(_) => Ok(()),
                }
            }
            FaultOp::Write { key, value } => self.write(slot, key, value)?,
            FaultOp::Approve => self.approve(1)?,
            FaultOp::RequestRemoval { target } => self.request_removal(slot, slot_index(target))?,
            FaultOp::Admit { target } => self.admit(slot_index(target))?,
            FaultOp::Refresh => self.refresh(slot)?,
            FaultOp::RemoveOld { key } => self.remove_old(key % KEYS)?,
            FaultOp::Erase { key, whole } => self.erase(slot, key % KEYS, whole)?,
            FaultOp::Connect { member } => self.connect(slot_index(member), OWNER)?,
            FaultOp::Deliver { .. }
            | FaultOp::Acknowledge { .. }
            | FaultOp::FinishTransfer { .. } => {
                let Some((index, end)) = prepared else {
                    return Ok(Ok(()));
                };
                let Some(item) = self.links[index].link.side(end).queue.pop_front() else {
                    return Err(Violation::Harness("prepared frame"));
                };
                let (a, b) = (self.links[index].a, self.links[index].b);
                let carried = self.carry(index, end, &item)?;
                // A sweep finishes once both directions closed: carry what
                // this side still sends, its close last.
                if carried.is_err() || !matches!(op, FaultOp::FinishTransfer { .. }) {
                    return Ok(carried);
                }
                let own = end.other();
                while let Some(index) = self.link_index(a, b) {
                    let Some(item) = self.links[index].link.side(own).queue.pop_front() else {
                        break;
                    };
                    let carried = self.carry(index, own, &item)?;
                    if carried.is_err() {
                        return Ok(carried);
                    }
                }
                carried
            }
        })
    }

    /// Where a delivery fault lands: the frame it delivers, made ready
    /// before the fault is armed. `None` when there is nothing to deliver.
    fn prepare_fault(
        &mut self,
        slot: usize,
        op: FaultOp,
    ) -> Result<Option<(usize, End)>, Violation> {
        match op {
            FaultOp::Deliver { pick } => self.prepare(slot, None, pick, |item, _| {
                matches!(item, Item::Frame(frame) if matches!(**frame,
                    PeerFrame::Data(_)
                    | PeerFrame::Fragment(vor_vault::connection::frame::Fragment::Last(_))))
            }),
            FaultOp::Acknowledge { member } => {
                self.prepare(OWNER, Some(slot_index(member)), 0, |item, commit| {
                    commit.is_some()
                        && matches!(item, Item::Frame(frame) if matches!(**frame, PeerFrame::Progress(_)))
                })
            }
            // The last frame closes the direction, the last thing a
            // sweep reads before it records the finished exchange.
            FaultOp::FinishTransfer { member } => {
                self.transfer(slot, slot_index(member))?;
                self.prepare(slot, Some(slot_index(member)), 0, |item, _| {
                    matches!(item, Item::Last(_))
                })
            }
            _ => Ok(None),
        }
    }

    fn fault(
        &mut self,
        slot: usize,
        point: FaultPoint,
        abort: bool,
        op: FaultOp,
    ) -> Result<(), Violation> {
        if let FaultOp::Join { target } = op {
            return self.fault_join(slot_index(target), point, abort);
        }
        let slot = if matches!(
            op,
            FaultOp::Approve
                | FaultOp::RevokeInvitation { .. }
                | FaultOp::Admit { .. }
                | FaultOp::Connect { .. }
                | FaultOp::Acknowledge { .. }
        ) {
            OWNER
        } else {
            slot
        };
        if self.slots[slot].vault.is_none() {
            return Ok(());
        }
        let prepared = self.prepare_fault(slot, op)?;
        if matches!(
            op,
            FaultOp::Deliver { .. } | FaultOp::Acknowledge { .. } | FaultOp::FinishTransfer { .. }
        ) && prepared.is_none()
        {
            return Ok(());
        }
        let peer = prepared.map(|(index, end)| self.end_slot(index, end));
        let queues = match op {
            FaultOp::Admit { .. } => Queues::None,
            FaultOp::Approve => Queues::AllButGeneration,
            _ => Queues::All,
        };
        let before = self.durable_digest(slot, queues)?;
        let connection = self.fault_connection(&self.slots[slot].path.clone())?;
        point
            .arm(&connection)
            .map_err(|_| Violation::Harness("install trigger"))?;
        let outcome = self.fault_op(slot, op, prepared)?;
        point
            .disarm(&connection)
            .map_err(|_| Violation::Harness("drop trigger"))?;
        if abort {
            self.restart(slot)?;
        }
        if outcome.is_ok() {
            return Ok(());
        }
        self.faults_fired += 1;
        self.fired.push(point);
        if self.durable_digest(slot, queues)? != before {
            return Err(Violation::NotAtomic { slot, point });
        }
        // A failed delivery ended its connection; the retry is a new one,
        // which resumes from what the last one acknowledged and delivers
        // the same kind of frame.
        let retry = match peer {
            Some(peer) => {
                self.transfer(peer, slot)?;
                let again = self.prepare_fault(slot, op)?;
                if again.is_none() {
                    return Ok(());
                }
                again
            }
            None => None,
        };
        match self.fault_op(slot, op, retry)? {
            Ok(()) => Ok(()),
            Err(_) => Err(Violation::NotRetryable { slot, point }),
        }
    }

    /// Per-step invariants that need to observe state transitions.
    fn audit(&mut self) -> Result<(), Violation> {
        self.settle_copies();
        let pruned = self.pruned_by(OWNER)?;
        let ever_members: BTreeSet<DeviceKey> =
            self.members_at.values().flatten().copied().collect();
        for index in 0..self.slots.len() {
            let Some(vault) = self.slots[index].vault.as_ref() else {
                continue;
            };
            let epoch = vault.epoch().get();
            if epoch < self.slots[index].last_epoch {
                return Err(Violation::EpochRegressed { slot: index });
            }
            let device = self.slots[index]
                .device
                .ok_or(Violation::Harness("device"))?;
            // Only the owner's home signs for every device: the oracle
            // trusts the owner's prune records alone. What any other home
            // plans, its root signs nothing of.
            if Some(device) != self.slots[OWNER].device && self.home_signs(index) {
                return Err(Violation::MemberHoldsAuthority { slot: index });
            }
            let members = self
                .members_of(index, epoch)?
                .ok_or(Violation::UnknownEpoch { slot: index })?;
            if !members.contains(&device) {
                return Err(Violation::AppliedOwnRemoval { slot: index });
            }
            let membership = vault
                .membership_view()
                .map_err(|_| Violation::AccessLost { slot: index })?;
            let view: BTreeSet<_> = membership
                .members
                .iter()
                .map(|member| member.device)
                .collect();

            if view != *members {
                return Err(Violation::MembershipDisagrees { slot: index });
            }
            vault
                .access()
                .map_err(|_| Violation::AccessLost { slot: index })?;
            let connection = self.fault_connection(&self.slots[index].path)?;
            let (versions, history) = self.entry_reads(index, &connection)?;
            self.check_contributions(index, &versions)?;
            // Every version a device keeps is by a device that was a member
            // at some epoch, as the owner recorded each roster.
            if history
                .iter()
                .any(|version| !ever_members.contains(&version.author()))
            {
                return Err(Violation::UnauthorizedWrite { slot: index });
            }
            let shown: BTreeSet<RevisionId> = versions.iter().map(EntryVersion::revision).collect();
            let keeps: BTreeSet<RevisionId> = history.iter().map(EntryVersion::revision).collect();
            self.check_erasures(index, &keeps)?;
            let erased = self.erased_in(index)?;
            // Every version a device kept stays in its history: only one the
            // owner pruned, a Byzantine member's versions past the
            // per-author bound, and a version that named something the
            // device lacked, may go. Healing brings back every honest one
            // (`check_convergence`).
            let unrooted = &self.slots[index].unrooted;
            let mut released = Vec::new();
            for (revision, old) in &self.slots[index].held {
                if keeps.contains(revision)
                    || pruned.contains(revision)
                    || erased.contains(revision)
                    || self.displaceable(old)
                {
                    continue;
                }
                if !unrooted.contains(revision) {
                    return Err(Violation::VersionLost { slot: index });
                }
                released.push(*revision);
            }
            let mut unrooted = Self::unrooted_of(&connection)?;
            unrooted.extend(released);
            let entry = &mut self.slots[index];
            entry.unrooted = unrooted;
            entry.last_epoch = epoch;
            entry.visible = shown;
            for version in history {
                entry.held.insert(version.revision(), version);
            }
        }
        self.check_evidence()?;
        self.follow_rotations()?;
        self.check_captures()?;
        self.check_catch_up_record()?;
        self.check_invitations()?;
        self.check_reachability()?;
        self.track_publication()?;
        let branches = self.branches()?;
        let addresses = Addresses::of(&self.slots);
        self.check_switch_reachability(&addresses)?;
        let learned = self.learned(&addresses);
        Self::record_addresses(&addresses, &branches, &mut self.address_epochs);
        let boundaries = self.check_epoch_boundaries(&addresses);
        drop(addresses);
        self.cache_addresses(learned);
        boundaries?;
        self.check_frozen()?;
        self.check_copies()
    }

    /// Record the epoch of every address a device hosts now, and of every
    /// address a member other than the owner dials, which is at its epoch,
    /// each with the branch of the device that hosts or dials it.
    fn record_addresses(
        addresses: &Addresses,
        branches: &[Option<usize>],
        address_epochs: &mut BTreeMap<OnionAddress, (u64, usize)>,
    ) {
        for (index, (slot, &branch)) in addresses.slots.iter().zip(branches).enumerate() {
            let (Some(vault), Some(branch)) = (&slot.vault, branch) else {
                continue;
            };
            for (address, _, served) in addresses.served(index) {
                if let vor_vault::plan::Served::Generation(generation) = served {
                    address_epochs
                        .entry(*address)
                        .or_insert((generation.started_at().get(), branch));
                }
            }
            if index == OWNER {
                continue;
            }
            // A member's first candidate is the address in its own generation.
            let Ok(generation) = vault.access().and_then(|grant| grant.address_generation()) else {
                continue;
            };
            for device in addresses.slots.iter().filter_map(|other| other.device) {
                if let Some(address) = addresses.candidates(index, device).first() {
                    address_epochs
                        .entry(*address)
                        .or_insert((generation.started_at().get(), branch));
                }
            }
        }
    }

    /// The first epoch after `slot` joined whose roster, in the history of
    /// `authority`, lacks it.
    fn removed_at(&self, slot: usize, authority: usize) -> Result<Option<u64>, Violation> {
        let Some(device) = self.slots[slot].device else {
            return Ok(None);
        };
        let epochs: BTreeSet<u64> = self
            .members_at
            .keys()
            .chain(
                self.copies
                    .rosters
                    .keys()
                    .filter(|(copy, _)| *copy == authority)
                    .map(|(_, epoch)| epoch),
            )
            .copied()
            .filter(|epoch| *epoch >= self.slots[slot].joined_epoch)
            .collect();
        for epoch in epochs {
            if self
                .roster_in(authority, epoch)?
                .is_some_and(|members| !members.contains(&device))
            {
                return Ok(Some(epoch));
            }
        }
        Ok(None)
    }

    /// R6: the epoch a device joined at and the epoch it was removed at
    /// bound every address it knows from either side. A device that joined
    /// at J computes, hosts and dials no address of a generation before the
    /// one current at J; a device removed at R in one history knows none of
    /// that history's addresses of R or later. No restricted service of the
    /// owner admits a joiner in a generation before its join's or a device
    /// the owner removed at all.
    fn check_epoch_boundaries(&self, addresses: &Addresses) -> Result<(), Violation> {
        for (index, slot) in self.slots.iter().enumerate() {
            if slot.vault.is_none() || index == OWNER {
                continue;
            }
            let joined = self.generation_of(slot.joined_epoch);
            let known = self.computable(addresses, index).into_iter().chain(
                addresses
                    .served(index)
                    .iter()
                    .map(|(address, _, _)| *address),
            );
            for address in known {
                let Some(&(epoch, branch)) = self.address_epochs.get(&address) else {
                    continue;
                };
                if epoch < joined {
                    return Err(Violation::PreJoinAddress { slot: index });
                }
                let removed = self.removed_at(index, branch)?;
                if removed.is_some_and(|removed| epoch >= removed) {
                    return Err(Violation::PostRemovalAddress { slot: index });
                }
            }
            let key = addresses
                .discovery(index)
                .ok_or(Violation::Harness("discovery"))?;
            let removed = self.removed_at(index, OWNER)?;
            for (_, discovery, served) in addresses.served(OWNER) {
                let (
                    vor_vault::plan::Served::Generation(generation),
                    vor_crypto::onion::Discovery::Restricted(_),
                ) = (*served, discovery)
                else {
                    continue;
                };
                let epoch = generation.started_at().get();
                if !discovery.admits(&key) {
                    continue;
                }
                if removed.is_some() {
                    return Err(Violation::PostRemovalAddress { slot: index });
                }
                if epoch < joined {
                    return Err(Violation::PreJoinAddress { slot: index });
                }
            }
        }
        Ok(())
    }

    /// R4 and L3 against the reference model: the owner's record names only
    /// current members other than itself below its epoch (L1), equals the
    /// floors the model derived, and retains exactly the epochs from the
    /// lowest floor up to its own (L2); every honest current member on the
    /// owner's history has its model floor or the one after as its durable
    /// epoch, or the owner's epoch when the model keeps no floor (L3).
    fn check_catch_up_record(&self) -> Result<(), Violation> {
        let Some(owner) = self.slots[OWNER].vault.as_ref() else {
            return Ok(());
        };
        let epoch = owner.epoch().get();
        if self.model.epoch != epoch {
            return Err(Violation::Harness("model behind the owner"));
        }
        let members = self
            .members_at
            .get(&epoch)
            .ok_or(Violation::UnknownEpoch { slot: OWNER })?;
        let connection = self.fault_connection(&self.slots[OWNER].path)?;
        let recorded: BTreeMap<DeviceKey, u64> = connection
            .prepare("SELECT device, floor FROM lagging_members")
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| {
                        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, u64>(1)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(|_| Violation::Harness("lagging rows"))?
            .into_iter()
            .map(|(device, floor)| {
                <[u8; 32]>::try_from(device.as_slice())
                    .map(|device| (DeviceKey::from_bytes(&(device)).unwrap(), floor))
                    .map_err(|_| Violation::LaggingRecord)
            })
            .collect::<Result<_, _>>()?;
        if recorded.iter().any(|(device, floor)| {
            !members.contains(device)
                || Some(*device) == self.slots[OWNER].device
                || *floor >= epoch
        }) {
            return Err(Violation::LaggingRecord);
        }
        if recorded != self.model.floors {
            return Err(Violation::FloorRecord);
        }
        let retained: Vec<u64> = connection
            .prepare("SELECT epoch FROM retained_epochs ORDER BY epoch")
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()
            })
            .map_err(|_| Violation::Harness("retained rows"))?;
        let expected: Vec<u64> = match self.model.floors.values().min() {
            Some(lowest) => (*lowest..epoch).collect(),
            None => Vec::new(),
        };
        if retained != expected {
            return Err(Violation::RetainedEpochs);
        }
        for (index, slot) in self.slots.iter().enumerate() {
            let (Some(vault), Some(device)) = (&slot.vault, slot.device) else {
                continue;
            };
            let durable = self.durable_epoch(index)?;
            if durable != vault.epoch().get() {
                return Err(Violation::AdvertisedUndurable { slot: index });
            }
            // A member that applied a commit of another copy of the owner's
            // device follows that copy's history, which the owner's record
            // never describes (DESIGN.md#the-committers-device-twice).
            if index == OWNER
                || !members.contains(&device)
                || self.malicious.contains(&index)
                || self.copied_member(index)
                || !self.follows(index, OWNER)?
            {
                continue;
            }
            let allowed = match self.model.floors.get(&device) {
                Some(floor) => durable == *floor || durable == floor + 1,
                None => durable == epoch,
            };
            if !allowed {
                return Err(Violation::BeyondFloor { slot: index });
            }
        }
        Ok(())
    }

    /// An invitation's address ends once the owner admitted its joiner as a
    /// member or the joiner left the roster, an unused one at its expiry and
    /// a bound one at the bound lifetime, leaving no marker: the joiner's own
    /// clock tells it. One the owner cancelled after binding keeps its
    /// marker, answering its joiner that it ended, until that joiner's own
    /// clock can tell it; no new invitation takes its place.
    fn check_invitations(&self) -> Result<(), Violation> {
        let Some(owner) = &self.slots[OWNER].vault else {
            return Ok(());
        };
        let hosted: BTreeSet<Served> = vor_test_fixtures::served(owner)
            .into_iter()
            .map(|(_, _, served)| served)
            .collect();
        let now = self.slots[OWNER].clock.now().as_secs();
        for (index, slot) in self.slots.iter().enumerate() {
            let Some(invitation) = &slot.invitation else {
                continue;
            };
            let lifetime = vor_vault::pairing::BOUND_INVITATION_LIFETIME.as_secs();
            let lapsed = match slot.bound_at {
                None => now >= invitation.expires_at,
                Some(bound) => now >= bound + lifetime,
            };
            let ended = slot.met_owner || (slot.device.is_some() && self.removed(index)) || lapsed;
            let served = hosted.contains(&Served::Invitation(invitation.id));
            if ended && served {
                return Err(Violation::InvitationLeft { slot: index });
            }
            if invitation.marker_until.is_some_and(|until| now < until) && !served {
                return Err(Violation::MarkerEvicted { slot: index });
            }
        }
        Ok(())
    }

    fn heal(&mut self) -> Result<(), Violation> {
        self.cut.clear();
        self.offline.clear();
        self.apply_partitions();
        self.align_clocks()?;
        self.flush()?;
        let mut previous = None;
        let mut day_passed = false;
        for _ in 0..HEAL_ROUNDS {
            if let Err(_fault) = self.approve(usize::MAX)? {
                return Err(Violation::Harness("fault outside fault step"));
            }
            self.prune_due()?;
            self.settle_refreshes(&mut day_passed)?;
            for slot in 1..self.slots.len() {
                if self.join(slot)?.is_err() {
                    return Err(Violation::Harness("fault outside fault step"));
                }
            }
            self.audit()?;
            for from in 0..self.slots.len() {
                for to in 0..self.slots.len() {
                    if !self.in_sync(from, to) {
                        self.sync_pair(OWNER, from)?;
                        self.sync_pair(OWNER, to)?;
                        self.audit()?;
                        self.sync_pair(from, to)?;
                        self.audit()?;
                    }
                }
            }
            let digest = self.devices_digest();
            if previous == Some(digest) {
                break;
            }
            previous = Some(digest);
        }
        for slot in 0..self.slots.len() {
            self.restart(slot)?;
        }
        self.audit()?;
        for slot in 0..self.slots.len() {
            self.publish(slot);
        }
        self.audit()?;
        self.check_convergence()?;
        for (slot, entry) in self.slots.iter().enumerate() {
            if self.removed(slot) || self.frozen(slot) {
                continue;
            }
            if entry.vault.as_ref().is_some_and(awaiting_keys) {
                return Err(Violation::AccessLost { slot });
            }
        }
        self.check_approved_prunes()?;
        self.settle_switches()?;
        self.check_copies_settled()?;
        let owner = self.owner()?;
        // A frozen owner catches no one up again.
        let left = !self.frozen(OWNER)
            && (!owner
                .access()
                .and_then(|grant| grant.lagging_members())
                .map_err(|_| Violation::AccessLost { slot: OWNER })?
                .is_empty()
                || owner
                    .access()
                    .and_then(|grant| grant.service_plan())
                    .is_ok_and(|plan| {
                        plan.catch_up().is_some_and(|previous| !previous.is_empty())
                    }));
        let mut moving = false;
        for (index, slot) in self.slots.iter().enumerate() {
            if self.removed(index) || self.frozen(index) {
                continue;
            }
            let switching = slot.vault.as_ref().is_some_and(|vault| {
                vault
                    .access()
                    .and_then(|grant| grant.service_plan())
                    .is_ok_and(|plan| !matches!(plan.switch(), Switch::Settled))
            });
            // A copy older than a removal its twin already followed
            // computes no address anyone still answers, like a removed
            // device (DESIGN.md#a-copied-device).
            let cut_off = || -> Result<bool, Violation> {
                let members = self.owner_view(self.branch(index)?)?.members;
                Ok(!self.reaches_member(index, &members))
            };
            if switching && !(self.copied_member(index) && cut_off()?) {
                moving = true;
            }
        }
        if left || moving {
            return Err(Violation::CatchUpLeft);
        }
        Ok(())
    }

    /// Every prune record a device holds is one the owner approved, and
    /// once the world healed, no honest device keeps a version the owner
    /// approved pruning: what is due leaves every device once approved,
    /// and only then.
    fn check_approved_prunes(&self) -> Result<(), Violation> {
        if self.frozen(OWNER) {
            return Ok(());
        }
        let approved = self.pruned_by(OWNER)?;
        for slot in 0..self.slots.len() {
            if self.removed(slot) || self.frozen(slot) || self.copied_member(slot) {
                continue;
            }
            let Some(vault) = self.slots[slot].vault.as_ref() else {
                continue;
            };
            if !self.pruned_by(slot)?.is_subset(&approved) {
                return Err(Violation::PrunedUnapproved { slot });
            }
            if !vault
                .access_level()
                .is_ok_and(vor_core::vault::AccessLevel::reads)
            {
                continue;
            }
            let kept = kept(vault).map_err(|_| Violation::AccessLost { slot })?;
            if kept
                .iter()
                .any(|version| approved.contains(&version.revision()))
            {
                return Err(Violation::ApprovedPruneKept { slot });
            }
        }
        Ok(())
    }

    /// Two readable devices at the same epoch with equal entries and empty
    /// membership queues have nothing to exchange.
    fn in_sync(&self, from: usize, to: usize) -> bool {
        if from == to || self.slots[to].vault.is_none() {
            return true;
        }
        // A member the owner still records as lagging has a meeting to make,
        // whatever epoch it holds.
        let recorded = |member: usize| {
            self.slots[member]
                .device
                .is_some_and(|device| self.model.floors.contains_key(&device))
        };
        if (from == OWNER && recorded(to)) || (to == OWNER && recorded(from)) {
            return false;
        }
        let state = |slot: usize| {
            let vault = self.slots[slot].vault.as_ref()?;
            if awaiting_keys(vault) {
                return None;
            }
            let pending = vault
                .access()
                .and_then(|grant| grant.pending_membership())
                .ok()?;
            if !pending.is_empty() {
                return None;
            }
            Some((vault.epoch().get(), &self.slots[slot].visible))
        };
        match (state(from), state(to)) {
            (Some(source), Some(target)) => source == target,
            _ => false,
        }
    }

    /// Devices the owner's history never brings to `epoch`: one that follows
    /// another copy of the owner's device meets it only to freeze, and one
    /// whose membership froze behind the owner keeps syncing at its own epoch.
    fn apart_from_owner(&self, epoch: u64) -> Result<BTreeSet<usize>, Violation> {
        let mut apart = BTreeSet::new();
        for index in 0..self.slots.len() {
            let Some(vault) = &self.slots[index].vault else {
                continue;
            };
            if !self.follows(index, OWNER)? || (self.frozen(index) && vault.epoch().get() != epoch)
            {
                apart.insert(index);
            }
        }
        Ok(apart)
    }

    /// The roster, current versions, whole history and pruned revisions of
    /// `authority`, a running instance of the owner's device, at its epoch.
    fn owner_view(&self, authority: usize) -> Result<OwnerView, Violation> {
        let owner = self.slots[authority]
            .vault
            .as_ref()
            .ok_or(Violation::Harness("owner absent"))?;
        let lost = |_| Violation::AccessLost { slot: authority };
        let by_revision = |versions: Vec<EntryVersion>| {
            versions
                .into_iter()
                .map(|version| (version.revision(), version))
                .collect()
        };
        Ok(OwnerView {
            authority,
            epoch: owner.epoch().get(),
            members: self
                .roster_in(authority, owner.epoch().get())?
                .ok_or(Violation::UnknownEpoch { slot: authority })?
                .clone(),
            current: by_revision(current(owner).map_err(lost)?),
            kept: by_revision(kept(owner).map_err(lost)?),
            pruned: self.pruned_by(authority)?,
        })
    }

    /// The versions read-only member `slot` received while their author was
    /// a member, that the owner never kept and that no member of the owner's
    /// history able to relay keeps: a device the owner removed, or a modified client that sent
    /// them to this member alone. Every device refuses entries from a
    /// read-only member (DESIGN.md#evidence-against-a-member), so these stay
    /// on that member alone.
    fn stranded(
        &self,
        slot: usize,
        owner: &OwnerView,
    ) -> Result<BTreeMap<RevisionId, EntryVersion>, Violation> {
        let mut stranded = BTreeMap::new();
        let Some(vault) = &self.slots[slot].vault else {
            return Ok(stranded);
        };
        if self.slots[slot].access != MemberAccess::ReadOnly {
            return Ok(stranded);
        }
        let lost = |_| Violation::AccessLost { slot };
        let access = vault.access().map_err(lost)?;
        for row in access.directory().map_err(lost)? {
            for version in access.history(row.name()).map_err(lost)?.versions {
                if version.arrival == vor_core::vault::Arrival::WhileMember
                    && !owner.kept.contains_key(&version.revision)
                    && !owner.pruned.contains(&version.revision)
                {
                    stranded.insert(
                        version.revision,
                        access.reveal(version.revision).map_err(lost)?,
                    );
                }
            }
        }
        if stranded.is_empty() {
            return Ok(stranded);
        }
        for (index, other) in self.slots.iter().enumerate() {
            let (Some(vault), Some(device)) = (&other.vault, other.device) else {
                continue;
            };
            // A copied device's holdings reach the owner's history only by
            // a meeting that put them in `owner.kept`; a copy never vouches.
            if other.access == MemberAccess::ReadOnly
                || !owner.members.contains(&device)
                || self.branch(index)? != owner.authority
                || self.copied_member(index)
                || self.owner_copy(index)
            {
                continue;
            }
            for version in kept(vault).map_err(|_| Violation::AccessLost { slot: index })? {
                stranded.remove(&version.revision());
            }
        }
        Ok(stranded)
    }

    /// What member `slot` at the owner's epoch shows and keeps: the owner's
    /// view, with the versions only it holds (`stranded`) added to its
    /// history and shown wherever no version names them, and the owner's
    /// versions they name superseded.
    fn expected_view(&self, slot: usize, owner: &OwnerView) -> Result<ExpectedView, Violation> {
        let stranded = self.stranded(slot, owner)?;
        let erased = self.erased_in(slot)?;
        let by_stranded = named(stranded.values());
        let by_any = named(owner.kept.values().chain(stranded.values()));
        let shown = |version: &&EntryVersion, named: &BTreeSet<(RevisionId, DeviceKey)>| {
            !named.contains(&(version.revision(), version.author()))
        };
        Ok(ExpectedView {
            current: owner
                .current
                .values()
                .filter(|version| shown(version, &by_stranded))
                .chain(stranded.values().filter(|version| shown(version, &by_any)))
                .map(EntryVersion::revision)
                .filter(|revision| !erased.contains(revision))
                .collect(),
            history: owner
                .kept
                .keys()
                .chain(stranded.keys())
                .filter(|revision| !erased.contains(revision))
                .copied()
                .collect(),
        })
    }

    fn check_convergence(&self) -> Result<(), Violation> {
        let view = self.owner_view(OWNER)?;
        let (epoch, members, pruned) = (view.epoch, &view.members, &view.pruned);
        let elsewhere = self.apart_from_owner(epoch)?;
        for (index, slot) in self.slots.iter().enumerate() {
            let (Some(vault), Some(device)) = (&slot.vault, slot.device) else {
                continue;
            };
            // A removed device is never told: it keeps what it held at an
            // epoch it belonged to, which `audit` checks every step.
            if !members.contains(&device) || self.copied_member(index) || elsewhere.contains(&index)
            {
                continue;
            }
            if vault.epoch().get() != epoch {
                return Err(Violation::NotConverged { slot: index });
            }
            let revisions: BTreeSet<_> = current(vault)
                .map_err(|_| Violation::AccessLost { slot: index })?
                .iter()
                .map(EntryVersion::revision)
                .collect();
            let expected = self.expected_view(index, &view)?;
            if revisions != expected.current {
                return Err(Violation::Diverged { slot: index });
            }
            // Every device holds the owner's whole history, and a read-only
            // member also what only it holds.
            let history: BTreeSet<_> = kept(vault)
                .map_err(|_| Violation::AccessLost { slot: index })?
                .iter()
                .map(EntryVersion::revision)
                .collect();
            if history != expected.history {
                return Err(Violation::HistoryDiverged { slot: index });
            }
            let erased = self.erased_in(index)?;
            for (revision, old) in &slot.held {
                if !history.contains(revision)
                    && !pruned.contains(revision)
                    && !erased.contains(revision)
                    && !self.displaceable(old)
                {
                    return Err(Violation::NotCovered { slot: index });
                }
            }
        }
        // Queue liveness last, so an earlier convergence failure is never masked.
        for (index, slot) in self.slots.iter().enumerate() {
            let (Some(vault), Some(device)) = (&slot.vault, slot.device) else {
                continue;
            };
            // Frozen membership applies no request again.
            if !members.contains(&device)
                || self.copied_member(index)
                || elsewhere.contains(&index)
                || self.frozen(OWNER)
            {
                continue;
            }
            let pending = vault
                .access()
                .and_then(|grant| grant.pending_membership())
                .map_err(|_| Violation::AccessLost { slot: index })?;
            // Members queue a refresh whenever theirs is due as they meet
            // the owner; one queued since the owner's last batch waits for
            // its next, an interval after that batch.
            let batch_due = self.last_batch_at.is_none_or(|at| {
                self.slots[OWNER].clock.now().as_secs() >= at + KEY_REFRESH_INTERVAL_SECONDS
            });
            let waiting = |request: &&MembershipRequest| {
                matches!(request.action(), MembershipAction::Refresh(_)) && !batch_due
            };
            if let Some(request) = pending.iter().find(|request| !waiting(request)) {
                let applicable = members.contains(&request.requester())
                    && match request.action() {
                        MembershipAction::Remove(target) => {
                            members.contains(target) && self.slots[OWNER].device != Some(*target)
                        }
                        MembershipAction::Add(_) | MembershipAction::Refresh(_) => true,
                    };
                return Err(if applicable {
                    Violation::QueueStuck { slot: index }
                } else {
                    Violation::StrandedRequest { slot: index }
                });
            }
        }
        Ok(())
    }

    /// Device-visible state only: no transcript or network bookkeeping.
    fn digest_devices(&self, hash: &mut Sha256) {
        for slot in &self.slots {
            hash.update(slot.clock.now().as_secs().to_le_bytes());
            hash.update([
                u8::from(slot.bound_at.is_some()),
                u8::from(slot.joining.is_some()),
                u8::from(slot.grant.is_some()),
            ]);
            hash.update(slot.generation.to_le_bytes());
            let Some(vault) = &slot.vault else {
                hash.update([0]);
                continue;
            };
            hash.update(vault.epoch().get().to_le_bytes());
            for revision in &slot.visible {
                hash.update(revision.as_bytes());
            }
            if let Ok(pending) = vault.access().and_then(|grant| grant.pending_membership()) {
                for request in pending {
                    hash.update(id_bytes(request.id()));
                }
            }
        }
    }

    fn devices_digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        self.digest_devices(&mut hash);
        if let Some(Ok(lagging)) = self.slots[OWNER]
            .vault
            .as_ref()
            .map(|vault| vault.access().and_then(|access| access.lagging_members()))
        {
            for member in lagging {
                hash.update(member.device.as_bytes());
                hash.update(member.floor.get().to_le_bytes());
            }
        }
        hash.finalize().into()
    }

    /// Faults of the network between devices, not of any device.
    fn network_fault(&mut self, action: Action) -> Result<(), Violation> {
        match action {
            Action::Duplicate { pick } => {
                if let Some((index, end)) = self.pick(pick)? {
                    let duplicate = match self.links[index].link.side(end).queue.front() {
                        Some(Item::Frame(frame)) => Some(Item::Frame(Box::new(copy(frame)))),
                        _ => None,
                    };
                    if let Some(item) = duplicate {
                        if self.carry(index, end, &item)?.is_err() {
                            return Err(Violation::Harness("fault outside fault step"));
                        }
                    }
                }
            }
            Action::Drop { pick } => {
                if let Some((index, end)) = self.pick(pick)? {
                    self.links[index].link.side(end).queue.pop_front();
                }
            }
            Action::Hold { pick } => {
                if let Some((index, end)) = self.pick(pick)? {
                    let queue = &mut self.links[index].link.side(end).queue;
                    if queue.len() >= 2 {
                        queue.swap(0, 1);
                    }
                }
            }
            Action::ReleaseAll => self.flush()?,
            Action::Sever { pick } => {
                if !self.links.is_empty() {
                    let index = usize::from(pick) % self.links.len();
                    self.links.remove(index);
                }
            }
            Action::Partition { from, to } | Action::Reconnect { from, to } => {
                let pair = (from % SLOTS, to % SLOTS);
                if matches!(action, Action::Partition { .. }) {
                    self.cut.insert(pair);
                } else {
                    self.cut.remove(&pair);
                }
                self.apply_partitions();
            }
            Action::Offline { slot } => {
                self.offline.insert(slot % SLOTS);
                self.apply_partitions();
            }
            Action::Online { slot } => {
                self.offline.remove(&(slot % SLOTS));
                self.apply_partitions();
            }
            _ => return Err(Violation::Harness("not a network fault")),
        }
        Ok(())
    }

    fn execute(&mut self, action: Action) -> Result<(), Violation> {
        match action {
            Action::Write { slot, key, value } => {
                outside_fault_step(self.write(slot_index(slot), key % KEYS, value)?)?;
            }
            Action::WriteChain { slot, key, count } => {
                for index in 0..count {
                    outside_fault_step(self.write(slot_index(slot), key % KEYS, Some(index))?)?;
                    self.audit()?;
                }
            }
            Action::Resolve { slot, key, pick } => {
                self.resolve(slot_index(slot), key % KEYS, pick)?;
            }
            Action::Restart { slot } => self.restart(slot_index(slot))?,
            Action::Transfer { from, to } => self.transfer(slot_index(from), slot_index(to))?,
            Action::KeysOnly { slot } => self.keys_only(slot_index(slot))?,
            Action::Connect { from, to } => {
                outside_fault_step(self.connect(slot_index(from), slot_index(to))?)?;
            }
            Action::Probe { slot } => self.probe(slot_index(slot))?,
            Action::Publish { slot } => self.publish(slot_index(slot)),
            Action::Deliver { pick } => outside_fault_step(self.deliver(pick)?)?,
            Action::Duplicate { .. }
            | Action::Drop { .. }
            | Action::Hold { .. }
            | Action::ReleaseAll
            | Action::Sever { .. }
            | Action::Partition { .. }
            | Action::Reconnect { .. }
            | Action::Offline { .. }
            | Action::Online { .. } => self.network_fault(action)?,
            Action::AdvanceClock { slot, seconds } => {
                // A clock that cannot move further stays where it is.
                self.pass(slot_index(slot), Duration::from_secs(seconds.into()));
            }
            Action::RewindClock { slot, seconds } => {
                self.slots[slot_index(slot)]
                    .clock
                    .rewind(Duration::from_secs(seconds.into()));
            }
            Action::Admit { slot } => outside_fault_step(self.admit(slot_index(slot))?)?,
            Action::Join { slot } => outside_fault_step(self.join(slot_index(slot))?)?,
            Action::RequestRemoval { requester, target } => outside_fault_step(
                self.request_removal(slot_index(requester), slot_index(target))?,
            )?,
            Action::Approve => outside_fault_step(self.approve(usize::MAX)?)?,
            Action::UnrecordedEdit {
                holder,
                writer,
                key,
            } => self.unrecorded_edit(holder, writer, key)?,
            Action::Backdate {
                removed,
                colluder,
                key,
            } => self.backdate(slot_index(removed), slot_index(colluder), key % KEYS)?,
            Action::Forge {
                forger,
                author,
                key,
            } => {
                self.forge(slot_index(forger), slot_index(author), key % KEYS)?;
            }
            Action::Reincarnate { slot } => self.reincarnate(slot_index(slot)),
            Action::AdmitContributor { slot } => {
                outside_fault_step(self.admit_contributor(slot_index(slot))?)?;
            }
            Action::Overreach { contributor, key } => {
                self.overreach(slot_index(contributor), key % KEYS)?;
            }
            Action::RemoveOld { key } => outside_fault_step(self.remove_old(key % KEYS)?)?,
            Action::LimitVersions { limit } => self.limit_versions(limit)?,
            Action::Erase { slot, key, whole } => {
                outside_fault_step(self.erase(slot_index(slot), key % KEYS, whole)?)?;
            }
            Action::Fault {
                slot,
                point,
                abort,
                op,
            } => self.fault(slot_index(slot), point, abort, op)?,
            Action::Refresh { slot } => outside_fault_step(self.refresh(slot_index(slot))?)?,
            Action::Capture { slot } => self.capture(slot_index(slot))?,
            Action::Byzantine { slot, to, attack } => {
                self.byzantine(slot_index(slot), slot_index(to), attack)?;
            }
            Action::Heal => self.heal()?,
            Action::Clone { slot } => self.clone_device(slot_index(slot))?,
            Action::AsCopy { copy, op } => self.as_copy(copy, op)?,
        }
        Ok(())
    }

    /// `slot` evaluates its key refresh through the real vault, which alone
    /// decides whether one is due.
    fn refresh(&mut self, slot: usize) -> Result<Result<(), String>, Violation> {
        let device = self.slots[slot].device;
        let (Some(vault), Some(device)) = (self.slots[slot].vault.as_mut(), device) else {
            return Ok(Ok(()));
        };
        match vault.refresh_keys() {
            Ok(Refreshed::NotDue | Refreshed::Frozen) => {}
            Ok(Refreshed::Queued { request }) => {
                self.output.update(id_bytes(request));
                for capture in &mut self.captures {
                    if capture.device == device {
                        capture.queued_after.insert(request);
                    }
                }
            }
            Ok(Refreshed::Committed { epoch, .. }) if self.owner_copy(slot) => {
                self.output.update(epoch.get().to_le_bytes());
                self.record_copy_membership(slot)?;
            }
            Ok(Refreshed::Committed { epoch, applied }) => {
                self.output.update(epoch.get().to_le_bytes());
                self.batches
                    .push((epoch.get(), applied.into_iter().collect()));
                self.last_batch_at = Some(self.slots[OWNER].clock.now().as_secs());
                self.record_owner_membership()?;
            }
            Err(error) if faults::injected(&error) => return Ok(Err(error.to_string())),
            Err(_) => {
                return Err(Violation::Unexpected {
                    slot,
                    op: "refresh",
                })
            }
        }
        Ok(Ok(()))
    }

    /// Copy `slot`'s MLS state from its store, as a thief holding its key
    /// would. At most three copies are followed.
    fn capture(&mut self, slot: usize) -> Result<(), Violation> {
        let entry = &self.slots[slot];
        let (Some(vault), Some(device)) = (&entry.vault, entry.device) else {
            return Ok(());
        };
        if self.removed(slot) || self.captures.len() >= 3 {
            return Ok(());
        }
        let before = own_refreshes(vault, device);
        let index = self.captures.len();
        let sealed = self
            .stored_sealed(slot)
            .map_err(|_| Violation::Harness("copy store"))?;
        let provider =
            vor_test_fixtures::provider(self.seed.0, &format!("capture-{index}"), &entry.clock);
        let session = faults::member_session(&self.key, &sealed, provider)
            .map_err(|_| Violation::Harness("open copy"))?;
        self.captures.push(Capture {
            slot,
            device,
            session,
            batches_seen: self.batches.len(),
            before,
            queued_after: BTreeSet::new(),
            stopped: false,
        });
        Ok(())
    }

    /// Refreshes `slot`'s device queued after a copy of it was taken,
    /// whether by its own refresh step or inside a sweep with the owner.
    fn note_refreshes(&mut self, slot: usize) {
        let (Some(vault), Some(device)) = (&self.slots[slot].vault, self.slots[slot].device) else {
            return;
        };
        if self.captures.iter().all(|capture| capture.device != device) {
            return;
        }
        let queued = own_refreshes(vault, device);
        for capture in &mut self.captures {
            if capture.device == device {
                capture
                    .queued_after
                    .extend(queued.difference(&capture.before).copied());
            }
        }
    }

    /// Every commit the owner archived after `epoch`, in order.
    fn archived_commits(&self, epoch: u64) -> Result<Vec<MembershipCommit>, Violation> {
        let connection = self.fault_connection(&self.slots[OWNER].path)?;
        let mut statement = connection
            .prepare("SELECT encoded FROM membership_commits WHERE epoch > ? ORDER BY epoch")
            .map_err(|_| Violation::Harness("archive query"))?;
        let rows = statement
            .query_map([epoch], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|_| Violation::Harness("archive rows"))?;
        rows.map(|row| {
            let encoded = row.map_err(|_| Violation::Harness("archive row"))?;
            borsh::from_slice(&encoded).map_err(|_| Violation::Harness("archived commit"))
        })
        .collect()
    }

    /// The post-compromise property. Every copy is fed every commit the owner
    /// archived, however the thief obtains them. Once a refresh commit
    /// applies a refresh its device queued after the copy, or for the owner
    /// its next refresh commit, the copy stops before it: a member's copy at
    /// exactly the epoch before, and no copy holds the epoch secrets the owner
    /// holds from then on, which every address and admission derives from.
    fn check_captures(&mut self) -> Result<(), Violation> {
        if self.slots[OWNER].vault.is_none() {
            return Ok(());
        }
        let owner_device = self.slots[OWNER].device;
        let owner_secrets = self.owner_secrets()?;
        for index in 0..self.captures.len() {
            if !self.captures[index].stopped {
                let commits = self.archived_commits(self.captures[index].session.epoch().get())?;
                let capture = &mut self.captures[index];
                for commit in commits {
                    if !apply_commit(&mut capture.session, &commit) {
                        capture.stopped = true;
                        break;
                    }
                }
            }
            let capture = &self.captures[index];
            let owners = owner_device == Some(capture.device);
            let healed = self.batches[capture.batches_seen..]
                .iter()
                .find(|(_, applied)| owners || !applied.is_disjoint(&capture.queued_after))
                .map(|(epoch, _)| *epoch);
            let Some(healed) = healed else {
                continue;
            };
            let (slot, epoch) = (capture.slot, capture.session.epoch().get());
            if epoch >= healed {
                return Err(Violation::PostCompromise { slot });
            }
            if !owners && epoch + 1 != healed {
                return Err(Violation::CaptureStalled { slot });
            }
            if capture.session.epoch_authenticator() == owner_secrets {
                return Err(Violation::PostCompromise { slot });
            }
        }
        Ok(())
    }

    /// The epoch authenticator of the owner's stored session, loaded again
    /// only when its sealed bytes changed: loading is a function of those
    /// bytes under the one master key.
    fn owner_secrets(&mut self) -> Result<Vec<u8>, Violation> {
        let sealed = self.stored_sealed(OWNER)?;
        let digest: [u8; 32] = Sha256::digest(sealed.as_bytes()).into();
        if let Some((held, secrets)) = &self.owner_secrets {
            if *held == digest {
                return Ok(secrets.clone());
            }
        }
        let secrets = self.session_of(OWNER, &sealed)?.epoch_authenticator();
        self.owner_secrets = Some((digest, secrets.clone()));
        Ok(secrets)
    }

    /// Healing settles every queued refresh: the owner declines what can no
    /// longer apply and, once a day has passed on every clock, commits the
    /// rest.
    ///
    /// Members queue a new refresh whenever theirs is due as they meet the
    /// owner, so a day passes at most once per heal (`day_passed`): what
    /// members queue after it waits for the owner's next batch.
    fn settle_refreshes(&mut self, day_passed: &mut bool) -> Result<(), Violation> {
        if self.refresh(OWNER)?.is_err() {
            return Err(Violation::Harness("fault outside fault step"));
        }
        if *day_passed {
            return Ok(());
        }
        let waiting = self
            .owner()?
            .access()
            .and_then(|grant| grant.pending_membership())
            .map_err(|_| Violation::AccessLost { slot: OWNER })?
            .iter()
            .any(|request| matches!(request.action(), MembershipAction::Refresh(_)));
        if !waiting {
            return Ok(());
        }
        *day_passed = true;
        for slot in 0..self.slots.len() {
            if !self.pass(slot, Duration::from_secs(KEY_REFRESH_INTERVAL_SECONDS)) {
                return Err(Violation::Harness("clock"));
            }
        }
        if self.refresh(OWNER)?.is_err() {
            return Err(Violation::Harness("fault outside fault step"));
        }
        self.audit()
    }
}

impl World for Sim {
    type Action = Action;
    type Violation = Violation;

    fn step(&mut self, action: &Action) -> Result<(), Violation> {
        // A panic is a finding like any violation: recorded, shrunk, replayed.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.execute(*action)?;
            self.audit()
        }))
        .unwrap_or(Err(Violation::Panicked))
    }

    /// No device ever holds an epoch whose roster leaves it out.
    fn check(&self) -> Result<(), Violation> {
        for (index, slot) in self.slots.iter().enumerate() {
            let (Some(vault), Some(device)) = (&slot.vault, slot.device) else {
                continue;
            };
            if self
                .members_of(index, vault.epoch().get())?
                .is_some_and(|members| !members.contains(&device))
            {
                return Err(Violation::AppliedOwnRemoval { slot: index });
            }
        }
        Ok(())
    }

    fn observe(&self) -> vor_sim::StateDigest {
        let mut hash = self.output.clone();
        self.digest_devices(&mut hash);
        for link in &self.links {
            hash.update([slot_byte(link.a), slot_byte(link.b)]);
            for side in [&link.link.a, &link.link.b] {
                hash.update((side.queue.len() as u64).to_le_bytes());
                for item in &side.queue {
                    match item {
                        Item::Frame(frame) => hash.update(frame.encode().unwrap_or_default()),
                        Item::Bytes(bytes) => hash.update(bytes),
                        Item::Last(frame) => {
                            hash.update([0xFF]);
                            hash.update(frame.encode().unwrap_or_default());
                        }
                    }
                }
            }
        }
        for blocked in &self.cut {
            hash.update([blocked.0, blocked.1]);
        }
        for offline in &self.offline {
            hash.update([*offline]);
        }
        vor_sim::StateDigest::new(hash.finalize().into())
    }
}

/// Copies of a device: its whole vault directory running on further
/// machines, each with its own clock and endpoint and the original's MLS
/// leaf, device key, Noise key and onion keys.
const MAX_COPIES: usize = 4;
/// The slot `Sim::with_reader` admits read-only through an invitation.
const READER: u8 = 3;
const COPY_WORLD: &str = "copy_world";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CopyOp {
    Write {
        key: u8,
        value: Option<u8>,
    },
    Resolve {
        key: u8,
        pick: u8,
    },
    /// Open a connection between this copy and `peer` where one reaches the
    /// other.
    Transfer {
        peer: u8,
    },
    Connect {
        peer: u8,
    },
    /// `peer` dials this copy where it reaches it.
    Answer {
        peer: u8,
    },
    /// Deliver every waiting frame of this copy's connections in order,
    /// which carries its progress proofs to the owner.
    Flush,
    RequestRemoval {
        target: u8,
    },
    /// The copy evaluates its own key refresh.
    Refresh,
    /// A copy of the owner's device applies every removal queued on it.
    Approve,
    Restart,
    Offline,
    Online,
}

/// A device's archived commits by the epoch each entered.
type Archive = BTreeMap<u64, Vec<u8>>;

/// The state of a running instance of the owner's device that every
/// member of its history at its epoch converges to.
struct OwnerView {
    authority: usize,
    epoch: u64,
    members: BTreeSet<DeviceKey>,
    current: BTreeMap<RevisionId, EntryVersion>,
    kept: BTreeMap<RevisionId, EntryVersion>,
    pruned: BTreeSet<RevisionId>,
}

/// The revisions one member at the owner's epoch shows and keeps.
struct ExpectedView {
    current: BTreeSet<RevisionId>,
    history: BTreeSet<RevisionId>,
}

#[derive(Default)]
struct Copies {
    /// Each copy's slot and the slot it was copied from.
    of: BTreeMap<usize, usize>,
    /// Every device that runs on more than one machine.
    devices: BTreeSet<DeviceKey>,
    /// The roster each copy of the owner's device committed into, by that
    /// copy's slot and the epoch the commit entered.
    rosters: BTreeMap<(usize, u64), BTreeSet<DeviceKey>>,
    /// The epoch each device's membership froze at.
    frozen_at: BTreeMap<usize, u64>,
    /// Each open device's archived commits, by its store and epoch.
    archives: std::cell::RefCell<BTreeMap<(PathBuf, u64), Archive>>,
    /// Copies whose engine a receive ended; their connections end at the
    /// next audit.
    ended: BTreeSet<usize>,
}

/// Copy a closed vault's files: the database, its rollback journal, and its
/// state directory without the process lock.
fn copy_vault_files(from: &Path, to: &Path) -> std::io::Result<()> {
    for suffix in ["", vor_vault::disk_names::JOURNAL_SUFFIX] {
        let mut source = from.as_os_str().to_owned();
        source.push(suffix);
        let mut target = to.as_os_str().to_owned();
        target.push(suffix);
        if Path::new(&source).exists() {
            std::fs::copy(&source, &target)?;
        }
    }
    let state = vor_vault::layout::state_dir(from);
    copy_tree(
        &state,
        &vor_vault::layout::state_dir(to),
        &state.join(vor_vault::disk_names::STATE_LOCK),
    )
}

/// Copy the tree at `from` to `to`, all but the file `skip`.
fn copy_tree(from: &Path, to: &Path, skip: &Path) -> std::io::Result<()> {
    if !from.exists() {
        return Ok(());
    }
    vor_fs::create_storage_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target, skip)?;
        } else if entry.path() != skip {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

impl Sim {
    /// A world whose slot `READER` joined read-only through an owner's
    /// invitation, with every device settled at its address.
    fn with_reader(seed: Seed) -> Self {
        let mut sim = Self::founded(seed, Self::admit_reader);
        sim.settle_switches().expect("settled addresses");
        sim
    }

    fn admit_reader(&mut self) -> Result<(), Violation> {
        let index = usize::from(READER);
        let provider = self.slots[index].provider.fresh_storage();
        let attempt = vor_test_fixtures::invited_attempt(
            self.owner_mut()?,
            &vor_test_fixtures::policy(vor_core::vault::MemberAccess::ReadOnly),
            provider,
        );
        let grant = vor_test_fixtures::approved_grant(self.owner_mut()?, &attempt);
        let path = self.slots[index].path.clone();
        drop(vor_test_fixtures::install(&path, attempt, &grant));
        let sealed = self
            .stored_sealed(index)
            .map_err(|_| Violation::JoinFailed { slot: index })?;
        let entry = &mut self.slots[index];
        entry.stale = Some(sealed);
        let vault = Vault::open(
            &entry.path,
            GROUP,
            self.key.clone(),
            entry.provider.fresh_storage(),
        )
        .map_err(|_| Violation::JoinFailed { slot: index })?;
        entry.device = Some(
            vault
                .device_id()
                .map_err(|_| Violation::JoinFailed { slot: index })?,
        );
        entry.access = vor_core::vault::MemberAccess::ReadOnly;
        entry.last_epoch = vault.epoch().get();
        entry.joined_epoch = vault.epoch().get();
        entry.vault = Some(vault);
        self.record_owner_membership()
    }

    /// A member device that also runs elsewhere: its original slot and every
    /// copy. The owner's own slot stays under every audit of the owner.
    fn copied_member(&self, slot: usize) -> bool {
        slot != OWNER
            && self.slots[slot]
                .device
                .is_some_and(|device| self.copies.devices.contains(&device))
    }

    /// A copy of the owner's device.
    fn owner_copy(&self, slot: usize) -> bool {
        slot != OWNER
            && self.slots[slot].device.is_some()
            && self.slots[slot].device == self.slots[OWNER].device
    }

    /// A copy of the owner's device applies every removal queued on it, as
    /// the owner would, committing a second history of the vault.
    fn approve_as_copy(&mut self, slot: usize) -> Result<(), Violation> {
        if !self.owner_copy(slot) {
            return Ok(());
        }
        let Some(vault) = self.slots[slot].vault.as_mut() else {
            return Ok(());
        };
        let Ok(pending) = vault.access().and_then(|grant| grant.pending_membership()) else {
            return Ok(());
        };
        for request in pending {
            let (MembershipAction::Remove(_), MembershipRequestId::Removal(removal)) =
                (request.action(), request.id())
            else {
                continue;
            };
            let Some(vault) = self.slots[slot].vault.as_mut() else {
                return Ok(());
            };
            if vor_test_fixtures::approve_in(vault, &[vor_vault::approve::Ask::Removal(removal)])
                .is_ok()
            {
                self.record_copy_membership(slot)?;
            }
        }
        Ok(())
    }

    /// Record the roster copy `slot` of the owner's device holds at its
    /// epoch, which never changes once recorded.
    fn record_copy_membership(&mut self, slot: usize) -> Result<(), Violation> {
        let vault = self.slots[slot]
            .vault
            .as_ref()
            .ok_or(Violation::Harness("owner copy"))?;
        let members = vault
            .membership_view()
            .map_err(|_| Violation::Unexpected {
                slot,
                op: "membership view",
            })?
            .members
            .into_iter()
            .map(|member| member.device)
            .collect();
        match self.copies.rosters.get(&(slot, vault.epoch().get())) {
            Some(known) if *known != members => Err(Violation::MembershipDisagrees { slot }),
            _ => {
                self.copies
                    .rosters
                    .insert((slot, vault.epoch().get()), members);
                Ok(())
            }
        }
    }

    /// The running instances of the owner's device: the owner and each copy.
    fn authorities(&self) -> Vec<usize> {
        std::iter::once(OWNER)
            .chain((0..self.slots.len()).filter(|slot| self.owner_copy(*slot)))
            .collect()
    }

    /// Whether every commit `slot` archived is the one `authority` archived
    /// for that epoch.
    fn follows(&self, slot: usize, authority: usize) -> Result<bool, Violation> {
        if slot == authority {
            return Ok(true);
        }
        let made = self.commits_archived_by(authority)?;
        Ok(self
            .commits_archived_by(slot)?
            .iter()
            .all(|(epoch, commit)| made.get(epoch) == Some(commit)))
    }

    /// The roster at `epoch` of the history `slot` follows: the owner's, or
    /// that of the copy of the owner's device whose commits it holds.
    fn members_of(
        &self,
        slot: usize,
        epoch: u64,
    ) -> Result<Option<&BTreeSet<DeviceKey>>, Violation> {
        match self.followed(slot)? {
            Some(authority) => self.roster_in(authority, epoch),
            None => Ok(None),
        }
    }

    /// The running instance of the owner's device whose history `slot`
    /// follows: the owner wherever it does.
    fn followed(&self, slot: usize) -> Result<Option<usize>, Violation> {
        if self.follows(slot, OWNER)? {
            return Ok(Some(OWNER));
        }
        for authority in self.authorities() {
            if authority != OWNER && self.follows(slot, authority)? {
                return Ok(Some(authority));
            }
        }
        Ok(None)
    }

    /// Each open slot's `branch`.
    fn branches(&self) -> Result<Vec<Option<usize>>, Violation> {
        (0..self.slots.len())
            .map(|slot| {
                self.slots[slot]
                    .vault
                    .as_ref()
                    .map(|_| self.branch(slot))
                    .transpose()
            })
            .collect()
    }

    /// The history `slot`'s addresses belong to: the one it follows, or the
    /// owner's for a device that follows none, which `check_copies` reports
    /// as an `CommitterSplit`.
    fn branch(&self, slot: usize) -> Result<usize, Violation> {
        if self.authorities().len() == 1 {
            return Ok(OWNER);
        }
        Ok(self.followed(slot)?.unwrap_or(OWNER))
    }

    /// The roster at `epoch` in the history of `authority`. A copy's roster
    /// is the owner's only at an epoch the copy entered by the owner's own
    /// commit.
    fn roster_in(
        &self,
        authority: usize,
        epoch: u64,
    ) -> Result<Option<&BTreeSet<DeviceKey>>, Violation> {
        if authority == OWNER {
            return Ok(self.members_at.get(&epoch));
        }
        let shared = self.commits_archived_by(authority)?.get(&epoch)
            == self.commits_archived_by(OWNER)?.get(&epoch);
        let recorded = self.copies.rosters.get(&(authority, epoch));
        Ok(if shared {
            recorded.or_else(|| self.members_at.get(&epoch))
        } else {
            recorded
        })
    }

    /// Whether `slot`'s membership froze.
    fn frozen(&self, slot: usize) -> bool {
        self.slots[slot].vault.as_ref().is_some_and(|vault| {
            matches!(
                vault.access().and_then(|grant| grant.membership_frozen()),
                Ok(Some(_))
            )
        })
    }

    /// Only a running copy of the owner's device freezes membership, and a
    /// device whose membership froze never moves to another epoch.
    fn check_frozen(&mut self) -> Result<(), Violation> {
        let owner = self.slots[OWNER].device;
        for slot in 0..self.slots.len() {
            let Some(vault) = &self.slots[slot].vault else {
                continue;
            };
            if !self.frozen(slot) {
                continue;
            }
            if !owner.is_some_and(|owner| self.copies.devices.contains(&owner)) {
                return Err(Violation::FalseFreeze { slot });
            }
            let epoch = vault.epoch().get();
            if *self.copies.frozen_at.entry(slot).or_insert(epoch) != epoch {
                return Err(Violation::FrozenMoved { slot });
            }
        }
        Ok(())
    }

    /// Copy `slot`'s vault directory at rest onto a new machine. The
    /// original closes for the copy and opens again, as around a backup.
    fn clone_device(&mut self, slot: usize) -> Result<(), Violation> {
        if self.copies.of.len() >= MAX_COPIES || self.slots[slot].vault.is_none() {
            return Ok(());
        }
        let device = self.slots[slot]
            .device
            .ok_or(Violation::Harness("device"))?;
        let index = self.slots.len();
        let path = self.slots[slot]
            .path
            .with_file_name(format!("copy-{index}.db"));
        self.restart_around(slot, |from| copy_vault_files(from, &path))?;
        let clock = Arc::new(Clock::new(self.slots[slot].clock.now()));
        let provider = vor_test_fixtures::provider(self.seed.0, &format!("copy-{index}"), &clock);
        let vault = Vault::open(&path, GROUP, self.key.clone(), provider.fresh_storage())
            .map_err(|_| Violation::RestartFailed { slot: index })?;
        let original = &self.slots[slot];
        let copy = Slot {
            path,
            clock,
            provider,
            vault: Some(vault),
            joining: None,
            grant: None,
            bound_at: None,
            device: original.device,
            held: original.held.clone(),
            erased: original.erased.clone(),
            visible: original.visible.clone(),
            last_epoch: original.last_epoch,
            joined_epoch: original.joined_epoch,
            stale: original.stale.clone(),
            generation: 0,
            cached: original.cached.clone(),
            invitation: None,
            access: original.access,
            met_owner: original.met_owner,
            published: BTreeSet::new(),
            own: original.own,
            carried: false,
            unrooted: original.unrooted.clone(),
            reads: None,
        };
        self.slots.push(copy);
        let carried: Vec<_> = self
            .refusals
            .iter()
            .filter(|((holder, _), _)| *holder == slot)
            .map(|((_, sender), counts)| ((index, *sender), counts.clone()))
            .collect();
        self.refusals.extend(carried);
        self.copies.of.insert(index, slot);
        self.copies.devices.insert(device);
        Ok(())
    }

    /// Close `slot`, run `at_rest` on its vault path, and open it again.
    fn restart_around(
        &mut self,
        slot: usize,
        at_rest: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> Result<(), Violation> {
        self.sever(slot);
        let entry = &mut self.slots[slot];
        entry.vault = None;
        entry.published.clear();
        entry.carried = false;
        at_rest(&entry.path).map_err(|_| Violation::Harness("copy vault"))?;
        let reopened = Vault::open(
            &entry.path,
            GROUP,
            self.key.clone(),
            entry.provider.fresh_storage(),
        )
        .map_err(|_| Violation::RestartFailed { slot })?;
        entry.vault = Some(reopened);
        Ok(())
    }

    fn as_copy(&mut self, copy: u8, op: CopyOp) -> Result<(), Violation> {
        let made: Vec<usize> = self.copies.of.keys().copied().collect();
        if made.is_empty() {
            return Ok(());
        }
        let slot = made[usize::from(copy) % made.len()];
        let outside = |result: Result<(), String>| {
            result.map_err(|_| Violation::Harness("fault outside fault step"))
        };
        match op {
            CopyOp::Write { key, value } => outside(self.write(slot, key % KEYS, value)?)?,
            CopyOp::Resolve { key, pick } => self.resolve(slot, key % KEYS, pick)?,
            CopyOp::Transfer { peer } => self.transfer(slot, slot_index(peer))?,
            CopyOp::Connect { peer } => outside(self.connect(slot, slot_index(peer))?)?,
            CopyOp::Answer { peer } => self.transfer(slot_index(peer), slot)?,
            CopyOp::Flush => {
                while let Some(index) = self
                    .links
                    .iter()
                    .position(|link| link.a == slot || link.b == slot)
                {
                    self.flush_link(index)?;
                }
            }
            CopyOp::RequestRemoval { target } => {
                outside(self.request_removal(slot, slot_index(target))?)?;
            }
            CopyOp::Refresh => outside(self.refresh(slot)?)?,
            CopyOp::Approve => self.approve_as_copy(slot)?,
            CopyOp::Restart => self.restart(slot)?,
            CopyOp::Offline | CopyOp::Online => {
                let endpoint = u8::try_from(slot).map_err(|_| Violation::Harness("slot"))?;
                if op == CopyOp::Offline {
                    self.offline.insert(endpoint);
                } else {
                    self.offline.remove(&endpoint);
                }
                self.apply_partitions();
            }
        }
        Ok(())
    }

    /// `slot`'s engine received the frame that showed it to be a copy: it
    /// ends there, as the app's engine does (`local::EngineMut::receive`).
    /// Only a copied member device may end so, and only with its store
    /// durably marked a copy.
    fn end_copy(&mut self, slot: usize) -> Result<(), Violation> {
        if !self.copied_member(slot) {
            return Err(Violation::HonestCopied { slot });
        }
        self.slots[slot].vault = None;
        self.slots[slot].visible.clear();
        if !self.marked_copy(slot) {
            return Err(Violation::CopyUnmarked { slot });
        }
        self.copies.ended.insert(slot);
        Ok(())
    }

    /// End every connection of a copy whose engine ended.
    fn settle_copies(&mut self) {
        for slot in std::mem::take(&mut self.copies.ended) {
            self.sever(slot);
        }
    }

    /// Whether `slot`'s store opens as a copy, read through a fresh open.
    fn marked_copy(&self, slot: usize) -> bool {
        matches!(
            Vault::open(
                &self.slots[slot].path,
                GROUP,
                self.key.clone(),
                self.slots[slot].provider.fresh_storage(),
            ),
            Err(VaultError::Copied)
        )
    }

    /// A catch-up meeting with a member behind the owner moves the member at
    /// least one epoch from `before`, or ends it in a durable typed state.
    fn check_catch_up_progress(&self, member: usize, before: u64) -> Result<(), Violation> {
        let Some(vault) = &self.slots[member].vault else {
            return Ok(());
        };
        if vault.epoch().get() > before
            || self.malicious.contains(&member)
            || self.frozen(member)
            || self.frozen(OWNER)
        {
            Ok(())
        } else {
            Err(Violation::CatchUpStalled { slot: member })
        }
    }

    /// The commits `slot` archived, by the epoch each one entered.
    fn commits_archived_by(&self, slot: usize) -> Result<BTreeMap<u64, Vec<u8>>, Violation> {
        // The archive only grows, one commit per epoch a device enters, so
        // an open device's archive is known by its store and epoch.
        let key = self.slots[slot]
            .vault
            .as_ref()
            .map(|vault| (self.slots[slot].path.clone(), vault.epoch().get()));
        if let Some(cached) = key
            .as_ref()
            .and_then(|key| self.copies.archives.borrow().get(key).cloned())
        {
            return Ok(cached);
        }
        let archive: BTreeMap<u64, Vec<u8>> = self
            .fault_connection(&self.slots[slot].path)?
            .prepare("SELECT epoch, encoded FROM membership_commits")
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            })
            .map_err(|_| Violation::Harness("archived commits"))?;
        if let Some(key) = key {
            self.copies
                .archives
                .borrow_mut()
                .insert(key, archive.clone());
        }
        Ok(archive)
    }

    /// After every step while copies run: every device archived exactly the
    /// owner's commit for each epoch it holds, and the owner and every member
    /// that was not copied show at most `MAX_AUTHOR_VERSIONS` concurrent
    /// versions of one key by one author.
    fn check_copies(&self) -> Result<(), Violation> {
        if self.copies.of.is_empty() || self.slots[OWNER].vault.is_none() {
            return Ok(());
        }
        for slot in 0..self.slots.len() {
            let Some(vault) = &self.slots[slot].vault else {
                continue;
            };
            let mut follows = false;
            for authority in self.authorities() {
                follows |= self.follows(slot, authority)?;
            }
            if !follows {
                return Err(Violation::CommitterSplit { slot });
            }
            if self.copied_member(slot) {
                continue;
            }
            let Ok(versions) = current(vault) else {
                continue;
            };
            let mut by_author: BTreeMap<(&vor_core::vault::EntryPath, DeviceKey), usize> =
                BTreeMap::new();
            for version in &versions {
                *by_author
                    .entry((version.name(), version.author()))
                    .or_default() += 1;
            }
            if by_author
                .values()
                .any(|count| *count > vor_core::vault::MAX_AUTHOR_VERSIONS)
            {
                return Err(Violation::ExcessVersions { slot });
            }
        }
        Ok(())
    }

    /// Whether copied device `slot` reaches a device of `members` other than
    /// its own that runs no copy: the meeting that brings a copy across.
    fn reaches_member(&self, slot: usize, members: &BTreeSet<DeviceKey>) -> bool {
        let Some(device) = self.slots[slot].device else {
            return false;
        };
        (0..self.slots.len()).any(|other| {
            !self.copied_member(other)
                && self.slots[other]
                    .device
                    .is_some_and(|other| other != device && members.contains(&other))
                && self.linked(slot, other)
        })
    }

    /// After healing, every slot of a copied member device that is still in
    /// the roster of the instance of the owner's device whose history it
    /// follows (`branch`) follows that instance, with its epoch and
    /// versions, or reaches no member of that roster that was not copied.
    /// Two instances of the owner's device are the documented split of
    /// DESIGN.md#the-committers-device-twice: each branch follows its own.
    fn check_copies_settled(&self) -> Result<(), Violation> {
        let mut views = BTreeMap::new();
        for slot in (0..self.slots.len()).filter(|slot| self.copied_member(*slot)) {
            let Some(device) = self.slots[slot].device else {
                continue;
            };
            let Some(vault) = &self.slots[slot].vault else {
                if !self.marked_copy(slot) {
                    return Err(Violation::CopyUnmarked { slot });
                }
                continue;
            };
            let authority = self.branch(slot)?;
            let view = match views.entry(authority) {
                std::collections::btree_map::Entry::Occupied(view) => view.into_mut(),
                std::collections::btree_map::Entry::Vacant(view) => {
                    view.insert(self.owner_view(authority)?)
                }
            };
            let (epoch, members) = (view.epoch, &view.members);
            if !members.contains(&device) {
                continue;
            }
            let follows = self.frozen(slot)
                || vault.epoch().get() == epoch
                    && current(vault).is_ok_and(|versions| {
                        self.expected_view(slot, view).is_ok_and(|expected| {
                            versions
                                .iter()
                                .map(EntryVersion::revision)
                                .collect::<BTreeSet<_>>()
                                == expected.current
                        })
                    });
            if !follows && self.reaches_member(slot, members) {
                return Err(Violation::CopySilent { slot });
            }
        }
        Ok(())
    }
}

fn draw_copy(rng: &mut ChaCha20Rng) -> Action {
    let peer = |rng: &mut ChaCha20Rng| rng.random_range(0..SLOTS);
    let op = match rng.random_range(0..13) {
        0..=2 => CopyOp::Write {
            key: rng.random_range(0..KEYS),
            value: rng.random_bool(0.8).then(|| rng.random::<u8>()),
        },
        3 => CopyOp::Resolve {
            key: rng.random_range(0..KEYS),
            pick: rng.random(),
        },
        4 | 5 => CopyOp::Transfer { peer: peer(rng) },
        6 => CopyOp::Answer { peer: peer(rng) },
        7 => CopyOp::Connect { peer: peer(rng) },
        8 => CopyOp::Flush,
        9 => CopyOp::RequestRemoval {
            target: rng.random_range(1..SLOTS),
        },
        10 if rng.random_bool(0.5) => CopyOp::Restart,
        10 => CopyOp::Refresh,
        12 => CopyOp::Approve,
        _ if rng.random_bool(0.5) => CopyOp::Offline,
        _ => CopyOp::Online,
    };
    Action::AsCopy {
        copy: rng.random(),
        op,
    }
}

/// A schedule that copies a read/write member, the read-only member and the
/// owner at seeded points in its first half, among ordinary actions and the
/// copies' own.
fn copied_schedule(seed: Seed, length: usize) -> Vec<Action> {
    let mut actions = seed.generate(length, |rng| {
        if rng.random_bool(0.3) {
            draw_copy(rng)
        } else {
            draw(rng)
        }
    });
    let mut rng = seed.stream("copies");
    for slot in [1, READER, 0] {
        let at = rng.random_range(0..length / 2);
        actions.insert(at, Action::Clone { slot });
    }
    actions.push(Action::Heal);
    actions
}

#[test]
fn seeded_copied_devices_fail_closed() {
    let explored = regressions(COPY_WORLD).explore(
        SEEDS,
        |seed| copied_schedule(seed, STEPS),
        &Sim::with_reader,
    );
    if let Err(error) = explored {
        panic!("{error}");
    }
}

#[test]
fn committed_copy_regressions_replay() {
    if let Err(error) = regressions(COPY_WORLD).replay_committed(&Sim::with_reader) {
        panic!("{error}");
    }
}

fn every_clock_moves_a_day(sim: &mut Sim) {
    for slot in &sim.slots {
        assert!(slot
            .clock
            .advance(Duration::from_secs(KEY_REFRESH_INTERVAL_SECONDS)));
    }
}

/// The owner commits every queued refresh, and `copy` meets it for
/// catch-up before its twin does.
fn commit_refreshes_and_meet(sim: &mut Sim, copy: usize) {
    script(sim, &[refresh(0)]);
    sim.sync_pair(OWNER, copy)
        .unwrap_or_else(|violation| panic!("{violation:?}"));
    sim.audit()
        .unwrap_or_else(|violation| panic!("{violation:?}"));
}

const fn as_copy(op: CopyOp) -> Action {
    Action::AsCopy { copy: 0, op }
}

/// Two copies of one member queue different key refreshes; the owner commits
/// one of them. The copy whose refresh lost ends durably as a copy at the
/// commit that names the other; its twin follows, and so does every other
/// member.
#[test]
fn a_copy_whose_twin_refreshed_their_leaf_ends_as_a_copy() {
    let mut sim = Sim::aligned(Seed(7171));
    script(&mut sim, &[Action::Heal, Action::Clone { slot: 1 }]);
    let copy = usize::from(SLOTS);
    every_clock_moves_a_day(&mut sim);
    delivered(
        &mut sim,
        &[refresh(1), as_copy(CopyOp::Refresh), send(1, 0)],
    );
    script(
        &mut sim,
        &[
            as_copy(CopyOp::Transfer { peer: 0 }),
            as_copy(CopyOp::Flush),
        ],
    );
    commit_refreshes_and_meet(&mut sim, copy);
    assert!(sim.slots[copy].vault.is_none(), "the copy stopped");
    script(&mut sim, &[Action::Heal]);
    assert!(sim.marked_copy(copy), "durably a copy");
    assert_eq!(epoch_of(&sim, 1), epoch_of(&sim, OWNER));
    script(&mut sim, &[as_copy(CopyOp::Restart), Action::Heal]);
    assert!(sim.slots[copy].vault.is_none(), "a restart stays a copy");
}

/// A copy that never queued a refresh meets the owner's commit of its
/// twin's, and ends as a copy there.
#[test]
fn a_copy_meeting_its_twins_refresh_ends_as_a_copy() {
    let mut sim = Sim::aligned(Seed(7272));
    script(&mut sim, &[Action::Heal, Action::Clone { slot: 2 }]);
    let copy = usize::from(SLOTS);
    every_clock_moves_a_day(&mut sim);
    delivered(&mut sim, &[refresh(2), send(2, 0)]);
    commit_refreshes_and_meet(&mut sim, copy);
    assert!(sim.slots[copy].vault.is_none(), "the copy stopped");
    script(&mut sim, &[Action::Heal]);
    assert!(sim.marked_copy(copy), "durably a copy");
    assert_eq!(epoch_of(&sim, 2), epoch_of(&sim, OWNER));
}

/// The owner commits `refresher`'s queued refresh a day on, and `twin`
/// proves the new epoch to the owner, which then keeps no catch-up record
/// of that device.
fn twin_moves_on(sim: &mut Sim, refresher: u8, twin: usize) {
    every_clock_moves_a_day(sim);
    delivered(sim, &[refresh(refresher), send(refresher, 0), refresh(0)]);
    sim.sync_pair(OWNER, twin)
        .unwrap_or_else(|violation| panic!("{violation:?}"));
    sim.audit()
        .unwrap_or_else(|violation| panic!("{violation:?}"));
    let device = sim.slots[twin].device.expect("device");
    assert!(
        !sim.model.floors.contains_key(&device),
        "the twin proved the owner's epoch"
    );
}

/// A copy left offline while its twin proved later epochs to the owner,
/// with no refresh of their shared leaf in between, still holds every key
/// it needs: it meets the owner and catches up from its own epoch.
#[test]
fn a_copy_behind_the_epoch_its_twin_proved_catches_up() {
    let mut sim = Sim::aligned(Seed(7575));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::Clone { slot: 2 },
            as_copy(CopyOp::Offline),
        ],
    );
    let copy = usize::from(SLOTS);
    let before = epoch_of(&sim, copy);
    twin_moves_on(&mut sim, 1, 2);
    twin_moves_on(&mut sim, 1, 2);
    assert!(epoch_of(&sim, OWNER) > before + 1);
    script(&mut sim, &[as_copy(CopyOp::Online)]);
    sim.sync_pair(OWNER, copy)
        .unwrap_or_else(|violation| panic!("{violation:?}"));
    assert_eq!(epoch_of(&sim, copy), epoch_of(&sim, OWNER));
    script(&mut sim, &[Action::Heal]);
}

/// A backup restored after its device refreshed its keys, while that
/// device proved later epochs to the owner, catches up from its own epoch
/// to the commit of that refresh, which it never queued, and stops there
/// plainly: it is a copy older than its device's last key refresh.
#[test]
fn a_backup_older_than_its_devices_refresh_says_it_needs_a_new_invitation() {
    let mut sim = Sim::aligned(Seed(7676));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::Clone { slot: 2 },
            as_copy(CopyOp::Offline),
        ],
    );
    let copy = usize::from(SLOTS);
    twin_moves_on(&mut sim, 2, 2);
    twin_moves_on(&mut sim, 1, 2);
    script(&mut sim, &[as_copy(CopyOp::Online)]);
    sim.sync_pair(OWNER, copy)
        .unwrap_or_else(|violation| panic!("{violation:?}"));
    script(&mut sim, &[Action::Heal]);
    assert!(sim.slots[copy].vault.is_none(), "the backup stopped");
    assert!(sim.marked_copy(copy), "durably a copy");
    assert!(
        VaultError::Copied
            .to_string()
            .contains("older than its device's last key refresh, so it needs a new invitation"),
        "{}",
        VaultError::Copied
    );
}

/// A vault moved to a new machine, its original never opened again, stays
/// offline across several membership changes and key refreshes, and
/// catches up from the owner when it returns.
#[test]
fn a_moved_vault_catches_up_after_a_long_absence() {
    let mut sim = Sim::aligned(Seed(7777));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::Clone { slot: 2 },
            Action::Offline { slot: 2 },
            as_copy(CopyOp::Offline),
            Action::Admit { slot: 3 },
            Action::Join { slot: 3 },
            send(0, 1),
            remove(3),
            Action::Approve,
            send(0, 1),
        ],
    );
    let moved = usize::from(SLOTS);
    twin_moves_on(&mut sim, 1, 1);
    script(
        &mut sim,
        &[
            Action::Admit { slot: 4 },
            Action::Join { slot: 4 },
            send(0, 1),
            send(0, 4),
        ],
    );
    twin_moves_on(&mut sim, 1, 1);
    script(&mut sim, &[as_copy(CopyOp::Online)]);
    sim.sync_pair(OWNER, moved)
        .unwrap_or_else(|violation| panic!("{violation:?}"));
    assert_eq!(epoch_of(&sim, moved), epoch_of(&sim, OWNER));
}

// Construct an attack after removal without reading the removed vault's
// revoked access handle. The adversary retained its old signing session.
fn backdated_version(session: &GroupSession) -> EntryVersion {
    let signer = session.entry_signer().expect("historical writer grant");
    let clock = vor_test_fixtures::clock::next(
        &signer,
        &vor_test_fixtures::clock::path(&name(1)),
        [],
        WriteSequence::new(0),
    )
    .expect("backdated clock");
    vor_test_fixtures::clock::seal(
        clock,
        vor_core::vault::EntryContent::Value(EntryValue::new(vec![0xEE]).expect("value")),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .expect("signed version")
}

/// A removed writer can still sign using its saved session. A read-only
/// relay cannot lend that signature its own current membership authority.
#[test]
fn a_read_only_relay_of_a_backdated_version_is_refused_with_evidence() {
    for seed in 0..4 {
        let mut sim = Sim::with_reader(Seed(seed));
        let stale = sim
            .stored_session(1)
            .expect("writer session before removal");
        script(
            &mut sim,
            &[
                Action::RequestRemoval {
                    requester: 0,
                    target: 1,
                },
                Action::Approve,
                Action::Heal,
            ],
        );
        // Sign after removal, claiming the old epoch; do not let the normal
        // Backdate action's current-writer guard turn this attack into a no-op.
        let version = backdated_version(&stale);
        let frame = data_frame(&entry_payload(&version.sealed().encode()));
        let reader = usize::from(READER);
        let sender = sim.slots[reader].device.expect("reader identity");
        sim.byzantine.insert(sender);
        let refused = sim.forgeries_refused;
        sim.deliver_forged(
            reader,
            OWNER,
            &[frame],
            Verdict::Refuse(Some(Refusal::Forged)),
        )
        .expect("read-only relay refused without changing entries");
        assert_eq!(
            sim.forgeries_refused,
            refused + 1,
            "attack must reach the receiver"
        );
        sim.check_evidence()
            .expect("refusal attributed to relay, not original author");
        script(&mut sim, &[Action::Heal]);
        assert!(!current(sim.slots[OWNER].vault.as_ref().expect("owner"))
            .expect("entries")
            .iter()
            .any(|kept| kept.revision() == version.revision()));
    }
}

/// A removed relay cannot even acquire a channel in the surviving vault.
/// Refusal evidence belongs to current members, so rejection here must not
/// falsely accuse the historical author or another current member.
#[test]
fn a_removed_relay_cannot_deliver_a_backdated_version() {
    let mut sim = Sim::aligned(Seed(31));
    let stale = sim.stored_session(2).expect("writer session");
    script(
        &mut sim,
        &[
            Action::RequestRemoval {
                requester: 0,
                target: 2,
            },
            Action::Approve,
            Action::Heal,
            Action::RequestRemoval {
                requester: 0,
                target: 1,
            },
            Action::Approve,
            Action::Heal,
        ],
    );
    let version = backdated_version(&stale);
    let before = sim.durable_digest(OWNER, Queues::All).expect("owner state");
    assert!(sim
        .meet(1, OWNER)
        .expect("attempt removed relay meeting")
        .is_err());
    sim.inject(
        1,
        OWNER,
        PeerFrame::Data(Payload::Entry(Box::new(version.into_sealed()))),
    )
    .expect("removed relay rejected");
    assert!(sim.link_index(1, OWNER).is_none());
    assert_eq!(
        sim.durable_digest(OWNER, Queues::All).expect("owner state"),
        before
    );
    sim.check_evidence().expect("no fabricated accusation");
}

/// A writer's edit reaches only the read-only member before the owner,
/// having seen it nowhere, removes the writer. A read-only member relays
/// nothing, so the edit stays on that member alone: it keeps showing it,
/// and every other member converges without it.
#[test]
fn a_read_only_member_alone_keeps_a_removed_writers_edit_it_held() {
    let mut sim = Sim::with_reader(Seed(18));
    script(
        &mut sim,
        &[
            Action::UnrecordedEdit {
                holder: READER,
                writer: 1,
                key: 0,
            },
            Action::Heal,
        ],
    );
    let writer = sim.slots[1].device.expect("device");
    let by_writer = |slot: usize| {
        current(sim.slots[slot].vault.as_ref().expect("vault"))
            .expect("current")
            .iter()
            .filter(|version| version.author() == writer)
            .count()
    };
    assert_eq!(by_writer(usize::from(READER)), 1);
    assert_eq!(by_writer(OWNER), 0);
    assert_eq!(by_writer(2), 0);
}

/// A modified client sends versions it never keeps to the read-only member
/// alone. Every device refuses entries from a read-only member, so it keeps
/// them alone, and every other member converges without them.
#[test]
fn a_read_only_member_alone_keeps_versions_a_modified_client_sent_only_to_it() {
    let mut sim = Sim::with_reader(Seed(24));
    script(
        &mut sim,
        &[
            Action::Byzantine {
                slot: 2,
                to: READER,
                attack: Attack::Phantom {
                    key: 1,
                    count: 9,
                    twin: READER,
                },
            },
            Action::Heal,
        ],
    );
    let sender = sim.slots[2].device.expect("device");
    let by_sender = |slot: usize| {
        current(sim.slots[slot].vault.as_ref().expect("vault"))
            .expect("current")
            .iter()
            .filter(|version| version.author() == sender)
            .count()
    };
    assert!(by_sender(usize::from(READER)) > 0);
    for slot in [OWNER, 1, 2] {
        assert_eq!(by_sender(slot), 0, "slot {slot}");
    }
}

/// A copy of the owner's device made before the owner removes member 1
/// removes member 2 instead. Member 1 can follow only the copy's commit,
/// where it is still a member, and knows that history's addresses alone.
#[test]
fn a_member_the_owner_removed_follows_the_copy_of_the_owner_that_kept_it() {
    let mut sim = Sim::with_reader(Seed(8));
    script(
        &mut sim,
        &[
            Action::Clone { slot: 0 },
            Action::UnrecordedEdit {
                holder: 2,
                writer: 1,
                key: 1,
            },
            as_copy(CopyOp::RequestRemoval { target: 2 }),
            as_copy(CopyOp::Approve),
            Action::Heal,
        ],
    );
    let copy = usize::from(SLOTS);
    assert_eq!(sim.followed(1).expect("archives"), Some(copy));
    assert_eq!(epoch_of(&sim, 1), epoch_of(&sim, copy));
    assert_eq!(
        sim.removed_at(1, OWNER).expect("rosters"),
        Some(epoch_of(&sim, OWNER))
    );
    assert_eq!(sim.removed_at(1, copy).expect("rosters"), None);
}

/// A copy of the owner's device removes the read-only member. A member
/// that was never copied applies that commit and follows the copy past the
/// owner's epoch; the first time it dials the owner, the owner learns that
/// another copy of itself committed past it and freezes.
#[test]
fn a_member_following_a_copy_of_the_owner_past_it_freezes_the_owner() {
    let mut sim = Sim::with_reader(Seed(29));
    let owner_copy = |op| Action::AsCopy { copy: 1, op };
    script(
        &mut sim,
        &[
            Action::Clone { slot: READER },
            Action::Clone { slot: 0 },
            Action::Clone { slot: 1 },
            owner_copy(CopyOp::RequestRemoval { target: READER }),
            owner_copy(CopyOp::Approve),
            Action::Heal,
        ],
    );
    let copy = usize::from(SLOTS) + 1;
    assert!(sim.owner_copy(copy));
    assert_eq!(sim.followed(2).expect("archives"), Some(copy));
    assert!(epoch_of(&sim, 2) > epoch_of(&sim, OWNER));
    assert!(sim.frozen(OWNER), "the owner learned it was overtaken");
}

fn frozen_by_split(sim: &Sim, slot: usize) -> bool {
    matches!(
        sim.slots[slot]
            .vault
            .as_ref()
            .expect("vault")
            .access()
            .and_then(|grant| grant.membership_frozen()),
        Ok(Some(vor_vault::frozen::Frozen::Split(_)))
    )
}

fn members_seen(sim: &Sim, slot: usize) -> BTreeSet<DeviceKey> {
    sim.slots[slot]
        .vault
        .as_ref()
        .expect("vault")
        .membership_view()
        .expect("membership")
        .members
        .into_iter()
        .map(|member| member.device)
        .collect()
}

/// Two running copies of the owner's device each commit a key refresh
/// leaving the same epoch. A member that follows one and meets a member
/// that follows the other freezes its membership, records the proof, and
/// carries it in every hello, so every device that meets it freezes too.
/// Nobody is added or removed from then on, and entries still sync between
/// devices at one epoch with one history.
#[test]
fn two_running_copies_of_the_owner_freeze_membership_wherever_both_are_seen() {
    let mut sim = Sim::aligned(Seed(7878));
    script(&mut sim, &[Action::Heal, Action::Clone { slot: 0 }]);
    let copy = usize::from(SLOTS);
    let before = epoch_of(&sim, OWNER);
    every_clock_moves_a_day(&mut sim);
    script(&mut sim, &[refresh(0), as_copy(CopyOp::Refresh)]);
    assert_eq!(epoch_of(&sim, OWNER), before + 1);
    assert_eq!(epoch_of(&sim, copy), before + 1);
    sim.sync_pair(OWNER, 1)
        .unwrap_or_else(|violation| panic!("{violation:?}"));
    sim.sync_pair(copy, 2)
        .unwrap_or_else(|violation| panic!("{violation:?}"));
    assert_eq!(epoch_of(&sim, 1), before + 1);
    assert_eq!(epoch_of(&sim, 2), before + 1);
    let roster = members_seen(&sim, OWNER);
    script(&mut sim, &[send(1, 2)]);
    assert!(frozen_by_split(&sim, 2), "the member that saw both froze");
    script(&mut sim, &[send(2, 1), send(2, 0)]);
    delivered(&mut sim, &[as_copy(CopyOp::Answer { peer: 1 })]);
    for slot in [OWNER, 1, 2, copy] {
        assert!(frozen_by_split(&sim, slot), "slot {slot} froze");
        assert_eq!(
            members_seen(&sim, slot),
            roster,
            "slot {slot} kept its roster"
        );
    }
    let frozen = VaultError::MembershipFrozen.to_string();
    assert_eq!(
        frozen,
        "The owner's device has been copied. No one can be added or removed until the owner starts a new vault."
    );
    let target = sim.slots[2].device.expect("device");
    let owner = sim.slots[OWNER].vault.as_mut().expect("owner");
    assert!(matches!(
        owner.create_invitation(&vor_test_fixtures::policy(MemberAccess::ReadWrite)),
        Err(VaultError::MembershipFrozen)
    ));
    assert!(matches!(
        owner.request_removal(target),
        Err(VaultError::MembershipFrozen)
    ));
    delivered(
        &mut sim,
        &[
            Action::Write {
                slot: 1,
                key: 0,
                value: Some(42),
            },
            send(1, 0),
        ],
    );
    assert_eq!(shown(&sim, OWNER, 0)[0].0, 42, "entries still sync");
    script(&mut sim, &[Action::Heal]);
    for slot in [OWNER, 1, 2, copy] {
        assert_eq!(epoch_of(&sim, slot), before + 1, "slot {slot} stayed");
    }
}

/// A copy of the owner's device restored from a backup older than a
/// removal meets a member that applied the removal before it commits
/// anything: it learns that its own device committed past it and freezes
/// itself, so it never commits a history that keeps the removed device.
/// The owner, and the vault with it, carries on.
#[test]
fn a_restored_owner_older_than_a_removal_freezes_before_it_commits() {
    let mut sim = Sim::aligned(Seed(7979));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::Clone { slot: 0 },
            as_copy(CopyOp::Offline),
            remove(2),
            Action::Approve,
        ],
    );
    delivered(&mut sim, &[send(0, 1)]);
    let restored = usize::from(SLOTS);
    let removed = sim.slots[2].device.expect("device");
    assert!(!members_seen(&sim, 1).contains(&removed));
    script(&mut sim, &[as_copy(CopyOp::Online)]);
    delivered(&mut sim, &[as_copy(CopyOp::Answer { peer: 1 })]);
    assert!(matches!(
        sim.slots[restored]
            .vault
            .as_ref()
            .expect("vault")
            .access()
            .and_then(|grant| grant.membership_frozen()),
        Ok(Some(vor_vault::frozen::Frozen::Overtaken(_)))
    ));
    script(
        &mut sim,
        &[
            as_copy(CopyOp::RequestRemoval { target: 1 }),
            as_copy(CopyOp::Approve),
        ],
    );
    assert!(members_seen(&sim, restored).contains(&sim.slots[1].device.expect("device")));
    assert!(!sim.frozen(OWNER) && !sim.frozen(1));
    script(
        &mut sim,
        &[Action::Admit { slot: 3 }, Action::Join { slot: 3 }],
    );
    assert!(members_seen(&sim, OWNER).contains(&sim.slots[3].device.expect("device")));
}

/// A copy of the owner's device taken while a removal waits on it, and
/// only ever met by the member the owner then removes, commits that
/// member's key refresh in their sweep: a second history that keeps the
/// removed member, followed under that copy's own roster. Once it meets a
/// member past its epoch it freezes itself, and the owner and its members
/// carry on without the removed one.
#[test]
fn a_copy_of_the_owner_met_only_by_a_removed_member_commits_under_its_own_roster() {
    let mut sim = Sim::new(Seed(1));
    script(
        &mut sim,
        &[
            remove(1),
            Action::Clone { slot: 0 },
            Action::AdvanceClock {
                slot: 0,
                seconds: 86_400,
            },
            Action::Heal,
        ],
    );
    let copy = usize::from(SLOTS);
    let removed = sim.slots[1].device.expect("device");
    let epoch = epoch_of(&sim, copy);
    assert!(!sim.follows(copy, OWNER).expect("archives"));
    assert_eq!(
        sim.members_of(copy, epoch).expect("archives"),
        Some(&members_seen(&sim, copy)),
        "the copy's own commit is followed under its own roster"
    );
    assert!(members_seen(&sim, copy).contains(&removed));
    assert!(matches!(
        sim.slots[copy]
            .vault
            .as_ref()
            .expect("vault")
            .access()
            .and_then(|grant| grant.membership_frozen()),
        Ok(Some(vor_vault::frozen::Frozen::Overtaken(_)))
    ));
    for slot in [OWNER, 2] {
        assert!(!sim.frozen(slot), "slot {slot} carries on");
        assert_eq!(epoch_of(&sim, slot), epoch_of(&sim, OWNER));
        assert!(!members_seen(&sim, slot).contains(&removed));
    }
}

/// The first byte and write sequence of each version `slot` shows of `key`.
fn shown(sim: &Sim, slot: usize, key: u8) -> Vec<(u8, u64)> {
    let mut shown: Vec<_> = current(sim.slots[slot].vault.as_ref().expect("vault"))
        .expect("current versions")
        .into_iter()
        .filter(|version| version.name() == name(key).as_str())
        .map(|version| {
            let byte = version
                .content()
                .value()
                .map_or(0, |value| value.as_bytes()[0]);
            (byte, version.authorship().sequence().get())
        })
        .collect();
    shown.sort_unstable();
    shown
}

/// Two copies of one member share its write sequence. The original writes
/// #n+1; the copy writes #n+1 and then #n+2 without seeing the original's.
/// The owner and the original show the original's #n+1 beside the copy's
/// #n+2 until a write names both, and that write supersedes both.
#[test]
fn a_copys_later_write_never_hides_its_twins_version() {
    let mut sim = Sim::aligned(Seed(7373));
    script(&mut sim, &[Action::Heal, Action::Clone { slot: 1 }]);
    let write = |slot, value| Action::Write {
        slot,
        key: 0,
        value: Some(value),
    };
    script(
        &mut sim,
        &[
            write(1, 11),
            as_copy(CopyOp::Write {
                key: 0,
                value: Some(21),
            }),
            as_copy(CopyOp::Write {
                key: 0,
                value: Some(22),
            }),
        ],
    );
    let [(_, original)] = shown(&sim, 1, 0)[..] else {
        panic!("the original shows its own write");
    };
    assert_eq!(
        shown(&sim, usize::from(SLOTS), 0),
        vec![(22, original + 1)],
        "the copy wrote #n+1 and #n+2"
    );
    delivered(&mut sim, &[send(1, 0)]);
    script(
        &mut sim,
        &[
            as_copy(CopyOp::Transfer { peer: 0 }),
            as_copy(CopyOp::Flush),
        ],
    );
    let both = vec![(11, original), (22, original + 1)];
    assert_eq!(shown(&sim, OWNER, 0), both, "the owner shows both");
    delivered(&mut sim, &[send(0, 1)]);
    assert_eq!(shown(&sim, 1, 0), both, "the original shows both");
    script(&mut sim, &[write(1, 33)]);
    delivered(&mut sim, &[send(1, 0)]);
    let [(33, _)] = shown(&sim, OWNER, 0)[..] else {
        panic!("a write naming both supersedes both");
    };
}

/// A member restored from an older backup writes again before it syncs.
/// Every version its original wrote after the backup stays where it was,
/// the restored write stays shown beside the original's latest on every
/// device that holds both, and a write naming both supersedes both.
#[test]
fn a_device_restored_from_an_older_backup_hides_nothing_its_original_wrote() {
    let mut sim = Sim::aligned(Seed(7474));
    let write = |slot, value| Action::Write {
        slot,
        key: 0,
        value: Some(value),
    };
    script(&mut sim, &[Action::Heal, write(1, 10)]);
    delivered(&mut sim, &[send(1, 0)]);
    script(
        &mut sim,
        &[Action::Clone { slot: 1 }, as_copy(CopyOp::Offline)],
    );
    let restored = usize::from(SLOTS);
    for value in 11..16 {
        script(&mut sim, &[write(1, value)]);
    }
    delivered(&mut sim, &[send(1, 0), send(0, 2)]);
    let [(15, latest)] = shown(&sim, OWNER, 0)[..] else {
        panic!("the owner shows the original's latest write");
    };
    script(
        &mut sim,
        &[
            as_copy(CopyOp::Online),
            as_copy(CopyOp::Restart),
            as_copy(CopyOp::Write {
                key: 0,
                value: Some(99),
            }),
        ],
    );
    let [(99, again)] = shown(&sim, restored, 0)[..] else {
        panic!("the restored device shows its own write");
    };
    assert!(again < latest, "the restored device reused a sequence");
    script(
        &mut sim,
        &[
            as_copy(CopyOp::Transfer { peer: 0 }),
            as_copy(CopyOp::Flush),
        ],
    );
    delivered(&mut sim, &[send(0, 1), send(0, 2)]);
    let both = vec![(15, latest), (99, again)];
    for slot in [OWNER, 1, 2, restored] {
        assert_eq!(shown(&sim, slot, 0), both, "slot {slot} shows both");
    }
    script(&mut sim, &[write(2, 33)]);
    delivered(&mut sim, &[send(2, 0)]);
    let [(33, _)] = shown(&sim, OWNER, 0)[..] else {
        panic!("a write naming both supersedes both");
    };
}

fn draw(rng: &mut ChaCha20Rng) -> Action {
    let slot = |rng: &mut ChaCha20Rng| rng.random_range(0..SLOTS);
    let value = |rng: &mut ChaCha20Rng| rng.random_bool(0.8).then(|| rng.random::<u8>());
    match rng.random_range(0..127) {
        0..=17 => Action::Write {
            slot: slot(rng),
            key: rng.random_range(0..KEYS),
            value: value(rng),
        },
        18..=22 => Action::Resolve {
            slot: slot(rng),
            key: rng.random_range(0..KEYS),
            pick: rng.random(),
        },
        23..=29 => Action::Transfer {
            from: slot(rng),
            to: slot(rng),
        },
        30..=32 => Action::Connect {
            from: slot(rng),
            to: slot(rng),
        },
        33..=49 => Action::Deliver { pick: rng.random() },
        50..=51 => Action::Duplicate { pick: rng.random() },
        52..=53 => Action::Drop { pick: rng.random() },
        54..=55 => Action::Hold { pick: rng.random() },
        56 => Action::ReleaseAll,
        57..=58 => Action::Sever { pick: rng.random() },
        59..=60 => Action::Partition {
            from: slot(rng),
            to: slot(rng),
        },
        61..=62 => Action::Reconnect {
            from: slot(rng),
            to: slot(rng),
        },
        63 => Action::Offline { slot: slot(rng) },
        64 => Action::Online { slot: slot(rng) },
        65..=66 => Action::Restart { slot: slot(rng) },
        67..=68 => Action::AdvanceClock {
            slot: slot(rng),
            seconds: [1, 60, 3_600, 86_400][rng.random_range(0..4)],
        },
        69 => Action::RewindClock {
            slot: slot(rng),
            seconds: [1, 60, 1_800][rng.random_range(0..3)],
        },
        70..=72 => Action::Admit {
            slot: rng.random_range(INITIAL_MEMBERS..SLOTS),
        },
        73..=75 => Action::Join {
            slot: rng.random_range(INITIAL_MEMBERS..SLOTS),
        },
        76..=79 => Action::RequestRemoval {
            requester: slot(rng),
            target: rng.random_range(0..SLOTS),
        },
        80..=84 => Action::Approve,
        85..=86 => Action::UnrecordedEdit {
            holder: rng.random_range(1..SLOTS),
            writer: rng.random_range(1..SLOTS),
            key: rng.random_range(0..KEYS),
        },
        87 => Action::Backdate {
            removed: rng.random_range(1..SLOTS),
            colluder: rng.random_range(1..SLOTS),
            key: rng.random_range(0..KEYS),
        },
        88 => Action::Reincarnate {
            slot: rng.random_range(1..SLOTS),
        },
        89 => Action::Probe {
            slot: rng.random_range(1..SLOTS),
        },
        90..=93 => Action::Refresh { slot: slot(rng) },
        94..=95 => Action::Capture { slot: slot(rng) },
        96..=97 => Action::Publish { slot: slot(rng) },
        98..=101 => Action::AdmitContributor {
            slot: rng.random_range(INITIAL_MEMBERS..SLOTS),
        },
        102..=103 => Action::Overreach {
            contributor: rng.random_range(1..SLOTS),
            key: rng.random_range(0..KEYS),
        },
        104..=111 => draw_fault(rng),
        112 => Action::Clone { slot: slot(rng) },
        113 => draw_copy(rng),
        number @ 114..=120 => draw_history(rng, number),
        _ => draw_byzantine(rng),
    }
}

/// Forgery, pruning, version limits, chains of commits and erasure: the
/// draws `draw` numbers 114 to 120.
fn draw_history(rng: &mut ChaCha20Rng, number: i32) -> Action {
    match number {
        114 => Action::Forge {
            forger: rng.random_range(1..SLOTS),
            author: rng.random_range(0..SLOTS),
            key: rng.random_range(0..KEYS),
        },
        115 => Action::RemoveOld {
            key: rng.random_range(0..KEYS),
        },
        116 => Action::LimitVersions {
            limit: rng.random_bool(0.7).then(|| rng.random_range(1..=4)),
        },
        117 => draw_chain(rng),
        _ => Action::Erase {
            slot: rng.random_range(0..SLOTS),
            key: rng.random_range(0..KEYS),
            whole: rng.random(),
        },
    }
}

/// One writer's run of edits on one key, past the per-author bound.
fn draw_chain(rng: &mut ChaCha20Rng) -> Action {
    Action::WriteChain {
        slot: rng.random_range(0..SLOTS),
        key: rng.random_range(0..KEYS),
        count: rng.random_range(9..=40),
    }
}

fn draw_byzantine(rng: &mut ChaCha20Rng) -> Action {
    let peer = |rng: &mut ChaCha20Rng| rng.random_range(0..SLOTS);
    let key = rng.random_range(0..KEYS);
    let attack = match rng.random_range(0..10) {
        0 | 1 => Attack::Equivocate {
            key,
            count: rng.random_range(2..=10),
            twin: peer(rng),
        },
        2 => Attack::Forge {
            key,
            forgery: [
                Forgery::Signature,
                Forgery::Duplicate,
                Forgery::Overfull,
                Forgery::Exhausted,
            ][rng.random_range(0..4)],
        },
        3 => Attack::Junk,
        4 => Attack::Replay,
        5 => Attack::StaleEpoch { key },
        6 => Attack::MemberCommit,
        7 => Attack::Reorder { key },
        8 => Attack::Phantom {
            key,
            count: rng.random_range(9..=18),
            twin: peer(rng),
        },
        _ if rng.random_bool(0.5) => Attack::NoDevice,
        _ => Attack::Impersonate {
            requester: peer(rng),
            target: peer(rng),
        },
    };
    Action::Byzantine {
        slot: rng.random_range(1..SLOTS),
        to: peer(rng),
        attack,
    }
}

fn draw_fault(rng: &mut ChaCha20Rng) -> Action {
    let op = match rng.random_range(0..10) {
        0 | 1 => FaultOp::Write {
            key: rng.random_range(0..KEYS),
            value: rng.random_bool(0.8).then(|| rng.random::<u8>()),
        },
        2 => FaultOp::Deliver { pick: rng.random() },
        3 if rng.random_bool(0.5) => FaultOp::Connect {
            member: rng.random_range(1..SLOTS),
        },
        3 => FaultOp::Acknowledge {
            member: rng.random_range(1..SLOTS),
        },
        4 => FaultOp::Refresh,
        6 => FaultOp::FinishTransfer {
            member: rng.random_range(1..SLOTS),
        },
        7 => FaultOp::Join {
            target: rng.random_range(INITIAL_MEMBERS..SLOTS),
        },
        8 => FaultOp::RevokeInvitation {
            target: rng.random_range(INITIAL_MEMBERS..SLOTS),
        },
        9 => FaultOp::Erase {
            key: rng.random_range(0..KEYS),
            whole: rng.random(),
        },
        _ if rng.random_bool(0.3) => FaultOp::Approve,
        _ if rng.random_bool(0.5) => FaultOp::Admit {
            target: rng.random_range(INITIAL_MEMBERS..SLOTS),
        },
        _ => FaultOp::RequestRemoval {
            target: rng.random_range(1..SLOTS),
        },
    };
    let point = match op {
        FaultOp::Join { .. } if rng.random_bool(0.5) => FaultPoint::MembershipState,
        FaultOp::Join { .. } => FaultPoint::RefreshRecord,
        FaultOp::RevokeInvitation { .. } if rng.random_bool(0.5) => FaultPoint::EndedInsert,
        FaultOp::RevokeInvitation { .. } => FaultPoint::InvitationDelete,
        _ => FAULT_POINTS[rng.random_range(0..FAULT_POINTS.len())],
    };
    Action::Fault {
        slot: rng.random_range(0..SLOTS),
        point,
        abort: rng.random(),
        op,
    }
}

/// The committed regressions of `world`, this world or the copy world.
fn regressions(world: &str) -> Regressions {
    Regressions::new(
        world,
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/regressions"),
    )
    .expect("a valid world name")
}

fn schedule(seed: Seed, length: usize) -> Vec<Action> {
    let mut actions = seed.generate(length, draw);
    actions.push(Action::Heal);
    actions
}

const SEEDS: u64 = 8;
const STEPS: usize = 60;

#[test]
fn seeded_multi_device_world_preserves_vault_invariants() {
    let explored = regressions(WORLD).explore(SEEDS, |seed| schedule(seed, STEPS), &Sim::new);
    if let Err(error) = explored {
        panic!("{error}");
    }
}

#[test]
fn committed_regressions_replay() {
    if let Err(error) = regressions(WORLD).replay_committed(&Sim::new) {
        panic!("{error}");
    }
}

fn fault(slot: u8, point: FaultPoint, abort: bool, op: FaultOp) -> Action {
    Action::Fault {
        slot,
        point,
        abort,
        op,
    }
}

fn send(from: u8, to: u8) -> Action {
    Action::Transfer { from, to }
}

const DELIVER: FaultOp = FaultOp::Deliver { pick: 0 };

/// Every named statement inside entry writes, received merges, and the
/// owner's removal of old versions, which is the one delete of entry rows.
fn entry_fault_script() -> Vec<Action> {
    let mut actions = Vec::new();
    for (index, point) in [FaultPoint::EntryInsert, FaultPoint::Generation]
        .into_iter()
        .enumerate()
    {
        let abort = index % 2 == 0;
        let write = FaultOp::Write {
            key: 0,
            value: Some(u8::try_from(index).expect("two fault points")),
        };
        actions.extend([
            fault(1, point, abort, write),
            send(1, 2),
            fault(2, point, abort, DELIVER),
            fault(2, point, !abort, DELIVER),
        ]);
    }
    let remove = FaultOp::RemoveOld { key: 0 };
    actions.extend([
        Action::Write {
            slot: 0,
            key: 0,
            value: Some(9),
        },
        Action::Write {
            slot: 0,
            key: 0,
            value: None,
        },
        fault(0, FaultPoint::EntryDelete, true, remove),
        fault(0, FaultPoint::EntryDelete, false, remove),
    ]);
    actions
}

/// Request, approval, commit, and receipt transactions of one removal.
fn membership_fault_script() -> Vec<Action> {
    vec![
        Action::Admit { slot: 3 },
        Action::Join { slot: 3 },
        send(0, 1),
        fault(1, FaultPoint::CommitArchive, false, DELIVER),
        fault(
            1,
            FaultPoint::RequestInsert,
            true,
            FaultOp::RequestRemoval { target: 3 },
        ),
        send(1, 0),
        fault(0, FaultPoint::RequestInsert, false, DELIVER),
        fault(0, FaultPoint::RequestReceipt, true, FaultOp::Approve),
        send(0, 1),
        fault(1, FaultPoint::MembershipState, true, DELIVER),
        // The catch-up carried the commit; the receipt follows between peers.
        send(0, 1),
        fault(1, FaultPoint::RequestReceipt, false, DELIVER),
        // The owner's catch-up record commits with each membership change.
        fault(
            0,
            FaultPoint::LaggingRow,
            true,
            FaultOp::Admit { target: 4 },
        ),
        Action::Join { slot: 4 },
        Action::RequestRemoval {
            requester: 0,
            target: 4,
        },
        fault(0, FaultPoint::RetainedEpoch, false, FaultOp::Approve),
        Action::Heal,
    ]
}

/// R6 from both sides: a lagging member is removed, a device joins right
/// after while the removed one, back online, still tries its old addresses,
/// and another removal follows the join at once.
#[test]
fn a_joiner_learns_no_earlier_address_and_a_removed_device_no_later_one() {
    let actions = vec![
        Action::Admit { slot: 3 },
        Action::Join { slot: 3 },
        Action::Offline { slot: 2 },
        Action::Write {
            slot: 0,
            key: 1,
            value: Some(1),
        },
        Action::RequestRemoval {
            requester: 0,
            target: 2,
        },
        Action::Approve,
        Action::Admit { slot: 4 },
        Action::Join { slot: 4 },
        Action::Online { slot: 2 },
        Action::Probe { slot: 2 },
        Action::Connect { from: 4, to: 0 },
        Action::RequestRemoval {
            requester: 0,
            target: 3,
        },
        Action::Approve,
        Action::Probe { slot: 3 },
        Action::Probe { slot: 2 },
        Action::Heal,
    ];
    let trace = run(Seed(4041), &actions, &Sim::aligned);
    assert!(trace.is_ok(), "{trace:?}");
}

#[test]
fn crash_inside_every_entry_and_membership_transaction_is_retryable() {
    let actions: Vec<_> = entry_fault_script()
        .into_iter()
        .chain(membership_fault_script())
        .collect();
    let mut sim = Sim::aligned(Seed(4040));
    for action in &actions {
        sim.step(action)
            .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
        sim.check().unwrap();
    }
    let fired: BTreeSet<_> = sim.fired.iter().map(|point| format!("{point:?}")).collect();
    let scripted: BTreeSet<_> = [
        FaultPoint::EntryInsert,
        FaultPoint::Generation,
        FaultPoint::EntryDelete,
        FaultPoint::CommitArchive,
        FaultPoint::RequestInsert,
        FaultPoint::RequestReceipt,
        FaultPoint::MembershipState,
        FaultPoint::LaggingRow,
        FaultPoint::RetainedEpoch,
    ]
    .iter()
    .map(|point| format!("{point:?}"))
    .collect();
    assert_eq!(fired, scripted, "every scripted fault must fire");
    let trace = run(Seed(4040), &actions, &Sim::aligned);
    assert!(trace.is_ok(), "{trace:?}");
    replay(&trace, &Sim::aligned).expect("replays exactly");
}

/// A crafted request to remove the owner drains both queues with a terminal
/// rejection instead of failing at every approval.
#[test]
fn a_crafted_removal_of_the_owner_reaches_a_terminal_receipt() {
    let actions = [
        Action::RequestRemoval {
            requester: 1,
            target: 0,
        },
        send(1, 0),
        Action::Approve,
        send(0, 1),
        Action::Heal,
    ];
    let mut sim = Sim::aligned(Seed(4141));
    for action in &actions {
        sim.step(action)
            .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
        sim.check()
            .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
    }
    for slot in [0, 1] {
        assert!(
            sim.slots[slot]
                .vault
                .as_ref()
                .expect("vault")
                .access()
                .unwrap()
                .pending_membership()
                .expect("queue")
                .is_empty(),
            "slot {slot} still holds the request"
        );
    }
}

/// Removing a writer whose edit the owner never recorded brings back the
/// honest version that edit superseded, on every device, and a later edit of
/// it by its author supersedes it everywhere.
#[test]
fn a_removed_writers_unrecorded_edit_never_loses_the_honest_version() {
    for seed in 0..4 {
        let mut sim = Sim::aligned(Seed(seed));
        for action in [
            Action::UnrecordedEdit {
                holder: 1,
                writer: 2,
                key: 0,
            },
            Action::Heal,
            Action::Write {
                slot: 1,
                key: 0,
                value: Some(0xC0),
            },
            Action::Heal,
        ] {
            sim.step(&action)
                .unwrap_or_else(|violation| panic!("seed {seed} {action:?}: {violation:?}"));
        }
        let shown: Vec<_> = current(sim.owner().unwrap())
            .unwrap()
            .into_iter()
            .filter(|version| *version.name() == name(0))
            .map(|version| {
                version
                    .content()
                    .value()
                    .map(|value| value.as_bytes().to_vec())
            })
            .collect();
        assert_eq!(shown, [Some(vec![0xC0, 0, 1])], "seed {seed}");
    }
}

/// Writer 1 edits one key 40 times while offline, five times the versions
/// one author may hold concurrently. Sync brings the whole chain to every
/// device: each shows its one newest version and keeps all 40, and no device
/// holds anything against the honest writer.
#[test]
fn a_long_chain_written_offline_reaches_everyone_and_accuses_no_one() {
    const EDITS: u8 = 40;
    for seed in 0..2 {
        let mut sim = Sim::aligned(Seed(seed));
        for action in [
            Action::Offline { slot: 1 },
            Action::WriteChain {
                slot: 1,
                key: 0,
                count: EDITS,
            },
            Action::Online { slot: 1 },
            Action::Heal,
        ] {
            sim.step(&action)
                .unwrap_or_else(|violation| panic!("seed {seed} {action:?}: {violation:?}"));
        }
        let members = sim.slots.iter().take(usize::from(INITIAL_MEMBERS));
        for (slot, member) in members.enumerate() {
            let vault = member.vault.as_ref().expect("vault");
            let shown: Vec<_> = current(vault)
                .unwrap()
                .into_iter()
                .filter(|version| *version.name() == name(0))
                .map(|version| {
                    version
                        .content()
                        .value()
                        .map(|value| value.as_bytes().to_vec())
                })
                .collect();
            assert_eq!(
                shown,
                [Some(vec![EDITS - 1, 0, 1])],
                "seed {seed} slot {slot}"
            );
            let history = vault
                .access()
                .unwrap()
                .history(&vor_test_fixtures::clock::path(&name(0)))
                .unwrap();
            assert_eq!(
                history.versions.len(),
                usize::from(EDITS),
                "seed {seed} slot {slot}"
            );
        }
    }
}

/// Member 2 relays honest writer 1's long chain to the owner in revision
/// order, each version before what it replaced as often as after. The
/// owner holds nothing against writer 1, and sync still brings it the
/// whole chain.
#[test]
fn a_chain_relayed_out_of_order_accuses_no_honest_author() {
    const EDITS: u8 = 40;
    for seed in 0..2 {
        let mut sim = Sim::aligned(Seed(seed));
        for action in [
            Action::Partition { from: 0, to: 1 },
            Action::WriteChain {
                slot: 1,
                key: 0,
                count: EDITS,
            },
            Action::Transfer { from: 1, to: 2 },
            Action::ReleaseAll,
            Action::Byzantine {
                slot: 2,
                to: 0,
                attack: Attack::Reorder { key: 0 },
            },
            Action::Heal,
        ] {
            sim.step(&action)
                .unwrap_or_else(|violation| panic!("seed {seed} {action:?}: {violation:?}"));
        }
        let history = sim
            .owner()
            .unwrap()
            .access()
            .unwrap()
            .history(&vor_test_fixtures::clock::path(&name(0)))
            .unwrap();
        assert_eq!(history.versions.len(), usize::from(EDITS), "seed {seed}");
    }
}

/// Member 2 floods one key with versions naming versions of its own that it
/// never sends, different batches past the per-author bound to the owner
/// and to writer 1. After healing, every device holds the same versions of
/// it, whatever reached each first.
#[test]
fn a_flood_naming_unsent_versions_ends_the_same_on_every_device() {
    for seed in 0..2 {
        let mut sim = Sim::aligned(Seed(seed));
        for action in [
            Action::Byzantine {
                slot: 2,
                to: 0,
                attack: Attack::Phantom {
                    key: 0,
                    count: 12,
                    twin: 1,
                },
            },
            Action::Heal,
        ] {
            sim.step(&action)
                .unwrap_or_else(|violation| panic!("seed {seed} {action:?}: {violation:?}"));
        }
        let owner: BTreeSet<RevisionId> = kept(sim.owner().unwrap())
            .unwrap()
            .iter()
            .map(EntryVersion::revision)
            .collect();
        let members = sim.slots.iter().take(usize::from(INITIAL_MEMBERS));
        for (slot, member) in members.enumerate().skip(1) {
            let held: BTreeSet<RevisionId> = kept(member.vault.as_ref().expect("vault"))
                .unwrap()
                .iter()
                .map(EntryVersion::revision)
                .collect();
            assert_eq!(held, owner, "seed {seed} slot {slot}");
        }
    }
}

/// A device that left `slot` comes back: a fresh device there is admitted,
/// joins, and takes only its admission's key grant.
fn rejoined(slot: u8) -> [Action; 4] {
    [
        Action::Reincarnate { slot },
        Action::Admit { slot },
        Action::Join { slot },
        Action::KeysOnly { slot },
    ]
}

/// `slot` shows `current_count` versions of key 0 and keeps `history` in all.
fn assert_versions_of_key_zero(sim: &Sim, slot: u8, current_count: usize, history: usize) {
    let vault = sim.slots[usize::from(slot)].vault.as_ref().expect("vault");
    let count = |versions: Vec<EntryVersion>| {
        versions
            .into_iter()
            .filter(|version| *version.name() == name(0))
            .count()
    };
    assert_eq!(
        count(current(vault).expect("current versions")),
        current_count,
        "slot {slot}"
    );
    assert_eq!(count(kept(vault).expect("history")), history, "slot {slot}");
}

/// A member holds a removed writer's resolution of 31 concurrent versions,
/// the owner's and those of 30 writers removed one after another, that the
/// owner never saw before the removal. The member keeps it, sync brings it
/// to every device, and it supersedes everything it reviewed: every device
/// shows the resolution and the two later concurrent writes, and keeps all
/// 34 versions in the key's history.
#[test]
fn a_removed_writers_resolution_a_member_held_stays_in_the_vault() {
    const ADOPTIONS: u8 = 30;
    let (member, removed) = (1, 2);
    let mut sim = Sim::aligned(Seed(5150));
    let mut actions = Vec::new();
    let act = |sim: &mut Sim, actions: &mut Vec<Action>, taken: &[Action]| {
        for action in taken {
            step_delivered(sim, *action)
                .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
            actions.push(*action);
        }
    };
    // A joiner writes once it holds its admission's key grant; its meeting
    // with the owner ends there, so its write is concurrent with what it
    // has not seen.
    act(
        &mut sim,
        &mut actions,
        &[Action::Write {
            slot: 0,
            key: 0,
            value: Some(0xF0),
        }],
    );
    // Each departing writer leaves one concurrent version behind.
    for index in 0..ADOPTIONS {
        let slot = 3 + index % 2;
        act(&mut sim, &mut actions, &rejoined(slot));
        act(
            &mut sim,
            &mut actions,
            &[
                Action::Write {
                    slot,
                    key: 0,
                    value: Some(index),
                },
                send(slot, 0),
                Action::RequestRemoval {
                    requester: 0,
                    target: slot,
                },
                Action::Approve,
                send(0, slot),
            ],
        );
    }
    // A lagging member's meetings with the owner carry only commits until it
    // reaches the owner's epoch; a meeting there carries entries both ways.
    // So the member holding the removed writer's resolution stays behind
    // until the removal is committed, and the owner never sees it.
    let across = |slot: u8, epochs: u8| {
        (0..=epochs)
            .flat_map(move |_| [send(0, slot), ack(slot)])
            .collect::<Vec<_>>()
    };
    act(
        &mut sim,
        &mut actions,
        &[
            Action::Heal,
            Action::Resolve {
                slot: removed,
                key: 0,
                pick: 0,
            },
            send(removed, member),
        ],
    );
    for slot in [3, 4] {
        act(&mut sim, &mut actions, &rejoined(slot));
        act(
            &mut sim,
            &mut actions,
            &[Action::Write {
                slot,
                key: 0,
                value: Some(0xE0 + slot),
            }],
        );
    }
    for slot in [3, 4] {
        act(&mut sim, &mut actions, &across(slot, 2));
    }
    act(
        &mut sim,
        &mut actions,
        &[
            Action::RequestRemoval {
                requester: 0,
                target: removed,
            },
            Action::Approve,
        ],
    );
    act(&mut sim, &mut actions, &across(member, 4));
    act(&mut sim, &mut actions, &[Action::Heal]);
    for slot in [0, member, 3, 4] {
        assert_versions_of_key_zero(&sim, slot, 3, 34);
    }
    let trace = run(Seed(5150), &actions, &Sim::aligned);
    assert!(trace.is_ok(), "{trace:?}");
    replay(&trace, &Sim::aligned).expect("replays exactly");
}

/// A contributor adds a key and edits its own version on every device; its
/// edits and deletions of other authors' versions through the vault are
/// refused, and the same edits a forked copy of it signs and sends reach no
/// device.
#[test]
fn a_contributor_edits_only_its_own_versions_on_every_device() {
    let contributor = 3;
    let mut sim = Sim::aligned(Seed(2323));
    for action in [
        Action::Write {
            slot: 0,
            key: 0,
            value: Some(0x01),
        },
        Action::AdmitContributor { slot: contributor },
        Action::Heal,
        Action::Write {
            slot: contributor,
            key: 0,
            value: Some(0x02),
        },
        Action::Write {
            slot: contributor,
            key: 0,
            value: None,
        },
        Action::Write {
            slot: contributor,
            key: 1,
            value: Some(0x03),
        },
        Action::Heal,
        Action::Write {
            slot: contributor,
            key: 1,
            value: Some(0x04),
        },
        Action::Heal,
        Action::Overreach {
            contributor,
            key: 0,
        },
        Action::Heal,
        Action::Write {
            slot: 1,
            key: 1,
            value: Some(0x05),
        },
        Action::Heal,
        Action::Overreach {
            contributor,
            key: 1,
        },
        Action::Heal,
    ] {
        sim.step(&action)
            .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
    }
    assert_eq!(sim.forged.len(), 2);
    let device = sim.slots[usize::from(contributor)].device.unwrap();
    assert!(sim.contributors.contains(&device));
    let vaults: Vec<_> = sim
        .slots
        .iter()
        .filter_map(|slot| slot.vault.as_ref())
        .collect();
    assert_eq!(vaults.len(), 4);
    for vault in vaults {
        let shown: Vec<_> = current(vault)
            .unwrap()
            .into_iter()
            .map(|version| {
                (
                    version.name().as_str().to_owned(),
                    version.content().value().map(|value| value.as_bytes()[0]),
                )
            })
            .collect();
        assert_eq!(shown, [(name(0), Some(0x01)), (name(1), Some(0x05))]);
    }
}

/// A removed device keeps its key and a colluding current writer relays what
/// it signs: versions claiming an epoch inside the device's tenure, before
/// and after a later device joins. A current writer relays a removed
/// device's version within its own level, so every device keeps what the
/// colluder relays, the same everywhere, and the removed device's honest
/// version stays in every history.
#[test]
fn a_removed_devices_relayed_versions_converge_and_its_honest_version_stays() {
    for seed in 0..4 {
        let mut sim = Sim::aligned(Seed(seed));
        for action in [
            Action::Write {
                slot: 2,
                key: 0,
                value: Some(0xD0),
            },
            send(2, 0),
            Action::Heal,
            Action::RequestRemoval {
                requester: 0,
                target: 2,
            },
            Action::Approve,
            Action::Heal,
            Action::Backdate {
                removed: 2,
                colluder: 1,
                key: 1,
            },
            Action::Admit { slot: 3 },
            Action::Join { slot: 3 },
            Action::Heal,
            Action::Backdate {
                removed: 2,
                colluder: 1,
                key: 0,
            },
            Action::Backdate {
                removed: 2,
                colluder: 3,
                key: 2,
            },
            Action::Heal,
        ] {
            sim.step(&action)
                .unwrap_or_else(|violation| panic!("seed {seed} {action:?}: {violation:?}"));
        }
        let removed = sim.slots[2].device.unwrap();
        for slot in [0, 1, 3] {
            let vault = sim.slots[slot].vault.as_ref().expect("vault");
            let honest = kept(vault).unwrap().into_iter().any(|version| {
                version.author() == removed
                    && version.content().value().map(EntryValue::as_bytes)
                        == Some(&[0xD0, 0, 2][..])
            });
            assert!(honest, "seed {seed} slot {slot}");
        }
    }
}

/// Removed slots return as new devices, each writing the shared key before it
/// is removed, until the vault has granted far more writers than one clock
/// names. Every invariant holds throughout and the owner still resolves and
/// deletes the key.
#[test]
fn churning_more_writers_than_a_clock_holds_preserves_vault_invariants() {
    const ROUNDS: u32 = 260;
    let mut sim = Sim::aligned(Seed(7));
    let round = |slot: u8, value: u8| {
        [
            Action::Reincarnate { slot },
            Action::Admit { slot },
            Action::Join { slot },
            send(0, slot),
            Action::Write {
                slot,
                key: 0,
                value: Some(value),
            },
            send(slot, 0),
            Action::RequestRemoval {
                requester: 0,
                target: slot,
            },
            Action::Approve,
            send(0, slot),
        ]
    };
    for index in 0..ROUNDS {
        let slot = 3 + u8::try_from(index % 2).unwrap();
        let value = u8::try_from(index % 256).unwrap();
        for action in round(slot, value) {
            step_delivered(&mut sim, action)
                .unwrap_or_else(|violation| panic!("round {index} {action:?}: {violation:?}"));
        }
        if index % 64 == 63 {
            sim.step(&Action::Heal)
                .unwrap_or_else(|violation| panic!("round {index} heal: {violation:?}"));
        }
    }
    let joined: u32 = sim.slots.iter().map(|slot| slot.generation).sum();
    assert!(joined >= ROUNDS - 2, "only {joined} devices churned");
    for action in [
        Action::Write {
            slot: 1,
            key: 0,
            value: Some(0x11),
        },
        Action::Write {
            slot: 0,
            key: 0,
            value: Some(0x22),
        },
        send(1, 0),
        Action::Resolve {
            slot: 0,
            key: 0,
            pick: 0,
        },
        Action::Write {
            slot: 0,
            key: 0,
            value: None,
        },
        Action::Heal,
    ] {
        step_delivered(&mut sim, action)
            .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
    }
}

/// One step, and for a transfer every frame of its connection delivered in
/// order.
fn step_delivered(sim: &mut Sim, action: Action) -> Result<(), Violation> {
    sim.step(&action)?;
    if matches!(
        action,
        Action::Transfer { .. }
            | Action::AsCopy {
                op: CopyOp::Transfer { .. } | CopyOp::Answer { .. },
                ..
            }
    ) {
        sim.flush()?;
    }
    sim.check()
}

/// Step every action, failing on the first violation.
fn script(sim: &mut Sim, actions: &[Action]) {
    for action in actions {
        sim.step(action)
            .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
        sim.check()
            .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
    }
}

fn epoch_of(sim: &Sim, slot: usize) -> u64 {
    sim.slots[slot].vault.as_ref().expect("vault").epoch().get()
}

fn hosted_by(sim: &Sim, slot: usize) -> BTreeSet<Served> {
    vor_test_fixtures::served(sim.slots[slot].vault.as_ref().expect("vault"))
        .into_iter()
        .map(|(_, _, served)| served)
        .collect()
}

/// Whether the commit entering `epoch` removed a device, by the rosters
/// `members_at` records.
fn removes(members_at: &BTreeMap<u64, BTreeSet<DeviceKey>>, epoch: u64) -> bool {
    epoch.checked_sub(1).is_some_and(|before| {
        match (members_at.get(&before), members_at.get(&epoch)) {
            (Some(before), Some(after)) => !before.is_subset(after),
            _ => false,
        }
    })
}

/// The epoch that started the address generation `served` belongs to.
fn generation_epoch(served: Served) -> Option<u64> {
    match served {
        Served::Generation(generation) => Some(generation.started_at().get()),
        Served::Invitation(_) => None,
    }
}

/// The epochs that started the address generations `slot` hosts.
fn hosted_generations(sim: &Sim, slot: usize) -> BTreeSet<u64> {
    hosted_by(sim, slot)
        .into_iter()
        .filter_map(generation_epoch)
        .collect()
}

const fn remove(target: u8) -> Action {
    Action::RequestRemoval {
        requester: 0,
        target,
    }
}

/// Deliver every open connection, which carries each member's progress
/// proofs to the owner.
const fn ack(_from: u8) -> Action {
    Action::ReleaseAll
}

/// Deliver frames one at a time until `done` holds, at most `limit` steps.
fn deliver_until(sim: &mut Sim, limit: usize, done: impl Fn(&Sim) -> bool) {
    for _ in 0..limit {
        if done(sim) {
            return;
        }
        script(sim, &[Action::Deliver { pick: 0 }]);
    }
    assert!(done(sim), "not reached within {limit} deliveries");
}

/// A member offline across several membership changes comes back at the
/// epoch it holds, reaches the owner there, and crosses one proved epoch at a
/// time: each meeting carries at most the one commit its floor allows, and the
/// owner never hosts more than two previous addresses for it.
#[test]
fn a_member_offline_across_several_epochs_crosses_one_proved_epoch_at_a_time() {
    let mut sim = Sim::aligned(Seed(5050));
    script(&mut sim, &[Action::Heal, Action::Offline { slot: 1 }]);
    let start = epoch_of(&sim, 1);
    script(
        &mut sim,
        &[
            Action::Admit { slot: 3 },
            Action::Join { slot: 3 },
            remove(2),
            Action::Approve,
            Action::Admit { slot: 4 },
            Action::Join { slot: 4 },
            remove(3),
            Action::Approve,
            Action::Online { slot: 1 },
        ],
    );
    let target = epoch_of(&sim, OWNER);
    assert_eq!(target, start + 4);
    assert_eq!(epoch_of(&sim, 1), start);
    let mut crossings = 0;
    while epoch_of(&sim, 1) < target {
        let before = epoch_of(&sim, 1);
        // The owner hosts its addresses in the generations of the member's
        // floor and the epoch after, whichever it holds, and the member
        // reaches it in its own.
        let floor = sim.model.floors[&sim.slots[1].device.expect("device")];
        let hosted = hosted_generations(&sim, OWNER);
        for epoch in [floor, floor + 1]
            .into_iter()
            .filter(|epoch| *epoch < target)
        {
            let generation = sim.generation_of(epoch);
            assert!(hosted.contains(&generation), "epoch {epoch}");
        }
        assert_eq!(
            vor_test_fixtures::reach(
                sim.slots[1].vault.as_ref().expect("member"),
                sim.owner().expect("owner"),
            )
            .and_then(generation_epoch),
            Some(sim.generation_of(before))
        );
        // The owner sends the one commit the member's floor allows, and the
        // next only once the member proved the epoch it reached.
        script(&mut sim, &[send(1, 0)]);
        deliver_until(&mut sim, 64, |sim| epoch_of(sim, 1) == before + 1);
        let device = sim.slots[1].device.expect("device");
        assert_eq!(sim.model.floors.get(&device), Some(&floor));
        // The proof is the progress proof inside the connection, or the
        // next admitted hello after it ends.
        if crossings % 2 == 0 {
            deliver_until(&mut sim, 64, |sim| {
                sim.model.floors.get(&device) != Some(&floor)
            });
        } else {
            script(
                &mut sim,
                &[
                    Action::Sever { pick: 0 },
                    Action::Connect { from: 1, to: 0 },
                ],
            );
        }
        while !sim.links.is_empty() {
            script(&mut sim, &[Action::Sever { pick: 0 }]);
        }
        assert_eq!(epoch_of(&sim, 1), before + 1, "one commit per proved epoch");
        // The proof is the acknowledgement or the next admitted hello.
        let proof = if crossings % 2 == 0 {
            ack(1)
        } else {
            Action::Connect { from: 1, to: 0 }
        };
        script(&mut sim, &[proof]);
        assert_eq!(
            sim.model.floors.get(&sim.slots[1].device.expect("device")),
            (before + 1 < target).then_some(&(before + 1))
        );
        crossings += 1;
    }
    assert_eq!(crossings, 4);
    script(&mut sim, &[Action::Heal]);
}

/// The owner and a member crash at every durable step of rotations and of the
/// proofs that move a floor; each failed transaction leaves the old state,
/// the retry succeeds, and the catch-up tables commit with membership.
#[test]
fn a_crash_at_every_durable_step_of_a_rotation_is_retryable() {
    let mut sim = Sim::aligned(Seed(6060));
    let connect = |member| FaultOp::Connect { member };
    let acknowledge = |member| FaultOp::Acknowledge { member };
    let actions = [
        Action::Heal,
        fault(
            0,
            FaultPoint::LaggingRow,
            true,
            FaultOp::Admit { target: 3 },
        ),
        Action::Join { slot: 3 },
        send(1, 0),
        fault(1, FaultPoint::MembershipState, true, DELIVER),
        fault(0, FaultPoint::LaggingEnd, false, connect(1)),
        send(2, 0),
        fault(2, FaultPoint::CommitArchive, false, DELIVER),
        fault(0, FaultPoint::RetainedPrune, true, acknowledge(2)),
        remove(3),
        fault(0, FaultPoint::RetainedEpoch, true, FaultOp::Approve),
        fault(
            0,
            FaultPoint::CommitArchive,
            false,
            FaultOp::Admit { target: 4 },
        ),
        Action::Join { slot: 4 },
        remove(2),
        fault(0, FaultPoint::LaggingEnd, true, FaultOp::Approve),
        send(1, 0),
        Action::Deliver { pick: 0 },
        fault(0, FaultPoint::LaggingFloor, true, acknowledge(1)),
        remove(4),
        fault(0, FaultPoint::MembershipState, false, FaultOp::Approve),
        Action::Reincarnate { slot: 3 },
        Action::Admit { slot: 3 },
        Action::Join { slot: 3 },
        remove(3),
        fault(0, FaultPoint::RequestReceipt, true, FaultOp::Approve),
        Action::Heal,
    ];
    script(&mut sim, &actions);
    assert_eq!(
        sim.fired,
        [
            FaultPoint::LaggingRow,
            FaultPoint::MembershipState,
            FaultPoint::LaggingEnd,
            FaultPoint::CommitArchive,
            FaultPoint::RetainedPrune,
            FaultPoint::RetainedEpoch,
            FaultPoint::CommitArchive,
            FaultPoint::LaggingEnd,
            FaultPoint::LaggingFloor,
            FaultPoint::MembershipState,
            FaultPoint::RequestReceipt,
        ],
        "every scripted fault must fire"
    );
    let trace = run(Seed(6060), &actions, &Sim::aligned);
    assert!(trace.is_ok(), "{trace:?}");
    replay(&trace, &Sim::aligned).expect("replays exactly");
}

/// With the owner offline, a member behind it and a member that caught up
/// cannot reach each other, and nothing they do moves either; once the owner
/// returns, everyone catches up and the owner retires every previous address.
#[test]
fn with_the_owner_offline_members_behind_it_wait_for_it() {
    let mut sim = Sim::aligned(Seed(7070));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::Offline { slot: 1 },
            remove(2),
            Action::Approve,
            Action::Admit { slot: 3 },
            Action::Join { slot: 3 },
            Action::Online { slot: 1 },
            Action::Offline { slot: 0 },
        ],
    );
    let (behind, ahead) = (epoch_of(&sim, 1), epoch_of(&sim, 3));
    assert!(behind < ahead);
    assert!(!sim.linked(1, 3));
    script(
        &mut sim,
        &[
            send(1, 3),
            send(3, 1),
            Action::Connect { from: 1, to: 3 },
            Action::Connect { from: 3, to: 1 },
            Action::Probe { slot: 2 },
            Action::ReleaseAll,
            Action::Sever { pick: 7 },
            Action::Deliver { pick: 0 },
            ack(1),
        ],
    );
    assert_eq!((epoch_of(&sim, 1), epoch_of(&sim, 3)), (behind, ahead));
    script(&mut sim, &[Action::Online { slot: 0 }, Action::Heal]);
    assert_eq!(epoch_of(&sim, 1), epoch_of(&sim, OWNER));
}

/// A removed device keeps every address and descriptor it fetched while a
/// member and dials them all, claiming its own epoch and later ones. Only a
/// member that has not applied the removal may admit it; the owner and every
/// device that caught up refuse it, before and after the lagging member
/// crosses.
#[test]
fn a_removed_device_with_cached_descriptors_is_admitted_by_no_device_that_applied_its_removal() {
    let mut sim = Sim::aligned(Seed(8080));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::Offline { slot: 1 },
            remove(2),
            Action::Approve,
            Action::Admit { slot: 3 },
            Action::Join { slot: 3 },
            send(0, 3),
            Action::Probe { slot: 2 },
        ],
    );
    // The owner still hosts the previous address the removed device knows,
    // for the lagging member alone.
    let previous = sim.generation_of(epoch_of(&sim, 1));
    assert!(hosted_generations(&sim, OWNER).contains(&previous));
    assert!(sim.slots[2].cached.len() > 1);
    let refused = sim.probes_refused;
    assert!(refused > 0, "the probe never reached the owner");
    script(
        &mut sim,
        &[Action::Online { slot: 1 }, Action::Probe { slot: 2 }],
    );
    script(&mut sim, &[Action::Heal, Action::Probe { slot: 2 }]);
    assert!(sim.probes_refused > refused);
    assert!(!hosted_generations(&sim, OWNER).contains(&previous));
}

/// An invitation's address is hosted from its creation until the owner admits
/// its joiner as a member, and an unused one until it expires; a joiner who
/// arrives after the expiry finds nobody.
#[test]
fn an_invitation_address_ends_at_admission_and_at_expiry() {
    let mut sim = Sim::aligned(Seed(9090));
    script(&mut sim, &[Action::Heal, Action::Admit { slot: 3 }]);
    let id = |sim: &Sim, slot: usize| {
        Served::Invitation(sim.slots[slot].invitation.as_ref().expect("invitation").id)
    };
    let first = id(&sim, 3);
    assert!(hosted_by(&sim, OWNER).contains(&first));
    script(&mut sim, &[Action::Join { slot: 3 }]);
    // Bound to its request, it stays answerable until the joiner proves it
    // joined.
    assert!(hosted_by(&sim, OWNER).contains(&first));
    // The owner hosts its new address from the admission on, so the
    // joiner's first sync reaches it there, which ends the invitation.
    script(&mut sim, &[Action::Connect { from: 3, to: 0 }]);
    assert!(sim.slots[3].met_owner);
    assert!(!hosted_by(&sim, OWNER).contains(&first));
    script(
        &mut sim,
        &[
            Action::Offline { slot: 0 },
            Action::Admit { slot: 4 },
            Action::Online { slot: 0 },
        ],
    );
    let second = id(&sim, 4);
    assert!(hosted_by(&sim, OWNER).contains(&second));
    assert!(sim.slots[4].bound_at.is_none());
    let lifetime = u32::try_from(vor_crypto::pairing::INVITATION_LIFETIME_SECONDS).unwrap();
    script(
        &mut sim,
        &[
            Action::AdvanceClock {
                slot: 0,
                seconds: lifetime,
            },
            Action::Admit { slot: 4 },
        ],
    );
    assert!(!hosted_by(&sim, OWNER).contains(&second));
    assert!(sim.slots[4].bound_at.is_none());
}

/// With the owner offline throughout, a joiner tells from its own clock that
/// its invitation's signed expiry passed, and its join ends there; until
/// then it keeps waiting for the owner.
#[test]
fn a_joiner_sees_its_invitation_expire_with_the_owner_offline() {
    let mut sim = Sim::aligned(Seed(9091));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::Offline { slot: 0 },
            Action::Admit { slot: 4 },
        ],
    );
    assert!(sim.slots[4].joining.is_some());
    let expires_at = sim.slots[4].invitation.as_ref().unwrap().expires_at;
    let until = u32::try_from(expires_at - sim.slots[4].clock.now().as_secs()).unwrap();
    script(
        &mut sim,
        &[
            Action::AdvanceClock {
                slot: 4,
                seconds: until - 1,
            },
            Action::Admit { slot: 4 },
        ],
    );
    assert!(sim.slots[4].joining.is_some(), "the expiry has not passed");
    script(
        &mut sim,
        &[
            Action::AdvanceClock {
                slot: 4,
                seconds: 1,
            },
            Action::Admit { slot: 4 },
        ],
    );
    assert!(
        sim.slots[4].joining.is_none(),
        "the join ended on its own: clock {} expiry {expires_at}",
        sim.slots[4].clock.now().as_secs()
    );
    assert!(sim.slots[4].invitation.is_none());
}

/// A member that claims an epoch it does not hold proves nothing: the owner's
/// record and every reachability property stay as the model derives them.
#[test]
fn a_member_claiming_a_later_epoch_in_its_hello_proves_nothing() {
    let mut sim = Sim::aligned(Seed(10_101));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::Offline { slot: 1 },
            remove(2),
            Action::Approve,
            Action::Admit { slot: 3 },
            Action::Join { slot: 3 },
            Action::Online { slot: 1 },
        ],
    );
    let (actual, current) = (epoch_of(&sim, 1), epoch_of(&sim, OWNER));
    let device = sim.slots[1].device.expect("device");
    let floor = sim.model.floors[&device];
    let served = vor_test_fixtures::reach(
        sim.slots[1].vault.as_ref().expect("member"),
        sim.owner().expect("owner"),
    )
    .expect("the member reaches the owner");
    for claim in [actual + 1, current - 1, current] {
        let handshake = sim
            .handshake(1, OWNER, served, Caller::HandBuilt { claim: Some(claim) })
            .expect("handshake");
        assert!(handshake
            .claims
            .iter()
            .all(|claim| !claim.truthful || claim.by == 1));
        sim.record_claims(&handshake.claims).expect("claims");
        sim.audit()
            .unwrap_or_else(|violation| panic!("claim {claim}: {violation:?}"));
    }
    assert_eq!(sim.model.floors[&device], floor);
    script(&mut sim, &[Action::Heal]);
}

/// A member that acknowledges a commit and then returns to a copy of its
/// store from before it, which the owner cannot tell from one that lied
/// about applying it, moves its own floor past its epoch. While it still
/// reaches the owner, the owner catches it up from the epoch it names,
/// where it was a member; every honest member still crosses and the
/// owner's record stays within its bound. Removing it retires every
/// address it held up.
#[test]
fn a_member_lying_about_its_epoch_moves_only_its_own_record() {
    let mut sim = Sim::aligned(Seed(11_111));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::Offline { slot: 1 },
            Action::Offline { slot: 2 },
            Action::Admit { slot: 3 },
            Action::Join { slot: 3 },
            Action::Admit { slot: 4 },
            Action::Join { slot: 4 },
            Action::Online { slot: 1 },
            Action::Online { slot: 2 },
        ],
    );
    sim.malicious.insert(1);
    let actual = epoch_of(&sim, 1);
    let device = sim.slots[1].device.expect("device");
    let backup = store_copy(&sim, 1);
    script(&mut sim, &[send(1, 0)]);
    deliver_until(&mut sim, 64, |sim| {
        sim.model.floors.get(&device) == Some(&(actual + 1))
    });
    while !sim.links.is_empty() {
        script(&mut sim, &[Action::Sever { pick: 0 }]);
    }
    restore_copy(&mut sim, 1, &backup);
    assert_eq!(epoch_of(&sim, 1), actual);
    assert_eq!(sim.model.floors[&device], actual + 1);
    // The owner still answers it at an address both hold while it moves,
    // and serves it from the epoch it names.
    for _ in 0..3 {
        script(&mut sim, &[send(1, 0), Action::ReleaseAll]);
    }
    assert_eq!(epoch_of(&sim, 1), epoch_of(&sim, OWNER));
    // The honest member at the same epoch still crosses.
    for _ in 0..3 {
        script(&mut sim, &[send(2, 0), Action::ReleaseAll]);
    }
    assert_eq!(epoch_of(&sim, 2), epoch_of(&sim, OWNER));
    script(&mut sim, &[remove(1), Action::Approve]);
    sim.malicious.clear();
    script(&mut sim, &[Action::Heal]);
    assert!(sim.model.floors.is_empty());
    assert_eq!(
        hosted_by(&sim, OWNER)
            .into_iter()
            .filter(|served| matches!(served, Served::Generation(_)))
            .count(),
        1
    );
}

/// A copy of `slot`'s store files beside them.
fn store_copy(sim: &Sim, slot: usize) -> PathBuf {
    let path = &sim.slots[slot].path;
    let copy = path.with_extension("backup");
    std::fs::copy(path, &copy).expect("copy store");
    copy
}

/// Close `slot`, put `copy` back in place of its store, and open it again.
fn restore_copy(sim: &mut Sim, slot: usize, copy: &Path) {
    sim.sever(slot);
    sim.slots[slot].vault = None;
    let path = sim.slots[slot].path.clone();
    std::fs::copy(copy, &path).expect("restore store");
    sim.slots[slot].vault = Some(
        Vault::open(
            &path,
            GROUP,
            sim.key.clone(),
            sim.slots[slot].provider.fresh_storage(),
        )
        .expect("reopen the restored store"),
    );
    sim.slots[slot].last_epoch = epoch_of(sim, slot);
}

const fn refresh(slot: u8) -> Action {
    Action::Refresh { slot }
}

/// Every clock moves on one refresh interval.
fn a_day_passes() -> Vec<Action> {
    (0..SLOTS)
        .map(|slot| Action::AdvanceClock {
            slot,
            seconds: u32::try_from(KEY_REFRESH_INTERVAL_SECONDS).expect("interval"),
        })
        .collect()
}

/// Step every action with each transfer delivered, failing on the first
/// violation.
fn delivered(sim: &mut Sim, actions: &[Action]) {
    for action in actions {
        step_delivered(sim, *action)
            .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
    }
}

/// R7 across membership changes: every member that applied a commit keeps
/// answering current members at its previous address until its new one is
/// published, and a device that joins reaches the owner at once.
#[test]
fn members_stay_reachable_across_a_commit_until_their_new_address_is_up() {
    let mut sim = Sim::aligned(Seed(12_121));
    for action in [
        Action::Heal,
        Action::Admit { slot: 3 },
        Action::Join { slot: 3 },
        send(0, 1),
        send(0, 2),
        remove(3),
        Action::Approve,
        send(0, 1),
        send(1, 0),
        send(0, 2),
        send(2, 0),
        Action::Heal,
    ] {
        step_delivered(&mut sim, action)
            .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
    }
}

/// A copy of a member taken before its refresh follows every commit up to
/// the owner's batch that applies that refresh, then reads nothing; a copy of
/// a member that has not refreshed since keeps following until its own
/// refresh commit; a copy of the owner follows none of the owner's commits.
#[test]
fn a_copied_device_reads_nothing_written_after_its_next_refresh_commit() {
    let mut sim = Sim::aligned(Seed(9090));
    let mut first = vec![Action::Heal];
    first.extend(a_day_passes());
    first.extend([
        Action::Capture { slot: 1 },
        Action::Capture { slot: 2 },
        Action::Capture { slot: 0 },
        Action::Write {
            slot: 0,
            key: 0,
            value: Some(1),
        },
        refresh(1),
        send(1, 0),
    ]);
    first.extend(a_day_passes());
    first.extend([
        refresh(0),
        Action::Write {
            slot: 0,
            key: 1,
            value: Some(2),
        },
        Action::Heal,
    ]);
    delivered(&mut sim, &first);
    // A member also queues its refresh whenever one is due as it meets the
    // owner, so which batch heals a copy follows from what its device queued.
    let healed = |sim: &Sim, index: usize| {
        let capture = &sim.captures[index];
        sim.batches[capture.batches_seen..]
            .iter()
            .find(|(_, applied)| !applied.is_disjoint(&capture.queued_after))
            .map(|(epoch, _)| *epoch)
    };
    let first_healed = healed(&sim, 0).expect("the member's refresh was applied");
    assert!(sim.captures[0].stopped);
    assert_eq!(sim.captures[0].session.epoch().get(), first_healed - 1);
    assert!(sim.captures[2].stopped, "a copy of the owner follows none");
    match healed(&sim, 1) {
        Some(epoch) => {
            assert!(sim.captures[1].stopped);
            assert_eq!(sim.captures[1].session.epoch().get(), epoch - 1);
        }
        None => assert_eq!(sim.captures[1].session.epoch().get(), epoch_of(&sim, OWNER)),
    }

    let mut second = a_day_passes();
    second.extend([refresh(2), send(2, 0), refresh(0), Action::Heal]);
    delivered(&mut sim, &second);
    let second_healed = healed(&sim, 1).expect("the second member's refresh was applied");
    assert!(sim.captures[1].stopped);
    assert_eq!(sim.captures[1].session.epoch().get(), second_healed - 1);
    assert!(epoch_of(&sim, OWNER) >= second_healed);
}

/// Refresh commits interleave with joins, removals, a lagging member and a
/// partition. A refresh the epoch outran is declined and queued again, a
/// removed member's refresh is declined, and every invariant holds at every
/// step, with every device converged after healing.
#[test]
fn refresh_commits_interleave_with_joins_removals_and_lagging_members() {
    let mut sim = Sim::aligned(Seed(9191));
    let mut actions = vec![Action::Heal];
    actions.extend(a_day_passes());
    actions.extend([
        Action::Offline { slot: 2 },
        Action::Capture { slot: 1 },
        refresh(1),
        send(1, 0),
        Action::Admit { slot: 3 },
        Action::Join { slot: 3 },
        refresh(3),
        send(3, 0),
    ]);
    actions.extend(a_day_passes());
    actions.extend([
        refresh(0),
        Action::Partition { from: 0, to: 1 },
        Action::Partition { from: 1, to: 0 },
        Action::Online { slot: 2 },
        refresh(2),
        send(2, 0),
        refresh(4),
        Action::Admit { slot: 4 },
        Action::Join { slot: 4 },
        refresh(4),
        send(4, 0),
        remove(4),
        Action::Approve,
        refresh(0),
        Action::Reconnect { from: 0, to: 1 },
        Action::Reconnect { from: 1, to: 0 },
        send(0, 1),
        Action::ReleaseAll,
        send(1, 0),
        Action::Heal,
        // The member whose first refresh the epoch outran queues another.
        refresh(1),
        send(1, 0),
    ]);
    actions.extend(a_day_passes());
    actions.extend([refresh(0), Action::Heal]);
    delivered(&mut sim, &actions);
    // Members meeting the owner queue their own due refreshes too; the last
    // batch carries the requeued one.
    let (_, applied) = sim.batches.last().cloned().expect("a refresh commit");
    assert!(
        !applied.is_disjoint(&sim.captures[0].queued_after),
        "{:?}",
        sim.batches
    );
    assert!(sim.captures[0].stopped);
    for slot in 1..usize::from(SLOTS) {
        if !sim.removed(slot) && sim.slots[slot].vault.is_some() {
            assert_eq!(epoch_of(&sim, slot), epoch_of(&sim, OWNER));
        }
    }
}

/// A member and the owner crash at every durable step of a refresh: the
/// member's queued refresh, the owner's batch, and its declines. Each failed
/// transaction leaves the old state and the retry succeeds.
#[test]
fn a_crash_at_every_durable_step_of_a_refresh_is_retryable() {
    let mut sim = Sim::aligned(Seed(9292));
    let mut actions = vec![
        Action::Admit { slot: 3 },
        Action::Join { slot: 3 },
        Action::Admit { slot: 4 },
        Action::Join { slot: 4 },
        Action::Heal,
    ];
    actions.extend(a_day_passes());
    actions.extend([
        fault(1, FaultPoint::MembershipState, true, FaultOp::Refresh),
        fault(2, FaultPoint::RequestInsert, false, FaultOp::Refresh),
        fault(3, FaultPoint::RefreshRecord, true, FaultOp::Refresh),
        fault(4, FaultPoint::Generation, false, FaultOp::Refresh),
        send(1, 0),
        send(2, 0),
        send(3, 0),
        send(4, 0),
    ]);
    actions.extend(a_day_passes());
    actions.extend([
        fault(0, FaultPoint::RefreshRecord, true, FaultOp::Refresh),
        Action::Heal,
    ]);
    for point in [
        FaultPoint::MembershipState,
        FaultPoint::CommitArchive,
        FaultPoint::LaggingRow,
        FaultPoint::RetainedEpoch,
    ] {
        actions.extend(a_day_passes());
        actions.extend([fault(0, point, true, FaultOp::Refresh), Action::Heal]);
    }
    delivered(&mut sim, &actions);
    assert_eq!(
        sim.fired,
        [
            FaultPoint::MembershipState,
            FaultPoint::RequestInsert,
            FaultPoint::RefreshRecord,
            FaultPoint::Generation,
            FaultPoint::RefreshRecord,
            FaultPoint::MembershipState,
            FaultPoint::CommitArchive,
            FaultPoint::LaggingRow,
            FaultPoint::RetainedEpoch,
        ],
        "every scripted fault must fire"
    );
}

#[test]
fn store_row_faults_retry_through_the_vault_world() {
    let mut sim = Sim::aligned(Seed(6051));
    script(
        &mut sim,
        &[
            fault(
                0,
                FaultPoint::InvitationInsert,
                true,
                FaultOp::Admit { target: 3 },
            ),
            fault(
                0,
                FaultPoint::AccessRequestInsert,
                true,
                FaultOp::Admit { target: 4 },
            ),
            Action::Join { slot: 3 },
            Action::Join { slot: 4 },
            fault(
                0,
                FaultPoint::InvitationDelete,
                true,
                FaultOp::Connect { member: 3 },
            ),
            Action::Heal,
            fault(
                1,
                FaultPoint::AuthorFrontier,
                true,
                FaultOp::Write {
                    key: 0,
                    value: Some(8),
                },
            ),
            fault(
                1,
                FaultPoint::AuthorFrontierUpdate,
                true,
                FaultOp::Write {
                    key: 0,
                    value: Some(9),
                },
            ),
            Action::Heal,
        ],
    );
    for point in [
        FaultPoint::InvitationInsert,
        FaultPoint::AccessRequestInsert,
        FaultPoint::InvitationDelete,
        FaultPoint::AuthorFrontier,
        FaultPoint::AuthorFrontierUpdate,
    ] {
        assert!(
            sim.fired.contains(&point),
            "{point:?} did not fire: {:?}",
            sim.fired
        );
    }
}

/// Device `slot`'s address in its current generation.
fn current_address(sim: &Sim, slot: usize) -> OnionAddress {
    sim.slots[slot]
        .vault
        .as_ref()
        .expect("vault")
        .access()
        .unwrap()
        .service_plan()
        .expect("plan")
        .current()
        .address()
}

/// An add alone never moves an address: the owner admits a device, every
/// member applies the add, and each keeps the address it had, while the
/// joiner computes those same addresses from the generation it was carried.
#[test]
fn an_add_alone_never_moves_an_address() {
    let mut sim = Sim::aligned(Seed(20_100));
    script(&mut sim, &[Action::Heal]);
    let before: Vec<_> = (0..3).map(|slot| current_address(&sim, slot)).collect();
    script(
        &mut sim,
        &[
            Action::Admit { slot: 3 },
            Action::Join { slot: 3 },
            Action::Heal,
        ],
    );
    for slot in 1..4 {
        assert_eq!(epoch_of(&sim, slot), epoch_of(&sim, OWNER), "slot {slot}");
    }
    let after: Vec<_> = (0..3).map(|slot| current_address(&sim, slot)).collect();
    assert_eq!(after, before);
    let joiner = sim.slots[3].vault.as_ref().expect("joiner");
    for (slot, address) in before.iter().enumerate() {
        let device = sim.slots[slot].device.expect("device");
        assert_eq!(
            joiner
                .access()
                .unwrap()
                .dial_candidates(device)
                .expect("candidates")
                .first()
                .map(vor_crypto::device::Contact::address),
            Some(*address),
            "slot {slot}"
        );
    }
}

/// Whether device `slot` hosts its address in its current generation now.
fn hosts_current(sim: &Sim, slot: usize) -> bool {
    let vault = sim.slots[slot].vault.as_ref().expect("vault");
    let current = vault
        .access()
        .unwrap()
        .service_plan()
        .expect("plan")
        .current()
        .address();
    vor_test_fixtures::served(vault)
        .iter()
        .any(|(address, _, _)| *address == current)
}

/// Every device hosts its address in a new generation from the moment it
/// applies the removal that starts it, and the owner keeps hosting its
/// current address as it admits a device. No member ever dials an address
/// its device has not launched.
#[test]
fn a_removal_launches_the_new_address_at_once() {
    for run in 0..8 {
        let mut sim = Sim::aligned(Seed(20_000 + run));
        script(&mut sim, &[Action::Heal, Action::Admit { slot: 3 }]);
        assert!(hosts_current(&sim, OWNER), "run {run}: after admission");
        script(
            &mut sim,
            &[Action::Join { slot: 3 }, remove(3), Action::Approve],
        );
        for action in [send(0, 1), send(0, 2)] {
            step_delivered(&mut sim, action)
                .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
        }
        for slot in [OWNER, 1, 2] {
            assert!(hosts_current(&sim, slot), "run {run}: slot {slot}");
        }
    }
}

#[test]
fn history_rows_reachability_and_revocation_retry_after_faults() {
    let mut sim = Sim::aligned(Seed(6052));
    script(
        &mut sim,
        &[
            Action::Write {
                slot: 1,
                key: 1,
                value: Some(1),
            },
            Action::Heal,
            fault(
                2,
                FaultPoint::EntryInsert,
                true,
                FaultOp::Write {
                    key: 1,
                    value: Some(2),
                },
            ),
            fault(
                2,
                FaultPoint::AuthorFrontierUpdate,
                true,
                FaultOp::Write {
                    key: 1,
                    value: Some(3),
                },
            ),
            fault(
                1,
                FaultPoint::ReachedRecord,
                true,
                FaultOp::FinishTransfer { member: 0 },
            ),
            Action::Offline { slot: 0 },
            Action::Admit { slot: 3 },
            Action::Online { slot: 0 },
            fault(
                0,
                FaultPoint::InvitationDelete,
                true,
                FaultOp::RevokeInvitation { target: 3 },
            ),
            Action::Heal,
        ],
    );
    for point in [
        FaultPoint::EntryInsert,
        FaultPoint::AuthorFrontierUpdate,
        FaultPoint::ReachedRecord,
        FaultPoint::InvitationDelete,
    ] {
        assert!(
            sim.fired.contains(&point),
            "{point:?} did not fire: {:?}",
            sim.fired
        );
    }
}

#[test]
fn joining_install_and_departed_invitation_cleanup_retry_after_faults() {
    let mut sim = Sim::aligned(Seed(6053));
    script(
        &mut sim,
        &[
            Action::Admit { slot: 3 },
            fault(
                3,
                FaultPoint::MembershipState,
                true,
                FaultOp::Join { target: 3 },
            ),
            Action::RequestRemoval {
                requester: 0,
                target: 3,
            },
            fault(0, FaultPoint::InvitationDelete, true, FaultOp::Approve),
            Action::Admit { slot: 4 },
            fault(
                4,
                FaultPoint::RefreshRecord,
                true,
                FaultOp::Join { target: 4 },
            ),
            Action::Heal,
        ],
    );
    for point in [
        FaultPoint::MembershipState,
        FaultPoint::InvitationDelete,
        FaultPoint::RefreshRecord,
    ] {
        assert!(
            sim.fired.contains(&point),
            "{point:?} did not fire: {:?}",
            sim.fired
        );
    }
}

#[test]
fn seeded_fault_draws_include_installation_and_invitation_revocation() {
    let mut rng = Seed(8051).stream("fault-operation-coverage");
    let mut install = false;
    let mut revoke = false;
    for _ in 0..4096 {
        if let Action::Fault { op, .. } = draw_fault(&mut rng) {
            install |= matches!(op, FaultOp::Join { .. });
            revoke |= matches!(op, FaultOp::RevokeInvitation { .. });
        }
    }
    assert!(install, "seeded faults never install membership");
    assert!(revoke, "seeded faults never revoke an invitation");
}

#[test]
fn installation_can_complete_when_a_seeded_fault_does_not_fire() {
    let mut sim = Sim::aligned(Seed(8052));
    script(
        &mut sim,
        &[
            Action::Admit { slot: 3 },
            fault(
                3,
                FaultPoint::EntryInsert,
                true,
                FaultOp::Join { target: 3 },
            ),
            Action::Heal,
        ],
    );
    assert_eq!(sim.faults_fired, 0);
    assert!(sim.slots[3].vault.is_some());
}

#[test]
fn a_seeded_revocation_without_an_invitation_is_idle() {
    let mut sim = Sim::aligned(Seed(8053));
    script(
        &mut sim,
        &[
            fault(
                0,
                FaultPoint::InvitationDelete,
                true,
                FaultOp::RevokeInvitation { target: 3 },
            ),
            Action::Heal,
        ],
    );
    assert_eq!(sim.faults_fired, 0);
}

/// The addresses `slot` hosts for epochs, without its invitation services.
fn hosted_addresses(sim: &Sim, slot: usize) -> BTreeSet<OnionAddress> {
    vor_test_fixtures::served(sim.slots[slot].vault.as_ref().expect("vault"))
        .into_iter()
        .filter(|(_, _, served)| !matches!(served, Served::Invitation(_)))
        .map(|(address, _, _)| address)
        .collect()
}

/// Daily key refreshes heal keys without moving any address: across refresh
/// commits every device hosts exactly what it hosted before, and a member
/// that missed only refreshes needs no catch-up address. It reaches the owner
/// at the address it holds and takes the refresh commits there.
#[test]
fn key_refreshes_move_no_address() {
    let mut sim = Sim::aligned(Seed(13_131));
    script(&mut sim, &[Action::Heal]);
    let start = epoch_of(&sim, OWNER);
    let before: Vec<_> = (0..3).map(|slot| hosted_addresses(&sim, slot)).collect();
    for _ in 0..2 {
        let mut actions = a_day_passes();
        actions.extend([refresh(1), send(1, 0), refresh(0), send(0, 1)]);
        delivered(&mut sim, &actions);
    }
    assert_eq!(epoch_of(&sim, OWNER), start + 2);
    assert_eq!(epoch_of(&sim, 2), start);
    for (slot, hosted) in before.iter().enumerate() {
        assert_eq!(&hosted_addresses(&sim, slot), hosted, "slot {slot}");
    }
    delivered(&mut sim, &[send(2, 0), send(2, 0), Action::Heal]);
    assert_eq!(epoch_of(&sim, 2), epoch_of(&sim, OWNER));
}

/// Over Tor a new address can take minutes to become dialable. Here no new
/// address publishes for half an hour: every member still answers at its
/// previous address, nothing retires on a timer, and the change and every
/// write reach everyone through the addresses that answer. A previous
/// address retires only once every member met its device at a later one.
#[test]
fn sync_converges_while_new_addresses_publish_past_the_switch() {
    let mut sim = Sim::aligned(Seed(14_141));
    script(
        &mut sim,
        &[
            Action::Admit { slot: 3 },
            Action::Join { slot: 3 },
            Action::Heal,
        ],
    );
    sim.publication_gates = true;
    let held: Vec<_> = (0..2).map(|slot| hosted_addresses(&sim, slot)).collect();
    delivered(
        &mut sim,
        &[
            Action::RequestRemoval {
                requester: 0,
                target: 2,
            },
            Action::Approve,
            Action::Write {
                slot: 1,
                key: 0,
                value: Some(7),
            },
            send(0, 1),
            send(1, 0),
            send(3, 0),
        ],
    );
    for _ in 0..30 {
        let mut actions: Vec<Action> = (0..SLOTS)
            .map(|slot| Action::AdvanceClock { slot, seconds: 60 })
            .collect();
        actions.extend([send(0, 1), send(1, 0), send(0, 3), send(3, 0)]);
        delivered(&mut sim, &actions);
    }
    for (slot, previous) in held.iter().enumerate() {
        let vault = sim.slots[slot].vault.as_ref().expect("vault");
        let plan = vault.access().unwrap().service_plan().expect("plan");
        assert!(
            matches!(plan.switch(), Switch::Overlap { .. }),
            "slot {slot}: {:?}",
            plan.switch()
        );
        assert!(hosted_addresses(&sim, slot).is_superset(previous));
    }
    for slot in [1, 3] {
        assert_eq!(epoch_of(&sim, slot), epoch_of(&sim, OWNER));
        assert!(sim.in_sync(slot, OWNER), "slot {slot}");
    }
    sim.publication_gates = false;
    delivered(&mut sim, &[Action::Heal]);
}

/// Every attack a Byzantine member draws.
fn every_attack(key: u8, twin: u8) -> Vec<Attack> {
    let mut attacks = vec![
        Attack::Junk,
        Attack::Replay,
        Attack::StaleEpoch { key },
        Attack::MemberCommit,
        Attack::Reorder { key },
        Attack::Phantom {
            key,
            count: 10,
            twin,
        },
        Attack::NoDevice,
        Attack::Impersonate {
            requester: 1,
            target: 0,
        },
        Attack::Impersonate {
            requester: 0,
            target: 1,
        },
    ];
    for forgery in [
        Forgery::Signature,
        Forgery::Duplicate,
        Forgery::Overfull,
        Forgery::Exhausted,
    ] {
        attacks.push(Attack::Forge { key, forgery });
    }
    for count in 2..=4 {
        attacks.push(Attack::Equivocate { key, count, twin });
    }
    attacks
}

/// Member 2 runs a modified client. Honest devices write and meet it, it
/// sends every attack to each of them, the owner removes it, and every
/// property holds throughout: refused frames end their connection and
/// change nothing, honest devices converge, no honest version is lost, and
/// only the roster's writers' versions are shown.
#[test]
fn a_byzantine_member_cannot_break_honest_devices() {
    const BYZANTINE: u8 = 2;
    let mut sim = Sim::aligned(Seed(2201));
    let mut actions = vec![
        Action::Admit { slot: 3 },
        Action::Join { slot: 3 },
        Action::Heal,
        Action::Write {
            slot: 1,
            key: 0,
            value: Some(0x11),
        },
        Action::Write {
            slot: 3,
            key: 1,
            value: Some(0x31),
        },
        Action::Heal,
    ];
    for (key, twin) in [(0, 3), (1, 1), (2, 0)] {
        for attack in every_attack(key, twin) {
            for to in [0, 1, 3] {
                actions.push(Action::Byzantine {
                    slot: BYZANTINE,
                    to,
                    attack,
                });
            }
        }
        actions.push(Action::Heal);
    }
    script(&mut sim, &actions);
    let device = sim.slots[usize::from(BYZANTINE)]
        .device
        .expect("byzantine device");
    let shown = sim
        .owner()
        .expect("owner")
        .membership_view()
        .expect("membership view")
        .members
        .into_iter()
        .find(|member| member.device == device)
        .expect("still a member")
        .evidence;
    for refusal in [
        Refusal::Forged,
        Refusal::MembershipChange,
        Refusal::ForeignRequest,
    ] {
        assert!(shown.refused(refusal).is_some(), "{refusal:?}: {shown:?}");
    }
    script(
        &mut sim,
        &[remove(BYZANTINE), Action::Approve, Action::Heal],
    );
    assert!(sim.forgeries_refused > 0, "no forgery reached a receiver");
    assert!(sim.removed(usize::from(BYZANTINE)));
}

/// The owner refuses a member's replayed commit and counts it against the
/// member. A copy of the owner's vault directory made after that holds the
/// same evidence, because the evidence lives in the copied store, and the
/// original keeps it too.
#[test]
fn a_copy_of_the_owner_carries_the_evidence_its_store_held() {
    const BYZANTINE: u8 = 1;
    let mut sim = Sim::aligned(Seed(2202));
    script(
        &mut sim,
        &[
            Action::Byzantine {
                slot: BYZANTINE,
                to: 0,
                attack: Attack::Replay,
            },
            Action::Clone { slot: 0 },
        ],
    );
    let device = sim.slots[usize::from(BYZANTINE)]
        .device
        .expect("byzantine device");
    let copy = usize::from(SLOTS);
    for slot in [OWNER, copy] {
        let evidence = sim.slots[slot]
            .vault
            .as_ref()
            .expect("vault")
            .access()
            .expect("access")
            .evidence(device)
            .expect("evidence");
        assert_eq!(
            evidence
                .refused(Refusal::MembershipChange)
                .map(std::num::NonZero::get),
            Some(1),
            "slot {slot}: {evidence:?}"
        );
    }
}

/// A Byzantine member gives two devices disjoint pairs of versions of one
/// key at one write sequence, each pair at the per-author cap. Honest
/// devices still converge on one state.
#[test]
fn a_byzantine_member_splitting_its_versions_at_the_cap_cannot_split_honest_devices() {
    let mut sim = Sim::aligned(Seed(2202));
    script(
        &mut sim,
        &[
            Action::Admit { slot: 3 },
            Action::Join { slot: 3 },
            Action::Heal,
            Action::Byzantine {
                slot: 2,
                to: 1,
                attack: Attack::Equivocate {
                    key: 0,
                    count: 10,
                    twin: 3,
                },
            },
            Action::Heal,
        ],
    );
    let byzantine = sim.slots[2].device.expect("byzantine device");
    for slot in [0, 1, 3] {
        let kept = current(sim.slots[slot].vault.as_ref().expect("vault"))
            .expect("versions")
            .into_iter()
            .filter(|version| version.author() == byzantine)
            .count();
        assert_eq!(kept, vor_core::vault::MAX_AUTHOR_VERSIONS, "slot {slot}");
    }
}

/// The selection of entry `key` at each of the three founding members.
fn selections(sim: &Sim, key: u8) -> Vec<vor_core::vault::Selection> {
    (0..3)
        .map(|slot| {
            let vault = sim.slots[slot].vault.as_ref().expect("vault");
            vault
                .access()
                .expect("access")
                .directory()
                .expect("directory")
                .into_iter()
                .find(|row| *row.name() == name(key))
                .expect("entry")
                .selection()
        })
        .collect()
}

/// Two members resolve one conflict concurrently. Keeping the same version
/// leaves two stored versions that every member reads as agreeing; keeping
/// different versions leaves a conflict.
#[test]
fn concurrent_resolutions_keeping_one_version_agree_and_different_ones_conflict() {
    for (first, second, agree) in [(0, 0, true), (1, 1, true), (0, 1, false)] {
        let mut sim = Sim::aligned(Seed(7_070));
        script(
            &mut sim,
            &[
                Action::Heal,
                Action::Write {
                    slot: 1,
                    key: 0,
                    value: Some(0xA1),
                },
                Action::Write {
                    slot: 2,
                    key: 0,
                    value: Some(0xA2),
                },
                Action::Heal,
            ],
        );
        assert!(selections(&sim, 0)
            .iter()
            .all(|selection| *selection == vor_core::vault::Selection::Conflict));
        script(
            &mut sim,
            &[
                Action::Resolve {
                    slot: 1,
                    key: 0,
                    pick: first,
                },
                Action::Resolve {
                    slot: 2,
                    key: 0,
                    pick: second,
                },
                Action::Heal,
            ],
        );
        for (slot, member) in sim.slots.iter().enumerate().take(3) {
            let stored = current(member.vault.as_ref().expect("vault"))
                .expect("current versions")
                .into_iter()
                .filter(|version| *version.name() == name(0))
                .count();
            assert_eq!(stored, 2, "slot {slot} keeps both resolutions");
        }
        for (slot, selection) in selections(&sim, 0).into_iter().enumerate() {
            match selection {
                vor_core::vault::Selection::Agreed(agreed) if agree => {
                    assert_eq!(agreed.count(), 2, "slot {slot}");
                }
                vor_core::vault::Selection::Conflict if !agree => {}
                other => panic!("picks {first} and {second}, slot {slot}: {other:?}"),
            }
        }
    }
}

/// A crash inside a joiner's installation of its grant, at either durable
/// statement, leaves its pending join exactly retryable: the joiner then
/// installs the same grant and holds the owner's epoch.
#[test]
fn a_crash_while_installing_a_grant_leaves_the_join_retryable() {
    for point in [FaultPoint::MembershipState, FaultPoint::RefreshRecord] {
        let mut sim = Sim::aligned(Seed(9191));
        let fired = sim.faults_fired;
        script(
            &mut sim,
            &[
                Action::Admit { slot: 3 },
                fault(3, point, true, FaultOp::Join { target: 3 }),
            ],
        );
        assert_eq!(sim.faults_fired, fired + 1, "{point:?} must fire");
        assert!(sim.slots[3].joining.is_none() && sim.slots[3].grant.is_none());
        assert_eq!(epoch_of(&sim, 3), epoch_of(&sim, OWNER));
    }
}

/// A member that sends, inside its own admitted connection, another
/// author's version with altered content and a removal request in another
/// device's name has both refused everywhere: the version by its author's
/// signature, the request by the connection's authenticated peer.
#[test]
fn a_member_forging_another_author_inside_its_own_channel_is_refused() {
    for seed in 0..4 {
        let mut sim = Sim::aligned(Seed(seed));
        script(
            &mut sim,
            &[
                Action::Write {
                    slot: 2,
                    key: 0,
                    value: Some(0xC0),
                },
                Action::Write {
                    slot: 0,
                    key: 1,
                    value: Some(0xC1),
                },
                Action::Heal,
                Action::Forge {
                    forger: 1,
                    author: 2,
                    key: 0,
                },
                Action::Forge {
                    forger: 1,
                    author: 0,
                    key: 1,
                },
                Action::Heal,
            ],
        );
        assert_eq!(sim.forgeries, 2, "seed {seed}");
    }
}

/// A device keeps its connection open across its own removal. Nothing
/// crosses it once the other end applied the removal, in either direction.
#[test]
fn a_removed_device_holding_an_old_connection_gets_nothing() {
    for seed in 0..4 {
        let mut sim = Sim::aligned(Seed(4200 + seed));
        script(
            &mut sim,
            &[
                Action::Heal,
                Action::Write {
                    slot: 0,
                    key: 0,
                    value: Some(0xE0),
                },
                Action::Write {
                    slot: 2,
                    key: 1,
                    value: Some(0xE1),
                },
                Action::Transfer { from: 2, to: 0 },
            ],
        );
        assert!(sim.link_index(2, OWNER).is_some(), "seed {seed}");
        let owners = revisions_of(sim.owner().unwrap(), &name(0)).unwrap();
        let removed = revisions_of(sim.slots[2].vault.as_ref().unwrap(), &name(1)).unwrap();
        script(&mut sim, &[remove(2), Action::Approve, Action::ReleaseAll]);
        assert!(sim.removed(2), "seed {seed}");
        let reached = revisions_of(sim.slots[2].vault.as_ref().unwrap(), &name(0)).unwrap();
        assert!(reached.is_disjoint(&owners), "seed {seed}");
        let kept = revisions_of(sim.owner().unwrap(), &name(1)).unwrap();
        assert!(kept.is_disjoint(&removed), "seed {seed}");
        script(&mut sim, &[Action::Heal]);
    }
}

/// Transport messages a member wrote at one epoch are refused once the
/// epoch moves: in their own connection by the recheck of every operation,
/// and in a connection at the new epoch by that channel's keys.
#[test]
fn a_frame_replayed_across_epochs_is_refused() {
    let mut sim = Sim::aligned(Seed(5151));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::Write {
                slot: 1,
                key: 0,
                value: Some(0xF0),
            },
            Action::Write {
                slot: 1,
                key: 1,
                value: Some(0xF1),
            },
            Action::Transfer { from: 1, to: 0 },
        ],
    );
    let index = sim.link_index(1, OWNER).expect("a connection");
    let SimLink { a, b, mut link, .. } = sim.links.remove(index);
    let from = if a == 1 { End::A } else { End::B };
    let data = |frame: &PeerFrame| matches!(frame, PeerFrame::Data(_));
    let (delivered, held) = {
        let (va, vb) = pair(&mut sim.slots, a, b).unwrap();
        let mut ends = Ends { a: va, b: vb };
        let first = link.intercept(&mut ends, from, data).unwrap().unwrap();
        let delivered = link.seal(from, &Item::Frame(Box::new(first))).unwrap();
        link.deliver(&mut ends, from, &delivered).unwrap();
        let second = link.intercept(&mut ends, from, data).unwrap().unwrap();
        let held = link.seal(from, &Item::Frame(Box::new(second))).unwrap();
        (delivered, held)
    };
    let before = revisions_of(sim.owner().unwrap(), &name(0))
        .unwrap()
        .union(&revisions_of(sim.owner().unwrap(), &name(1)).unwrap())
        .copied()
        .collect::<BTreeSet<_>>();
    let epoch = epoch_of(&sim, OWNER);
    script(&mut sim, &[remove(2), Action::Approve]);
    assert!(epoch_of(&sim, OWNER) > epoch);
    {
        let (va, vb) = pair(&mut sim.slots, a, b).unwrap();
        let mut ends = Ends { a: va, b: vb };
        assert!(link.deliver(&mut ends, from, &held).is_err());
        assert!(link.deliver(&mut ends, from, &delivered).is_err());
    }
    let after = revisions_of(sim.owner().unwrap(), &name(0))
        .unwrap()
        .union(&revisions_of(sim.owner().unwrap(), &name(1)).unwrap())
        .copied()
        .collect::<BTreeSet<_>>();
    assert_eq!(before, after);
    script(&mut sim, &[Action::Heal]);
    assert_eq!(epoch_of(&sim, 1), epoch_of(&sim, OWNER));
    let (member, owner) = pair(&mut sim.slots, 1, OWNER).unwrap();
    let mut fresh = Link::open(member, owner).unwrap();
    let from = End::A;
    let (va, vb) = pair(&mut sim.slots, 1, OWNER).unwrap();
    let mut ends = Ends { a: va, b: vb };
    for messages in [&delivered, &held] {
        assert!(fresh.deliver(&mut ends, from, messages).is_err());
    }
}

/// Every revision `slot` keeps of entry `key`.
fn kept_of(sim: &Sim, slot: usize, key: u8) -> BTreeSet<RevisionId> {
    kept(sim.slots[slot].vault.as_ref().expect("vault"))
        .expect("history")
        .iter()
        .filter(|version| *version.name() == name(key))
        .map(EntryVersion::revision)
        .collect()
}

/// History converges, and pruning reaches every device the same way: a
/// member cut off from the owner keeps every old version and sends them all
/// back when it heals, yet no device takes a pruned one back; the owner's
/// limit on versions per entry leaves every device the same history, never
/// without its current versions.
#[test]
fn history_and_pruning_converge_and_a_lagging_member_resurrects_nothing() {
    let mut sim = Sim::aligned(Seed(9090));
    let write = |slot: u8, value: u8| Action::Write {
        slot,
        key: 0,
        value: Some(value),
    };
    script(
        &mut sim,
        &[
            write(1, 1),
            Action::Heal,
            write(2, 2),
            write(2, 3),
            Action::Heal,
        ],
    );
    let all = kept_of(&sim, OWNER, 0);
    assert_eq!(all.len(), 3);
    for slot in [1, 2] {
        assert_eq!(kept_of(&sim, slot, 0), all, "slot {slot}");
    }
    script(
        &mut sim,
        &[
            Action::Partition { from: 0, to: 2 },
            Action::Partition { from: 2, to: 0 },
            Action::Partition { from: 1, to: 2 },
            Action::Partition { from: 2, to: 1 },
            Action::RemoveOld { key: 0 },
        ],
    );
    let after = kept_of(&sim, OWNER, 0);
    assert_eq!(after.len(), 1);
    assert_eq!(kept_of(&sim, 2, 0), all);
    script(
        &mut sim,
        &[
            Action::Reconnect { from: 0, to: 2 },
            Action::Reconnect { from: 2, to: 0 },
            Action::Reconnect { from: 1, to: 2 },
            Action::Reconnect { from: 2, to: 1 },
            send(2, 0),
            send(2, 1),
            Action::Heal,
        ],
    );
    for slot in [0, 1, 2] {
        assert_eq!(kept_of(&sim, slot, 0), after, "slot {slot}");
    }
    script(
        &mut sim,
        &[
            Action::LimitVersions { limit: Some(2) },
            write(1, 4),
            write(1, 5),
            write(2, 6),
            Action::Heal,
        ],
    );
    let limited = kept_of(&sim, OWNER, 0);
    assert!(limited.len() <= 2, "{limited:?}");
    for slot in [0, 1, 2] {
        assert_eq!(kept_of(&sim, slot, 0), limited, "slot {slot}");
        assert!(!current(sim.slots[slot].vault.as_ref().expect("vault"))
            .expect("current")
            .is_empty());
    }
}

/// A member's erasure stays on that member: the versions it erased never
/// return to it through any sync or restart, every other device keeps
/// them, healing settles with it, a later version building on an erased
/// one reaches it, and the owner's prune of versions it erased agrees.
#[test]
fn erasures_stay_on_their_device_and_sync_settles_on_them() {
    let mut sim = Sim::aligned(Seed(9191));
    let write = |slot: u8, value: Option<u8>| Action::Write {
        slot,
        key: 0,
        value,
    };
    script(
        &mut sim,
        &[
            write(1, Some(1)),
            Action::Heal,
            write(2, Some(2)),
            Action::Heal,
            write(1, None),
            Action::Heal,
        ],
    );
    let all = kept_of(&sim, OWNER, 0);
    assert_eq!(all.len(), 3);
    script(
        &mut sim,
        &[
            Action::Erase {
                slot: 2,
                key: 0,
                whole: true,
            },
            Action::Erase {
                slot: 1,
                key: 0,
                whole: false,
            },
            Action::Heal,
        ],
    );
    assert!(kept_of(&sim, 2, 0).is_empty());
    assert_eq!(kept_of(&sim, 1, 0).len(), 1);
    assert_eq!(kept_of(&sim, OWNER, 0), all);
    script(&mut sim, &[Action::Restart { slot: 2 }, Action::Heal]);
    assert!(kept_of(&sim, 2, 0).is_empty());
    script(&mut sim, &[write(1, Some(3)), Action::Heal]);
    let restored = kept_of(&sim, OWNER, 0);
    assert_eq!(restored.len(), 4);
    let new: BTreeSet<_> = restored.difference(&all).copied().collect();
    assert_eq!(kept_of(&sim, 2, 0), new);
    script(&mut sim, &[Action::RemoveOld { key: 0 }, Action::Heal]);
    for slot in [OWNER, 1, 2] {
        assert_eq!(kept_of(&sim, slot, 0), new, "slot {slot}");
    }
}

#[test]
fn unapproved_join_never_gets_keys_across_polls_and_restarts() {
    for seed in [3313, 3314, 3315] {
        let mut sim = Sim::aligned(Seed(seed));
        let before = sim.owner().unwrap().epoch();
        sim.request_join(3).unwrap().unwrap();
        for _ in 0..3 {
            sim.poll_owner(3).unwrap().unwrap();
            assert!(sim.slots[3].grant.is_none());
            assert_eq!(sim.owner().unwrap().epoch(), before);
            sim.restart(OWNER).unwrap();
            sim.restart(3).unwrap();
            sim.audit().unwrap();
        }
        sim.admit(3).unwrap().unwrap();
        sim.join(3).unwrap().unwrap();
        sim.audit().unwrap();
        assert!(sim.slots[3].vault.is_some());
    }
}

/// An absent member misses a roster change. Its catch-up address stays up
/// through the window, then closes even across owner restarts. This scenario
/// checks route expiry explicitly: indefinite-route liveness is intentionally
/// not the oracle after the configured deadline.
#[test]
fn seeded_old_onion_window_survives_offline_restart_and_clock_rollback() {
    use std::num::NonZeroU16;
    for seed in [33_181, 33_182, 33_183] {
        let mut sim = Sim::aligned(Seed(seed));
        vor_test_fixtures::approve_in(
            sim.owner_mut().unwrap(),
            &[vor_vault::approve::Ask::Settings(
                vor_crypto::approvals::SettingsChange::OnionRetention(
                    vor_crypto::OnionRetention::Days(NonZeroU16::new(1).unwrap()),
                ),
            )],
        )
        .unwrap();
        sim.record_owner_membership().unwrap();
        let old = sim
            .owner()
            .unwrap()
            .access()
            .unwrap()
            .service_plan()
            .unwrap()
            .current()
            .address();
        let removed = sim.slots[2].vault.as_ref().unwrap().device_id().unwrap();
        vor_test_fixtures::remove(sim.owner_mut().unwrap(), removed);
        sim.record_owner_membership().unwrap();
        let roster = sim
            .owner()
            .unwrap()
            .membership_view()
            .unwrap()
            .members
            .len();
        assert!(hosted_addresses(&sim, OWNER).contains(&old));
        sim.restart(OWNER).unwrap();
        assert!(sim.slots[OWNER].clock.advance(Duration::from_secs(86_399)));
        assert!(hosted_addresses(&sim, OWNER).contains(&old));
        assert!(sim.slots[OWNER].clock.advance(Duration::from_secs(1)));
        assert!(!hosted_addresses(&sim, OWNER).contains(&old));
        sim.restart(OWNER).unwrap();
        assert!(sim.slots[OWNER].clock.rewind(Duration::from_hours(24)));
        assert!(!hosted_addresses(&sim, OWNER).contains(&old));
        assert_eq!(
            sim.owner()
                .unwrap()
                .membership_view()
                .unwrap()
                .members
                .len(),
            roster
        );
    }
}

/// The committer's commits carry the authority's approval of exactly each
/// action they perform. A modified committer serving the members behind it
/// a removal without that approval, with the approval of another device's
/// removal, of a removal in another vault or signed by another key, or a
/// settings change under an approval a later change replaced, is refused by
/// every member, which keeps its state; the honest commit it serves next
/// reaches everyone, and nobody was removed.
#[test]
fn a_committers_commit_without_the_approval_of_its_action_is_refused_by_every_member() {
    use vor_crypto::approvals::{
        Action as Approved, ApprovalRequest, AuthoritySigner, SettingsChange,
    };
    let mut sim = Sim::aligned(Seed(9201));
    let six = SettingsChange::VersionLimit(vor_crypto::VersionLimit::AtMost(
        std::num::NonZeroU16::new(6).expect("six"),
    ));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::LimitVersions { limit: Some(6) },
            Action::Heal,
        ],
    );
    let forger = sim.stored_session(OWNER).expect("the owner's session");
    let target = sim.slots[2].device.expect("a member");
    let other = sim.slots[1].device.expect("a member");
    let stranger = vor_keys::MasterKey::for_test(b"another home", b"root").expect("a root");
    let forged_key = AuthoritySigner::derive(stranger.authority_root(), GROUP);
    let replaced = vor_test_fixtures::approve(
        GROUP,
        Approved::Settings {
            change: six,
            replaces: vor_core::EpochId::FIRST,
        },
    );
    let stay = forger.removal_of(target).expect("a member's stay");
    let forgeries = [
        (vor_crypto::Forgery::Remove(target), Vec::new()),
        (
            vor_crypto::Forgery::Remove(target),
            vec![vor_test_fixtures::removal(&forger, other)],
        ),
        (
            vor_crypto::Forgery::Remove(target),
            vec![vor_test_fixtures::approve(
                GroupId::from_bytes([92; 32]),
                stay,
            )],
        ),
        (
            vor_crypto::Forgery::Remove(target),
            vec![forged_key
                .approve(&ApprovalRequest::new(GROUP, stay), None)
                .expect("a forged approval")],
        ),
        (vor_crypto::Forgery::Settings(six), vec![replaced]),
    ]
    .map(|(change, approvals)| {
        let commit = forger
            .forged_commit(change, &approvals)
            .expect("a forged commit");
        data_frame(&borsh::to_vec(&(COMMIT_PAYLOAD, commit)).expect("encode"))
    });
    // The committer moves ahead with an honest settings commit, so it
    // serves every member behind it.
    script(&mut sim, &[Action::LimitVersions { limit: Some(7) }]);
    let ahead = epoch_of(&sim, OWNER);
    for slot in 1..usize::from(INITIAL_MEMBERS) {
        let behind = epoch_of(&sim, slot);
        assert!(behind < ahead);
        for forged in &forgeries {
            sim.deliver_forged(
                OWNER,
                slot,
                std::slice::from_ref(forged),
                Verdict::Refuse(None),
            )
            .expect("every member refuses the forged commit");
            assert_eq!(epoch_of(&sim, slot), behind);
        }
    }
    script(&mut sim, &[Action::Heal]);
    let members = sim.slots.iter().take(usize::from(INITIAL_MEMBERS));
    for member in members.skip(1) {
        let vault = member.vault.as_ref().expect("a member");
        assert_eq!(vault.epoch().get(), ahead);
        assert!(vault
            .membership_view()
            .expect("a view")
            .members
            .iter()
            .any(|member| member.device == target));
    }
}

/// A committer that withholds its commits for days delays membership and
/// nothing else: a queued removal waits, every member keeps its epoch and
/// its access, and entries written meanwhile still reach every member they
/// meet. Once the committer commits, everyone follows.
#[test]
fn a_committer_withholding_commits_for_days_delays_only_membership() {
    let mut sim = Sim::aligned(Seed(9202));
    script(
        &mut sim,
        &[
            Action::Heal,
            Action::RequestRemoval {
                requester: 1,
                target: 2,
            },
        ],
    );
    let epoch = epoch_of(&sim, OWNER);
    let removed = sim.slots[2].device.expect("a member");
    for day in 0..3u8 {
        let mut actions: Vec<Action> = (0..SLOTS)
            .map(|slot| Action::AdvanceClock {
                slot,
                seconds: 86_400,
            })
            .collect();
        actions.extend([
            Action::Write {
                slot: 1,
                key: 0,
                value: Some(day),
            },
            Action::Write {
                slot: 2,
                key: 1,
                value: Some(day),
            },
            Action::Transfer { from: 1, to: 2 },
            Action::ReleaseAll,
        ]);
        script(&mut sim, &actions);
        for slot in 0..usize::from(INITIAL_MEMBERS) {
            assert_eq!(epoch_of(&sim, slot), epoch, "day {day}");
        }
    }
    for slot in [1, 2] {
        let shown =
            current(sim.slots[slot].vault.as_ref().expect("a member")).expect("the member reads");
        for key in 0..2 {
            let path = vor_test_fixtures::clock::path(&name(key));
            assert!(shown.iter().any(|version| version.name() == &path));
        }
    }
    script(&mut sim, &[Action::Heal]);
    assert!(epoch_of(&sim, OWNER) > epoch);
    assert!(!sim.slots[1]
        .vault
        .as_ref()
        .expect("a member")
        .membership_view()
        .expect("a view")
        .members
        .iter()
        .any(|member| member.device == removed));
}
