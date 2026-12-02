"""Replayable fault decisions; public-network execution is not deterministic."""
from dataclasses import dataclass
from enum import Enum
import hashlib
from pathlib import Path
import random
import re


def round_seed(seed, round_number, purpose):
    """An independent replayable seed for one purpose in one vault round."""
    digest = hashlib.sha256(f"{seed}/{round_number}/{purpose}".encode()).digest()
    return int.from_bytes(digest[:8], "big")


def workload_replicas():
    """The client count: the peer StatefulSet's replicas in peers.yaml."""
    text = Path(__file__).with_name("peers.yaml").read_text()
    counts = re.findall(r"^  replicas: (\d+)$", text, re.M)
    if len(counts) != 1:
        raise ValueError("peers.yaml must name one replica count")
    return int(counts[0])


CLIENTS = workload_replicas()
VAULT_MEMBERS = 5
# Inclusive range for the seeded number of vaults in one campaign.
VAULT_COUNT = (3, 5)


def vault_groups(seed):
    """Distinct overlapping five-of-eight vaults that together use every client.

    Each group lists its owner first. Every vault's other three clients are its
    outsiders, whose exclusion the campaign verifies.
    """
    rng = random.Random(round_seed(seed, 0, "vaults"))
    count = rng.randint(*VAULT_COUNT)
    clients = range(CLIENTS)
    groups = []
    while len(groups) < count:
        uncovered = sorted(set(clients).difference(*groups))
        if len(groups) == count - 1 and uncovered:
            rest = rng.sample(sorted(set(clients) - set(uncovered)), VAULT_MEMBERS - len(uncovered))
            group = uncovered + rest
        else:
            group = rng.sample(clients, VAULT_MEMBERS)
        rng.shuffle(group)
        if frozenset(group) not in {frozenset(g) for g in groups}:
            groups.append(group)
    return tuple(tuple(g) for g in groups)


class NetworkFault(Enum):
    PARTITION = ("loss", "100%")
    DELAY = ("delay", "350ms", "150ms")
    LOSS = ("loss", "20%")
    DUPLICATE = ("duplicate", "25%")
    # Netem needs a delay queue to reorder packets. TCP restores byte order;
    # this does not substitute for reordering authenticated application frames.
    REORDER = ("delay", "200ms", "reorder", "50%", "25%")


@dataclass(frozen=True)
class FaultStep:
    fault: NetworkFault
    peers: tuple
    start_after_seconds: int
    hold_seconds: int

    def record(self):
        return {"fault": self.fault.name.lower(), "peers": self.peers,
                "start_after_seconds": self.start_after_seconds,
                "hold_seconds": self.hold_seconds}


def schedule(seed, members):
    members = tuple(sorted(members))
    if len(members) < 2 or len(set(members)) != len(members):
        raise ValueError("fault schedule requires distinct group members")
    rng = random.Random(seed)
    kinds = list(NetworkFault)
    rng.shuffle(kinds)
    return tuple(FaultStep(kind,
                           tuple(sorted(rng.sample(members, rng.randint(1, len(members) - 1)))),
                           rng.randint(0, 3), rng.randint(3, 8))
                 for kind in kinds)


@dataclass(frozen=True)
class LifecyclePlan:
    """Process, pod and storage faults for one vault.

    rolling: members whose pods are replaced one after another after a lock,
        while the others keep writing and pulling.
    sync_kill: member whose application is SIGKILLed in place mid-pull.
    download_kill: member whose pod is deleted, application frozen, mid-download.
        Never the owner, which serves the file.
    storage: member whose vault storage is read-only for a window.
    """
    rolling: tuple
    sync_kill: int
    sync_kill_delay_seconds: int
    download_kill: int
    storage: int
    storage_hold_seconds: int

    def record(self):
        return {"rolling": self.rolling, "sync_kill": self.sync_kill,
                "sync_kill_delay_seconds": self.sync_kill_delay_seconds,
                "download_kill": self.download_kill, "storage": self.storage,
                "storage_hold_seconds": self.storage_hold_seconds}


def lifecycle(seed, owner, members, readers=()):
    """`readers` hold read-only access, so the storage window, which writes
    from its member, picks among the others."""
    members = tuple(sorted(members))
    if len(members) < 2 or len(set(members)) != len(members) or owner not in members:
        raise ValueError("lifecycle plan requires distinct members including the owner")
    rng = random.Random(seed)
    rolling = tuple(rng.sample(members, rng.randint(2, min(3, len(members)))))
    return LifecyclePlan(rolling=rolling, sync_kill=rng.choice(members),
                         sync_kill_delay_seconds=rng.randint(0, 1),
                         download_kill=rng.choice([m for m in members if m != owner]),
                         storage=rng.choice([m for m in members if m not in readers]),
                         storage_hold_seconds=rng.randint(5, 15))


# The restricted levels an invitation can carry; every other joiner reads and
# writes, and the owner administers.
RESTRICTED_LEVELS = ("read_only", "contributor")
READ_WRITE = "read_write"


@dataclass(frozen=True)
class MemberPlan:
    """Each joiner's access level and the held join of one vault.

    levels: (member, level) for every joiner in the group's order. The
        removal requester (second) and the conflict member (last) read and
        write; the two between them are a reader and a contributor.
    held: the joiner whose invitation holds it outside the vault until the
        owner marks its join code, in the campaign's verification round.
    """
    levels: tuple
    held: object = None

    def level(self, number):
        return dict(self.levels)[number]

    @property
    def readers(self):
        return frozenset(n for n, level in self.levels if level == "read_only")

    def record(self):
        return {"levels": {str(n): level for n, level in self.levels}, "held": self.held}


def member_plans(seed, vaults):
    """One `MemberPlan` per vault: restricted levels in every vault, one
    verification round per campaign."""
    if not vaults or any(len(group) != VAULT_MEMBERS for group in vaults):
        raise ValueError("member plans require the campaign's five-member vaults")
    rng = random.Random(round_seed(seed, 0, "members"))
    verification_round = rng.randrange(len(vaults))
    plans = []
    for number, group in enumerate(vaults):
        restricted = list(RESTRICTED_LEVELS)
        rng.shuffle(restricted)
        levels = {group[1]: READ_WRITE, group[2]: restricted[0], group[3]: restricted[1],
                  group[4]: READ_WRITE}
        held = rng.choice(group[1:]) if number == verification_round else None
        plans.append(MemberPlan(levels=tuple((n, levels[n]) for n in group[1:]),
                                held=held))
    return tuple(plans)


# Inclusive range for the seconds the outage owner stays without bridges after
# it reports that none answered.
BRIDGE_OUTAGE_HOLD_SECONDS = (20, 60)


@dataclass(frozen=True)
class BridgePlan:
    """Which clients reach Tor only through the in-cluster bridges, and the outage.

    bridged: clients that create and join every vault with the bridges, from
        their first connection on. Their egress allowlist holds only the bridges.
    outage_round: the vault round whose setup starts with every bridge down.
    outage_owner: that round's owner, always bridged. It reports that no bridge
        answered, reaches nothing else, and recovers once the bridges return.
    """
    bridged: tuple
    outage_round: int
    outage_owner: int
    outage_hold_seconds: int

    def record(self):
        return {"bridged": list(self.bridged), "outage_round": self.outage_round,
                "outage_owner": self.outage_owner,
                "outage_hold_seconds": self.outage_hold_seconds}


def bridge_plan(seed, vaults):
    if not vaults:
        raise ValueError("bridge plan requires the campaign's vaults")
    rng = random.Random(round_seed(seed, 0, "bridges"))
    outage_round = rng.randrange(len(vaults))
    owner = vaults[outage_round][0]
    others = sorted(set(range(CLIENTS)) - {owner})
    bridged = {owner, *rng.sample(others, rng.randint(0, len(others)))}
    return BridgePlan(bridged=tuple(sorted(bridged)), outage_round=outage_round,
                      outage_owner=owner,
                      outage_hold_seconds=rng.randint(*BRIDGE_OUTAGE_HOLD_SECONDS))
