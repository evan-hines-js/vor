#!/usr/bin/env python3
"""Production-host Kind scenario. Synthetic data only; never logs capabilities.

This exercises public Tor connectivity, not a simulated network. Netem
faults affect TCP delivery; application-envelope reordering needs separate tests.
"""
import argparse
import contextlib
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import asyncio
import hashlib
import json
import os
import random
import re
import time
import uuid
from pathlib import Path
from bridges import collect
from coordination import (HOLDER, LOG, Gate, Ledger, Phases, emit, now, slowest_phases,
                          widest_bounds)
from faults import (CLIENTS, NetworkFault, READ_WRITE, bridge_plan, lifecycle, member_plans, round_seed,
                    schedule, vault_groups)
from egress import (EGRESS_NAMESPACE, EgressCounters, EgressLedger, CampaignPolicy, COUNTERS,
                    configmap_name)

# Includes QR SVG responses, which exceed asyncio's default 64 KiB limit.
# An oversized response poisons the stream rather than losing request alignment.
API_FRAME_LIMIT = 1024 * 1024

REPOSITORY = Path(__file__).resolve().parents[2]


def rust_constant(file, pattern):
    """One integer constant as the Rust source defines it; a missing one fails loudly."""
    found = re.search(pattern, (REPOSITORY / file).read_text())
    if found is None:
        raise ValueError(f"{pattern} is not in {file}")
    return int(found[1])


PACING = "crates/vor-vault/src/pacing.rs"

# A person presses Sync at human pace. Responders answer each member at most
# once per shortest pace window (vor-vault `pacing::SHORTEST_SECONDS`), so
# pulls are paced per client.
SYNC_INTERVAL_SECONDS = 12

# A Sync pressed before this device may pull again is banked: it reports
# `queued` with `starts_in_seconds` and dials by itself. The wait is at most
# one pace window, which a vault's size sets and a full vault's longest
# bounds (vor-vault `pacing::Pace`), rounded up, with a second to spare. A
# restarted device forgot its windows: its first dial to a member it reached
# just before may be refused, and is dialed again one window later.
PACE_LONGEST_SECONDS = (rust_constant(PACING, r"pub const FULL_SHORTEST_SECONDS: u64 = (\d+);")
                        + rust_constant(PACING, r"pub const SPREAD_SECONDS: u64 = (\d+);") + 2)
# A banked Sync dials once its countdown ends; the observing poll may be late.
DIAL_SLACK_SECONDS = 3
DIAL_POLL_SECONDS = 0.25

OFFLINE = {"kind": "offline"}

# Entering Tor takes seconds to a minute or two, and a failed start retries at a
# bounded rate. Startup has its own allowance; later conditions start afterwards.
NETWORK_STARTUP_SECONDS = 240

# A new address is reachable once Arti has uploaded its descriptor to both
# directory rings: 46-330 s measured on public Tor with Arti 0.42. Every
# membership change moves each member's address, so a joiner publishes again
# once it is admitted.
ADDRESS_PUBLICATION_SECONDS = 600
ADDRESS_REACH_SECONDS = NETWORK_STARTUP_SECONDS + ADDRESS_PUBLICATION_SECONDS

# A Sync keeps reconnecting and resuming until it converges or is canceled, so
# the product has no exchange deadline to wait for. This is the campaign's own
# test limit for one exchange hop over public Tor; exceeding it fails the
# campaign as non-convergence. Members pull only via the owner, so a write
# reaches the owner in one hop and another member in two. Each hop also waits
# up to one paced Sync press and one banked Sync.
EXCHANGE_HOP_TEST_LIMIT_SECONDS = 300


# The pluggable-transport program in the application image, as a bridged
# client names it in `programs`.
LYREBIRD = "/usr/local/bin/lyrebird"
BRIDGE_PROGRAMS = f"obfs4 {LYREBIRD}"

# Bootstrap may remain pending while bridges are down; it has no product
# deadline. After the bridges return, the client may still be pausing before
# its next attempt (vor-onion `Reconnect::LONGEST_PAUSE`), then starts again.
BRIDGE_ATTEMPT_SECONDS = NETWORK_STARTUP_SECONDS
RECONNECT_LONGEST_PAUSE_SECONDS = rust_constant(
    "crates/vor-onion/src/stall.rs",
    r"pub const LONGEST_PAUSE: Duration = Duration::from_secs\((\d+)\);")
BRIDGE_RECOVERY_SECONDS = ADDRESS_REACH_SECONDS + RECONNECT_LONGEST_PAUSE_SECONDS

# A retry pause can be as short as one second, so the outage is watched closely.
BRIDGE_POLL_SECONDS = 1

# What a bridged client may report while every bridge is down: not started yet,
# entering through a bridge, or that none of its bridges answered.
NO_BRIDGE_ANSWERED = {"kind": "retrying", "failure": {"kind": "bridges"}}
# Online, with this device's address reached at least once, or alone in its
# vault, where no member address is hosted until someone joins.
REACHED_ADDRESS = ("reachable", "alone")
BRIDGE_OUTAGE_STATES = ({"kind": "offline"}, {"kind": "connecting", "step": "bridge"},
                        NO_BRIDGE_ANSWERED)

BRIDGE_SELECTOR = "app=vor-chaos-bridge"


def reached(connectivity):
    """Online, and this device's address has reached Tor."""
    return connectivity["kind"] == "ready" and connectivity.get("address") in REACHED_ADDRESS


def exchange_seconds(hops):
    """Test limit for a step that waits on `hops` vault exchanges in sequence."""
    return hops * (EXCHANGE_HOP_TEST_LIMIT_SECONDS + SYNC_INTERVAL_SECONDS + PACE_LONGEST_SECONDS)


def require_paced(report, label):
    """A banked Sync names when it dials, never past one pace window."""
    if report["kind"] == "queued" and not 0 < report["starts_in_seconds"] <= PACE_LONGEST_SECONDS:
        raise AssertionError(f"{label}: Sync queued for {report['starts_in_seconds']} s, "
                             f"past one pace window")
    return report


# Refusals the access levels, the owner's controls and a held join show over
# the real API, exactly as a person reads them.
READ_ONLY_REFUSAL = "this device has read-only vault access"
OTHERS_VERSION_REFUSAL = ("This device can add entries and change only the ones it wrote. "
                          "Another member wrote a version of this entry.")
OWNER_INVITES = "Only the device that answers for this vault can invite people: the owner's device, or the server the owner named."
# History changes use the same authority gate as membership approvals.
OWNER_APPROVAL = ("Only the vault owner's device can let people in, remove them, "
                  "or choose which device orders the vault's changes.")
JOIN_PENDING = "this device is waiting for access approval"
REVISION_NOT_FOUND = "entry revision not found"



def document(**fields):
    """An entry's draft as `set_value` takes it: each field secret, in order."""
    return {"fields": [{"name": name, "kind": "secret", "value": text} for name, text in fields.items()],
            "files": []}

async def approved(peer, kind, **fields):
    """Carry out a scripted owner decision through the real approval API.

    A plan is only a review, not a completed mutation. Password approval can
    expose a second, explicit confirmation when pruning encrypted history.
    """
    reply = await peer.invoke(kind, **fields)
    for _ in range(2):
        if reply.get("kind") != "approval":
            return reply
        plan = reply["approval"]["plan"]
        review = (await peer.invoke("approval_plan", plan=plan))["approval"]
        if review["requirement"] == "confirm":
            reply = await peer.invoke("confirm_approval", plan=plan)
        elif review["requirement"] == "authenticate" and review["factor"] == "password":
            reply = await peer.invoke("approve", plan=plan, password=peer.vault.password)
        else:
            raise AssertionError("the campaign's password-only home requested another factor")
    if reply.get("kind") == "approval":
        raise AssertionError("approval exceeded two decisions")
    return reply


async def refused(label, message, request):
    """`request` must be refused with exactly `message`."""
    try:
        await request
    except ApiError as error:
        if error.error != message:
            raise AssertionError(f"{label}: refused with another reason") from None
        return
    raise AssertionError(f"{label}: accepted")


def delivery_seconds(owner, writer, member):
    """Bound for `member` to hold `writer`'s write; None when no exchange is needed."""
    if member == writer:
        return None
    return exchange_seconds(1 if owner in (writer, member) else 2)


def fault_recovery_seconds(owner, member):
    """Bound for one member to hold every other member's write after a heal."""
    return exchange_seconds(1 if member == owner else 2)


# Netem changes keep options they do not name: replacing `reorder 50% 25%`
# with `loss 0%` leaves the reordering in place. Faults are therefore always
# installed on, and healed to, a deleted root qdisc, and the listing is checked.
# Deleting an absent root qdisc fails harmlessly; the listing is authoritative.
NETEM_RESET = "tc qdisc del dev eth0 root 2>/dev/null; tc qdisc show dev eth0"
NETEM_INSTALL = ('tc qdisc del dev eth0 root 2>/dev/null; '
                 'tc qdisc add dev eth0 root netem "$@" && tc qdisc show dev eth0')


def netem_clean(listing):
    """True when no netem qdisc remains on the interface."""
    return not any(line.split()[1:2] == ["netem"] for line in listing.splitlines())


# Each vault runs its own application process on every client, started in the
# app container beside the image's idle entrypoint. The first line it writes
# is its process ID; `exec` keeps that ID for the application itself.
APP_BINARY = "/usr/local/bin/vor-headless"
SESSION_START = f'echo "$$"; exec {APP_BINARY} --api-stdio --read-write'

# The app shares its pod's process namespace, so it is not init there and can be
# signaled from its own container (same UID, no capabilities). Every
# application process of the pod is signaled, and exactly the expected count
# must exist: the entrypoint and one per open session. $0 is the signal name,
# $1 the count.
# Some OCI runtimes launch through a file descriptor and leave /proc/comm as
# "exe". Match argv[0], not the mutable short name or an argument mentioning it.
APP_CHECK = ('is_app() { [ "$(tr \'\\000\' \'\\n\' < "$1/cmdline" 2>/dev/null | '
             'head -n 1)" = "' + APP_BINARY + '" ]; }; ')
APP_SIGNAL = (APP_CHECK + 'signal=$0 expected=$1; set --; for p in /proc/[0-9]*; do '
              'is_app "$p" && set -- "$@" "${p#/proc/}"; done; '
              '[ "$#" -eq "$expected" ] || exit 3; kill -s "$signal" "$@"')
# Signal one session's application process. $0 is the signal name, $1 the ID.
SESSION_SIGNAL = APP_CHECK + 'is_app "/proc/$1" || exit 3; kill -s "$0" "$1"'
# Whether one session's application process still runs. $0 is its ID.
SESSION_ALIVE = APP_CHECK + 'is_app "/proc/$0"'
# What `kubectl exec` exits with when its process was SIGKILLed.
KILLED_EXIT = 137

# Large enough that a download over Tor is still running when it is observed.
DOWNLOAD_KILL_BYTES = 4 * 1024 * 1024

# Sync report kinds that mean a pull has dialed, or waits for the network,
# and has not finished. A goal reports `asking` until its first exchange.
SYNC_IN_PROGRESS = ("asking", "running", "waiting")

# A held joiner stays outside the vault this long, pulling, before the owner
# marks its join code: more than one pace window of the joiner's polls.
VERIFICATION_HOLD_SECONDS = 2 * PACE_LONGEST_SECONDS

# Download states that move no file byte.
WITHOUT_BYTES = ("starting", "queued", "paused", "waiting", "unreachable")

# Read-only storage: record every mode, then remove write permission as the
# owning UID. Restoration reapplies the recorded modes and lists them again.
STORAGE_WITHHOLD = 'find "$@" -printf "%m %p\\n" && chmod -R a-w "$@"'
STORAGE_RESTORE = ('while read -r mode path; do chmod "$mode" "$path" || exit 1; done; '
                   'find "$@" -printf "%m %p\\n"')

# Errors a person sees must not expose internal layers or debug formatting.
PLAIN_ERROR_LIMIT = 240
INTERNAL_ERROR_MARKERS = ("sqlite", "os error", "errno", "storage:", "vault files:", "decode:",
                          "invariant violation", "corrupt store", "cryptography:", "{", "}", "(os")


def plain_error(message):
    lowered = message.lower()
    return (0 < len(message) <= PLAIN_ERROR_LIMIT and "\n" not in message
            and not any(marker in lowered for marker in INTERNAL_ERROR_MARKERS))


def require_plain(error, label):
    # Never echo the message: it may carry paths or other private detail.
    if not plain_error(error.error):
        raise AssertionError(f"{label}: error is not plain")


# Vor keeps every vault of a pod under its one storage folder.
VAULT_STORAGE = "/data/.vor"


def storage_paths():
    return (VAULT_STORAGE,)


def parse_modes(listing):
    modes = {}
    for line in listing.splitlines():
        mode, _, path = line.partition(" ")
        modes[path] = mode
    return modes


def storage_restored(manifest, listing):
    """Every recorded path has its recorded mode; any newer path is writable."""
    recorded, current = parse_modes(manifest), parse_modes(listing)
    if not recorded:
        return False
    if any(current.get(path) != mode for path, mode in recorded.items()):
        return False
    return all(int(mode, 8) & 0o200 for path, mode in current.items() if path not in recorded)


def durable_rows(part):
    return {row["key"]: sorted(v["revision"] for v in row["versions"])
            for row in entry_rows(part)}


def require_retained(label, before, after):
    lost = [key for key, revisions in before.items() if after.get(key) != revisions]
    if lost:
        raise AssertionError(f"{label}: {len(lost)} acknowledged entries changed or were lost")


class ApiError(RuntimeError):
    """A complete application rejection, distinct from transport failure."""
    def __init__(self, peer, kind, error):
        super().__init__(f"peer-{peer}: {kind}: {error}")
        self.error = error


class Client:
    """One pod, shared by every vault's process on it."""
    def __init__(self, number):
        self.number = number
        self.gate = Gate()
        # Every attached session on this pod, of any vault.
        self.sessions = set()
        self._inspecting = None

    @property
    def inspecting(self):
        """Serializes egress observations of this pod, so they record in order."""
        if self._inspecting is None:
            self._inspecting = asyncio.Lock()
        return self._inspecting


class World:
    """The eight pods, their egress, bridges and faults, shared by every vault."""
    def __init__(self, args):
        self.kubectl = ["kubectl", "--kubeconfig", args.kubeconfig,
                        "--context", "kind-vor-chaos", "-n", EGRESS_NAMESPACE]
        self.run = uuid.uuid4().hex
        self.diagnostics = None
        if getattr(args, "diagnostics", None):
            self.diagnostics = Path(args.diagnostics) / self.run
            self.diagnostics.mkdir(mode=0o700, parents=True, exist_ok=False)
            emit({"diagnostics": "enabled: local logs identify devices; do not publish them"})
        self.timeout = args.timeout
        self.faulted = set()
        # Members whose storage is read-only: number -> (paths, recorded modes).
        self.withheld = {}
        self.egress = EgressLedger()
        self.production_image = None
        # The campaign's egress policy, fixed by the first validated load.
        self.policy = None
        self.bridges_stopped = False
        self.clients = [Client(number) for number in range(CLIENTS)]
        # One pod-level fault core at a time, campaign-wide.
        self._fault_lock = None
        self.ledger = Ledger()
        # Every pod-level fault, the vaults it reached and the vaults it restored.
        self.disruptions = []

    @property
    def fault_lock(self):
        if self._fault_lock is None:
            self._fault_lock = asyncio.Lock()
        return self._fault_lock

    def sessions(self):
        return [s for client in self.clients for s in client.sessions]

    def lease(self, number):
        """Keep client `number`'s processes in place for the enclosed requests."""
        return self.clients[number].gate.lease(HOLDER.get())

    @asynccontextmanager
    async def serialized(self, kind, clients):
        """A fault core that holds no client exclusively: network faults and
        the bridge outage. It reaches every vault with a process on `clients`,
        and other vaults' waits are excused while it runs. It starts once no
        pod is still restoring from an earlier fault: a restore waits for
        Tor, which this fault may impair."""
        holder = HOLDER.get()
        async with self.fault_lock:
            for client in self.clients:
                await client.gate.vacant()
            index = self.ledger.begin(holder, clients, now())
            others = [s for n in clients for s in self.clients[n].sessions
                      if s.vault.round != holder]
            record = self.disrupt(kind, clients, holder, others)
            try:
                yield record
            finally:
                self.ledger.end(index, now())

    def disrupt(self, kind, clients, by_vault, others):
        """Record a fault by `by_vault` and tell every vault of `others`, the
        other vaults' processes on `clients`, that it happened."""
        reached = sorted({s.vault.round for s in others})
        record = {"disruption": len(self.disruptions), "kind": kind, "clients": sorted(clients),
                  "by_vault": by_vault, "reached": reached, "restored": []}
        self.disruptions.append(record)
        for vault in reached:
            token = LOG.set(vault)
            try:
                emit({"phase": "another vault's fault", "disruption": record["disruption"],
                      "kind": kind, "clients": sorted(clients), "by_vault": by_vault})
            finally:
                LOG.reset(token)
        return record

    async def held_pod(self, kind, number, victim, core, restore_victim):
        """One pod-level fault on client `number`, caused by `victim`'s vault.

        `core` runs under the campaign's fault lock with the client held, so
        no other vault's request reaches this pod. Every other vault's process
        here is then restored to the state it had, and checked to have kept
        what it held, before anyone else may use the pod again."""
        holder = HOLDER.get()
        client = self.clients[number]
        async with self.fault_lock:
            index = self.ledger.begin(holder, (number,), now())
            try:
                await client.gate.hold(holder)
            except BaseException:
                self.ledger.end(index, now())
                raise
            others = sorted((s for s in client.sessions if s is not victim),
                            key=lambda s: s.vault.round)
            record = self.disrupt(kind, (number,), victim.vault.round, others)
            try:
                kept = {s: await s.snapshot() for s in others}
                await core(others)
            except BaseException:
                await client.gate.release(holder)
                self.ledger.end(index, now())
                raise
        try:
            victim_restored, *restored = await asyncio.gather(
                restore_victim(), *(s.restore(kept[s], record) for s in others),
                return_exceptions=True)
            if isinstance(victim_restored, BaseException):
                raise victim_restored
            errors = [r for r in restored if isinstance(r, BaseException)]
            if errors:
                raise RuntimeError(f"peer-{number}: another vault's process was not restored "
                                   f"after {kind}") from errors[0]
            if record["restored"] != record["reached"]:
                raise AssertionError(f"peer-{number}: {kind} reached vaults {record['reached']} "
                                     f"but restored {record['restored']}")
        finally:
            await client.gate.release(holder)
            self.ledger.end(index, now())

    def require_disruptions_restored(self):
        """Every pod-level fault that reached a vault restored it."""
        missing = [r for r in self.disruptions
                   if r["kind"] in POD_FAULTS and r["restored"] != r["reached"]]
        if missing:
            raise AssertionError(f"disruptions {[r['disruption'] for r in missing]} "
                                 "left another vault's process unrestored")

    async def signal_apps(self, number, signal):
        """Signal every application process of a pod: its entrypoint and every session."""
        expected = 1 + sum(1 for s in self.clients[number].sessions if s.process is not None)
        await self.command('exec', f'peer-{number}', '-c', 'vor', '--',
                           'sh', '-c', APP_SIGNAL, signal, str(expected))

    async def replace_pod(self, victim, graceful, password, before=None):
        """Replace `victim`'s pod. Graceful locks every open vault there first;
        otherwise every application on it is frozen wherever it is, which is
        an abrupt kill from its point of view. `before` runs first, inside
        the fault, with the pod held."""
        number = victim.number
        # Check the *future* pod's policy before disturbing the current client.
        # Installation still revalidates validity; this is not a replacement
        # for the sandbox's fail-closed boundary.
        await self.require_restart_policy()

        async def core(others):
            if before is not None:
                await before()
            if graceful:
                for session in (victim, *others):
                    if session.opened:
                        await session.invoke("lock")
            # Stop application threads before the final counter snapshot. A failed
            # inspection preserves the pod/evidence instead of deleting the failure.
            await self.signal_apps(number, 'STOP')
            uid = await self.inspect_egress(number)
            # Frozen processes never read their end of stream.
            await asyncio.gather(*(s.close(wait_seconds=0) for s in (victim, *others)))
            # The frozen app cannot handle SIGTERM; kubelet SIGKILLs it after the
            # grace second. Without --force the StatefulSet never runs two pods.
            # The StatefulSet immediately reuses this name. Use one bounded
            # completion check: a ready replacement with a different UID,
            # rather than a separate deletion wait followed by a name-only check.
            await self.command("delete", "pod", f"peer-{number}", "--grace-period=1", "--wait=false")
            # A deleted pod may briefly be absent before the StatefulSet recreates it.
            async def recreated():
                listing = json.loads(await self.command("get", "pods", "-o", "json"))
                return any(p["metadata"]["name"] == f"peer-{number}" and
                           p["metadata"]["uid"] != uid and
                           any(c["type"] == "Ready" and c["status"] == "True"
                               for c in p.get("status", {}).get("conditions", []))
                           for p in listing["items"])
            await victim.vault.until(f"peer {number} restarted", recreated)
            self.egress.retire(f'peer-{number}', uid)
            await self.inspect_egress(number)

        await self.held_pod("pod replaced" if graceful else "pod deleted", number, victim, core,
                            lambda: victim.reopen(password))

    async def withhold_pod_storage(self, member, paths, during, password):
        """Make a pod's storage, every vault's on it, read-only while `during`
        runs, then restore it. Every other vault's open vault there is locked
        first and reopened after."""
        async def core(others):
            for session in (member, *others):
                if session.opened:
                    await session.invoke("lock")
            await self.withhold_storage(member.number, paths)
            try:
                await during()
            finally:
                await self.restore_storage(member.number)

        await self.held_pod("storage withheld", member.number, member, core,
                            lambda: member.unlock(password))

    async def write_source(self, peer, path, payload):
        """Place opaque bytes on a client's volume for it to share."""
        async with self.lease(peer):
            await self.command("exec", "-i", f"peer-{peer}", "-c", "vor",
                               "--", "sh", "-c", 'cat > "$1"', "sh", path, input=payload)
        return path

    @staticmethod
    def image_identity(pod):
        app = next((c for c in pod.get('status', {}).get('containerStatuses', [])
                    if c['name'] == 'vor'), None)
        if app is None or not app['ready'] or not app.get('imageID'):
            raise ValueError('production image is unavailable or not ready')
        return app['imageID']

    def require_production_image(self, pod):
        if self.production_image is not None and self.image_identity(pod) != self.production_image:
            raise ValueError('production image changed during the campaign')

    async def command(self, *args, input=None):
        proc = await asyncio.create_subprocess_exec(
            *self.kubectl, *args, stdin=asyncio.subprocess.PIPE if input is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE)
        try:
            out, err = await asyncio.wait_for(proc.communicate(input), 120)
        except BaseException:
            if proc.returncode is None:
                proc.kill()
            await proc.wait()
            raise
        if proc.returncode:
            raise RuntimeError(err.decode())
        return out

    async def inspect_egress(self, peer):
        async with self.lease(peer), self.clients[peer].inspecting:
            return await self._inspect_egress(peer)

    async def _inspect_egress(self, peer):
        name = f'peer-{peer}'
        before = json.loads(await self.command('get','pod',name,'-o','json'))
        self.require_production_image(before)
        app = next(c for c in before['spec']['containers'] if c['name']=='vor')
        security = app.get('securityContext',{})
        if (security.get('runAsUser') != 10001 or security.get('runAsNonRoot') is not True
            or security.get('allowPrivilegeEscalation') is not False
            or security.get('capabilities') != {'drop':['ALL']}):
            raise ValueError('application must use the unprivileged egress chain')
        report = json.loads(await self.command('exec',name,'-c','chaos','--','python3',
            '/opt/vor-test/egress.py','inspect','--manifest','/egress-config/manifest.json',
            '--evidence','/egress-evidence/policy.json'))
        after = json.loads(await self.command('get','pod',name,'-o','json'))
        self.require_production_image(after)
        uid = before['metadata']['uid']
        if uid != after['metadata']['uid']:
            raise ValueError('pod lifetime changed during egress inspection')
        if report.get('peer') != name or report.get('entry') != self.policy.entry(peer):
            raise ValueError(f'{name}: egress entry differs from the campaign policy')
        values = report['counters']
        if set(values) != set(COUNTERS):
            raise ValueError('invalid egress counter report')
        counters = EgressCounters.decode({'nftables': [
            {'counter':dict(family='inet',table='vor_egress',name=name,packets=values[name])}
            for name in COUNTERS]})
        self.egress.observe(name,uid,(report['policy'],report['manifest']),counters)
        emit({'egress_peer':peer,'pod_uid':uid,**report})
        return uid

    async def check_egress(self):
        failures = []
        for peer in range(8):
            try:
                await self.inspect_egress(peer)
            except Exception as error:
                failures.append((peer, error))
        if failures:
            # Preserve evidence from every reachable pod even when another pod
            # failed initialization. Never print application error payloads.
            emit({'egress_inspection_failures': [
                {'peer': peer, 'error': type(error).__name__}
                for peer, error in failures]})
            peers = ', '.join(str(peer) for peer, _ in failures)
            raise RuntimeError(f'egress verification failed on peers: {peers}') from failures[0][1]

    @staticmethod
    def egress_config_name(spec):
        policies = [v['configMap']['name'] for v in spec.get('volumes', []) if v['name']=='egress-config']
        if len(policies) != 1:
            raise ValueError('a client requires exactly one egress policy')
        return policies[0]

    async def require_restart_policy(self):
        """The workload's egress ConfigMap: content-addressed, immutable, valid now,
        and the policy the campaign started with."""
        workload = json.loads(await self.command('get','statefulset','peer','-o','json'))
        name = self.egress_config_name(workload['spec']['template']['spec'])
        config = json.loads(await self.command('get','configmap',name,'-o','json'))
        text = config['data']['manifest.json']
        if config['metadata']['name'] != configmap_name(text):
            raise ValueError('egress ConfigMap name is not its manifest content hash')
        if config.get('immutable') is not True:
            raise ValueError('egress ConfigMap must be immutable')
        policy = CampaignPolicy.decode(json.loads(text), datetime.now(timezone.utc))
        if self.policy is not None and policy.digest != self.policy.digest:
            raise ValueError('egress policy changed during the campaign')
        self.policy = policy
        return name

    def require_bridge_plan(self, plan):
        if self.policy.bridged != frozenset(plan.bridged):
            raise RuntimeError('egress policy was composed for other bridged clients; '
                               'compose it with this campaign seed')

    def tor_entry(self, number):
        """The create/join fields for a client: bridges for bridged clients, else none."""
        if self.policy.entry(number) != 'bridges':
            return {}
        return {"bridges": self.policy.bridge_lines(), "programs": BRIDGE_PROGRAMS}

    async def require_bridges(self):
        """The running bridges are exactly the ones the policy names."""
        if await collect(self.command) != self.policy.bridges:
            raise RuntimeError('running bridges differ from the campaign policy')

    async def bridge_pods(self):
        return json.loads(await self.command("get", "pods", "-l", BRIDGE_SELECTOR, "-o", "json"))["items"]

    async def stop_bridges(self):
        # Track before scaling: cleanup must bring the bridges back.
        self.bridges_stopped = True
        await self.command("scale", "statefulset", "bridge", "--replicas=0")
        async def stopped():
            return not await self.bridge_pods()
        await self.wait("every bridge stopped", stopped, poll_seconds=BRIDGE_POLL_SECONDS)

    async def start_bridges(self):
        count = len(self.policy.bridges)
        await self.command("scale", "statefulset", "bridge", f"--replicas={count}")
        async def answering():
            pods = await self.bridge_pods()
            return len(pods) == count and all(
                any(c["type"] == "Ready" and c["status"] == "True"
                    for c in p.get("status", {}).get("conditions", [])) for p in pods)
        await self.wait("every bridge answering", answering, timeout=NETWORK_STARTUP_SECONDS,
                        poll_seconds=BRIDGE_POLL_SECONDS)
        await self.require_bridges()
        self.bridges_stopped = False

    async def record_environment(self):
        listing = json.loads(await self.command("get", "pods", "-l", "app=vor-chaos-peer", "-o", "json"))
        pods = listing["items"]
        expected = {f"peer-{i}" for i in range(8)}
        if len(pods) != 8 or {p["metadata"]["name"] for p in pods} != expected:
            raise RuntimeError("scenario requires exactly the eight Vor test clients")
        policy = await self.require_restart_policy()
        stale = sorted(p["metadata"]["name"] for p in pods if self.egress_config_name(p["spec"]) != policy)
        if stale:
            raise RuntimeError(f"clients not using the workload egress ConfigMap: {', '.join(stale)}")
        images = {}
        for pod in pods:
            images[pod["metadata"]["name"]] = self.image_identity(pod)
        if len(set(images.values())) != 1:
            raise RuntimeError("scenario clients are running different production images")
        self.production_image = next(iter(images.values()))
        await self.require_bridges()
        sources = {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                   for name in ("run.py", "faults.py", "recover.py", "egress.py", "bridges.py",
                                "coordination.py", "peers.yaml", "bridges.yaml", "bridge.torrc",
                                "Dockerfile")}
        emit({"production_images": images, "harness_sources": sources})
        await self.check_egress()

    async def netem(self, peer, fault):
        # Track before exec: if observation fails, installation is ambiguous and
        # cleanup must still attempt to restore this namespace.
        self.faulted.add(peer)
        if fault is None:
            listing = await self.command("exec", f"peer-{peer}", "-c", "chaos", "--",
                                         "sh", "-c", NETEM_RESET)
            if not netem_clean(listing.decode()):
                raise RuntimeError(f"netem parameters remain on peer-{peer}")
            self.faulted.discard(peer)
            return
        listing = await self.command("exec", f"peer-{peer}", "-c", "chaos", "--",
                                     "sh", "-c", NETEM_INSTALL, "sh", *fault.value)
        if netem_clean(listing.decode()):
            raise RuntimeError(f"netem fault not installed on peer-{peer}")

    async def heal(self):
        results = await asyncio.gather(*(self.netem(p, None) for p in sorted(self.faulted)),
                                       return_exceptions=True)
        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            raise RuntimeError("network fault cleanup failed") from errors[0]

    async def withhold_storage(self, peer, paths):
        # Track before observing the result: cleanup must restore any change.
        self.withheld[peer] = (paths, None)
        manifest = await self.command("exec", f"peer-{peer}", "-c", "vor", "--",
                                      "sh", "-c", STORAGE_WITHHOLD, "sh", *paths)
        self.withheld[peer] = (paths, manifest)

    async def restore_storage(self, peer):
        paths, manifest = self.withheld[peer]
        if manifest is None:
            raise RuntimeError(f"peer-{peer}: storage modes were not recorded; restore manually")
        listing = await self.command("exec", "-i", f"peer-{peer}", "-c", "vor", "--",
                                     "sh", "-c", STORAGE_RESTORE, "sh", *paths, input=manifest)
        if not storage_restored(manifest.decode(), listing.decode()):
            raise RuntimeError(f"peer-{peer}: storage permissions were not restored")
        del self.withheld[peer]

    async def restore_all_storage(self):
        results = await asyncio.gather(*(self.restore_storage(p) for p in sorted(self.withheld)),
                                       return_exceptions=True)
        errors = [r for r in results if isinstance(r, BaseException)]
        if errors:
            raise RuntimeError("storage fault cleanup failed") from errors[0]

    async def wait(self, label, probe, timeout=None, poll_seconds=3):
        """Wait for a cluster condition; it presses no Sync."""
        try:
            return await asyncio.wait_for(poll_until(label, probe, poll_seconds),
                                          timeout or self.timeout)
        except asyncio.TimeoutError as error:
            raise TimeoutError(label) from error

    async def finish(self):
        try:
            try:
                try:
                    await self.heal()
                finally:
                    await self.restore_all_storage()
            finally:
                if self.bridges_stopped:
                    await self.start_bridges()
        finally:
            results = await asyncio.gather(*(session.close() for session in self.sessions()),
                                           return_exceptions=True)
            # Shutdown belongs to the observed scenario, including failed runs.
            await self.check_egress()
            errors = [result for result in results if isinstance(result, BaseException)]
            if errors:
                raise RuntimeError('client cleanup failed') from errors[0]



async def poll_until(label, probe, poll_seconds, before=None):
    while True:
        if before is not None:
            await before()
        result = await probe()
        if result:
            emit({"passed": label})
            return result
        await asyncio.sleep(poll_seconds)


# Pod-level faults, from which every other vault's process on the pod is restored.
POD_FAULTS = ("pod replaced", "pod deleted", "storage withheld")


class Vault:
    """One seeded vault: its process on each of the eight clients, its waits,
    and its phases. Vaults run concurrently; each acts as its own holder."""
    def __init__(self, world, number, group, plan, password):
        self.world, self.round, self.group, self.plan = world, number, tuple(group), plan
        self.password = password
        # Its read-only members, who never write.
        self.readers = plan.readers if plan is not None else frozenset()
        # One session per client, indexed by client number.
        self.peers = []
        self.timing = Phases(number, world.ledger, self.group)
        # Every fault step its seeded plans name, and every step it ran.
        self.planned = []
        self.performed = []
        self.outcome = None

    def writers(self, group):
        return [number for number in group if number not in self.readers]

    @asynccontextmanager
    async def keep(self, *numbers):
        """Hold these clients' processes in place through a multi-request step."""
        async with contextlib.AsyncExitStack() as stack:
            for number in sorted(set(numbers)):
                await stack.enter_async_context(self.world.lease(number))
            yield

    def enter(self, phase):
        self.timing.enter(phase, now())

    def perform(self, step):
        """Count a seeded fault step as run."""
        self.performed.append(step)

    def require_performed(self):
        if sorted(self.planned) != sorted(self.performed):
            missing = sorted(set(self.planned) - set(self.performed))
            extra = sorted(set(self.performed) - set(self.planned))
            raise AssertionError(f"vault {self.round}: fault steps skipped {missing}, "
                                 f"unplanned {extra}")

    def summary(self):
        return {"vault": self.round, "group": list(self.group), "outcome": self.outcome,
                "phases": self.timing.records, "conditions": self.timing.conditions,
                "planned_faults": self.planned, "performed_faults": self.performed}

    async def pull_all(self):
        """Sync is pulled, never pushed: ask every reachable client to pull,
        as a person pressing Sync would, before each check. A client whose pod
        another vault's fault holds is skipped, never waited for."""
        for peer in self.peers:
            if peer.process is None or peer.failed:
                continue
            at = time.monotonic()
            if peer.last_sync is not None and at - peer.last_sync < SYNC_INTERVAL_SECONDS:
                continue
            async with self.world.clients[peer.number].gate.try_lease(HOLDER.get()) as free:
                if not free or peer.process is None:
                    continue
                peer.last_sync = at
                try:
                    reply = await peer.invoke("sync", shared=SHARED)
                except ApiError:
                    continue
            # Every path that opens, creates or joins a vault takes it online.
            if reply["kind"] == "offline":
                if peer.online:
                    raise AssertionError(f"peer-{peer.number}: an online vault answered Sync offline")
                continue
            require_paced(vault_part(reply, SHARED)["sync"], f"peer {peer.number}")

    async def until(self, label, probe, timeout=None, poll_seconds=3):
        """Wait for `probe`, pressing Sync at human pace. The limit is extended
        by the time other vaults' faults held this vault's members."""
        limit = timeout or self.world.timeout
        holder, started = HOLDER.get(), now()
        def remaining():
            excused = self.world.ledger.excused(holder, self.group, started, now())
            return limit + excused - (now() - started)
        while True:
            try:
                result = await asyncio.wait_for(
                    poll_until(label, probe, poll_seconds, before=self.pull_all),
                    max(remaining(), 0))
            except asyncio.TimeoutError as error:
                if remaining() > 0:
                    continue
                # Labels are harness-authored, never application error bodies.
                emit({"timed_out_condition": label, "limit_seconds": limit})
                raise TimeoutError(f"vault {self.round}: {label}") from error
            self.timing.condition(label, limit, started, now())
            return result

    async def close(self):
        """Lock and end this vault's process on every client."""
        for peer in self.peers:
            async with self.world.lease(peer.number):
                if peer.process is not None and peer.opened:
                    await peer.invoke("lock")
                await peer.close()

    async def report_failure(self):
        async def inspect(peer):
            try:
                state = await peer.listed(SHARED)
                # A joining device's directory carries no entries.
                entries = entry_rows(state)
                return {"peer": peer.number, "status": state["status"],
                        "connectivity": state["connectivity"], "sync": state["sync"],
                        "file_hosting": state["file_hosting"],
                        "file_job_states": file_job_states(state.get("file_jobs", [])),
                        "entry_count": len(entries),
                        "version_counts": sorted(len(r["versions"]) for r in entries)}
            except Exception as error:
                # Never echo application error bodies, names, values or routes.
                return {"peer": peer.number, "inspection_error": type(error).__name__}
        emit({"failed_run_state": await asyncio.gather(
            *(inspect(peer) for peer in self.peers if peer.process is not None))})


def file_job_states(jobs):
    """Keep job state counts, never IDs, names, paths, keys or error payloads."""
    counts = {}
    for job in jobs:
        kind = job["status"]["kind"]
        counts[kind] = counts.get(kind, 0) + 1
    return counts


# Whether a client's vault is online after each command that sets it.
NETWORK_EFFECTS = {"create": False, "create_shared": False, "open": False, "lock": False,
                   "go_offline": False, "go_online": True, "join": True}
# Whether a process holds an open vault after each command that sets it.
OPEN_EFFECTS = {"create": True, "join": True, "open": True, "lock": False}

# Each session's home holds one shared vault, its number 0 in that home.
SHARED = 0


def vault_part(directory, shared):
    """Shared vault `shared`'s part of an open home's directory."""
    part = next((p for p in directory.get("shared", []) if p["shared"] == shared), None)
    if part is None:
        raise AssertionError(f"the directory lists no shared vault {shared}")
    return part


def entry_rows(part):
    """A vault part's entry rows: none while the device that joined waits
    for the authority's key grant (`"awaiting_keys"`)."""
    entries = part.get("entries", [])
    if entries == "awaiting_keys":
        return []
    if entries == "unchanged":
        raise AssertionError("the harness lists every vault in full, never since a generation")
    return entries


# A started process names its ID at once; a killed one's stream ends at once.
SESSION_START_SECONDS = 30
KILL_OBSERVED_SECONDS = 30


class Kept:
    """What one process held when another vault's fault reached its pod."""
    def __init__(self, opened, online, rows):
        self.opened, self.online, self.rows = opened, online, rows


class Peer:
    """One vault's own application process on one client."""
    def __init__(self, vault, number):
        self.vault, self.number = vault, number
        self.process = None
        self.pid = None
        self.lock = asyncio.Lock()
        self.failed = False
        self.last_health = None
        self.last_sync = None
        # Whether this process's open vault was taken online; every vault opens offline.
        self.online = False
        self.opened = False

    @property
    def world(self):
        return self.vault.world

    async def attach(self):
        """Start this vault's application process on its client."""
        async with self.world.lease(self.number):
            diagnostic = None
            environment = []
            if self.world.diagnostics is not None:
                path = self.world.diagnostics / f"vault-{self.vault.round}-peer-{self.number}-{uuid.uuid4().hex}.log"
                diagnostic = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")
                environment = ["env", "VOR_DEBUG_TOR=1",
                               "RUST_LOG=info,vor_network=debug,vor_files=debug,tor_hsclient=debug,tor_hsservice=debug"]
            try:
                self.process = await asyncio.create_subprocess_exec(
                    *self.world.kubectl, "exec", "-i", f"peer-{self.number}", "-c", "vor", "--",
                    *environment, "sh", "-c", SESSION_START, stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=diagnostic if diagnostic is not None else asyncio.subprocess.DEVNULL,
                    limit=API_FRAME_LIMIT)
            finally:
                if diagnostic is not None:
                    diagnostic.close()  # The child holds its own descriptor.
            self.failed, self.online, self.opened, self.last_sync = False, False, False, None
            self.world.clients[self.number].sessions.add(self)
            try:
                line = await asyncio.wait_for(self.process.stdout.readline(), SESSION_START_SECONDS)
                pid = int(line)
            except BaseException:
                self.failed = True
                raise
            if pid <= 0:
                self.failed = True
                raise RuntimeError(f"peer-{self.number}: the application named no process ID")
            self.pid = pid

    async def invoke(self, kind, **fields):
        async with self.world.lease(self.number), self.lock:
            if self.failed:
                raise RuntimeError("API stream is unusable after a failed request")
            if self.process is None:
                raise RuntimeError(f"peer-{self.number}: vault {self.vault.round} has no "
                                   "application process on this pod")
            try:
                self.process.stdin.write((json.dumps({"kind": kind, **fields}) + "\n").encode())
                await self.process.stdin.drain()
                line = await asyncio.wait_for(self.process.stdout.readline(), 15)
                reply = json.loads(line)
            except BaseException:
                # Never retry an ambiguous mutation or consume its reply as another request.
                self.failed = True
                raise
            if reply["status"] != "success":
                raise ApiError(self.number, kind, reply["error"])
            self.online = NETWORK_EFFECTS.get(kind, self.online)
            self.opened = OPEN_EFFECTS.get(kind, self.opened)
            return reply["value"]

    async def await_dial(self, report):
        """A banked Sync dials by itself once its countdown ends. The process
        is kept in place while it is followed."""
        label = f"peer {self.number}"
        require_paced(report, label)
        if report["kind"] != "queued":
            return report
        deadline = time.monotonic() + report["starts_in_seconds"] + DIAL_SLACK_SECONDS
        emit({"phase": "sync queued", "peer": self.number,
              "starts_in_seconds": report["starts_in_seconds"]})
        while True:
            current = require_paced((await self.listed(SHARED))["sync"], label)
            if current["kind"] != "queued":
                return current
            if time.monotonic() > deadline:
                raise AssertionError(f"{label}: a queued Sync did not dial when its countdown ended")
            await asyncio.sleep(DIAL_POLL_SECONDS)

    async def press_sync(self):
        """Press Sync now and follow a banked press until it dials."""
        async with self.world.lease(self.number):
            reply = await self.invoke("sync", shared=SHARED)
            self.last_sync = time.monotonic()
            return await self.await_dial(vault_part(reply, SHARED)["sync"])

    async def listed(self, shared):
        """Shared vault `shared`'s part of this process's directory."""
        return vault_part(await self.invoke("list"), shared)

    async def rejects_revision(self, revision):
        try:
            await self.invoke("reveal", field="value", vault={"shared": SHARED}, revision=revision)
        except ApiError as error:
            assert error.error == "entry revision not found", error
        else:
            raise AssertionError("outsider revealed a known foreign revision")

    async def ready(self):
        state = await self.listed(SHARED)
        health = (state["status"], state["connectivity"], state["file_hosting"])
        if health != self.last_health:
            emit({"peer": self.number, "status": health[0],
                  "connectivity": health[1], "file_hosting": health[2]})
            self.last_health = health
        return state["status"] == "unlocked" and reached(state["connectivity"])

    async def member(self):
        """Admitted, whether or not this device's moved address has published yet."""
        return (await self.listed(SHARED))["status"] == "unlocked"

    async def network_ready(self):
        """Network startup only; a joining device is not yet a member."""
        state = await self.listed(SHARED)
        return reached(state["connectivity"])

    async def row(self, name, versions=1):
        part = await self.listed(SHARED)
        return next((r for r in entry_rows(part)
                     if r["key"] == name and len(r["versions"]) == versions), None)

    async def finish_job(self, reply, expected_kind, vault):
        job = reply["job"]
        async def finished():
            result = await self.invoke("file_job_status", vault=vault, job=job)
            status = result["status"]["kind"]
            if status in ("starting", "running"):
                return None
            if status != expected_kind:
                raise RuntimeError(f"peer-{self.number}: file job ended as {status}")
            return result["status"]
        return await self.vault.until(f"peer {self.number} file {expected_kind}", finished)

    async def open(self, password):
        """A vault opens offline; the person takes it online."""
        opened = await self.invoke("open", password=password)
        if vault_part(opened, SHARED)["connectivity"] != OFFLINE:
            raise AssertionError(f"peer-{self.number}: the vault opened online")
        await go_online(self)

    async def unlock(self, password):
        await self.open(password)
        await self.vault.until(f"peer {self.number} network ready", self.network_ready,
                               timeout=ADDRESS_REACH_SECONDS)
        await self.vault.until(f"peer {self.number} reopened", self.ready)

    async def reopen(self, password):
        """Reattach after a restart. The reopened engine forgot its pace
        windows, so its first Sync dials at once; a member that answered it
        just before the restart refuses that dial, and the Sync dials it
        again one window later."""
        await self.attach()
        await self.unlock(password)
        report = await self.press_sync()
        emit({"phase": "first sync after reopening", "peer": self.number,
              "sync": report["kind"]})

    async def snapshot(self):
        """What this process holds, before another vault's fault reaches its pod."""
        if self.process is None or not self.opened:
            return Kept(False, False, None)
        return Kept(True, self.online, durable_rows(await self.listed(SHARED)))

    async def restore(self, kept, record):
        """Bring this process back from another vault's fault on its pod: start
        it again if the pod was replaced, reopen the vault it had open, and
        keep every acknowledged entry it held."""
        token = LOG.set(self.vault.round)
        try:
            if self.process is None:
                await self.attach()
            if kept.opened:
                if kept.online:
                    await self.unlock(self.vault.password)
                    report = await self.press_sync()
                    emit({"phase": "first sync after another vault's fault", "peer": self.number,
                          "sync": report["kind"]})
                else:
                    opened = await self.invoke("open", password=self.vault.password)
                    if vault_part(opened, SHARED)["connectivity"] != OFFLINE:
                        raise AssertionError(f"peer-{self.number}: the vault opened online")
                require_retained(f"peer {self.number} after {record['kind']} by vault "
                                 f"{record['by_vault']}", kept.rows,
                                 durable_rows(await self.listed(SHARED)))
            record["restored"] = sorted({*record["restored"], self.vault.round})
            emit({"phase": "restored from another vault's fault", "peer": self.number,
                  "disruption": record["disruption"], "kind": record["kind"],
                  "by_vault": record["by_vault"], "reopened": kept.opened})
        finally:
            LOG.reset(token)

    async def restart(self, password, graceful, before=None):
        """Replace the pod, with every vault's process on it. `before` runs
        first, inside the fault."""
        await self.world.replace_pod(self, graceful, password, before)

    async def pod_uid(self):
        pod = json.loads(await self.world.command('get', 'pod', f'peer-{self.number}', '-o', 'json'))
        return pod['metadata']['uid']

    async def kill_app(self, password):
        """SIGKILL this vault's application process in place: same pod, volumes
        and egress evidence, while every other vault's process there runs on."""
        uid = await self.pod_uid()
        others = [(s, s.pid) for s in self.world.clients[self.number].sessions
                  if s is not self and s.process is not None]
        await self.world.command('exec', f'peer-{self.number}', '-c', 'vor', '--',
                                 'sh', '-c', SESSION_SIGNAL, 'KILL', str(self.pid))
        code = await asyncio.wait_for(self.process.wait(), KILL_OBSERVED_SECONDS)
        if code != KILLED_EXIT:
            raise RuntimeError(f"peer-{self.number}: the application ended with {code}, not SIGKILL")
        await self.close()
        if await self.pod_uid() != uid:
            raise RuntimeError(f"peer-{self.number}: pod replaced during an in-place kill")
        for session, pid in others:
            try:
                await self.world.command('exec', f'peer-{self.number}', '-c', 'vor', '--',
                                         'sh', '-c', SESSION_ALIVE, str(pid))
            except RuntimeError:
                raise RuntimeError(f"peer-{self.number}: vault {session.vault.round}'s process "
                                   "ended with another vault's in-place kill") from None
        emit({"phase": "application killed alone", "peer": self.number,
              "others_running": sorted(s.vault.round for s, _ in others)})
        await self.world.inspect_egress(self.number)
        await self.reopen(password)

    async def close(self, wait_seconds=10):
        """End this process's stream: its application reads the end of its
        input and exits. A stream still open after `wait_seconds` is cut."""
        process, self.process = self.process, None
        self.opened = self.online = False
        self.world.clients[self.number].sessions.discard(self)
        if process is None or process.returncode is not None:
            return
        process.stdin.close()
        try:
            await asyncio.wait_for(process.wait(), wait_seconds)
            return
        except asyncio.TimeoutError:
            process.terminate()
        try:
            await asyncio.wait_for(process.wait(), 10)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()


async def go_online(peer):
    """Take the open vault online, as a person presses Go online."""
    reply = await peer.invoke("go_online", shared=SHARED)
    if vault_part(reply, SHARED)["connectivity"] == OFFLINE:
        raise AssertionError(f"peer-{peer.number}: Go online left the vault offline")


async def create_online(vault, peer, password):
    """A new vault starts offline; its person takes it online."""
    await peer.invoke("create", password=password)
    created = await peer.invoke("create_shared", **vault.world.tor_entry(peer.number))
    if vault_part(created, SHARED)["connectivity"] != OFFLINE:
        raise AssertionError(f"peer-{peer.number}: a new vault started online")
    await go_online(peer)


def held_key(round_number):
    return f"group-{round_number}-before-verification"


async def admit(vault, owner, peer, password, level=READ_WRITE, exercise_hold=False):
    """Join by an invitation carrying `level`; admission is timed only after
    the joiner's network starts. Joining always goes online. A `held`
    invitation keeps the joiner outside the vault until the owner marks its
    join code, so the owner first holds content the joiner must not see.
    Neither pod is replaced by another vault's fault while the joiner joins."""
    async with vault.keep(owner.number, peer.number):
        await join(vault, owner, peer, password, level, exercise_hold)


async def join(vault, owner, peer, password, level, exercise_hold):
    if exercise_hold:
        await owner.invoke("set_value", vault={"shared": SHARED}, key=held_key(vault.round), value=document(value="before verification"),
                           expected=[])
    previous = {i["invitation"] for i in
                (await owner.invoke("members", shared=SHARED))["membership"]["invitations"]}
    invite = await owner.invoke("share", shared=SHARED, access=level)
    async def published():
        invitations = (await owner.invoke("members", shared=SHARED))["membership"]["invitations"]
        created = [i for i in invitations if i["invitation"] not in previous]
        return len(created) == 1 and created[0]["ready"]
    # The invitation has its own onion service. The owner's member address
    # being reachable does not mean this newly created address has published.
    await vault.until(f"invitation for member {peer.number} published", published,
                      timeout=ADDRESS_PUBLICATION_SECONDS)
    await peer.invoke("create", password=password)
    joined = await peer.invoke("join", invitation=invite["invitation"],
                               **vault.world.tor_entry(peer.number))
    if vault_part(joined, SHARED)["connectivity"] == OFFLINE:
        raise AssertionError(f"peer-{peer.number}: joining left the vault offline")
    await vault.until(f"member {peer.number} network ready", peer.network_ready,
                      timeout=ADDRESS_REACH_SECONDS)
    await verify_held_join(vault, owner, peer, exercise_hold=exercise_hold)
    await vault.until(f"member {peer.number} admitted", peer.member, timeout=exchange_seconds(1))
    await vault.until(f"member {peer.number} address reachable", peer.ready,
                      timeout=ADDRESS_PUBLICATION_SECONDS)
    await require_admitted(owner, peer, level, verified=True)


async def require_held(peer):
    """A held joiner holds nothing of the vault: it is still joining and its
    directory carries no entries."""
    state = await peer.listed(SHARED)
    if state["status"] != "joining" or "entries" in state:
        raise AssertionError(f"peer-{peer.number} entered the vault before its join code was verified")
    return state


async def verify_held_join(vault, owner, peer, exercise_hold=True):
    """The joiner waits for verification with the same join code the owner
    holds it by; it reaches no content until the owner marks that code."""
    async def awaiting():
        state = await require_held(peer)
        return state if state["sync"]["kind"] == "awaiting_verification" else None
    state = await vault.until(f"member {peer.number} awaits verification", awaiting,
                              timeout=exchange_seconds(1))
    async def holding():
        invitations = (await owner.invoke("members", shared=SHARED))["membership"]["invitations"]
        return next((i["held"] for i in invitations if i.get("held")), None)
    held = await vault.until(f"owner holds member {peer.number}", holding)
    if held["code"] != state["join_code"]:
        raise AssertionError(f"peer-{peer.number}: the owner holds it by another join code")
    if not exercise_hold:
        await approved(owner, "mark_verified", shared=SHARED, device=held["device"])
        return
    revision = (await owner.row(held_key(vault.round)))["versions"][0]["revision"]
    ends = time.monotonic() + VERIFICATION_HOLD_SECONDS
    while time.monotonic() < ends:
        await vault.pull_all()
        await require_held(peer)
        await refused(f"peer {peer.number} reveal while held", JOIN_PENDING,
                      peer.invoke("reveal", field="value", vault={"shared": SHARED}, revision=revision))
        await asyncio.sleep(3)
    await require_held(peer)
    emit({"passed": "a held joiner reaches no content", "peer": peer.number,
                      "held_seconds": VERIFICATION_HOLD_SECONDS})
    await approved(owner, "mark_verified", shared=SHARED, device=held["device"])


async def require_admitted(owner, peer, level, verified):
    """Both devices show the same join code; the owner's mark is its own.
    The joiner holds exactly the access level its invitation carried."""
    on_owner = (await owner.invoke("members", shared=SHARED))["membership"]
    on_joiner = (await peer.invoke("members", shared=SHARED))["membership"]
    joiner = next(m for m in on_owner["members"] if m["device"] == on_joiner["local"])
    owner_row = next(m for m in on_joiner["members"] if m["device"] == on_owner["local"])
    label = f"peer-{peer.number}"
    if joiner["verification"]["code"] != owner_row["verification"]["code"]:
        raise AssertionError(f"{label}: owner and joiner show different join codes")
    expected = "verified" if verified else "unverified"
    if (joiner["verification"]["status"], owner_row["verification"]["status"]) != (expected, "unverified"):
        raise AssertionError(f"{label}: join code marks differ from what each person marked")
    role = (await peer.listed(SHARED))["role"]
    if (joiner["role"], role, owner_row["role"]) != (level, level, "admin"):
        raise AssertionError(f"{label}: joined as {role}, invited as {level}")


async def bridge_outage(vault, owner, plan):
    """The bridged owner starts its new vault while every bridge is down.

    It stays at bridge connection or retry and never leaves its bridges:
    the egress counters of every pod stay clean. Then the bridges
    return, and the round goes on through them.
    """
    async def unanswered():
        state = await owner.listed(SHARED)
        connectivity = state["connectivity"]
        if state["status"] != "unlocked" or connectivity not in BRIDGE_OUTAGE_STATES:
            raise AssertionError(f"peer {owner.number} reported {state['status']}, "
                                 f"{connectivity.get('kind')} while every bridge was down")
        return connectivity != {"kind": "offline"}
    await vault.until(f"owner {owner.number} attempts only its bridges", unanswered,
                      timeout=BRIDGE_ATTEMPT_SECONDS, poll_seconds=BRIDGE_POLL_SECONDS)
    held = time.monotonic() + plan.outage_hold_seconds
    while time.monotonic() < held:
        await unanswered()
        await asyncio.sleep(BRIDGE_POLL_SECONDS)
    await unanswered()
    await vault.world.check_egress()
    emit({"phase": "bridges unanswered", "peer": owner.number,
                      "held_seconds": plan.outage_hold_seconds})
    await vault.world.start_bridges()


async def require_file_hosting(vault, owner):
    async def serving():
        return (await owner.listed(SHARED))["file_hosting"] == "serving"
    await vault.until(f"owner {owner.number} file hosting serving", serving)


async def exercise_group(vault, group, round_number, password, rng, seed, plan):
    """One set of assertions for fresh campaigns and retained-fixture continuation."""
    owner = vault.peers[group[0]]
    outsiders = [p for p in vault.peers if p.number not in group]
    name = f"group-{round_number}-secret"
    vault.enter("initial delivery")
    for number in group:
        peer = vault.peers[number]
        await vault.until(f"member {number} receives secret", lambda p=peer: p.row(name),
                          timeout=delivery_seconds(owner.number, owner.number, number))
        row = await peer.row(name)
        assert (await peer.invoke("reveal", field="value", vault={"shared": SHARED}, revision=row["versions"][0]["revision"]))["value"] == "initial"
    if plan.held is not None:
        # Once verified, the held joiner reads what it was held from.
        held, key = vault.peers[plan.held], held_key(round_number)
        row = await vault.until(f"member {held.number} receives {key}", lambda: held.row(key),
                                timeout=delivery_seconds(owner.number, owner.number, held.number))
        value = (await held.invoke("reveal", field="value", vault={"shared": SHARED}, revision=row["versions"][0]["revision"]))["value"]
        assert value == "before verification", "verified joiner holds a wrong value"
    for peer in outsiders:
        assert not entry_rows(await peer.listed(SHARED)), "group isolation violated"
        await peer.rejects_revision((await owner.row(name))["versions"][0]["revision"])
    # Cross chunk boundaries with opaque, reproducible bytes; only hashes
    # are retained in the scenario report.
    vault.enter("files")
    payload = rng.randbytes(131091)
    digest = hashlib.sha256(payload).hexdigest()
    source = await vault.world.write_source(owner.number, f"/data/{vault.world.run}-{round_number}.bin", payload)
    file_name = f"group-{round_number}-file"
    await require_file_hosting(vault, owner)
    imported = await owner.invoke("set_value", vault={"shared": SHARED}, key=file_name, value=document(),
                                  attach=[{"field": "file", "source": source}], expected=[])
    await owner.finish_job(imported, "shared", vault={"shared": SHARED})
    for number in group[1:]:
        await require_download(vault, owner.number, number, file_name, digest)
    emit({"passed": "authorized file downloads", "sha256": digest})
    for peer in outsiders:
        await peer.rejects_revision((await owner.row(file_name))["versions"][0]["revision"])
    vault.enter("access levels")
    await require_access_levels(vault, group, round_number, plan)
    await exercise_conflicts(vault, group, round_number, password, rng, seed)


RECEIVED = ("downloaded", "downloaded_unconfirmed")


def receiving(jobs, file_name):
    return [j for j in jobs if j["name"] == file_name and j["direction"] == "receiving"]


def stored_here(peer, version):
    """Whether `peer` stores the whole file of its shown file `version`.
    Unknown means its file state is unavailable, which no gate run allows."""
    here = only_file(version)["here"]
    if here == "unknown":
        raise AssertionError(f"peer-{peer.number}: file state is unavailable")
    return here in ("stored", "private")


def only_file(version):
    """These scenarios share one attachment; never silently choose among many."""
    files = version["files"]
    if len(files) != 1:
        raise AssertionError("expected exactly one attachment")
    return files[0]


async def file_row(peer, file_name):
    """The entry once its shown version carries an attachment."""
    row = await peer.row(file_name)
    if row and row["versions"][0]["kind"] == "value" and row["versions"][0]["files"]:
        return row
    return None


async def require_requested_only(peer, file_name):
    """Automatic downloads are off, so a pulled file is not downloaded and
    no download starts before the member presses Download."""
    state = await peer.listed(SHARED)
    row = next(r for r in entry_rows(state) if r["key"] == file_name)
    if (state["toggles"]["auto_download"] or stored_here(peer, row["versions"][0])
            or receiving(state["file_jobs"], file_name)):
        raise AssertionError(f"peer-{peer.number}: {file_name} downloaded before Download was pressed")
    return row


async def press_download(vault, owner, number, file_name):
    """The owner's file value arrives in one pull from the owner; the member
    presses Download, as every client starts with automatic downloads off."""
    peer = vault.peers[number]
    await vault.until(f"member {number} receives {file_name}", lambda: file_row(peer, file_name),
                      timeout=delivery_seconds(owner, owner, number))
    row = await require_requested_only(peer, file_name)
    return await peer.invoke("download", shared=SHARED, revision=row["versions"][0]["revision"],
                             file=only_file(row["versions"][0])["id"])


async def require_download(vault, owner, number, file_name, digest, press=True):
    """A file value downloads when the member presses Download, into the
    member's encrypted storage; a copy saved on request matches the source.
    Without `press`, the member pressed Download before a restart, and the
    download it asked for resumes by itself. The member's pod stays in place
    from the press to the saved copy."""
    async with vault.keep(number):
        await download(vault, owner, number, file_name, digest, press)


async def download(vault, owner, number, file_name, digest, press):
    peer = vault.peers[number]
    async def downloaded():
        state = await peer.listed(SHARED)
        jobs = receiving(state["file_jobs"], file_name)
        if any(j["status"]["kind"] == "failed" for j in jobs):
            raise RuntimeError(f"peer-{number}: download failed")
        row = next((r for r in entry_rows(state) if r["key"] == file_name), None)
        stored = (row is not None and row["versions"][0]["kind"] == "value"
                  and row["versions"][0]["files"] and stored_here(peer, row["versions"][0]))
        return stored or any(j["status"]["kind"] in RECEIVED for j in jobs)
    if press:
        await press_download(vault, owner, number, file_name)
    await vault.until(f"member {number} downloads {file_name}", downloaded,
                      timeout=delivery_seconds(owner, owner, number))
    folder = f"/data/{vault.world.run}-saved-{file_name}"
    await vault.world.command("exec", f"peer-{number}", "-c", "vor", "--", "mkdir", "-p", folder)
    row = await peer.row(file_name)
    # Each source has a unique filename in this campaign. Downloads must have
    # a private entry, even after restarting; a shared receipt alone is not enough.
    source = only_file(row["versions"][0])
    private = (await peer.invoke("list"))["private"]
    matches = [entry for entry in entry_rows(private)
               if entry["key"] == "Downloads/" + source["name"]]
    if len(matches) != 1 or len(matches[0]["versions"]) != 1:
        raise AssertionError("download must have exactly one private entry")
    version = matches[0]["versions"][0]
    copy = only_file(version)
    if copy["here"] != "stored" or copy["id"] == source["id"]:
        raise AssertionError("download must be an independent stored private copy")
    saving = await peer.invoke("save_copy", vault="private", revision=version["revision"],
                               file=copy["id"], directory=folder)
    saved = await peer.finish_job(saving, "saved", vault="private")
    output = await vault.world.command("exec", f"peer-{number}", "-c", "vor", "--", "sha256sum", saved["path"])
    assert output.decode().split()[0] == digest, "download differs from source"


async def require_access_levels(vault, group, round_number, plan):
    """Each restricted member is refused, over the real API, exactly what its
    level forbids, and keeps what it allows; only the owner invites or
    changes history."""
    owner = vault.peers[group[0]]
    name = f"group-{round_number}-secret"
    secret = (await owner.row(name))["revisions"]
    levels = dict(plan.levels)
    reader = vault.peers[next(n for n, level in levels.items() if level == "read_only")]
    contributor = vault.peers[next(n for n, level in levels.items() if level == "contributor")]
    rw = vault.peers[group[1]]

    label = f"reader {reader.number}"
    await refused(f"{label} adds an entry", READ_ONLY_REFUSAL,
                  reader.invoke("set_value", vault={"shared": SHARED}, key=f"group-{round_number}-by-reader",
                                value=document(value="must not persist"), expected=[]))
    await refused(f"{label} edits the owner's entry", READ_ONLY_REFUSAL,
                  reader.invoke("set_value", vault={"shared": SHARED}, key=name, value=document(value="must not persist"), expected=secret))
    await refused(f"{label} deletes the owner's entry", READ_ONLY_REFUSAL,
                  reader.invoke("delete", vault={"shared": SHARED}, key=name, expected=secret))
    source = await vault.world.write_source(reader.number, f"/data/{vault.world.run}-{round_number}-reader.bin",
                                      b"a reader shares nothing")
    reader_file = f"group-{round_number}-reader-file"
    try:
        job = await reader.invoke("set_value", vault={"shared": SHARED}, key=reader_file, value=document(),
                                  attach=[{"field": "file", "source": source}], expected=[])
    except ApiError as error:
        if error.error != READ_ONLY_REFUSAL:
            raise AssertionError(f"{label} shares a file: refused with another reason") from None
    else:
        failed = await reader.finish_job(job, "failed", vault={"shared": SHARED})
        if failed["error"] != READ_ONLY_REFUSAL:
            raise AssertionError(f"{label} shares a file: failed with another reason")
    if await reader.row(reader_file) is not None:
        raise AssertionError(f"{label}: a refused file share wrote an entry")

    label = f"contributor {contributor.number}"
    await refused(f"{label} edits the owner's entry", OTHERS_VERSION_REFUSAL,
                  contributor.invoke("set_value", vault={"shared": SHARED}, key=name, value=document(value="must not persist"), expected=secret))
    await refused(f"{label} deletes the owner's entry", OTHERS_VERSION_REFUSAL,
                  contributor.invoke("delete", vault={"shared": SHARED}, key=name, expected=secret))
    own = f"group-{round_number}-contributed"
    await contributor.invoke("set_value", vault={"shared": SHARED}, key=own, value=document(value="added by its writer"), expected=[])
    await contributor.invoke("set_value", vault={"shared": SHARED}, key=own, value=document(value="edited by its writer"),
                             expected=(await contributor.row(own))["revisions"])

    for peer in (reader, contributor, rw):
        await refused(f"member {peer.number} invites", OWNER_INVITES,
                      peer.invoke("share", shared=SHARED, access="read_write"))
        await refused(f"member {peer.number} limits versions", OWNER_APPROVAL,
                      peer.invoke("set_version_limit", vault={"shared": SHARED}, limit=1))
    old = [v["revision"] for v in (await contributor.invoke("history", vault={"shared": SHARED}, key=own))["versions"]
           if not v["current"]]
    await refused(f"{label} removes its own old version", OWNER_APPROVAL,
                  contributor.invoke("remove_versions", vault={"shared": SHARED}, key=own, revisions=old))
    for number in group:
        if await vault.peers[number].row(f"group-{round_number}-by-reader") is not None:
            raise AssertionError(f"member {number} holds a write refused by read-only access")
    await require_converged(vault, group, "contributor's own edit", {own: "edited by its writer"})
    rows = [await vault.peers[number].row(name) for number in group]
    if any(row is None or row["revisions"] != secret for row in rows):
        raise AssertionError("a refused write changed the owner's entry")
    emit({"passed": "access levels hold over the real API", "group": group,
                      "levels": plan.record()["levels"]})


async def require_converged(vault, group, label, values):
    """Every member holds exactly one version of each key, with its value."""
    for number in group:
        peer = vault.peers[number]
        async def converged(p=peer):
            rows = {r["key"]: r for r in entry_rows(await p.listed(SHARED))}
            for key, expected in values.items():
                row = rows.get(key)
                if row is None or len(row["versions"]) != 1:
                    return False
                value = await p.invoke("reveal", field="value", vault={"shared": SHARED}, revision=row["versions"][0]["revision"])
                # A member may still hold the preceding edit while gossip
                # catches up. A wrong value that persists fails the deadline.
                if value["value"] != expected:
                    return False
            return True
        await vault.until(f"{label} on member {number}", converged,
                          timeout=fault_recovery_seconds(group[0], number))


async def write_all(vault, writers, key, values):
    for number in writers:
        await vault.peers[number].invoke("set_value", vault={"shared": SHARED}, key=key(number), value=document(value=f"written by {number}"),
                                         expected=[])
        values[key(number)] = f"written by {number}"


async def rolling_restarts(vault, group, round_number, password, plan):
    """Replace several members one after another while the others write and pull."""
    values = {}
    for step, number in enumerate(plan.rolling):
        await write_all(vault, [n for n in vault.writers(group) if n != number],
                        lambda n, step=step: f"roll-{round_number}-{step}-{n}", values)
        await vault.peers[number].restart(password, graceful=True)
        vault.perform(f"rolling restart {number}")
    await require_converged(vault, group, "rolling restart convergence", values)


async def kill_during_sync(vault, group, round_number, password, plan):
    """SIGKILL a member's app while its pull runs; acknowledged writes survive.
    Only this vault's process dies, so no other vault is disrupted; its pod
    stays in place from the press until the process is reopened."""
    victim = vault.peers[plan.sync_kill]
    values = {}
    await write_all(vault, vault.writers(group), lambda n: f"kill-{round_number}-{n}", values)
    async with vault.keep(victim.number):
        before = durable_rows(await victim.listed(SHARED))
        # A press inside the pace window is banked; the kill lands once it dials.
        await victim.press_sync()
        await asyncio.sleep(plan.sync_kill_delay_seconds)
        async def pulling():
            progress = (await victim.listed(SHARED))["sync"]["kind"]
            if progress in SYNC_IN_PROGRESS:
                return progress
            # A healthy pull can finish during the seeded delay. Start another
            # and observe it; never count killing an idle process as coverage.
            await victim.press_sync()
            return None
        progress = await vault.until(f"peer {victim.number} pulling before abrupt kill",
                                     pulling, timeout=exchange_seconds(1),
                                     poll_seconds=0.05)
        emit({"phase": "application killed", "peer": victim.number, "sync": progress})
        await victim.kill_app(password)
        vault.perform(f"sync kill {victim.number}")
        require_retained(f"peer {victim.number} after SIGKILL", before,
                         durable_rows(await victim.listed(SHARED)))
    await require_converged(vault, group, "post-kill convergence", values)


async def kill_during_download(vault, group, round_number, password, plan, rng):
    """Delete a member's pod mid-download; the download completes after reopening."""
    owner = vault.peers[group[0]]
    victim = vault.peers[plan.download_kill]
    payload = rng.randbytes(DOWNLOAD_KILL_BYTES)
    digest = hashlib.sha256(payload).hexdigest()
    source = await vault.world.write_source(owner.number, f"/data/{vault.world.run}-{round_number}-lifecycle.bin",
                                      payload)
    file_name = f"lifecycle-{round_number}-file"
    await require_file_hosting(vault, owner)
    imported = await owner.invoke("set_value", vault={"shared": SHARED}, key=file_name, value=document(),
                                  attach=[{"field": "file", "source": source}], expected=[])
    await owner.finish_job(imported, "shared", vault={"shared": SHARED})
    async def downloading():
        jobs = receiving((await victim.listed(SHARED))["file_jobs"], file_name)
        if any(j["status"]["kind"] in RECEIVED + ("failed",) for j in jobs):
            raise RuntimeError(f"peer-{victim.number}: download ended before the abrupt kill")
        return any(j["status"]["kind"] == "running" for j in jobs)
    # The file value arrives before the fault, so the fault holds the pod
    # only from the press on.
    await vault.until(f"member {victim.number} receives {file_name}",
                      lambda: file_row(victim, file_name),
                      timeout=delivery_seconds(owner.number, owner.number, victim.number))

    async def mid_download():
        # Inside the fault: no other vault's fault replaces the pod first.
        await press_download(vault, owner.number, victim.number, file_name)
        await vault.until(f"member {victim.number} downloading {file_name}", downloading,
                          timeout=delivery_seconds(owner.number, owner.number, victim.number),
                          poll_seconds=0.25)
        emit({"phase": "pod deleted mid-download", "peer": victim.number})
    await victim.restart(password, graceful=False, before=mid_download)
    vault.perform(f"download kill {victim.number}")
    # The download the victim asked for is kept through the pod's deletion
    # and resumes by itself; every other member presses Download.
    for number in group[1:]:
        await require_download(vault, owner.number, number, file_name, digest,
                               press=number != victim.number)
    emit({"passed": "download after abrupt pod deletion", "sha256": digest})


async def storage_rejection(peer, password, key):
    """Withheld storage must refuse to unlock or to save, with a plain error."""
    label = f"peer {peer.number} withheld storage"
    try:
        await peer.invoke("open", password=password)
    except ApiError as error:
        require_plain(error, label)
        if (await peer.invoke("list"))["status"] == "open":
            raise AssertionError(f"{label}: failed open left the home open")
        return "open"
    try:
        await peer.invoke("set_value", vault={"shared": SHARED}, key=key, value=document(value="must not persist"), expected=[])
    except ApiError as error:
        require_plain(error, label)
        return "write"
    raise AssertionError(f"{label}: read-only storage accepted a write")


async def storage_window(vault, group, round_number, password, plan):
    """Make a member's vault storage read-only while the others keep writing."""
    member = vault.peers[plan.storage]
    values = {}
    await write_all(vault, [member.number], lambda n: f"storage-{round_number}-{n}-before", values)
    before = durable_rows(await member.listed(SHARED))
    rejected = f"storage-{round_number}-{member.number}-rejected"
    async def withheld():
        await write_all(vault, [n for n in vault.writers(group) if n != member.number],
                        lambda n: f"storage-{round_number}-{n}", values)
        refused = await storage_rejection(member, password, rejected)
        emit({"phase": "storage withheld", "peer": member.number, "refused": refused})
        await asyncio.sleep(plan.storage_hold_seconds)
        await member.invoke("lock")
    # The member is locked, then the pod's storage is withheld; afterwards
    # the member unlocks again.
    await vault.world.withhold_pod_storage(member, storage_paths(), withheld, password)
    vault.perform(f"storage {member.number}")
    require_retained(f"peer {member.number} after storage returned", before,
                     durable_rows(await member.listed(SHARED)))
    await write_all(vault, [member.number], lambda n: f"storage-{round_number}-{n}-after", values)
    await require_converged(vault, group, "post-storage convergence", values)
    for number in group:
        if await vault.peers[number].row(rejected) is not None:
            raise AssertionError(f"member {number} holds a write refused by withheld storage")


async def exercise_lifecycle(vault, group, round_number, password, seed, rng):
    plan = lifecycle(seed, group[0], group, vault.readers)
    emit({"lifecycle_seed": seed, "plan": plan.record()})
    vault.enter("rolling restarts")
    await rolling_restarts(vault, group, round_number, password, plan)
    vault.enter("kill during sync")
    await kill_during_sync(vault, group, round_number, password, plan)
    vault.enter("kill during download")
    await kill_during_download(vault, group, round_number, password, plan, rng)
    vault.enter("storage window")
    await storage_window(vault, group, round_number, password, plan)
    await vault.world.check_egress()


def lifecycle_steps(plan):
    """The seeded lifecycle steps a vault must run, by the names it counts them."""
    return [*(f"rolling restart {n}" for n in plan.rolling), f"sync kill {plan.sync_kill}",
            f"download kill {plan.download_kill}", f"storage {plan.storage}"]


def network_steps(plan):
    return [f"network {step.fault.name.lower()}" for step in plan]


def planned_steps(group, round_number, seed, readers, outage):
    """Every seeded fault step of one vault."""
    steps = ["conflict partition", f"conflict restart {group[-1]}",
             *network_steps(schedule(round_seed(seed, round_number, "network"), group)),
             *lifecycle_steps(lifecycle(round_seed(seed, round_number, "lifecycle"), group[0],
                                        group, readers))]
    return [*(["bridge outage"] if outage else []), *steps]


async def exercise_faults(vault, group, seed, round_number):
    """Each seeded network fault on its members, with writes while it holds.
    The impairment reaches every vault on those pods; other vaults' waits are
    excused while it holds."""
    world = vault.world
    plan = schedule(seed, group)
    emit({"fault_seed": seed, "schedule": [s.record() for s in plan]})
    for step_number, step in enumerate(plan):
        await asyncio.sleep(step.start_after_seconds)
        async with world.serialized(f"network {step.fault.name.lower()}", step.peers):
            started = time.monotonic()
            try:
                for number in step.peers:
                    await world.netem(number, step.fault)
                emit({"phase": "fault installed", **step.record()})
                # Unique writes on every writing client exercise local availability
                # and anti-entropy after the actual transport has been impaired.
                for number in vault.writers(group):
                    name = f"chaos-{round_number}-{step_number}-{number}"
                    await vault.peers[number].invoke("set_value", vault={"shared": SHARED}, key=name,
                                                     value=document(value=f"written by {number}"), expected=[])
                await asyncio.sleep(step.hold_seconds)
            finally:
                await world.heal()
                emit({"phase": "fault healed", "fault": step.fault.name.lower(),
                      "elapsed_seconds": round(time.monotonic() - started, 3)})
        vault.perform(f"network {step.fault.name.lower()}")
        await world.check_egress()
        await require_converged(vault, group, f"{step.fault.name.lower()} recovery",
                                {f"chaos-{round_number}-{step_number}-{author}": f"written by {author}"
                                 for author in vault.writers(group)})


async def exercise_conflicts(vault, group, round_number, password, rng, seed):
    """Shared conflict/restart/chaos phase after verifying initial delivery."""
    vault.enter("conflict")
    owner = vault.peers[group[0]]
    name = f"group-{round_number}-secret"
    victim = vault.peers[group[-1]]
    before = await victim.row(name)
    expected = [v["revision"] for v in before["versions"]]
    async with vault.world.serialized("conflict partition", (victim.number,)):
        await vault.world.netem(victim.number, NetworkFault.PARTITION)
        try:
            await victim.invoke("set_value", vault={"shared": SHARED}, key=name, value=document(value="offline choice"), expected=expected)
            await owner.invoke("set_value", vault={"shared": SHARED}, key=name, value=document(value="owner choice"), expected=expected)
        finally:
            await vault.world.netem(victim.number, None)
    vault.perform("conflict partition")
    for number in group:
        peer = vault.peers[number]
        # The owner and victim exchange directly; other members hear the
        # victim's edit through the owner.
        hops = 1 if number in (owner.number, victim.number) else 2
        await vault.until(f"member {number} preserves both edits", lambda p=peer: p.row(name, 2),
                          timeout=exchange_seconds(hops))
    await reconcile_group(vault, group, round_number, password, rng, seed)
    vault.enter("history")
    await prune_history(vault, group, round_number)
    vault.enter("removal")
    await remove_member(vault, group, round_number)


async def histories(peer):
    """Every entry's kept history and removed count, as this device lists it."""
    kept = {}
    for row in entry_rows(await peer.listed(SHARED)):
        history = await peer.invoke("history", vault={"shared": SHARED}, key=row["key"])
        kept[row["key"]] = (history["versions"], history["removed"])
    return kept


async def require_same_history(vault, group, label):
    """Every member keeps the same full history of every entry, field for
    field, with no version it replaced still on its way."""
    async def agreed():
        reference = None
        for number in group:
            kept = await histories(vault.peers[number])
            if any(version["missing"] for rows, _ in kept.values() for version in rows):
                return None
            if reference is not None and kept != reference:
                return None
            reference = kept
        return reference
    return await vault.until(label, agreed, timeout=exchange_seconds(2))


async def prune_history(vault, group, round_number):
    """After the seeded edits every member holds the same full history and
    reads every old value. The owner removes the secret's first version,
    then keeps one version per entry; each prune reaches every member, which
    then reads no removed version. No other member may prune."""
    owner = vault.peers[group[0]]
    name = f"group-{round_number}-secret"
    kept = await require_same_history(vault, group, "same full history on every member")
    secret, removed = kept[name]
    # Initial, both concurrent edits, and the resolution of their conflict.
    if len(secret) != 4 or removed or secret[0]["replaced"] or not secret[-1]["current"]:
        raise AssertionError("the secret's history is not its four seeded versions")
    first = secret[0]["revision"]
    for number in group:
        value = (await vault.peers[number].invoke("reveal", field="value", vault={"shared": SHARED}, revision=first))["value"]
        assert value == "initial", f"member {number} reads a wrong old value"
    for number in group[1:]:
        peer = vault.peers[number]
        await refused(f"member {number} removes an old version", OWNER_APPROVAL,
                      peer.invoke("remove_versions", vault={"shared": SHARED}, key=name, revisions=[first]))
    await approved(owner, "remove_versions", vault={"shared": SHARED}, key=name, revisions=[first])
    kept = await require_same_history(vault, group, "removed version pruned on every member")
    secret, removed = kept[name]
    if removed != 1 or first in {v["revision"] for v in secret} or None not in secret[0]["replaced"]:
        raise AssertionError("the owner's removal did not reach every member")
    for number in group:
        await vault.peers[number].rejects_revision(first)
    await approved(owner, "set_version_limit", vault={"shared": SHARED}, limit=1)
    async def limited():
        for number in group:
            if (await vault.peers[number].listed(SHARED))["versions_kept"] != {"kind": "at_most",
                                                                              "limit": 1}:
                return False
        return True
    await vault.until("version limit on every member", limited, timeout=exchange_seconds(1))
    kept = await require_same_history(vault, group, "version limit pruned on every member")
    if any(not version["current"] for rows, _ in kept.values() for version in rows):
        raise AssertionError("a version past the limit outlived the owner's prune")
    if kept[name][1] != 3:
        raise AssertionError("the secret kept a version past the limit")
    emit({"passed": "every member keeps the owner's pruned history", "group": group})


async def remove_member(vault, group, round_number):
    """The removed member's pod stays in place from its removal to the check
    that it reached nobody."""
    async with vault.keep(group[-1]):
        await remove(vault, group, round_number)


async def remove(vault, group, round_number):
    owner, requester, removed = (vault.peers[group[i]] for i in (0, 1, -1))
    device = (await removed.invoke("members", shared=SHARED))["membership"]["local"]
    await requester.invoke("request_removal", shared=SHARED, device=device)

    async def pending():
        membership = (await owner.invoke("members", shared=SHARED))["membership"]
        return next((r for r in membership["pending"] if r["device"] == device), None)

    request = await vault.until("owner receives queued removal", pending,
                                timeout=delivery_seconds(owner.number, requester.number, owner.number))
    await approved(owner, "approve_removal", shared=SHARED, request=request["request"])
    name = f"group-{round_number}-after-removal"
    await owner.invoke("set_value", vault={"shared": SHARED}, key=name, value=document(value="survivors only"), expected=[])
    for number in group[:-1]:
        peer = vault.peers[number]
        row = await vault.until(f"surviving member {number} receives new epoch entry",
                                lambda p=peer: p.row(name),
                                timeout=delivery_seconds(owner.number, owner.number, number))
        assert (await peer.invoke("reveal", field="value", vault={"shared": SHARED}, revision=row["versions"][0]["revision"]))["value"] == "survivors only"
    # A removed device is told nothing: it keeps what it held, and its every
    # later Sync is refused, so nothing written after its removal reaches it
    # and none of its own writes reaches a current member.
    stray = f"group-{round_number}-removed-write"
    await removed.invoke("set_value", vault={"shared": SHARED}, key=stray, value=document(value="must not persist"), expected=[])
    await removed.invoke("sync", shared=SHARED)
    await asyncio.sleep(delivery_seconds(owner.number, removed.number, owner.number))
    assert await removed.row(name) is None, "removed member received a later entry"
    for number in group[:-1]:
        assert await vault.peers[number].row(stray) is None, "removed member's write reached a member"
    emit({"passed": "a removed member reaches nobody", "group": group})


async def reconcile_group(vault, group, round_number, password, rng, seed):
    """Restart and reconcile an already verified concurrent state, then inject faults."""
    victim = vault.peers[group[-1]]
    outsiders = [p for p in vault.peers if p.number not in group]
    name = f"group-{round_number}-secret"
    vault.enter("conflict restart")
    await victim.restart(password, graceful=True)
    vault.perform(f"conflict restart {victim.number}")
    row = await vault.until("conflict survives restart", lambda: victim.row(name, 2))
    values = {(await victim.invoke("reveal", field="value", vault={"shared": SHARED}, revision=v["revision"]))["value"] for v in row["versions"]}
    assert values == {"offline choice", "owner choice"}
    # A human choice becomes a new causal edit covering every displayed
    # conflict. It must converge without discarding an unseen version.
    await victim.invoke("resolve", vault={"shared": SHARED}, key=name, selected=row["versions"][0]["revision"],
                        expected=[v["revision"] for v in row["versions"]])
    resolved = await victim.row(name)
    resolved_revision = resolved["versions"][0]["revision"]
    for number in group:
        peer = vault.peers[number]
        async def converged(p=peer):
            current = await p.row(name)
            return current and current["versions"][0]["revision"] == resolved_revision
        await vault.until(f"member {number} accepts manual reconciliation", converged,
                          timeout=delivery_seconds(group[0], victim.number, number))
    for peer in outsiders:
        assert not entry_rows(await peer.listed(SHARED)), "group isolation violated after repair"
        await peer.rejects_revision(resolved_revision)
    vault.enter("network faults")
    await exercise_faults(vault, group, round_seed(seed, round_number, "network"), round_number)
    await exercise_lifecycle(vault, group, round_number, password,
                             round_seed(seed, round_number, "lifecycle"), rng)
    vault.enter("isolation after chaos")
    for peer in outsiders:
        assert not entry_rows(await peer.listed(SHARED)), "group isolation violated during chaos"
    emit({"passed": "group isolation and partition recovery", "group": group})


def round_password(run, round_number):
    return f"synthetic-kind-test-password-{run}-{round_number}"


class VaultFailed(RuntimeError):
    """A vault's failure, naming the vault and the phase it failed in."""
    def __init__(self, number, phase):
        super().__init__(f"vault {number} failed in phase {phase}")
        self.vault, self.phase = number, phase


async def recover_bridged(vault, plan):
    """After the bridge outage every other vault's online process on a bridged
    client reaches Tor again, inside the outage, so no other vault's wait
    counts the recovery against its own limit."""
    others = [s for n in plan.bridged for s in vault.world.clients[n].sessions
              if s.vault is not vault and s.online]

    async def recovered(session):
        token = LOG.set(session.vault.round)
        try:
            await session.vault.until(f"peer {session.number} reaches Tor after the bridge outage",
                                      session.network_ready, timeout=BRIDGE_RECOVERY_SECONDS)
        finally:
            LOG.reset(token)
    await asyncio.gather(*(recovered(s) for s in others))


async def create_vault(vault, owner, outsiders, bridges):
    """The owner and the three outsiders each create this vault's own vault
    on their client. The outage round does so with every bridge down."""
    world = vault.world
    if vault.round != bridges.outage_round:
        for peer in [owner, *outsiders]:
            await create_online(vault, peer, vault.password)
        return
    async with world.serialized("bridge outage", bridges.bridged):
        await world.stop_bridges()
        for peer in [owner, *outsiders]:
            await create_online(vault, peer, vault.password)
        await bridge_outage(vault, owner, bridges)
        await recover_bridged(vault, bridges)
    vault.perform("bridge outage")


async def run_vault(vault, bridges, seed):
    """One seeded vault, from its processes' start to its last check. It acts
    as its own holder, and every line it logs names it."""
    HOLDER.set(vault.round)
    LOG.set(vault.round)
    group, plan, number = vault.group, vault.plan, vault.round
    vault.planned = planned_steps(group, number, seed, plan.readers,
                                  number == bridges.outage_round)
    # Payload bytes are drawn per vault, so concurrent vaults replay them.
    rng = random.Random(round_seed(seed, number, "payloads"))
    try:
        vault.enter("create")
        for client in range(CLIENTS):
            peer = Peer(vault, client)
            vault.peers.append(peer)
            await peer.attach()
            await peer.invoke("list")
        owner = vault.peers[group[0]]
        outsiders = [p for p in vault.peers if p.number not in group]
        await create_vault(vault, owner, outsiders, bridges)
        outage = number == bridges.outage_round
        emit({"phase": "waiting for owner network", "owner": owner.number})
        await vault.until("owner network ready", owner.ready,
                          timeout=BRIDGE_RECOVERY_SECONDS if outage else ADDRESS_REACH_SECONDS)
        vault.enter("admission")
        for member in group[1:]:
            await admit(vault, owner, vault.peers[member], vault.password, plan.level(member),
                        exercise_hold=member == plan.held)
        await owner.invoke("set_value", vault={"shared": SHARED}, key=f"group-{number}-secret", value=document(value="initial"), expected=[])
        await exercise_group(vault, group, number, vault.password, rng, seed, plan)
        vault.require_performed()
        vault.enter("close")
        await vault.close()
    except asyncio.CancelledError:
        vault.outcome = f"cancelled in {vault.timing.current}"
        vault.timing.close(now())
        raise
    except Exception as error:
        phase = vault.timing.current
        vault.outcome = f"failed in {phase}"
        vault.timing.close(now())
        emit({"failed": f"vault {number}", "phase": phase, "error": type(error).__name__})
        await vault.report_failure()
        raise VaultFailed(number, phase) from error
    vault.timing.close(now())
    vault.outcome = "passed"
    emit({"passed": f"vault {number}", "group": list(group)})


async def run_vaults(runs, bridges, seed, parallel):
    """Run the seeded vaults concurrently, at most `parallel` at once (every
    vault when 0). The first failure stops the others."""
    limit = asyncio.Semaphore(parallel or len(runs))

    async def bounded(vault):
        async with limit:
            await run_vault(vault, bridges, seed)
    tasks = [asyncio.ensure_future(bounded(vault)) for vault in runs]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    failures = [t.exception() for t in tasks if not t.cancelled() and t.exception() is not None]
    if failures:
        raise failures[0]
    stopped = [vault.round for vault in runs if vault.outcome != "passed"]
    if stopped:
        raise RuntimeError(f"vaults {stopped} did not finish")


def write_summary(path, world, seed, runs, seconds):
    """Every vault's phases and waits, the pod-level faults and the slowest
    phases, as one JSON document for reading bounds against reality."""
    vaults = [vault.summary() for vault in runs]
    record = {"seed": seed, "run": world.run, "seconds": round(seconds, 3),
              "vaults": vaults, "disruptions": world.disruptions,
              "slowest_phases": slowest_phases(vaults), "widest_bounds": widest_bounds(vaults)}
    Path(path).write_text(json.dumps(record, indent=2) + "\n")
    emit({"summary": str(path), "seconds": record["seconds"],
          "slowest_phases": record["slowest_phases"]})
    return record


async def scenario(args):
    world = World(args)
    vaults = vault_groups(args.seed)
    bridges = bridge_plan(args.seed, vaults)
    plans = member_plans(args.seed, vaults)
    emit({"seed": args.seed, "run": world.run, "groups": vaults, "parallel": args.parallel,
          "bridges": bridges.record(), "members": [p.record() for p in plans]})
    started = now()
    # Each vault on a pod has its own password; the password finds it.
    runs = [Vault(world, number, group, plan, round_password(world.run, number))
            for number, (group, plan) in enumerate(zip(vaults, plans))]
    try:
        try:
            await world.record_environment()
            world.require_bridge_plan(bridges)
            await run_vaults(runs, bridges, args.seed, args.parallel)
            world.require_disruptions_restored()
        finally:
            await world.finish()
    finally:
        write_summary(args.summary or f"kind-summary-{world.run}.json", world, args.seed, runs,
                      now() - started)
    # Client traffic leaves each pod as Tor cells, so this gate cannot hold or
    # reorder whole application envelopes; the simulator owns it.
    emit({"passed": "eight-client secret/file/restart scenario",
          "vaults": len(vaults), "simulator_only": ["application-envelope reordering"]})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", required=True)
    parser.add_argument("--seed", type=int, default=8195)
    parser.add_argument("--timeout", type=int, default=90)
    parser.add_argument("--parallel", type=int, default=0,
                        help="vaults run at once; 0 runs every seeded vault at once")
    parser.add_argument("--summary", help="where the JSON timing summary is written "
                                          "(default kind-summary-<run>.json)")
    parser.add_argument("--diagnostics", help="local directory for private per-process Tor logs; "
                                             "contains identifying network details, never publish")
    arguments = parser.parse_args()
    if arguments.parallel < 0:
        parser.error("parallel must be 0 or more")
    asyncio.run(scenario(arguments))
