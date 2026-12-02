"""Concurrent vaults over shared pods: who may use a client, who is disrupted,
how long each vault was held up by another's faults, and per-vault logs.

Every vault runs its own application process on every client, so vaults are
independent on the network. A pod is not: replacing it, withholding its
storage, impairing its network or stopping the bridges reaches every vault
with a process there. The rules that keep that explicit and deadlock-free:

- Each client has a `Gate`. Every request takes a shared lease on its client;
  a step that needs one process to stay alive across several requests (a
  join, a download, a followed Sync) holds a lease for the whole step.
- A pod-level fault runs its core under the campaign's one fault lock, then
  holds its client's gate exclusively until every process on the pod is
  restored. Only the fault-lock holder waits for an exclusive gate, it waits
  for one client at a time, and a restore touches only its own client, so
  no two waiters wait on each other.
- No step takes the fault lock while it holds a lease.
- A network fault or the bridge outage starts only once no pod is still
  restoring: a restore waits for Tor, which those faults impair.
- A vault's waits are excused for the time other vaults' faults held any of
  its members (`Ledger`). The summary records the excused time apart.
"""
import asyncio
import collections
import contextvars
from contextlib import asynccontextmanager
import json

# The vault a coroutine acts for: whose leases it holds and whose waits are
# excused for other vaults' faults. None is the campaign itself.
HOLDER = contextvars.ContextVar("holder", default=None)
# The vault a log line is about. A fault in one vault restores another
# vault's process under the first's holder but logs under the second's name.
LOG = contextvars.ContextVar("log", default=None)


def emit(record):
    """One JSON log line, led by the vault it is about."""
    vault = LOG.get()
    line = record if vault is None else {"vault": vault, **record}
    print(json.dumps(line), flush=True)


def now():
    return asyncio.get_running_loop().time()


class Gate:
    """Shared leases and one exclusive holder for one client, keyed by vault.

    A holder's own leases never wait for itself, and a waiting exclusive
    holder blocks only holders that do not already hold a lease here.
    """
    def __init__(self):
        self.shared = collections.Counter()
        self.owner = None
        self.waiting = 0
        self._changed = None

    @property
    def changed(self):
        # Created on first use, inside the running loop.
        if self._changed is None:
            self._changed = asyncio.Condition()
        return self._changed

    def _admits(self, holder):
        if self.owner is not None:
            return self.owner == holder
        return not self.waiting or holder in self.shared

    @asynccontextmanager
    async def lease(self, holder):
        async with self.changed:
            await self.changed.wait_for(lambda: self._admits(holder))
            self.shared[holder] += 1
        try:
            yield
        finally:
            await self._drop(holder)

    @asynccontextmanager
    async def try_lease(self, holder):
        """A lease when one is free now; yields whether it was taken."""
        taken = self._admits(holder)
        if taken:
            self.shared[holder] += 1
        try:
            yield taken
        finally:
            if taken:
                await self._drop(holder)

    async def _drop(self, holder):
        async with self.changed:
            self.shared[holder] -= 1
            if not self.shared[holder]:
                del self.shared[holder]
            self.changed.notify_all()

    async def hold(self, holder):
        """Wait until no other holder has a lease, then exclude them all."""
        async with self.changed:
            self.waiting += 1
            try:
                await self.changed.wait_for(
                    lambda: self.owner is None and set(self.shared) <= {holder})
            finally:
                self.waiting -= 1
            self.owner = holder

    async def vacant(self):
        """Wait until no holder holds this client exclusively."""
        async with self.changed:
            await self.changed.wait_for(lambda: self.owner is None)

    async def release(self, holder):
        async with self.changed:
            if self.owner != holder:
                raise RuntimeError("released a client gate it does not hold")
            self.owner = None
            self.changed.notify_all()


class Ledger:
    """When each vault's faults held which clients, to excuse other vaults' waits."""
    def __init__(self):
        self.intervals = []

    def begin(self, holder, clients, start):
        self.intervals.append([holder, frozenset(clients), start, None])
        return len(self.intervals) - 1

    def end(self, index, finish):
        self.intervals[index][3] = finish

    def excused(self, holder, clients, start, finish):
        """Seconds within [start, finish] during which another holder's
        fault held one of `clients`, overlapping faults counted once."""
        spans = sorted((max(s, start), min(f if f is not None else finish, finish))
                       for h, held, s, f in self.intervals
                       if h != holder and held & frozenset(clients))
        total, reached = 0.0, start
        for begin, end in spans:
            begin = max(begin, reached)
            if end > begin:
                total += end - begin
                reached = end
        return total


class Phases:
    """One vault's sequential phases and the waits inside them."""
    def __init__(self, number, ledger, clients):
        self.number, self.ledger, self.clients = number, ledger, clients
        self.records = []
        self.conditions = []
        self.current = None
        self.started = None

    def enter(self, phase, at):
        self.close(at)
        self.current, self.started = phase, at
        emit({"phase": phase})

    def close(self, at):
        if self.current is None:
            return
        self.records.append({
            "phase": self.current, "seconds": round(at - self.started, 3),
            "excused_seconds": round(self.ledger.excused(self.number, self.clients,
                                                         self.started, at), 3)})
        self.current = None

    def condition(self, label, limit, start, at):
        self.conditions.append({
            "phase": self.current, "condition": label, "limit_seconds": limit,
            "seconds": round(at - start, 3),
            "excused_seconds": round(self.ledger.excused(HOLDER.get(), self.clients, start, at), 3)})


SLOWEST_SHOWN = 10


def slowest_phases(vaults, count=SLOWEST_SHOWN):
    phases = [{"vault": v["vault"], **p} for v in vaults for p in v["phases"]]
    return sorted(phases, key=lambda p: p["seconds"], reverse=True)[:count]


def widest_bounds(vaults, count=SLOWEST_SHOWN):
    """The waits that used the smallest share of their limit."""
    waits = [{"vault": v["vault"], **c} for v in vaults for c in v["conditions"]
             if c["limit_seconds"]]
    return sorted(waits, key=lambda c: (c["seconds"] - c["excused_seconds"]) / c["limit_seconds"])[:count]
