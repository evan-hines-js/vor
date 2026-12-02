"""Concurrent seeded vaults over shared pods: leases, pod-level faults that
reach every vault on a pod, excused waits, per-vault logs and the summary."""
import asyncio
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from coordination import HOLDER, LOG, Gate, Ledger, Phases, emit, slowest_phases, widest_bounds
from faults import bridge_plan, lifecycle, member_plans, round_seed, schedule, vault_groups
from fixtures import RECREATED, home, make_vault, make_world
from run import (Peer, VaultFailed, lifecycle_steps, network_steps, planned_steps, run_vaults,
                 write_summary)

def lines(output):
    return [json.loads(line) for line in output.getvalue().splitlines()]


class Gates(unittest.IsolatedAsyncioTestCase):
    async def test_an_exclusive_holder_waits_for_other_leases_and_then_excludes_them(self):
        gate, order = Gate(), []
        release = asyncio.Event()

        async def leased():
            async with gate.lease("b"):
                order.append("b leased")
                await release.wait()
            order.append("b released")

        async def exclusive():
            await gate.hold("a")
            order.append("a holds")
            # Its own lease passes while it holds the gate.
            async with gate.lease("a"):
                order.append("a leased")
            await gate.release("a")

        async def late():
            async with gate.lease("c"):
                order.append("c leased")
        first = asyncio.ensure_future(leased())
        await asyncio.sleep(0)
        holder = asyncio.ensure_future(exclusive())
        await asyncio.sleep(0)
        # A waiting exclusive holder admits no new lease from another holder.
        newcomer = asyncio.ensure_future(late())
        await asyncio.sleep(0)
        self.assertEqual(order, ["b leased"])
        release.set()
        await asyncio.gather(first, holder, newcomer)
        self.assertEqual(order, ["b leased", "b released", "a holds", "a leased", "c leased"])

    async def test_a_holder_that_already_leases_is_not_blocked_by_a_waiting_writer(self):
        gate = Gate()
        async with gate.lease("b"):
            writer = asyncio.ensure_future(gate.hold("a"))
            await asyncio.sleep(0)
            async with gate.lease("b"):
                pass
            self.assertFalse(writer.done())
        await writer
        self.assertEqual(gate.owner, "a")

    async def test_try_lease_never_waits(self):
        gate = Gate()
        await gate.hold("a")
        async with gate.try_lease("b") as free:
            self.assertFalse(free)
        async with gate.try_lease("a") as free:
            self.assertTrue(free)
        await gate.release("a")
        async with gate.try_lease("b") as free:
            self.assertTrue(free)
        self.assertEqual(gate.shared, {})


class Excusal(unittest.TestCase):
    def test_other_holders_faults_on_members_are_excused_once(self):
        ledger = Ledger()
        ledger.end(ledger.begin("a", (2,), 10), 20)
        ledger.end(ledger.begin("c", (2, 3), 15), 25)
        # Another vault's fault on a client outside the group is not excused.
        ledger.end(ledger.begin("c", (7,), 30), 40)
        # The waiting vault's own fault is never excused for itself.
        ledger.end(ledger.begin("b", (2,), 40), 50)
        self.assertEqual(ledger.excused("b", (2, 3), 0, 100), 15)
        self.assertEqual(ledger.excused("b", (2, 3), 18, 22), 4)
        self.assertEqual(ledger.excused("a", (2,), 0, 100), 10 + 10)

    def test_a_fault_still_running_counts_up_to_now(self):
        ledger = Ledger()
        ledger.begin("a", (1,), 5)
        self.assertEqual(ledger.excused("b", (1,), 0, 8), 3)


class ExcusedWaits(unittest.IsolatedAsyncioTestCase):
    async def wait_through_a_fault(self, by):
        world = make_world()
        vault = make_vault(world, number=1, group=(2, 3, 4, 5, 6))
        vault.pull_all = AsyncMock()
        loop = asyncio.get_running_loop()
        index = world.ledger.begin(by, (2,), loop.time())
        async def fault_ends():
            await asyncio.sleep(0.2)
            world.ledger.end(index, loop.time())
        ending = asyncio.ensure_future(fault_ends())
        HOLDER.set(1)
        try:
            with redirect_stdout(io.StringIO()):
                return await vault.until("member 3 holds the write", lambda: asyncio.sleep(
                    0, result=ending.done()), timeout=0.05, poll_seconds=0.01)
        finally:
            await ending

    async def test_another_vaults_fault_extends_the_limit(self):
        self.assertTrue(await self.wait_through_a_fault(by=0))

    async def test_a_vaults_own_fault_does_not(self):
        with self.assertRaisesRegex(TimeoutError, "vault 1: member 3 holds the write"):
            await self.wait_through_a_fault(by=1)

    async def test_each_wait_records_its_time_against_its_limit(self):
        vault = make_vault()
        vault.pull_all = AsyncMock()
        with redirect_stdout(io.StringIO()):
            vault.enter("files")
            await vault.until("member 6 downloads f", AsyncMock(return_value=True), timeout=300)
        [condition] = vault.timing.conditions
        self.assertEqual((condition["phase"], condition["condition"], condition["limit_seconds"]),
                         ("files", "member 6 downloads f", 300))

    async def test_sync_presses_skip_a_pod_another_vault_holds(self):
        world = make_world()
        vault = make_vault(world)
        peers = []
        for number in range(2):
            peer = Peer(vault, number)
            peer.process = SimpleNamespace(returncode=None)
            peer.invoke = AsyncMock(return_value=home(sync={"kind": "idle"}))
            peers.append(peer)
        vault.peers = peers
        await world.clients[0].gate.hold("another vault")
        HOLDER.set(0)
        await vault.pull_all()
        peers[0].invoke.assert_not_awaited()
        peers[1].invoke.assert_awaited_once_with("sync", shared=0)


class FakeProcess:
    """An application stream that records which pod holder each request met."""
    def __init__(self, world, client, timeline, name):
        self.returncode = None
        self.world, self.client, self.timeline, self.name = world, client, timeline, name
        self.pending = []
        self.stdin = SimpleNamespace(write=self.pending.append, drain=AsyncMock(), close=lambda: None)
        self.stdout = SimpleNamespace(readline=self.readline)

    async def readline(self):
        request = json.loads(self.pending.pop(0))
        self.timeline.append((self.name, HOLDER.get(), self.world.clients[self.client].gate.owner))
        await asyncio.sleep(0)
        if request["kind"] == "list":
            value = home(entries=[{"key": "b", "versions": [{"revision": "r2"}]}])
        else:
            value = {}
        return json.dumps({"status": "success", "value": value}).encode()

    async def wait(self):
        return 0


class PodFaultAcrossVaults(unittest.IsolatedAsyncioTestCase):
    async def test_a_pod_kill_in_one_vault_holds_and_restores_the_other_vaults_process(self):
        world = make_world()
        world.inspect_egress = AsyncMock(return_value="uid")
        world.require_restart_policy = AsyncMock()
        world.egress = SimpleNamespace(retire=lambda peer, uid: None)
        world.command = AsyncMock(return_value=RECREATED)
        timeline = []
        vaults = [make_vault(world, number=n) for n in (0, 1)]
        sessions = []
        for vault in vaults:
            async def until(label, probe, timeout=None, poll_seconds=None):
                while not await probe():
                    pass
                return True
            vault.until = until
            peer = Peer(vault, 2)
            peer.process = FakeProcess(world, 2, timeline, f"vault {vault.round}")
            peer.pid, peer.opened, peer.online = 40 + vault.round, True, True
            world.clients[2].sessions.add(peer)
            sessions.append(peer)
        victim, other = sessions
        async def attach(peer=other):
            peer.process = FakeProcess(world, 2, timeline, "vault 1 restarted")
            world.clients[2].sessions.add(peer)
        other.attach = attach
        other.unlock = AsyncMock()
        other.press_sync = AsyncMock(return_value={"kind": "running"})
        victim.reopen = AsyncMock()
        for peer in sessions:
            peer.close = AsyncMock(side_effect=lambda wait_seconds=10, p=peer: (
                setattr(p, "process", None), world.clients[2].sessions.discard(p)))

        async def vault_a():
            HOLDER.set(0)
            LOG.set(0)
            await asyncio.sleep(0)
            await victim.restart("pw", graceful=False)

        async def vault_b():
            HOLDER.set(1)
            LOG.set(1)
            for _ in range(6):
                await other.invoke("list")
                await asyncio.sleep(0)
        output = io.StringIO()
        with redirect_stdout(output):
            await asyncio.gather(vault_a(), vault_b())
        # Vault 1's own requests never met the pod while vault 0's fault held it,
        # and they ran both before the fault and after its restore.
        own = [t for t in timeline if t[1] == 1]
        self.assertTrue(all(owner is None for _, _, owner in own), timeline)
        self.assertEqual(own[0][0], "vault 1")
        self.assertEqual(own[-1][0], "vault 1 restarted")
        # Its restore ran under vault 0's hold: the retained-entries check.
        self.assertIn(("vault 1 restarted", 0, 0), timeline)
        other.unlock.assert_awaited_once_with("pw")
        [record] = world.disruptions
        self.assertEqual((record["kind"], record["by_vault"], record["reached"], record["restored"]),
                         ("pod deleted", 0, [1], [1]))
        logged = lines(output)
        self.assertIn({"vault": 1, "phase": "another vault's fault", "disruption": 0,
                       "kind": "pod deleted", "clients": [2], "by_vault": 0}, logged)
        self.assertTrue(any(l.get("vault") == 1 and l.get("phase") == "restored from another vault's fault"
                            for l in logged))
        world.require_disruptions_restored()
        # Vault 1's waits are excused for the time vault 0's fault held its pod.
        self.assertGreater(world.ledger.excused(1, (2,), 0, asyncio.get_running_loop().time()), 0)
        self.assertEqual(world.ledger.excused(0, (2,), 0, asyncio.get_running_loop().time()), 0)


class NetworkFaultsWaitForRestores(unittest.IsolatedAsyncioTestCase):
    async def test_a_network_fault_starts_only_after_every_restore_ends(self):
        world = make_world()
        order = []
        await world.clients[4].gate.hold(0)
        async def network_fault():
            HOLDER.set(1)
            async with world.serialized("network partition", (4,)):
                order.append("partition")
        fault = asyncio.ensure_future(network_fault())
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertEqual(order, [])
        order.append("restored")
        await world.clients[4].gate.release(0)
        with redirect_stdout(io.StringIO()):
            await fault
        self.assertEqual(order, ["restored", "partition"])


class ConcurrentVaults(unittest.IsolatedAsyncioTestCase):
    async def test_vaults_interleave_and_every_line_names_its_vault(self):
        world = make_world()
        runs = [make_vault(world, number=n) for n in (0, 1)]
        async def run_vault(vault, bridges, seed):
            HOLDER.set(vault.round)
            LOG.set(vault.round)
            for step in range(3):
                emit({"step": step})
                await asyncio.sleep(0)
            vault.outcome = "passed"
        output = io.StringIO()
        with patch("run.run_vault", new=run_vault), redirect_stdout(output):
            await run_vaults(runs, None, 8195, parallel=0)
        logged = [(l["vault"], l["step"]) for l in lines(output)]
        self.assertEqual(logged, [(0, 0), (1, 0), (0, 1), (1, 1), (0, 2), (1, 2)])

    async def test_parallel_one_runs_the_vaults_one_after_another(self):
        world = make_world()
        runs = [make_vault(world, number=n) for n in (0, 1)]
        async def run_vault(vault, bridges, seed):
            LOG.set(vault.round)
            for step in range(2):
                emit({"step": step})
                await asyncio.sleep(0)
            vault.outcome = "passed"
        output = io.StringIO()
        with patch("run.run_vault", new=run_vault), redirect_stdout(output):
            await run_vaults(runs, None, 8195, parallel=1)
        self.assertEqual([(l["vault"], l["step"]) for l in lines(output)],
                         [(0, 0), (0, 1), (1, 0), (1, 1)])

    async def test_a_failure_names_its_vault_and_phase_and_stops_the_others(self):
        world = make_world()
        runs = [make_vault(world, number=n) for n in (0, 1)]
        async def run_vault(vault, bridges, seed):
            vault.enter("admission")
            if vault.round == 1:
                vault.outcome = "failed in admission"
                raise VaultFailed(1, "admission")
            await asyncio.sleep(3600)
        with patch("run.run_vault", new=run_vault), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(VaultFailed, "vault 1 failed in phase admission"):
                await run_vaults(runs, None, 8195, parallel=0)


class PlannedSteps(unittest.TestCase):
    def test_every_seeded_fault_step_is_planned_by_name(self):
        seed, vaults = 8196, vault_groups(8196)
        bridges, plans = bridge_plan(seed, vaults), member_plans(seed, vaults)
        for number, (group, plan) in enumerate(zip(vaults, plans)):
            outage = number == bridges.outage_round
            steps = planned_steps(group, number, seed, plan.readers, outage)
            self.assertEqual(steps, planned_steps(group, number, seed, plan.readers, outage))
            life = lifecycle(round_seed(seed, number, "lifecycle"), group[0], group, plan.readers)
            network = schedule(round_seed(seed, number, "network"), group)
            self.assertEqual(sorted(steps), sorted(
                (["bridge outage"] if outage else []) + ["conflict partition",
                 f"conflict restart {group[-1]}"] + network_steps(network) + lifecycle_steps(life)))
        self.assertEqual(sum("bridge outage" in planned_steps(g, n, seed, p.readers,
                                                              n == bridges.outage_round)
                             for n, (g, p) in enumerate(zip(vaults, plans))), 1)

    def test_a_skipped_step_fails_the_vault(self):
        vault = make_vault()
        vault.planned = ["network loss", "storage 6"]
        vault.perform("network loss")
        with self.assertRaisesRegex(AssertionError, r"skipped \['storage 6'\]"):
            vault.require_performed()
        vault.perform("storage 6")
        vault.require_performed()
        vault.perform("storage 6")
        with self.assertRaisesRegex(AssertionError, "vault 0"):
            vault.require_performed()


class Summary(unittest.IsolatedAsyncioTestCase):
    async def test_the_summary_records_every_phase_and_names_the_slowest(self):
        world = make_world()
        runs = [make_vault(world, number=n) for n in (0, 1)]
        clock = {0: [0, 40, 100], 1: [0, 500, 520]}
        for vault in runs:
            for phase, at in zip(("create", "admission"), clock[vault.round]):
                with redirect_stdout(io.StringIO()):
                    vault.timing.enter(phase, at)
            vault.timing.close(clock[vault.round][2])
            vault.timing.conditions.append({"phase": "admission", "condition": "member 1 admitted",
                                            "limit_seconds": 349, "seconds": 3.0,
                                            "excused_seconds": 0.0})
            vault.outcome = "passed"
        world.disruptions.append({"disruption": 0, "kind": "pod deleted", "clients": [2],
                                  "by_vault": 0, "reached": [1], "restored": [1]})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary.json"
            output = io.StringIO()
            with redirect_stdout(output):
                write_summary(path, world, 8195, runs, 520)
            summary = json.loads(path.read_text())
        self.assertEqual(summary["seed"], 8195)
        self.assertEqual([v["vault"] for v in summary["vaults"]], [0, 1])
        self.assertEqual(summary["vaults"][1]["phases"],
                         [{"phase": "create", "seconds": 500, "excused_seconds": 0.0},
                          {"phase": "admission", "seconds": 20, "excused_seconds": 0.0}])
        self.assertEqual([(p["vault"], p["phase"]) for p in summary["slowest_phases"][:2]],
                         [(1, "create"), (0, "admission")])
        self.assertEqual(summary["widest_bounds"][0]["condition"], "member 1 admitted")
        self.assertEqual(summary["disruptions"][0]["restored"], [1])
        self.assertEqual(lines(output)[-1]["slowest_phases"], summary["slowest_phases"])

    def test_phases_excuse_other_vaults_faults_on_their_members(self):
        ledger = Ledger()
        ledger.end(ledger.begin(0, (2,), 10), 30)
        phases = Phases(1, ledger, (2, 3))
        with redirect_stdout(io.StringIO()):
            phases.enter("conflict", 0)
        phases.close(100)
        self.assertEqual(phases.records, [{"phase": "conflict", "seconds": 100,
                                           "excused_seconds": 20}])

    def test_slowest_and_widest_order(self):
        vaults = [{"vault": 0, "phases": [{"phase": "a", "seconds": 1}, {"phase": "b", "seconds": 9}],
                   "conditions": [{"condition": "x", "limit_seconds": 100, "seconds": 90,
                                   "excused_seconds": 0},
                                  {"condition": "y", "limit_seconds": 100, "seconds": 50,
                                   "excused_seconds": 45}]}]
        self.assertEqual([p["phase"] for p in slowest_phases(vaults)], ["b", "a"])
        self.assertEqual([c["condition"] for c in widest_bounds(vaults)], ["y", "x"])


if __name__ == "__main__":
    unittest.main()
