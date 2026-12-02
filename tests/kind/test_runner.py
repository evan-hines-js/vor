"""Regressions for the orchestration boundary, separate from product tests."""
import sys
import json
import asyncio
import unittest
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from run import (ADDRESS_PUBLICATION_SECONDS, ADDRESS_REACH_SECONDS, API_FRAME_LIMIT,
                 NETWORK_STARTUP_SECONDS, PACE_LONGEST_SECONDS, SYNC_INTERVAL_SECONDS, Peer, World,
                 admit, approved, require_file_hosting, fault_recovery_seconds, delivery_seconds,
                 exchange_seconds, EXCHANGE_HOP_TEST_LIMIT_SECONDS,
                 NETEM_INSTALL, NETEM_RESET, netem_clean, APP_SIGNAL, exercise_faults,
                 network_steps, file_job_states)
from fixtures import home, make_peer, make_vault, make_world

from faults import NetworkFault, VAULT_COUNT, CLIENTS, round_seed, schedule, vault_groups
from egress import compose_policy, configmap_name
from fixtures import policy as campaign_policy

IDLE = home(sync={"kind": "idle"})
CONNECTING = home(connectivity={"kind": "connecting", "step": "tor"})


class ApprovalDecisions(unittest.IsolatedAsyncioTestCase):
    async def test_join_review_requires_password_before_mutation_completes(self):
        review = {"plan": "join-plan", "requirement": "authenticate", "factor": "password"}
        peer = SimpleNamespace(vault=SimpleNamespace(password="synthetic"), invoke=AsyncMock(
            side_effect=[{"kind": "approval", "approval": review},
                         {"approval": review}, {"kind": "directory"}]))
        result = await approved(peer, "mark_verified", shared=0, device="joining-device")
        self.assertEqual(result, {"kind": "directory"})
        self.assertEqual(peer.invoke.await_args_list, [
            unittest.mock.call("mark_verified", shared=0, device="joining-device"),
            unittest.mock.call("approval_plan", plan="join-plan"),
            unittest.mock.call("approve", plan="join-plan", password="synthetic")])

    async def test_pruning_confirms_the_new_plan_after_password_review(self):
        authenticate = {"plan": "review", "requirement": "authenticate", "factor": "password"}
        confirm = {"plan": "decrypted-plan", "requirement": "confirm"}
        peer = SimpleNamespace(vault=SimpleNamespace(password="synthetic"), invoke=AsyncMock(
            side_effect=[{"kind": "approval", "approval": authenticate},
                         {"approval": authenticate}, {"kind": "approval", "approval": confirm},
                         {"approval": confirm}, {"kind": "directory"}]))
        await approved(peer, "remove_versions", vault={"shared": 0}, key="entry", revisions=["old"])
        self.assertEqual(peer.invoke.await_args_list[-1],
                         unittest.mock.call("confirm_approval", plan="decrypted-plan"))

    async def test_wrong_password_failure_is_not_retried(self):
        review = {"plan": "plan", "requirement": "authenticate", "factor": "password"}
        peer = SimpleNamespace(vault=SimpleNamespace(password="synthetic"), invoke=AsyncMock(
            side_effect=[{"kind": "approval", "approval": review},
                         {"approval": review}, RuntimeError("refused")]))
        with self.assertRaisesRegex(RuntimeError, "refused"):
            await approved(peer, "approve_removal", shared=0, request="request")
        self.assertEqual(peer.invoke.await_count, 3)


class DiagnosticCapture(unittest.IsolatedAsyncioTestCase):
    async def test_restart_logs_are_private_and_do_not_replace_the_api_stream(self):
        spawn = asyncio.create_subprocess_exec
        async def local_process(*args, **kwargs):
            self.assertIn("VOR_DEBUG_TOR=1", args)
            return await spawn(sys.executable, "-c",
                               "import os,sys; print(os.getpid(),flush=True); "
                               "print('private diagnostic',file=sys.stderr)", **kwargs)
        with tempfile.TemporaryDirectory() as directory:
            world = World(SimpleNamespace(kubeconfig="synthetic", timeout=1,
                                          diagnostics=directory))
            peer = make_peer(0, make_vault(world))
            with patch("run.asyncio.create_subprocess_exec", side_effect=local_process):
                for _ in range(2):
                    await peer.attach()
                    self.assertGreater(peer.pid, 0)
                    self.assertEqual(await peer.process.wait(), 0)
                    self.assertEqual(await peer.process.stdout.read(), b"")
                    peer.process.stdin.close()
            logs = list(world.diagnostics.glob("*.log"))
            self.assertEqual(len(logs), 2)
            self.assertEqual(world.diagnostics.stat().st_mode & 0o777, 0o700)
            for log in logs:
                self.assertEqual(log.stat().st_mode & 0o777, 0o600)
                self.assertEqual(log.read_text(), "private diagnostic\n")
            self.assertEqual(list(Path(directory).iterdir()), [world.diagnostics])


class FaultSchedules(unittest.TestCase):
    def test_seed_replays_decisions_independent_of_member_iteration_order(self):
        members = [5, 6, 1, 7, 0]
        self.assertEqual(schedule(8195, members), schedule(8195, reversed(members)))
        self.assertNotEqual(schedule(8195, members), schedule(8196, members))

    def test_campaigns_cover_every_fault_without_targeting_outsiders(self):
        members = {2, 3, 4, 5, 7}
        for seed in range(200):
            plan = schedule(seed, members)
            self.assertEqual({s.fault for s in plan}, set(NetworkFault))
            for step in plan:
                self.assertTrue(set(step.peers) < members)
                self.assertGreater(len(step.peers), 0)
                self.assertTrue(0 <= step.start_after_seconds <= 3)
                self.assertTrue(3 <= step.hold_seconds <= 8)

    def test_seeded_overlapping_vaults_of_five_cover_all_eight_clients(self):
        counts = set()
        for seed in range(300):
            vaults = vault_groups(seed)
            self.assertEqual(vaults, vault_groups(seed))
            counts.add(len(vaults))
            self.assertTrue(VAULT_COUNT[0] <= len(vaults) <= VAULT_COUNT[1])
            self.assertGreater(len(vaults), 2)
            for group in vaults:
                self.assertEqual(len(group), 5)
                self.assertEqual(len(set(group)), 5)
                self.assertTrue(set(group) <= set(range(8)))
            self.assertEqual(set().union(*vaults), set(range(8)))
            self.assertEqual(len({frozenset(g) for g in vaults}), len(vaults))
            # Every pair of five-of-eight vaults shares members.
            for a in vaults:
                for b in vaults:
                    self.assertGreaterEqual(len(set(a) & set(b)), 2)
        self.assertEqual(counts, set(range(VAULT_COUNT[0], VAULT_COUNT[1] + 1)))
        self.assertNotEqual(vault_groups(8195), vault_groups(8196))

    def test_round_seeds_are_distinct_per_campaign_round_and_purpose(self):
        seeds = {round_seed(seed, number, purpose) for seed in range(8190, 8200)
                 for number in range(6) for purpose in ("network", "lifecycle")}
        self.assertEqual(len(seeds), 10 * 6 * 2)
        self.assertEqual(round_seed(8195, 2, "network"), round_seed(8195, 2, "network"))

    def test_duplicate_or_single_member_groups_are_rejected(self):
        for members in ([], [1], [1, 1]):
            with self.assertRaises(ValueError):
                schedule(1, members)


class ConditionDeadline(unittest.IsolatedAsyncioTestCase):
    def test_file_failure_diagnostics_do_not_include_job_payloads(self):
        jobs = [
            {"name": "private name", "job": "secret id",
             "status": {"kind": "running", "path": "/private/path"}},
            {"status": {"kind": "running", "bytes": 123}},
            {"status": {"kind": "failed", "error": "sensitive body"}},
        ]
        self.assertEqual(file_job_states(jobs), {"running": 2, "failed": 1})
        self.assertEqual(file_job_states([]), {})

    async def test_deadline_cancels_a_stalled_probe(self):
        world = make_vault(make_world(timeout=90))
        entered = asyncio.Event()
        cancelled = asyncio.Event()
        async def probe():
            entered.set()
            try:
                await asyncio.Future()
            finally:
                cancelled.set()
        loop = asyncio.get_running_loop()
        real_time = loop.time
        offset = 0
        # A simulated time jump is not an actually slow callback.
        with patch.object(loop, "slow_callback_duration", float("inf")), \
             patch.object(loop, "time", side_effect=lambda: real_time() + offset):
            task = asyncio.create_task(world.until("stalled probe", probe))
            try:
                await entered.wait()
                offset = 91
                # Advance the scheduler, not wall time. Allow timeout cancellation
                # and the probe's finally block to finish before inspecting it.
                for _ in range(12):
                    await asyncio.sleep(0)
                self.assertTrue(task.done(), "condition deadline must bound its probe")
                with self.assertRaisesRegex(TimeoutError, "stalled probe"):
                    await task
                self.assertTrue(cancelled.is_set())
            finally:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)


class EgressOrchestration(unittest.IsolatedAsyncioTestCase):
    async def test_unavailable_peer_does_not_hide_other_peers_egress_failures(self):
        world = World(SimpleNamespace(kubeconfig='synthetic',timeout=1))
        async def inspect(number):
            if number == 0:
                raise ValueError('unavailable production image')
            if number == 6:
                raise ValueError('denied application traffic')
            return f'uid-{number}'
        world.inspect_egress = AsyncMock(side_effect=inspect)
        with self.assertRaisesRegex(RuntimeError, 'peers: 0, 6'):
            await world.check_egress()
        self.assertEqual([call.args[0] for call in world.inspect_egress.await_args_list],
                         list(range(8)))

    async def test_replacement_policy_uses_validity_and_expiry_never_stops_live_client(self):
        world = World(SimpleNamespace(kubeconfig='synthetic',timeout=1))
        manifest = dict(valid_after='2020-01-01 22:00:00.0+00:00',
            fresh_until='2020-01-01 23:00:00.0+00:00', valid_until='2020-01-02 01:00:00.0+00:00',
            consensuses=[dict(valid_after='2020-01-01 22:00:00.0+00:00',
                fresh_until='2020-01-01 23:00:00.0+00:00',
                valid_until='2020-01-02 01:00:00.0+00:00', sha256='a'*64)],
            fallbacks_sha256='b'*64,
            tor_endpoints=[dict(address='46.232.251.183',port=9001)])
        text = json.dumps(compose_policy(manifest, (), ()), sort_keys=True) + '\n'
        name = configmap_name(text)
        async def command(*args):
            if args[:2] == ('get','statefulset'):
                return json.dumps({'spec':{'template':{'spec':{'volumes':[
                    {'name':'egress-config','configMap':{'name':name}}]}}}}).encode()
            if args[:3] == ('get','configmap',name):
                return json.dumps({'metadata':{'name':name},'immutable':True,
                                   'data':{'manifest.json':text}}).encode()
            raise AssertionError('client mutated before validating replacement policy')
        world.command = AsyncMock(side_effect=command)
        with patch('run.datetime', create=True) as clock:
            clock.now.return_value = datetime(2020,1,2,0,tzinfo=timezone.utc)
            await world.require_restart_policy()
            clock.now.return_value = datetime(2020,1,2,1,tzinfo=timezone.utc)
            with self.assertRaisesRegex(ValueError,'currently valid'):
                await Peer(make_vault(world),0).restart('password',graceful=False)
        self.assertTrue(all(call.args[0]=='get' for call in world.command.await_args_list))

    async def test_egress_configmap_must_be_immutable_and_named_by_its_contents(self):
        text = '{"valid_after": "a"}\n'
        cases = [('vor-egress-union-7e4179d-1600', True, 'content hash'),
                 (configmap_name('{"valid_after": "b"}\n'), True, 'content hash'),
                 (configmap_name(text), False, 'immutable')]
        for name, immutable, message in cases:
            world = World(SimpleNamespace(kubeconfig='synthetic',timeout=1))
            async def command(*args, name=name, immutable=immutable):
                if args[:2] == ('get','statefulset'):
                    return json.dumps({'spec':{'template':{'spec':{'volumes':[
                        {'name':'egress-config','configMap':{'name':name}}]}}}}).encode()
                return json.dumps({'metadata':{'name':name},'immutable':immutable,
                                   'data':{'manifest.json':text}}).encode()
            world.command = AsyncMock(side_effect=command)
            with self.assertRaisesRegex(ValueError, message):
                await world.require_restart_policy()

    async def test_every_client_mounts_the_workload_egress_configmap(self):
        world = World(SimpleNamespace(kubeconfig='synthetic',timeout=1))
        current, stale = configmap_name('current\n'), configmap_name('stale\n')
        def pod(number, name):
            return {'metadata':{'name':f'peer-{number}','uid':f'uid-{number}'},
                    'spec':{'volumes':[{'name':'egress-config','configMap':{'name':name}}]},
                    'status':{'containerStatuses':[{'name':'vor','ready':True,'imageID':'sha256:x'}]}}
        pods = [pod(i, stale if i == 3 else current) for i in range(8)]
        world.command = AsyncMock(return_value=json.dumps({'items':pods}).encode())
        world.require_restart_policy = AsyncMock(return_value=current)
        world.check_egress = AsyncMock()
        with self.assertRaisesRegex(RuntimeError, 'peer-3'):
            await world.record_environment()
        world.check_egress.assert_not_awaited()

    async def test_replacement_cannot_silently_change_the_production_image(self):
        world = World(SimpleNamespace(kubeconfig='synthetic',timeout=1))
        def pod(number, image):
            return {'metadata':{'name':f'peer-{number}','uid':f'uid-{number}'},
                    'spec':{'volumes':[{'name':'egress-config','configMap':{'name':'policy'}}],
                            'containers':[{'name':'vor','securityContext':{
                        'runAsUser':10001,'runAsNonRoot':True,
                        'allowPrivilegeEscalation':False,'capabilities':{'drop':['ALL']}}}]},
                    'status':{'containerStatuses':[{'name':'vor','ready':True,'imageID':image}]}}
        world.command = AsyncMock(return_value=json.dumps({'items':[
            pod(i,'sha256:expected') for i in range(8)]}).encode())
        world.policy = campaign_policy()
        with patch.object(world,'check_egress',new_callable=AsyncMock), \
             patch.object(world,'require_bridges',new_callable=AsyncMock), \
             patch.object(world,'require_restart_policy',new=AsyncMock(return_value='policy')):
            await world.record_environment()
        evidence = json.dumps(dict(policy='a'*64,manifest='b'*64,peer='peer-0',entry='relays',counters=dict(
            app_dns=0,app_other=0,app_tor=1,probe_dns=4,probe_other=2,
            probe_tor=0,unattributed_other=0))).encode()
        for image in ('sha256:expected','sha256:old-build'):
            replacement = json.dumps(pod(0,image)).encode()
            world.command = AsyncMock(side_effect=[replacement,evidence,replacement])
            if image == 'sha256:expected':
                await world.inspect_egress(0)
            else:
                with self.assertRaisesRegex(ValueError,'production image'):
                    await world.inspect_egress(0)

    async def test_denied_attempt_aborts_before_pod_deletion(self):
        world = World(SimpleNamespace(kubeconfig='synthetic',timeout=1))
        world.require_restart_policy = AsyncMock()
        world.command = AsyncMock(return_value=b'')
        world.inspect_egress = AsyncMock(side_effect=ValueError('denied app egress'))
        peer = Peer(make_vault(world),0)
        with self.assertRaisesRegex(ValueError,'denied'):
            await peer.restart('password',graceful=False)
        self.assertFalse(any(call.args[0]=='delete' for call in world.command.await_args_list))
        # The pod's idle entrypoint is its only application process.
        self.assertEqual(world.command.await_args_list[0].args[-5:],
                         ('sh','-c',APP_SIGNAL,'STOP','1'))
        # The failed fault releases the pod and the campaign's fault lock.
        self.assertIsNone(world.clients[0].gate.owner)
        self.assertFalse(world.fault_lock.locked())

    async def test_replacement_during_inspection_cannot_reuse_old_evidence(self):
        world = World(SimpleNamespace(kubeconfig='synthetic',timeout=1))
        def pod(uid):
            return json.dumps({'metadata':{'uid':uid}, 'spec':{'containers':[
                {'name':'vor','securityContext':{'runAsUser':10001,'runAsNonRoot':True,
                 'allowPrivilegeEscalation':False,'capabilities':{'drop':['ALL']}}}]}}).encode()
        evidence = json.dumps(dict(policy='a'*64,manifest='b'*64,counters=dict(
            app_dns=0,app_other=0,app_tor=1,probe_dns=4,probe_other=2,probe_tor=0,unattributed_other=0))).encode()
        world.command = AsyncMock(side_effect=[pod('one'),evidence,pod('two')])
        with self.assertRaisesRegex(ValueError,'lifetime'):
            await world.inspect_egress(0)


class Framing(unittest.IsolatedAsyncioTestCase):
    async def make_peer(self, size):
        # Extra kubectl arguments are ignored by this synthetic subprocess,
        # which names a process ID first, as the session start does.
        script = ("import sys,json; print(4242, flush=True); sys.stdin.readline(); "
                  f"print(json.dumps({{'status':'success','value':{{'qr_svg':'x'*{size}}}}}),flush=True); "
                  "sys.stdin.read()")
        peer = make_peer(0, kubectl=[sys.executable, "-c", script])
        await peer.attach()
        self.addAsyncCleanup(peer.close)
        return peer

    async def test_qr_response_larger_than_default_asyncio_frame(self):
        peer = await self.make_peer(83094)
        reply = await peer.invoke("share", shared=0, access="read_write")
        self.assertEqual(len(reply["qr_svg"]), 83094)

    async def test_oversized_response_poisoning_prevents_request_misalignment(self):
        peer = await self.make_peer(API_FRAME_LIMIT + 1)
        with self.assertRaises(ValueError):
            await peer.invoke("share", shared=0, access="read_write")
        with self.assertRaisesRegex(RuntimeError, "unusable"):
            await peer.invoke("list")


class Readiness(unittest.IsolatedAsyncioTestCase):
    async def test_ready_reads_the_tagged_connectivity_state(self):
        peer = Peer(SimpleNamespace(), 0)
        def directory(status, connectivity):
            return home(status=status, connectivity=connectivity, file_hosting="serving")
        cases = [(directory("unlocked", {"kind": "ready", "address": "reachable"}), True),
                 (directory("unlocked", {"kind": "ready", "address": "unavailable"}), False),
                 (directory("unlocked", {"kind": "ready", "address": "publishing"}), False),
                 (directory("joining", {"kind": "ready", "address": "reachable"}), False),
                 (directory("unlocked", {"kind": "connecting", "step": "tor"}), False),
                 (directory("unlocked", {"kind": "retrying", "failure": {"kind": "lost"}}), False)]
        for state, expected in cases:
            peer.invoke = AsyncMock(return_value=state)
            self.assertIs(await peer.ready(), expected, state)


class SyncPacing(unittest.IsolatedAsyncioTestCase):
    async def test_each_client_presses_sync_at_most_once_per_interval(self):
        world = make_vault()
        clock = [1000.0]
        peers = []
        for number in range(2):
            peer = Peer(world, number)
            peer.process = SimpleNamespace(returncode=None)
            peer.invoke = AsyncMock(return_value=IDLE)
            peers.append(peer)
        world.peers = peers
        with patch("run.time.monotonic", side_effect=lambda: clock[0]):
            await world.pull_all()
            clock[0] += SYNC_INTERVAL_SECONDS - 1
            await world.pull_all()
            clock[0] += 1
            await world.pull_all()
        for peer in peers:
            self.assertEqual(peer.invoke.await_count, 2)


class Admission(unittest.IsolatedAsyncioTestCase):
    async def test_join_waits_for_its_new_invitation_not_an_older_ready_service(self):
        world = make_vault(make_world(timeout=90))
        world.world.policy = campaign_policy()
        owner, joiner = Peer(world, 5), Peer(world, 1)
        old = {"invitation": "old", "ready": True}
        def invitations(ready=None):
            rows = [old] if ready is None else [old, {"invitation": "new", "ready": ready}]
            return {"membership": {"invitations": rows}}
        owner.invoke = AsyncMock(side_effect=[
            invitations(), {"invitation": "synthetic"},
            invitations(), invitations(False), invitations(True)])
        joiner.invoke = AsyncMock(return_value=CONNECTING)
        async def until(label, probe, timeout=None):
            if label == "invitation for member 1 published":
                self.assertEqual(timeout, ADDRESS_PUBLICATION_SECONDS)
                for expected in (False, False, True):
                    self.assertEqual(await probe(), expected)
                    joiner.invoke.assert_not_awaited()
            return True
        world.until = until
        with patch("run.require_admitted", new_callable=AsyncMock), \
             patch("run.verify_held_join", new_callable=AsyncMock):
            await admit(world, owner, joiner, "password")
        self.assertEqual(joiner.invoke.await_args_list[1].args, ("join",))

    async def test_joiner_network_startup_is_timed_separately_from_admission(self):
        world = make_vault(make_world(timeout=90))
        world.world.policy = campaign_policy()
        owner, joiner = Peer(world, 5), Peer(world, 1)
        owner.invoke = AsyncMock(side_effect=[
            {"membership": {"invitations": []}}, {"invitation": "synthetic"}])
        joiner.invoke = AsyncMock(return_value=CONNECTING)
        conditions = []
        async def until(label, probe, timeout=None):
            conditions.append((label, probe, timeout))
            return True
        world.until = until
        with patch("run.require_admitted", new_callable=AsyncMock) as admitted, \
             patch("run.verify_held_join", new_callable=AsyncMock) as approval:
            await admit(world, owner, joiner, "password")
        admitted.assert_awaited_once_with(owner, joiner, "read_write", verified=True)
        approval.assert_awaited_once_with(world, owner, joiner, exercise_hold=False)
        self.assertEqual(owner.invoke.await_args_list, [
            unittest.mock.call("members", shared=0),
            unittest.mock.call("share", shared=0, access="read_write")])
        self.assertEqual([(label, timeout) for label, _, timeout in conditions],
                         [("invitation for member 1 published", ADDRESS_PUBLICATION_SECONDS),
                          ("member 1 network ready", ADDRESS_REACH_SECONDS),
                          ("member 1 admitted", exchange_seconds(1)),
                          ("member 1 address reachable", ADDRESS_PUBLICATION_SECONDS)])
        self.assertEqual(conditions[1][1], joiner.network_ready)
        self.assertEqual(conditions[2][1], joiner.member)
        self.assertEqual(conditions[3][1], joiner.ready)
        self.assertGreater(NETWORK_STARTUP_SECONDS, world.world.timeout)
        self.assertEqual(ADDRESS_REACH_SECONDS, NETWORK_STARTUP_SECONDS + ADDRESS_PUBLICATION_SECONDS)

    async def test_admission_does_not_wait_for_the_moved_address(self):
        # Admission moves every member's address; the joiner's new one publishes afterwards.
        peer = Peer(SimpleNamespace(), 0)
        for status, connectivity, expected in [
                ("unlocked", {"kind": "ready", "address": "publishing"}, True),
                ("unlocked", {"kind": "ready", "address": "reachable"}, True),
                ("joining", {"kind": "ready", "address": "reachable"}, False)]:
            peer.invoke = AsyncMock(return_value=home(status=status, connectivity=connectivity,
                                                      file_hosting="serving"))
            self.assertIs(await peer.member(), expected)

    async def test_network_ready_accepts_a_joining_device(self):
        peer = Peer(SimpleNamespace(), 0)
        for status, connectivity, expected in [
                ("joining", {"kind": "ready", "address": "reachable"}, True),
                ("unlocked", {"kind": "ready", "address": "reachable"}, True),
                ("unlocked", {"kind": "ready", "address": "publishing"}, False),
                ("joining", {"kind": "connecting", "step": "tor"}, False)]:
            peer.invoke = AsyncMock(return_value=home(status=status, connectivity=connectivity,
                                                      file_hosting="offline"))
            self.assertIs(await peer.network_ready(), expected)

    async def test_owner_file_hosting_must_be_serving_before_sharing(self):
        world = make_vault()
        owner = Peer(world, 5)
        states = iter(["offline", "serving"])
        owner.invoke = AsyncMock(side_effect=lambda kind: home(file_hosting=next(states)))
        labels = []
        async def until(label, probe, timeout=None):
            labels.append(label)
            while not await probe():
                pass
            return True
        world.until = until
        await require_file_hosting(world, owner)
        self.assertEqual(labels, ["owner 5 file hosting serving"])
        self.assertEqual(owner.invoke.await_count, 2)


class RestartingClient(unittest.IsolatedAsyncioTestCase):
    async def test_a_closed_client_is_not_asked_to_sync_while_its_pod_is_replaced(self):
        script = "import sys; print(4242, flush=True); sys.stdin.read()"
        world = make_vault(make_world(kubectl=[sys.executable, "-c", script]))
        restarting, other = Peer(world, 0), Peer(world, 1)
        await restarting.attach()
        self.assertEqual(restarting.pid, 4242)
        self.assertEqual(world.world.clients[0].sessions, {restarting})
        await restarting.close()
        self.assertEqual(world.world.clients[0].sessions, set())
        other.process = SimpleNamespace(returncode=None)
        other.invoke = AsyncMock(return_value=IDLE)
        world.peers = [restarting, other]
        await world.pull_all()
        self.assertIsNone(restarting.process)
        other.invoke.assert_awaited_once_with("sync", shared=0)


class RecoveryBounds(unittest.IsolatedAsyncioTestCase):
    def test_bounds_are_a_harness_limit_per_exchange_hop(self):
        # Sync has no product deadline; the campaign's own limit bounds each hop.
        self.assertEqual(EXCHANGE_HOP_TEST_LIMIT_SECONDS, 300)
        hop = EXCHANGE_HOP_TEST_LIMIT_SECONDS + SYNC_INTERVAL_SECONDS + PACE_LONGEST_SECONDS
        self.assertEqual(fault_recovery_seconds(owner=5, member=5), hop)
        self.assertEqual(fault_recovery_seconds(owner=5, member=6), 2 * hop)
        self.assertEqual(exchange_seconds(1), hop)

    def test_delivery_counts_exchanges_through_the_owner(self):
        hop = exchange_seconds(1)
        # The owner's write reaches each member in one pull.
        self.assertEqual(delivery_seconds(owner=5, writer=5, member=6), hop)
        # A member's write reaches the owner in one exchange, others in two.
        self.assertEqual(delivery_seconds(owner=5, writer=0, member=5), hop)
        self.assertEqual(delivery_seconds(owner=5, writer=0, member=6), 2 * hop)
        # A writer already holds its own write: no exchange, the flat --timeout.
        self.assertIsNone(delivery_seconds(owner=5, writer=0, member=0))
        self.assertIsNone(delivery_seconds(owner=5, writer=5, member=5))

    async def test_fault_recovery_uses_the_derived_bound_per_member(self):
        world = make_world(timeout=90)
        world.netem = AsyncMock()
        world.heal = AsyncMock()
        world.check_egress = AsyncMock()
        group = [5, 6, 1]
        vault = make_vault(world, group=group)
        vault.peers = {n: SimpleNamespace(invoke=AsyncMock(return_value={})) for n in group}
        deadlines = {}
        async def until(label, probe, timeout=None):
            deadlines[label] = timeout
        vault.until = until
        with patch("run.asyncio.sleep", new=AsyncMock()):
            await exercise_faults(vault, group, 8195, 0)
        for label, timeout in deadlines.items():
            member = int(label.rsplit(" ", 1)[1])
            self.assertEqual(timeout, fault_recovery_seconds(owner=5, member=member), label)
        self.assertEqual(len(deadlines), len(NetworkFault) * len(group))
        # Every seeded step ran, each as one serialized network fault.
        self.assertEqual(vault.performed, network_steps(schedule(8195, group)))
        self.assertEqual([r["kind"] for r in world.disruptions], vault.performed)
        self.assertFalse(world.fault_lock.locked())


class FaultCleanup(unittest.IsolatedAsyncioTestCase):
    async def test_ambiguous_installation_is_healed(self):
        world = World(SimpleNamespace(kubeconfig="synthetic", timeout=1))
        world.command = AsyncMock(side_effect=[TimeoutError("lost exec acknowledgement"),
                                               b"qdisc noqueue 0: root refcnt 2\n"])
        with self.assertRaises(TimeoutError):
            await world.netem(3, NetworkFault.PARTITION)
        await world.heal()
        self.assertFalse(world.faulted)
        self.assertEqual(world.command.await_args_list[-1].args[-3:], ("sh", "-c", NETEM_RESET))

    async def test_heal_deletes_the_root_qdisc_instead_of_overwriting_parameters(self):
        # `tc qdisc replace ... netem loss 0%` keeps earlier reorder/delay options.
        self.assertIn("tc qdisc del dev eth0 root", NETEM_RESET)
        self.assertNotIn("replace", NETEM_RESET)
        self.assertTrue(NETEM_RESET.rstrip().endswith("tc qdisc show dev eth0"))

    async def test_heal_fails_while_any_netem_parameter_remains(self):
        world = World(SimpleNamespace(kubeconfig="synthetic", timeout=1))
        world.faulted.add(2)
        world.command = AsyncMock(return_value=(
            b"qdisc netem 8001: root refcnt 2 limit 1000 delay 200ms reorder 50% 25% gap 1\n"))
        with self.assertRaisesRegex(RuntimeError, "cleanup failed"):
            await world.heal()
        self.assertEqual(world.faulted, {2})

    async def test_installation_starts_from_a_clean_root_qdisc(self):
        world = World(SimpleNamespace(kubeconfig="synthetic", timeout=1))
        world.command = AsyncMock(return_value=b"qdisc netem 8002: root refcnt 2 limit 1000 loss 20%\n")
        await world.netem(4, NetworkFault.LOSS)
        args = world.command.await_args_list[0].args
        self.assertEqual(args[-6:-2], ("sh", "-c", NETEM_INSTALL, "sh"))
        self.assertEqual(args[-2:], ("loss", "20%"))
        self.assertIn("tc qdisc del dev eth0 root", NETEM_INSTALL)
        self.assertIn('tc qdisc add dev eth0 root netem "$@"', NETEM_INSTALL)
        self.assertEqual(world.faulted, {4})

    async def test_installation_that_did_not_take_effect_is_reported(self):
        world = World(SimpleNamespace(kubeconfig="synthetic", timeout=1))
        world.command = AsyncMock(return_value=b"qdisc noqueue 0: root refcnt 2\n")
        with self.assertRaisesRegex(RuntimeError, "not installed"):
            await world.netem(4, NetworkFault.LOSS)
        self.assertEqual(world.faulted, {4})

    def test_clean_qdisc_listing(self):
        self.assertTrue(netem_clean(""))
        self.assertTrue(netem_clean("qdisc noqueue 0: root refcnt 2\n"))
        self.assertFalse(netem_clean("qdisc netem 8001: root refcnt 2 limit 1000 loss 0%\n"))

    async def test_failed_cleanup_stays_pending_and_does_not_skip_other_clients(self):
        world = World(SimpleNamespace(kubeconfig="synthetic", timeout=1))
        world.faulted.update([1, 4])
        world.command = AsyncMock(side_effect=[RuntimeError("exec unavailable"), b""])
        with self.assertRaisesRegex(RuntimeError, "cleanup failed"):
            await world.heal()
        self.assertEqual(world.command.await_count, 2)
        self.assertEqual(world.faulted, {1})


if __name__ == "__main__":
    unittest.main()
