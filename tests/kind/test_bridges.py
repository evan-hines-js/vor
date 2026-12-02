"""The bridges-only scenario: in-cluster obfs4 bridges, bridge-only allowlists,
and a seeded outage that the bridged owner must survive without direct fallback."""
from contextlib import contextmanager, redirect_stdout
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from bridges import bridge_identity, collect
from egress import (BridgeEndpoint, CampaignPolicy, EgressCounters, Endpoint, Obfs4Bridge,
                    compose_policy, firewall_batches, inspect, install, pod_peer)
from faults import CLIENTS, BridgePlan, bridge_plan, vault_groups
from fixtures import (CERT, FINGERPRINT, NOW, OTHER_FINGERPRINT, RELAY, admission_checks,
                      campaign_args, fake_session, home, make_vault, make_world, planned_policy, policy,
                      policy_document, relays, synthetic_reply, two_bridges)
from run import (ADDRESS_REACH_SECONDS, BRIDGE_PROGRAMS, BRIDGE_RECOVERY_SECONDS, LYREBIRD,
                 Peer, Vault, World, bridge_outage, scenario)

HERE = Path(__file__).parent
class BridgePlans(unittest.TestCase):
    def test_seed_replays_the_plan(self):
        vaults = vault_groups(8195)
        self.assertEqual(bridge_plan(8195, vaults), bridge_plan(8195, vaults))

    def test_the_outage_owner_is_bridged_and_owns_its_round(self):
        for seed in range(300):
            vaults = vault_groups(seed)
            plan = bridge_plan(seed, vaults)
            with self.subTest(seed=seed):
                self.assertIn(plan.outage_round, range(len(vaults)))
                self.assertEqual(plan.outage_owner, vaults[plan.outage_round][0])
                self.assertIn(plan.outage_owner, plan.bridged)
                self.assertEqual(list(plan.bridged), sorted(set(plan.bridged)))
                self.assertTrue(set(plan.bridged) <= set(range(CLIENTS)))
                self.assertGreater(plan.outage_hold_seconds, 0)

    def test_seeds_give_bridges_to_some_and_to_all_clients(self):
        counts = {len(bridge_plan(seed, vault_groups(seed)).bridged) for seed in range(300)}
        self.assertIn(1, counts)
        self.assertIn(CLIENTS, counts)
        self.assertTrue(counts & set(range(2, CLIENTS)))

    def test_record_is_payload_free(self):
        plan = bridge_plan(8195, vault_groups(8195))
        record = plan.record()
        self.assertEqual(set(record), {'bridged', 'outage_round', 'outage_owner', 'outage_hold_seconds'})
        self.assertTrue(all(type(n) is int for n in record['bridged']))
        json.dumps(record)

    def test_a_plan_needs_vaults(self):
        with self.assertRaises(ValueError):
            bridge_plan(1, ())


class BridgeLines(unittest.TestCase):
    def test_line_is_an_obfs4_line_for_the_in_cluster_address(self):
        bridge = two_bridges()[0]
        self.assertEqual(bridge.line(), f'obfs4 10.96.0.20:443 {FINGERPRINT} cert={CERT} iat-mode=0')
        self.assertEqual(Obfs4Bridge.decode(bridge.record()), bridge)

    def test_bridge_endpoints_are_in_cluster_unicast_addresses(self):
        for address in ('10.96.0.20', '172.18.0.4', '192.168.1.2', 'fd00::10'):
            BridgeEndpoint(address, 443)
        # Public relays, loopback, the negative-probe target, link-local and
        # multicast addresses are never bridge endpoints.
        for address in (RELAY.address, '127.0.0.1', '198.51.100.1', '169.254.1.1', '0.0.0.0',
                        '224.0.0.1', '::1', 'fe80::1', 'bridge-0'):
            with self.subTest(address=address), self.assertRaises(ValueError):
                BridgeEndpoint(address, 443)
        for port in (0, 65536, True):
            with self.subTest(port=port), self.assertRaises(ValueError):
                BridgeEndpoint('10.96.0.20', port)

    def test_identity_fields_are_checked(self):
        endpoint = BridgeEndpoint('10.96.0.20', 443)
        for fingerprint, cert in ((FINGERPRINT[:-1], CERT), (FINGERPRINT.lower(), CERT),
                                  (FINGERPRINT, CERT[:-1]), (FINGERPRINT, CERT + '==')):
            with self.subTest(fingerprint=fingerprint, cert=cert), self.assertRaises(ValueError):
                Obfs4Bridge(endpoint, fingerprint, cert)
        record = two_bridges()[0].record()
        for changed in (dict(record, extra=1), {k: v for k, v in record.items() if k != 'cert'}):
            with self.assertRaises(ValueError):
                Obfs4Bridge.decode(changed)


def service(name='bridge-0', address='10.96.0.20', ports=None):
    return {'metadata': {'name': name},
            'spec': {'clusterIP': address,
                     'ports': ports if ports is not None else [{'name': 'obfs4', 'port': 443}]}}


def bridgeline(text=f'cert={CERT} iat-mode=0'):
    return ('# obfs4 torrc client bridge line\n#\n# This file is an automatically generated bridge line.\n'
            f'#\n\nBridge obfs4 <IP ADDRESS>:<PORT> <FINGERPRINT> {text}\n')


class BridgeIdentities(unittest.TestCase):
    def test_identity_comes_from_the_service_and_the_bridges_own_files(self):
        bridge = bridge_identity(service(), f'VorChaosBridge {FINGERPRINT}\n', bridgeline())
        self.assertEqual(bridge, two_bridges()[0])

    def test_incomplete_or_ambiguous_identity_is_refused(self):
        cases = [
            (service(address='None'), f'n {FINGERPRINT}\n', bridgeline()),
            (service(ports=[]), f'n {FINGERPRINT}\n', bridgeline()),
            (service(ports=[{'name': 'or', 'port': 9001}]), f'n {FINGERPRINT}\n', bridgeline()),
            (service(), 'n not-a-fingerprint\n', bridgeline()),
            (service(), f'n {FINGERPRINT}\n', bridgeline(f'cert={CERT} iat-mode=1')),
            (service(), f'n {FINGERPRINT}\n', '# comments only\n'),
            (service(), f'n {FINGERPRINT}\n', bridgeline() + bridgeline()),
        ]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                bridge_identity(*case)


class Collection(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def cluster(replicas=2):
        fingerprints = {'bridge-0': FINGERPRINT, 'bridge-1': OTHER_FINGERPRINT}
        async def command(*args):
            if args[:3] == ('get', 'statefulset', 'bridge'):
                return json.dumps({'spec': {'replicas': replicas}}).encode()
            if args[:2] == ('get', 'service'):
                number = int(args[2][-1])
                return json.dumps(service(args[2], f'10.96.0.{20 + number}')).encode()
            if args[0] == 'exec' and args[-1].endswith('/fingerprint'):
                return f'VorChaosBridge {fingerprints[args[1]]}\n'.encode()
            if args[0] == 'exec' and args[-1].endswith('/obfs4_bridgeline.txt'):
                return bridgeline().encode()
            raise AssertionError(f'unexpected command {args}')
        return AsyncMock(side_effect=command)

    async def test_every_bridge_is_read_in_order(self):
        self.assertEqual(await collect(self.cluster()), two_bridges())

    async def test_a_campaign_needs_a_bridge(self):
        with self.assertRaisesRegex(ValueError, 'bridge'):
            await collect(self.cluster(replicas=0))


class CampaignPolicies(unittest.TestCase):
    def test_bridged_clients_allow_only_their_bridges(self):
        decoded = policy()
        bridge_endpoints = tuple(b.endpoint for b in two_bridges())
        for peer in (1, 4):
            self.assertEqual(decoded.entry(peer), 'bridges')
            self.assertEqual(decoded.allowlist(peer), bridge_endpoints)
        for peer in (0, 2, 3, 5, 6, 7):
            self.assertEqual(decoded.entry(peer), 'relays')
            self.assertEqual(decoded.allowlist(peer), (RELAY,))
        self.assertEqual(decoded.bridge_lines(), '\n'.join(b.line() for b in two_bridges()))

    def test_bridged_firewall_holds_only_bridge_addresses(self):
        text = '\n'.join(firewall_batches(policy().allowlist(1)))
        self.assertIn('10.96.0.20 . 443', text)
        self.assertIn('10.96.0.21 . 443', text)
        self.assertNotIn(RELAY.address, text)
        self.assertNotIn('198.51.100.1', text)
        direct = '\n'.join(firewall_batches(policy().allowlist(0)))
        self.assertIn(f'{RELAY.address} . {RELAY.port}', direct)
        self.assertNotIn('10.96.0.20', direct)

    def test_policy_is_validated_before_use(self):
        document = policy_document()
        bridge = two_bridges()[0].record()
        for changes in (dict(bridges=[]), dict(bridged_peers=[4, 1]), dict(bridged_peers=[1, 1]),
                        dict(bridged_peers=[-1]), dict(bridged_peers=['1']), dict(bridged_peers=[True]),
                        dict(bridges=[bridge, bridge]),
                        dict(bridges=[bridge, dict(bridge, address='10.96.0.21')]),
                        dict(relays=dict(relays(), tor_endpoints=[])), dict(extra=1)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                CampaignPolicy.decode(document | changes, NOW)
        CampaignPolicy.decode(policy_document(bridged=(), bridges=()), NOW)
        with self.assertRaisesRegex(ValueError, 'currently valid'):
            CampaignPolicy.decode(document, datetime(2020, 1, 2, 1, tzinfo=timezone.utc))

    def test_digest_binds_the_bridged_clients(self):
        self.assertNotEqual(policy((1, 4)).digest, policy((1,)).digest)
        self.assertEqual(policy((1, 4)).digest, policy((1, 4)).digest)

    def test_pod_name_selects_its_client(self):
        self.assertEqual(pod_peer('peer-3'), 3)
        self.assertEqual(pod_peer('peer-0'), 0)
        for name in ('peer-03', 'peer-', 'bridge-0', 'peer-1 ', ''):
            with self.subTest(name=name), self.assertRaises(ValueError):
                pod_peer(name)


class PodPolicy(unittest.TestCase):
    def install(self, directory, peer):
        manifest = Path(directory) / 'manifest.json'
        evidence = Path(directory) / f'evidence-{peer}.json'
        manifest.write_text(json.dumps(policy_document()))
        with patch('egress.datetime') as clock, patch('egress.subprocess.run') as nft, \
             patch('egress.negative_probes'), patch('egress.snapshot') as capture:
            clock.now.return_value = NOW
            clock.strptime.side_effect = datetime.strptime
            capture.return_value = ('policy', EgressCounters((0, 0, 0, 4, 2, 0, 0)), {})
            install(manifest, evidence, peer)
        return manifest, evidence, '\n'.join(c.kwargs['input'] for c in nft.call_args_list)

    def test_install_enforces_the_pods_own_allowlist(self):
        with tempfile.TemporaryDirectory() as directory:
            _, evidence, rules = self.install(directory, 1)
            self.assertIn('10.96.0.20 . 443', rules)
            self.assertNotIn(RELAY.address, rules)
            recorded = json.loads(evidence.read_text())
            self.assertEqual((recorded['peer'], recorded['entry']), ('peer-1', 'bridges'))
            _, evidence, rules = self.install(directory, 0)
            self.assertIn(RELAY.address, rules)
            self.assertNotIn('10.96.0.20', rules)
            self.assertEqual(json.loads(evidence.read_text())['entry'], 'relays')

    def test_inspection_rejects_evidence_from_another_client(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest, evidence, _ = self.install(directory, 1)
            with patch('egress.datetime') as clock, patch('egress.snapshot') as capture:
                clock.now.return_value = NOW
                clock.strptime.side_effect = datetime.strptime
                capture.return_value = ('policy', EgressCounters((0, 0, 9, 4, 2, 0, 0)), {})
                self.assertEqual(inspect(manifest, evidence, 1)['entry'], 'bridges')
                with self.assertRaisesRegex(ValueError, 'changed'):
                    inspect(manifest, evidence, 0)


def scenario_world(seed, test):
    directory = tempfile.TemporaryDirectory()
    args = campaign_args(seed, directory.name)
    test.addCleanup(directory.cleanup)
    world = World(args)
    plan = bridge_plan(seed, vault_groups(seed))
    world.policy = planned_policy(seed)
    world.record_environment = AsyncMock()
    world.until = AsyncMock(return_value=True)
    world.finish = AsyncMock()
    return args, world, plan


class BridgedCampaign(unittest.IsolatedAsyncioTestCase):
    async def run_campaign(self, seed):
        args, world, plan = scenario_world(seed, self)
        events = []
        world.stop_bridges = AsyncMock(side_effect=lambda: events.append(('stop',)))
        world.start_bridges = AsyncMock(side_effect=lambda: events.append(('start',)))

        def peer(_world, number):
            async def invoke(kind, **fields):
                if kind in ('create', 'create_shared', 'join'):
                    events.append((kind, number, fields))
                return synthetic_reply(kind)
            return fake_session(number, invoke)

        async def outage(_world, owner, _plan):
            events.append(('outage', owner.number))
            await world.start_bridges()
        output = io.StringIO()
        with patch('run.World', return_value=world), patch('run.Peer', side_effect=peer), \
             patch('run.exercise_group', new_callable=AsyncMock), admission_checks(), \
             patch('run.bridge_outage', side_effect=outage), redirect_stdout(output):
            await scenario(args)
        return world, plan, events, output.getvalue()

    async def test_bridged_clients_create_and_join_only_through_bridges(self):
        world, plan, events, _ = await self.run_campaign(8196)
        self.assertTrue(0 < len(plan.bridged) < CLIENTS)
        lines = world.policy.bridge_lines()
        # Bridges travel with the shared vault's start or join, never with a
        # home's creation, which reaches no network.
        self.assertTrue(all('bridges' not in e[2] for e in events if e[0] == 'create'))
        calls = [e for e in events if e[0] in ('create_shared', 'join')]
        self.assertEqual(len(calls), CLIENTS * len(vault_groups(8196)))
        for kind, number, fields in calls:
            with self.subTest(kind=kind, number=number):
                if number in plan.bridged:
                    self.assertEqual((fields['bridges'], fields['programs']), (lines, BRIDGE_PROGRAMS))
                else:
                    self.assertNotIn('bridges', fields)
                    self.assertNotIn('programs', fields)
        self.assertEqual(BRIDGE_PROGRAMS, f'obfs4 {LYREBIRD}')
        self.assertTrue(LYREBIRD.startswith('/'))

    async def test_outage_round_starts_with_every_bridge_down(self):
        _, plan, events, output = await self.run_campaign(8196)
        vaults = vault_groups(8196)
        group = vaults[plan.outage_round]
        password = round_password_from(events, group[0], plan.outage_round)
        stop = events.index(('stop',))
        round_calls = [i for i, e in enumerate(events)
                       if e[0] in ('create_shared', 'join') and home_password(events, i) == password]
        creates = [i for i in round_calls if events[i][0] == 'create_shared']
        joins = [i for i in round_calls if events[i][0] == 'join']
        outage = events.index(('outage', group[0]))
        start = events.index(('start',))
        self.assertTrue(stop < min(creates) and max(creates) < outage < start < min(joins))
        self.assertEqual(events.count(('stop',)), 1)
        records = [json.loads(line) for line in output.splitlines()]
        self.assertEqual(records[0]['bridges'], plan.record())

    async def test_outage_owner_gets_time_to_recover(self):
        args, world, plan = scenario_world(8196, self)
        world.stop_bridges = AsyncMock()
        def peer(_world, number):
            return fake_session(number, AsyncMock(side_effect=synthetic_reply))
        with patch('run.World', return_value=world), patch('run.Peer', side_effect=peer), \
             patch('run.exercise_group', new_callable=AsyncMock), admission_checks(), \
             patch('run.bridge_outage', new_callable=AsyncMock), redirect_stdout(io.StringIO()):
            await scenario(args)
        owner_waits = [c.kwargs['timeout'] for c in world.until.await_args_list
                       if c.args[0] == 'owner network ready']
        expected = [BRIDGE_RECOVERY_SECONDS if n == plan.outage_round else ADDRESS_REACH_SECONDS
                    for n in range(len(vault_groups(8196)))]
        self.assertEqual(owner_waits, expected)
        self.assertGreater(BRIDGE_RECOVERY_SECONDS, ADDRESS_REACH_SECONDS)

    async def test_a_workload_rendered_for_other_bridged_clients_is_refused(self):
        args, world, plan = scenario_world(8196, self)
        others = tuple(n for n in range(CLIENTS) if n not in plan.bridged) or (0,)
        world.policy = CampaignPolicy.decode(policy_document(others), NOW)
        with patch('run.World', return_value=world), patch('run.Peer'), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, 'bridged'):
                await scenario(args)


def home_password(events, index):
    """The password of the home the client of `events[index]` last made."""
    number = events[index][1]
    return next(e[2]['password'] for e in reversed(events[:index])
                if e[0] == 'create' and e[1] == number)


def round_password_from(events, owner, round_number):
    passwords = [e[2]['password'] for e in events if e[0] == 'create' and e[1] == owner]
    return next(p for p in passwords if p.endswith(f'-{round_number}'))


class Outage(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fast = patch('run.BRIDGE_POLL_SECONDS', 0.01)
        fast.start()
        self.addCleanup(fast.stop)

    def world(self):
        vault = make_vault(make_world())
        vault.world.check_egress = AsyncMock()
        vault.world.start_bridges = AsyncMock()
        vault.pull_all = AsyncMock()
        return vault

    @staticmethod
    def owner(*states):
        remaining = list(states)
        async def invoke(kind, **fields):
            assert kind == 'list'
            state = remaining.pop(0) if len(remaining) > 1 else remaining[0]
            return home(status='unlocked', connectivity=state)
        owner = SimpleNamespace(number=3, invoke=AsyncMock(side_effect=invoke))
        owner.listed = lambda shared: Peer.listed(owner, shared)
        return owner

    PLAN = BridgePlan(bridged=(3,), outage_round=0, outage_owner=3, outage_hold_seconds=0)

    async def test_owner_tries_only_bridges_and_egress_stays_clean(self):
        world = self.world()
        owner = self.owner({'kind': 'offline'}, {'kind': 'connecting', 'step': 'bridge'},
                           {'kind': 'retrying', 'failure': {'kind': 'bridges'}})
        output = io.StringIO()
        with redirect_stdout(output):
            await bridge_outage(world, owner, self.PLAN)
        world.world.check_egress.assert_awaited()
        world.world.start_bridges.assert_awaited_once()
        self.assertIn('owner 3 attempts only its bridges', output.getvalue())

    async def test_pending_bootstrap_does_not_need_to_fail_before_bridges_return(self):
        world = self.world()
        owner = self.owner({'kind': 'connecting', 'step': 'bridge'})
        with redirect_stdout(io.StringIO()):
            await bridge_outage(world, owner, self.PLAN)
        world.world.check_egress.assert_awaited()
        world.world.start_bridges.assert_awaited_once()

    async def test_reaching_tor_while_bridges_are_down_fails(self):
        for state in ({'kind': 'connecting', 'step': 'tor'}, {'kind': 'ready', 'address': 'publishing'},
                      {'kind': 'ready', 'address': 'reachable'}, {'kind': 'retrying', 'failure': {'kind': 'tor'}}):
            world = self.world()
            owner = self.owner({'kind': 'connecting', 'step': 'bridge'}, state)
            with self.subTest(state=state), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(AssertionError, 'bridge was down'):
                    await bridge_outage(world, owner, self.PLAN)
            world.world.start_bridges.assert_not_awaited()

    async def test_state_is_checked_through_the_hold_after_the_report(self):
        world = self.world()
        owner = self.owner({'kind': 'retrying', 'failure': {'kind': 'bridges'}},
                           {'kind': 'ready', 'address': 'reachable'})
        plan = BridgePlan(bridged=(3,), outage_round=0, outage_owner=3, outage_hold_seconds=1)
        with patch('run.asyncio.sleep', new_callable=AsyncMock), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(AssertionError, 'bridge was down'):
                await bridge_outage(world, owner, plan)
        world.world.start_bridges.assert_not_awaited()

    async def test_a_silent_owner_times_out(self):
        world = self.world()
        owner = self.owner({'kind': 'offline'})
        with patch('run.BRIDGE_ATTEMPT_SECONDS', 0.05), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(TimeoutError, 'attempts only its bridges'):
                await bridge_outage(world, owner, self.PLAN)


class BridgeControl(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fast = patch('run.BRIDGE_POLL_SECONDS', 0.01)
        fast.start()
        self.addCleanup(fast.stop)

    def world(self, pods, bridges=None):
        world = World(SimpleNamespace(kubeconfig='synthetic', timeout=1))
        world.policy = policy()
        world.pull_all = AsyncMock()
        listings = list(pods)
        async def command(*args):
            if args[:2] == ('get', 'pods'):
                items = listings.pop(0) if len(listings) > 1 else listings[0]
                return json.dumps({'items': items}).encode()
            return b''
        world.command = AsyncMock(side_effect=command)
        return world

    @staticmethod
    def pod(ready=True):
        return {'status': {'conditions': [{'type': 'Ready', 'status': 'True' if ready else 'False'}]}}

    async def test_stop_scales_to_zero_and_waits_for_every_bridge_to_go(self):
        world = self.world([[self.pod()], []])
        with redirect_stdout(io.StringIO()):
            await world.stop_bridges()
        self.assertTrue(world.bridges_stopped)
        self.assertEqual(world.command.await_args_list[0].args,
                         ('scale', 'statefulset', 'bridge', '--replicas=0'))

    async def test_start_restores_every_bridge_with_its_identity(self):
        world = self.world([[self.pod(False)], [self.pod(), self.pod()]])
        world.bridges_stopped = True
        with patch('run.collect', new=AsyncMock(return_value=two_bridges())), redirect_stdout(io.StringIO()):
            await world.start_bridges()
        self.assertFalse(world.bridges_stopped)
        self.assertEqual(world.command.await_args_list[0].args,
                         ('scale', 'statefulset', 'bridge', '--replicas=2'))

    async def test_bridges_that_return_with_another_identity_fail_the_campaign(self):
        world = self.world([[self.pod(), self.pod()]])
        world.bridges_stopped = True
        changed = (two_bridges()[0], Obfs4Bridge(BridgeEndpoint('10.96.0.21', 443), 'B' * 40, CERT))
        with patch('run.collect', new=AsyncMock(return_value=changed)), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, 'campaign policy'):
                await world.start_bridges()
        self.assertTrue(world.bridges_stopped)

    async def test_finish_restarts_stopped_bridges(self):
        world = World(SimpleNamespace(kubeconfig='synthetic', timeout=1))
        world.check_egress = AsyncMock()
        world.start_bridges = AsyncMock()
        world.bridges_stopped = True
        await world.finish()
        world.start_bridges.assert_awaited_once()
        world.start_bridges.reset_mock()
        world.bridges_stopped = False
        await world.finish()
        world.start_bridges.assert_not_awaited()


class PlannedEntry(unittest.IsolatedAsyncioTestCase):
    async def test_inspection_requires_the_planned_entry_for_each_pod(self):
        for reported, expected_error in (('bridges', None), ('relays', 'entry')):
            world = World(SimpleNamespace(kubeconfig='synthetic', timeout=1))
            world.policy = policy()
            pod = json.dumps({'metadata': {'uid': 'one'}, 'spec': {'containers': [
                {'name': 'vor', 'securityContext': {'runAsUser': 10001, 'runAsNonRoot': True,
                 'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}}}]}}).encode()
            report = json.dumps(dict(policy='a' * 64, manifest='b' * 64, peer='peer-1', entry=reported,
                counters=dict(app_dns=0, app_other=0, app_tor=1, probe_dns=4, probe_other=2,
                              probe_tor=0, unattributed_other=0))).encode()
            world.command = AsyncMock(side_effect=[pod, report, pod])
            with redirect_stdout(io.StringIO()):
                if expected_error is None:
                    await world.inspect_egress(1)
                else:
                    with self.assertRaisesRegex(ValueError, expected_error):
                        await world.inspect_egress(1)


class Workloads(unittest.TestCase):
    def stage(self, name):
        text = (HERE / 'Dockerfile').read_text()
        stages = re.split(r'^FROM ', text, flags=re.MULTILINE)
        found = [s for s in stages if re.search(rf' AS {name}\s*$', s.splitlines()[0] if s else '')]
        self.assertEqual(len(found), 1, name)
        return found[0]

    def test_the_build_image_carries_the_pinned_toolchain(self):
        toolchain = (HERE.parents[1] / 'rust-toolchain.toml').read_text()
        channel = re.search(r'^channel = "([^"]+)"$', toolchain, re.MULTILINE)[1]
        self.assertTrue(self.stage('build').startswith(f'rust:{channel}-bookworm@sha256:'))
        self.assertIn('COPY rust-toolchain.toml ', self.stage('build'))

    def test_the_application_image_carries_lyrebird_at_the_programs_path(self):
        self.assertIn(f'COPY --from=lyrebird /lyrebird {LYREBIRD}', self.stage('runtime'))
        self.assertIn(f'COPY --from=lyrebird /lyrebird {LYREBIRD}', self.stage('bridge'))

    def test_bridge_sources_are_pinned_and_verified(self):
        lyrebird = self.stage('lyrebird')
        self.assertRegex(lyrebird.splitlines()[0], r'^golang:[0-9.]+-bookworm@sha256:[0-9a-f]{64} AS lyrebird$')
        self.assertRegex(lyrebird, r'LYREBIRD_COMMIT=[0-9a-f]{40}\b')
        self.assertIn('rev-parse HEAD', lyrebird)
        self.assertIn('go mod verify', lyrebird)
        tor = self.stage('tor-build')
        self.assertRegex(tor, r'TOR_SHA256=[0-9a-f]{64}\b')
        self.assertIn('sha256sum -c', tor)
        self.assertIn('https://archive.torproject.org/tor-package-archive/', tor)

    def test_bridges_publish_nothing_and_listen_where_their_services_point(self):
        torrc = {line.split(' ', 1)[0]: line.split(' ', 1)[1]
                 for line in (HERE / 'bridge.torrc').read_text().splitlines()
                 if line and not line.startswith('#')}
        self.assertEqual(torrc['BridgeRelay'], '1')
        self.assertEqual(torrc['PublishServerDescriptor'], '0')
        self.assertEqual(torrc['AssumeReachable'], '1')
        self.assertEqual(torrc['ExitPolicy'], 'reject *:*')
        self.assertEqual(torrc['ServerTransportPlugin'], f'obfs4 exec {LYREBIRD}')
        port = torrc['ServerTransportListenAddr'].rsplit(':', 1)[1]
        workload = (HERE / 'bridges.yaml').read_text()
        self.assertEqual(workload.count(f'targetPort: {port}'), workload.count('kind: Service') - 1)
        self.assertIn(f'containerPort: {port}', workload)

    def test_each_policy_container_learns_its_own_pod_name(self):
        workload = (HERE / 'peers.yaml').read_text()
        self.assertEqual(workload.count('fieldPath: metadata.name'), 2)
        self.assertEqual(workload.count('name: POD_NAME'), 2)


if __name__ == '__main__':
    unittest.main()
