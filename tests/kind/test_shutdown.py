"""The campaign must inspect traffic caused by shutting down its clients."""
import asyncio
from contextlib import redirect_stdout
import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import json

from faults import vault_groups
from fixtures import admission_checks, campaign_args, fake_session, planned_policy, synthetic_reply
from run import World, round_password, scenario


class ShutdownEvidence(unittest.IsolatedAsyncioTestCase):
    async def test_shutdown_violation_prevents_a_success_report(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        args = campaign_args(8195, directory.name)
        world = World(args)
        closed = set()
        world.policy = planned_policy(args.seed)
        world.stop_bridges = AsyncMock()
        world.record_environment = AsyncMock()
        world.until = AsyncMock(return_value=True)
        world.heal = AsyncMock()
        world.report_failure = AsyncMock()

        async def inspect():
            if len(closed) == 8:
                raise ValueError('denied app egress during shutdown')
        world.check_egress = AsyncMock(side_effect=inspect)

        def peer(_world, number):
            async def close():
                await asyncio.sleep(0)
                closed.add(number)
            return fake_session(number, AsyncMock(side_effect=synthetic_reply), close=close)

        output = io.StringIO()
        with patch('run.World',return_value=world), patch('run.Peer',side_effect=peer), \
             patch('run.exercise_group',new_callable=AsyncMock), admission_checks(), \
             patch('run.bridge_outage',new_callable=AsyncMock), redirect_stdout(output):
            with self.assertRaisesRegex(ValueError,'during shutdown'):
                await scenario(args)
        self.assertEqual(closed,set(range(8)))
        self.assertNotIn('eight-client secret/file/restart scenario',output.getvalue())
        # A failed run still leaves its summary.
        summary = json.loads(Path(args.summary).read_text())
        self.assertEqual({v['outcome'] for v in summary['vaults']}, {'passed'})


class CampaignVaults(unittest.IsolatedAsyncioTestCase):
    async def test_every_seeded_vault_is_created_admitted_and_exercised(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        args = campaign_args(8196, directory.name)
        world = World(args)
        world.policy = planned_policy(args.seed)
        world.stop_bridges = AsyncMock()
        world.record_environment = AsyncMock()
        world.until = AsyncMock(return_value=True)
        world.finish = AsyncMock()
        created, started, homes = [], [], {}
        def peer(_world, number):
            async def invoke(kind, **fields):
                if kind == 'create':
                    created.append((number, fields['password']))
                    homes[number] = fields['password']
                if kind == 'create_shared':
                    started.append((number, homes[number]))
                return synthetic_reply(kind)
            return fake_session(number, invoke)
        output = io.StringIO()
        with patch('run.World',return_value=world), patch('run.Peer',side_effect=peer), \
             patch('run.exercise_group',new_callable=AsyncMock) as exercised, admission_checks(), \
             patch('run.bridge_outage',new_callable=AsyncMock), redirect_stdout(output):
            await scenario(args)
        vaults = vault_groups(8196)
        self.assertGreater(len(vaults), 2)
        # Vaults run concurrently, so they are exercised in any order.
        self.assertEqual(sorted((c.args[2], c.args[1]) for c in exercised.await_args_list),
                         [(number, group) for number, group in enumerate(vaults)])
        # Every client makes a home each round; the owner and the three
        # outsiders start a shared vault in it, and the other four join by
        # invitation.
        for number, group in enumerate(vaults):
            creators = {n for n, password in created if password == round_password(world.run, number)}
            self.assertEqual(creators, set(range(8)))
            starters = {n for n, password in started if password == round_password(world.run, number)}
            self.assertEqual(starters, {group[0], *(set(range(8)) - set(group))})
        records = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(records[0]['groups'], [list(g) for g in vaults])
        # Every line a vault logs leads with that vault.
        for number in range(len(vaults)):
            self.assertIn({'vault': number, 'passed': f'vault {number}', 'group': list(vaults[number])},
                          records)
        final = records[-1]
        self.assertEqual(final['vaults'], len(vaults))
        self.assertNotIn('remaining', final)
        self.assertEqual(final['simulator_only'], ['application-envelope reordering'])


if __name__ == '__main__':
    unittest.main()
