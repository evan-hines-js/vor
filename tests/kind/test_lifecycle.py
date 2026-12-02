"""Process, pod and storage lifecycle faults in the Kind orchestration."""
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import random
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, call, patch

from faults import LifecyclePlan, lifecycle
from fixtures import GROUP, RECREATED, home, make_vault, make_world
from run import (APP_SIGNAL, DOWNLOAD_KILL_BYTES, KILLED_EXIT, SESSION_ALIVE, SESSION_SIGNAL,
                 STORAGE_RESTORE, STORAGE_WITHHOLD, ApiError, Kept, Peer, World, durable_rows,
                 fault_recovery_seconds, kill_during_download, kill_during_sync, lifecycle_steps,
                 plain_error, require_retained, rolling_restarts, storage_paths, storage_restored,
                 storage_window, vault_part)

PLAIN = "Could not save this vault. Check that its folder is available and try again."


class LifecycleSchedules(unittest.TestCase):
    def test_seed_replays_the_plan(self):
        self.assertEqual(lifecycle(8195, 5, GROUP), lifecycle(8195, 5, reversed(GROUP)))
        self.assertNotEqual({lifecycle(seed, 5, GROUP) for seed in range(20)}, {lifecycle(1, 5, GROUP)})

    def test_plans_target_only_members_and_never_kill_the_serving_owner_mid_download(self):
        owners_rolled = 0
        for seed in range(200):
            plan = lifecycle(seed, 5, GROUP)
            self.assertIsInstance(plan, LifecyclePlan)
            self.assertTrue(2 <= len(plan.rolling) <= 3)
            self.assertEqual(len(set(plan.rolling)), len(plan.rolling))
            self.assertTrue(set(plan.rolling) <= set(GROUP))
            self.assertIn(plan.sync_kill, GROUP)
            self.assertIn(plan.storage, GROUP)
            self.assertIn(plan.download_kill, GROUP)
            self.assertNotEqual(plan.download_kill, 5)
            self.assertTrue(0 <= plan.sync_kill_delay_seconds <= 1)
            self.assertTrue(5 <= plan.storage_hold_seconds <= 15)
            owners_rolled += 5 in plan.rolling
        # The owner's own replacement is part of the rolling coverage.
        self.assertGreater(owners_rolled, 0)

    def test_owner_must_be_a_member(self):
        with self.assertRaises(ValueError):
            lifecycle(1, 4, GROUP)

    def test_record_is_payload_free(self):
        record = lifecycle(8195, 5, GROUP).record()
        self.assertEqual(set(record), {"rolling", "sync_kill", "sync_kill_delay_seconds",
                                       "download_kill", "storage", "storage_hold_seconds"})
        json.dumps(record)


class AppSignal(unittest.TestCase):
    def test_runtime_short_name_does_not_hide_the_application(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pid = str(os.getpid())
            process = root / pid
            process.mkdir()
            (process / "comm").write_text("exe\n")
            (process / "cmdline").write_bytes(
                b"/usr/local/bin/vor-headless\0--api-stdio\0--read-write\0")
            # A second process only mentions the binary in an argument.
            other = root / "999999"
            other.mkdir()
            (other / "comm").write_text("vor-headless\n")
            (other / "cmdline").write_bytes(b"/bin/echo\0/usr/local/bin/vor-headless\0")
            for script, args in ((APP_SIGNAL, ["0", "1"]),
                                 (SESSION_SIGNAL, ["0", pid]),
                                 (SESSION_ALIVE, [pid])):
                result = subprocess.run(
                    ["sh", "-c", script.replace("/proc", directory), *args],
                    capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            result = subprocess.run(
                ["sh", "-c", APP_SIGNAL.replace("/proc", directory), "0", "2"],
                capture_output=True)
            self.assertEqual(result.returncode, 3)

    def test_workload_shares_the_process_namespace(self):
        # Inside its own PID namespace the app is init: SIGSTOP/SIGKILL sent from
        # that namespace are discarded. A shared namespace makes it signalable.
        workload = Path(__file__).with_name("peers.yaml").read_text()
        self.assertIn("      shareProcessNamespace: true\n", workload)

    def test_signal_requires_exactly_the_expected_application_processes(self):
        # No /proc here, so no application process is found.
        result = subprocess.run(["sh", "-c", APP_SIGNAL, "STOP", "1"], capture_output=True)
        self.assertEqual(result.returncode, 3)
        self.assertIn("vor-headless", APP_SIGNAL)

    def test_one_session_is_signaled_only_while_it_runs_the_application(self):
        # This shell's own process is not the application.
        for script, args in ((SESSION_SIGNAL, ["KILL", str(os.getpid())]),
                             (SESSION_ALIVE, [str(os.getpid())])):
            result = subprocess.run(["sh", "-c", script, *args], capture_output=True)
            self.assertNotEqual(result.returncode, 0, script)


def pod(uid):
    return json.dumps({"metadata": {"uid": uid}}).encode()


async def wait_for(label, probe, timeout=None, poll_seconds=None):
    while not await probe():
        pass
    return True


def session(world, vault_number, client, pid, rows=None):
    """A vault's attached process on one client, answering with `rows`."""
    vault = make_vault(world, number=vault_number)
    vault.until = wait_for
    peer = Peer(vault, client)
    peer.process = SimpleNamespace(returncode=None, wait=AsyncMock(return_value=KILLED_EXIT))
    peer.pid = pid
    peer.opened = peer.online = rows is not None
    world.clients[client].sessions.add(peer)
    directory = home(entries=[{"key": k, "versions": [{"revision": r}]} for k, r in (rows or {}).items()])
    peer.invoke = AsyncMock(return_value=directory)
    return peer


class AbruptTermination(unittest.IsolatedAsyncioTestCase):
    def world(self):
        world = make_world()
        world.inspect_egress = AsyncMock(return_value="uid")
        world.require_restart_policy = AsyncMock()
        world.egress = SimpleNamespace(retire=lambda peer, uid: None)
        return world

    async def test_in_place_kill_ends_only_this_vaults_process(self):
        world = self.world()
        peer = session(world, 0, 3, 41)
        other = session(world, 1, 3, 42)
        world.command = AsyncMock(side_effect=[pod("a"), b"", pod("a"), b""])
        peer.close = AsyncMock()
        peer.reopen = AsyncMock()
        with redirect_stdout(io.StringIO()):
            await peer.kill_app("password")
        calls = [c.args for c in world.command.await_args_list]
        self.assertEqual(calls[1][:4], ("exec", "peer-3", "-c", "vor"))
        self.assertEqual(calls[1][-5:], ("sh", "-c", SESSION_SIGNAL, "KILL", "41"))
        # The other vault's process on the same pod still runs.
        self.assertEqual(calls[3][-4:], ("sh", "-c", SESSION_ALIVE, "42"))
        self.assertFalse(any(c[0] == "delete" for c in calls))
        world.inspect_egress.assert_awaited_once_with(3)
        peer.reopen.assert_awaited_once_with("password")
        self.assertIsNotNone(other.process)

    async def test_in_place_kill_rejects_a_replaced_pod(self):
        world = self.world()
        peer = session(world, 0, 3, 41)
        world.command = AsyncMock(side_effect=[pod("a"), b"", pod("b")])
        peer.close = AsyncMock()
        with self.assertRaisesRegex(RuntimeError, "replaced"):
            await peer.kill_app("password")

    async def test_an_application_that_was_not_killed_fails(self):
        world = self.world()
        peer = session(world, 0, 3, 41)
        peer.process.wait = AsyncMock(return_value=0)
        world.command = AsyncMock(side_effect=[pod("a"), b""])
        peer.close = AsyncMock()
        with self.assertRaisesRegex(RuntimeError, "not SIGKILL"):
            await peer.kill_app("password")

    async def test_an_in_place_kill_that_ends_another_vaults_process_fails(self):
        world = self.world()
        peer = session(world, 0, 3, 41)
        session(world, 1, 3, 42)
        world.command = AsyncMock(side_effect=[pod("a"), b"", pod("a"), RuntimeError("gone")])
        peer.close = AsyncMock()
        with self.assertRaisesRegex(RuntimeError, "vault 1's process ended"):
            await peer.kill_app("password")

    async def test_abrupt_replacement_freezes_the_app_without_locking(self):
        world = self.world()
        world.command = AsyncMock(return_value=RECREATED)
        peer = session(world, 0, 2, 41, rows={})
        peer.close = AsyncMock()
        peer.reopen = AsyncMock()
        with redirect_stdout(io.StringIO()):
            await peer.restart("password", graceful=False)
        peer.invoke.assert_not_awaited()
        calls = [c.args for c in world.command.await_args_list]
        # The idle entrypoint and this vault's process.
        self.assertEqual(calls[0][-5:], ("sh", "-c", APP_SIGNAL, "STOP", "2"))
        self.assertIn(("delete", "pod", "peer-2", "--grace-period=1", "--wait=false"), calls)
        peer.reopen.assert_awaited_once_with("password")

    async def test_graceful_replacement_locks_before_freezing(self):
        world = self.world()
        order = []
        peer = session(world, 0, 2, 41, rows={})
        peer.invoke = AsyncMock(side_effect=lambda kind, **_: order.append(kind))
        world.command = AsyncMock(side_effect=lambda *args, **_: (order.append(args[0]), RECREATED)[1])
        peer.close = AsyncMock()
        peer.reopen = AsyncMock()
        with redirect_stdout(io.StringIO()):
            await peer.restart("password", graceful=True)
        self.assertEqual(order[:2], ["lock", "exec"])

    async def test_replacement_waits_for_a_new_uid_even_when_old_pod_is_ready(self):
        world = self.world()
        peer = session(world, 0, 2, 41, rows={})
        peer.close = AsyncMock()
        peer.reopen = AsyncMock()
        observations = []
        async def command(*args):
            if args == ("get", "pods", "-o", "json"):
                uid = "uid" if not observations else "replacement"
                observations.append(uid)
                listing = json.loads(RECREATED)
                listing["items"][0]["metadata"]["uid"] = uid
                return json.dumps(listing).encode()
            return b""
        world.command = AsyncMock(side_effect=command)
        with redirect_stdout(io.StringIO()):
            await peer.restart("password", graceful=False)
        self.assertEqual(observations, ["uid", "replacement"])
        peer.reopen.assert_awaited_once_with("password")

    async def test_a_pod_replacement_restores_every_other_vaults_process_on_it(self):
        world = self.world()
        world.command = AsyncMock(return_value=RECREATED)
        victim = session(world, 0, 2, 41, rows={"a": "r1"})
        other = session(world, 1, 2, 42, rows={"b": "r2"})
        elsewhere = session(world, 2, 5, 43, rows={"c": "r3"})
        closed = []
        for peer in (victim, other, elsewhere):
            peer.close = AsyncMock(side_effect=lambda wait_seconds=10, p=peer: (
                closed.append(p.vault.round), setattr(p, "process", None)))
        victim.reopen = AsyncMock()
        other.attach = AsyncMock()
        other.unlock = AsyncMock()
        other.press_sync = AsyncMock(return_value={"kind": "running"})
        output = io.StringIO()
        with redirect_stdout(output):
            await victim.restart("password", graceful=True)
        # Both vaults' processes on the pod were locked, closed and brought back;
        # the vault on another pod was never touched.
        self.assertEqual(sorted(closed), [0, 1])
        self.assertIn(call("lock"), other.invoke.await_args_list)
        other.unlock.assert_awaited_once_with("pw")
        other.press_sync.assert_awaited_once()
        elsewhere.invoke.assert_not_awaited()
        [record] = world.disruptions
        self.assertEqual((record["kind"], record["by_vault"], record["reached"], record["restored"]),
                         ("pod replaced", 0, [1], [1]))
        lines = [json.loads(line) for line in output.getvalue().splitlines()]
        told = [l for l in lines if l.get("vault") == 1]
        self.assertEqual([l["phase"] for l in told if "phase" in l][:1], ["another vault's fault"])
        self.assertIn("restored from another vault's fault", [l.get("phase") for l in told])
        world.require_disruptions_restored()
        self.assertIsNone(world.clients[2].gate.owner)

    async def test_a_restored_process_that_lost_an_entry_fails(self):
        world = self.world()
        world.command = AsyncMock(return_value=RECREATED)
        victim = session(world, 0, 2, 41, rows={})
        other = session(world, 1, 2, 42, rows={"b": "r2"})
        for peer in (victim, other):
            peer.close = AsyncMock(side_effect=lambda wait_seconds=10, p=peer: setattr(p, "process", None))
        victim.reopen = AsyncMock()
        other.attach = AsyncMock()
        other.unlock = AsyncMock()
        other.press_sync = AsyncMock(return_value={"kind": "running"})
        other.invoke = AsyncMock(side_effect=[home(entries=[{"key": "b", "versions": [{"revision": "r2"}]}]),
                                              {}, home(entries=[])])
        with redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "not restored") as raised:
                await victim.restart("password", graceful=True)
        self.assertIn("acknowledged entries", str(raised.exception.__cause__))
        self.assertIsNone(world.clients[2].gate.owner)
        with self.assertRaisesRegex(AssertionError, "unrestored"):
            world.require_disruptions_restored()

    async def test_a_process_without_an_open_vault_is_only_started_again(self):
        world = self.world()
        other = session(world, 1, 2, 42)
        other.attach = AsyncMock()
        other.process = None
        record = {"disruption": 0, "kind": "pod deleted", "by_vault": 0, "reached": [1], "restored": []}
        with redirect_stdout(io.StringIO()):
            await other.restore(Kept(False, False, None), record)
        other.attach.assert_awaited_once()
        other.invoke.assert_not_awaited()
        self.assertEqual(record["restored"], [1])


class PlainErrors(unittest.TestCase):
    def test_plain_messages(self):
        self.assertTrue(plain_error(PLAIN))
        self.assertTrue(plain_error("Could not read this vault. Check that its folder is available and try again."))

    def test_internal_layers_and_formatting_are_not_plain(self):
        for message in ("", "vault files: Permission denied (os error 13)",
                        "storage: sqlite: attempt to write a readonly database",
                        "Io(Os { code: 13, kind: PermissionDenied })", "line one\nline two",
                        "x" * 241):
            self.assertFalse(plain_error(message), message)


class DurableState(unittest.TestCase):
    def test_rows_record_revisions_per_key(self):
        directory = {"entries": [{"key": "a", "versions": [{"revision": "r2"}, {"revision": "r1"}]}]}
        self.assertEqual(durable_rows(directory), {"a": ["r1", "r2"]})

    def test_every_acknowledged_revision_survives(self):
        before = {"a": ["r1"], "b": ["r2"]}
        require_retained("peer 1 after kill", before, {**before, "c": ["r3"]})
        for after in ({"a": ["r1"]}, {"a": ["r1"], "b": ["r9"]}):
            with self.assertRaisesRegex(AssertionError, "peer 1 after kill"):
                require_retained("peer 1 after kill", before, after)


class StorageModes(unittest.TestCase):
    def test_paths_cover_every_vault_and_its_state(self):
        self.assertEqual(storage_paths(), ("/data/.vor",))

    def test_withholding_records_modes_before_removing_write_permission(self):
        self.assertTrue(STORAGE_WITHHOLD.index("find") < STORAGE_WITHHOLD.index("chmod -R a-w"))
        self.assertIn("while read -r mode path", STORAGE_RESTORE)

    def test_restore_requires_recorded_modes_and_writable_new_paths(self):
        manifest = "700 /d\n600 /d/vault.db\n"
        self.assertTrue(storage_restored(manifest, "700 /d\n600 /d/vault.db\n"))
        self.assertTrue(storage_restored(manifest, "700 /d\n600 /d/vault.db\n600 /d/new\n"))
        self.assertFalse(storage_restored(manifest, "500 /d\n600 /d/vault.db\n"))
        self.assertFalse(storage_restored(manifest, "700 /d\n"))
        self.assertFalse(storage_restored(manifest, "700 /d\n600 /d/vault.db\n400 /d/new\n"))
        self.assertFalse(storage_restored("", ""))

    def test_paths_with_spaces_round_trip(self):
        manifest = "700 /d/a b\n"
        self.assertTrue(storage_restored(manifest, manifest))


class StorageCleanup(unittest.IsolatedAsyncioTestCase):
    async def test_withheld_storage_is_restored_with_its_recorded_modes(self):
        world = World(SimpleNamespace(kubeconfig="synthetic", timeout=1))
        manifest = b"700 /data/v.vor\n700 /data/v.vor.d\n"
        world.command = AsyncMock(side_effect=[manifest, manifest])
        await world.withhold_storage(4, ("/data/v.vor", "/data/v.vor.d"))
        self.assertIn(4, world.withheld)
        await world.restore_storage(4)
        self.assertNotIn(4, world.withheld)
        restore = world.command.await_args_list[1]
        self.assertEqual(restore.args[-4:-2], (STORAGE_RESTORE, "sh"))
        self.assertEqual(restore.kwargs["input"], manifest)

    async def test_incomplete_restore_stays_pending(self):
        world = World(SimpleNamespace(kubeconfig="synthetic", timeout=1))
        world.command = AsyncMock(side_effect=[b"700 /data/v.vor\n", b"500 /data/v.vor\n"])
        await world.withhold_storage(4, ("/data/v.vor",))
        with self.assertRaisesRegex(RuntimeError, "peer-4"):
            await world.restore_storage(4)
        self.assertIn(4, world.withheld)

    async def test_finish_restores_storage_before_closing_clients(self):
        world = World(SimpleNamespace(kubeconfig="synthetic", timeout=1))
        order = []
        world.withheld[2] = (("/data/v.vor",), b"700 /data/v.vor\n")
        world.restore_storage = AsyncMock(side_effect=lambda n: order.append(("restore", n)))
        world.heal = AsyncMock()
        world.check_egress = AsyncMock()
        class Session:
            close = AsyncMock(side_effect=lambda: order.append("close"))
        world.clients[4].sessions.add(Session())
        await world.finish()
        self.assertEqual(order, [("restore", 2), "close"])


class Store:
    def __init__(self):
        self.rows = {}
        self.files = {}


class FakePeer:
    """A member whose writes reach every other member at once."""
    def __init__(self, number, store, log):
        self.number, self.store, self.log = number, store, log
        self.process = SimpleNamespace(returncode=None)
        self.failed = False
        self.last_sync = None
        self.status = "unlocked"
        self.opened = True
        self.withheld = False
        self.open_error = PLAIN
        self.sync_kind = "running"
        self.jobs = []
        # What a pressed Download reports, and the files it stored.
        self.download_jobs = []
        self.stored = set()

    async def invoke(self, kind, **fields):
        self.log.append((self.number, kind))
        if kind == "list":
            completed = {j["name"] for j in self.jobs if j["status"]["kind"] == "downloaded"}
            private = {"entries": [{"key": "Downloads/" + key + ".bin", "versions": [{
                "revision": key + "-private-revision", "kind": "value", "files": [{
                    "id": key + "-private", "name": key + ".bin", "here": "stored"}]}]}
                for key in completed | self.stored]}
            if self.status != "unlocked":
                return {"kind": "directory", "status": "locked"}
            def version(key, revision, value):
                if value is not None:
                    return {"revision": revision, "kind": "value", "files": []}
                return {"revision": revision, "kind": "value", "files": [{
                    "id": key + "-shared", "name": key + ".bin",
                    "here": "private" if key in self.stored else "absent"}]}
            return {"private": private, **home(
                status="unlocked", connectivity={"kind": "ready"}, file_hosting="serving",
                sync={"kind": self.sync_kind}, file_jobs=self.jobs, toggles={"auto_download": False},
                entries=[{"key": k, "versions": [version(k, r, value) for r, value in v],
                          "revisions": [r for r, _ in v]}
                         for k, v in self.store.rows.items()])}
        if kind == "set_value":
            if self.status != "unlocked" or self.withheld:
                raise ApiError(self.number, kind, PLAIN)
            self.store.rows[fields["key"]] = [(f'{fields["key"]}@{self.number}',
                                               None if fields.get("attach") else fields["value"])]
            return {"job": 1} if fields.get("attach") else {}
        if kind == "reveal":
            for versions in self.store.rows.values():
                for revision, value in versions:
                    if revision == fields["revision"]:
                        found = [field for field in value["fields"] if field["name"] == fields["field"]]
                        return {"value": found[0]["value"]}
            raise ApiError(self.number, kind, "entry revision not found")
        if kind == "lock":
            self.status = "locked"
            return {}
        if kind == "open":
            if self.withheld:
                raise ApiError(self.number, kind, self.open_error)
            self.status = "unlocked"
            return {}
        if kind == "save_copy":
            return {"job": 2}
        if kind == "download":
            self.jobs = self.download_jobs
            return {"job": 3}
        if kind == "file_job_status":
            return {"status": {"kind": "shared", "revision": "file"}}
        return {}

    async def listed(self, shared):
        return vault_part(await self.invoke("list"), shared)

    async def row(self, name, versions=1):
        part = await self.listed(0)
        return next((r for r in part["entries"]
                     if r["key"] == name and len(r["versions"]) == versions), None)

    async def finish_job(self, reply, expected_kind, vault):
        return {"kind": expected_kind, "path": f"/saved/{self.number}"}

    async def ready(self):
        return self.status == "unlocked"

    async def press_sync(self):
        await self.invoke("sync", shared=0)
        return {"kind": self.sync_kind}

    async def network_ready(self):
        return True

    async def unlock(self, password):
        await self.invoke("open", password=password)

    async def restart(self, password, graceful, before=None):
        if before is not None:
            await before()
        self.log.append((self.number, "restart", graceful))

    async def kill_app(self, password):
        self.log.append((self.number, "kill"))


class LifecycleWorld(unittest.IsolatedAsyncioTestCase):
    def world(self):
        world = make_vault(make_world(), group=GROUP)
        self.store, self.log, self.bounds = Store(), [], {}
        world.peers = {n: FakePeer(n, self.store, self.log) for n in range(8)}
        for peer in world.peers.values():
            peer.vault = world
        async def until(label, probe, timeout=None, poll_seconds=None):
            for _ in range(20):
                result = await probe()
                if result:
                    self.bounds[label] = timeout
                    return result
            raise TimeoutError(label)
        world.until = until
        return world

    async def test_rolling_restarts_replace_members_in_order_while_others_write(self):
        world = self.world()
        plan = LifecyclePlan(rolling=(6, 5, 0), sync_kill=1, sync_kill_delay_seconds=0,
                             download_kill=7, storage=6, storage_hold_seconds=5)
        await rolling_restarts(world, GROUP, 0, "pw", plan)
        self.assertEqual(world.performed, lifecycle_steps(plan)[:3])
        restarts = [entry for entry in self.log if entry[1:2] == ("restart",)]
        self.assertEqual(restarts, [(6, "restart", True), (5, "restart", True), (0, "restart", True)])
        # Before each replacement every other member writes, so writes and
        # pulls are in flight while the member is gone.
        first = self.log.index((6, "restart", True))
        writers = {n for n, kind, *_ in self.log[:first] if kind == "set_value"}
        self.assertEqual(writers, set(GROUP) - {6})
        self.assertEqual(len([k for k in self.store.rows if k.startswith("roll-0-")]), 3 * 4)
        for number in GROUP:
            self.assertEqual(self.bounds[f"rolling restart convergence on member {number}"],
                             fault_recovery_seconds(5, number))

    async def test_sync_kill_happens_while_a_pull_is_in_progress(self):
        world = self.world()
        plan = LifecyclePlan(rolling=(6, 5), sync_kill=1, sync_kill_delay_seconds=1,
                             download_kill=7, storage=6, storage_hold_seconds=5)
        with patch("run.asyncio.sleep", new=AsyncMock()):
            await kill_during_sync(world, GROUP, 0, "pw", plan)
        kill = self.log.index((1, "kill"))
        self.assertEqual(self.log[kill - 2:kill], [(1, "sync"), (1, "list")])
        self.assertEqual({k for k in self.store.rows if k.startswith("kill-0-")},
                         {f"kill-0-{n}" for n in GROUP})

    async def test_sync_that_already_finished_is_not_reported_as_a_mid_sync_kill(self):
        world = self.world()
        world.peers[1].sync_kind = "synced"
        plan = LifecyclePlan(rolling=(6, 5), sync_kill=1, sync_kill_delay_seconds=0,
                             download_kill=7, storage=6, storage_hold_seconds=5)
        with patch("run.asyncio.sleep", new=AsyncMock()):
            with self.assertRaisesRegex(TimeoutError, "pulling before abrupt kill"):
                await kill_during_sync(world, GROUP, 0, "pw", plan)
        self.assertNotIn((1, "kill"), self.log)

    async def test_fast_completed_pull_is_restarted_before_killing(self):
        world = self.world()
        victim = world.peers[1]
        victim.sync_kind = "synced"
        press = victim.press_sync
        attempts = 0
        async def next_pull():
            nonlocal attempts
            attempts += 1
            if attempts == 2:
                victim.sync_kind = "running"
            return await press()
        victim.press_sync = next_pull
        plan = LifecyclePlan(rolling=(6, 5), sync_kill=1, sync_kill_delay_seconds=1,
                             download_kill=7, storage=6, storage_hold_seconds=5)
        with patch("run.asyncio.sleep", new=AsyncMock()):
            await kill_during_sync(world, GROUP, 0, "pw", plan)
        self.assertEqual(attempts, 2)
        self.assertIn((1, "kill"), self.log)

    async def test_download_kill_replaces_the_pod_mid_download_and_every_member_receives_it(self):
        world = self.world()
        written = {}
        async def command(*args, input=None):
            if input is not None:
                written["digest"] = hashlib.sha256(input).hexdigest()
                self.assertEqual(len(input), DOWNLOAD_KILL_BYTES)
                return b""
            if args[-2] == "sha256sum":
                return f'{written["digest"]}  {args[-1]}'.encode()
            if args[-3:-1] == ("mkdir", "-p"):
                return b""
            raise AssertionError(args)
        world.world.command = command
        name = "lifecycle-0-file"
        target = world.peers[7]
        for number in GROUP[1:]:
            world.peers[number].download_jobs = [{"name": name, "direction": "receiving",
                                                  "status": {"kind": "downloaded"}}]
        target.download_jobs = [{"name": name, "direction": "receiving",
                                 "status": {"kind": "running"}}]
        async def restarted(password, graceful, before):
            # The press and the observed transfer happen inside the fault.
            await before()
            # The kept request resumes on unlock; nothing presses Download again.
            self.log.append((7, "restart", graceful))
            target.jobs = [{"name": name, "direction": "receiving",
                            "status": {"kind": "downloaded"}}]
        target.restart = restarted
        plan = LifecyclePlan(rolling=(6, 5), sync_kill=1, sync_kill_delay_seconds=0,
                             download_kill=7, storage=6, storage_hold_seconds=5)
        await kill_during_download(world, GROUP, 0, "pw", plan,
                                   random.Random(1))
        self.assertIn((7, "restart", False), self.log)
        self.assertEqual(world.performed, ["download kill 7"])
        # The victim pressed Download inside the fault, before its pod went.
        self.assertLess(self.log.index((7, "download")), self.log.index((7, "restart", False)))
        self.assertIn(f"member 7 downloads {name}", self.bounds)
        self.assertEqual(self.log.count((7, "download")), 1)
        for number in GROUP[1:]:
            self.assertEqual(self.log.count((number, "download")), 1, number)

    async def test_download_finished_before_the_kill_is_a_failure(self):
        world = self.world()
        world.world.command = AsyncMock(return_value=b"")
        world.peers[7].download_jobs = [{"name": "lifecycle-0-file", "direction": "receiving",
                                         "status": {"kind": "downloaded"}}]
        plan = LifecyclePlan(rolling=(6, 5), sync_kill=1, sync_kill_delay_seconds=0,
                             download_kill=7, storage=6, storage_hold_seconds=5)
        with self.assertRaisesRegex(RuntimeError, "before the abrupt kill"):
            await kill_during_download(world, GROUP, 0, "pw",
                                       plan, random.Random(1))
        self.assertNotIn((7, "restart", False), self.log)

    def storage_world(self):
        world = self.world()
        shared = world.world
        async def withhold(number, paths):
            world.peers[number].withheld = True
            shared.withheld[number] = (paths, b"")
        async def restore(number):
            world.peers[number].withheld = False
            shared.withheld.pop(number)
        shared.withhold_storage = AsyncMock(side_effect=withhold)
        shared.restore_storage = AsyncMock(side_effect=restore)
        return world

    async def test_storage_window_reports_plainly_loses_nothing_and_converges(self):
        world = self.storage_world()
        plan = LifecyclePlan(rolling=(6, 5), sync_kill=1, sync_kill_delay_seconds=0,
                             download_kill=7, storage=6, storage_hold_seconds=5)
        self.store.rows["earlier"] = [("earlier@5", "kept")]
        with patch("run.asyncio.sleep", new=AsyncMock()), redirect_stdout(io.StringIO()):
            await storage_window(world, GROUP, 0, "pw", plan)
        world.world.withhold_storage.assert_awaited_once_with(6, storage_paths())
        world.world.restore_storage.assert_awaited_once_with(6)
        self.assertEqual(world.performed, ["storage 6"])
        [record] = world.world.disruptions
        self.assertEqual((record["kind"], record["clients"]), ("storage withheld", [6]))
        # The member was locked before its storage was withheld.
        self.assertLess(self.log.index((6, "lock")), self.log.index((6, "open")))
        self.assertNotIn("storage-0-6-rejected", self.store.rows)
        self.assertEqual({k for k in self.store.rows if k.startswith("storage-0-")},
                         {"storage-0-6-before", "storage-0-6-after",
                          *(f"storage-0-{n}" for n in GROUP if n != 6)})
        opened = [i for i, entry in enumerate(self.log) if entry == (6, "open")]
        self.assertEqual(len(opened), 2)

    async def test_storage_error_with_internal_detail_fails_the_campaign(self):
        world = self.storage_world()
        world.peers[6].open_error = "vault files: Permission denied (os error 13)"
        plan = LifecyclePlan(rolling=(6, 5), sync_kill=1, sync_kill_delay_seconds=0,
                             download_kill=7, storage=6, storage_hold_seconds=5)
        with patch("run.asyncio.sleep", new=AsyncMock()):
            with self.assertRaisesRegex(AssertionError, "plain"):
                await storage_window(world, GROUP, 0, "pw", plan)

    async def test_withheld_storage_that_accepts_a_write_fails_the_campaign(self):
        world = self.storage_world()
        peer = world.peers[6]
        async def accepting(kind, **fields):
            if kind in ("open", "set_value") and peer.withheld:
                peer.status = "unlocked"
                self.log.append((6, kind))
                return {}
            return await FakePeer.invoke(peer, kind, **fields)
        peer.invoke = accepting
        plan = LifecyclePlan(rolling=(6, 5), sync_kill=1, sync_kill_delay_seconds=0,
                             download_kill=7, storage=6, storage_hold_seconds=5)
        with patch("run.asyncio.sleep", new=AsyncMock()):
            with self.assertRaisesRegex(AssertionError, "accepted a write"):
                await storage_window(world, GROUP, 0, "pw", plan)


class LifecyclePhase(unittest.IsolatedAsyncioTestCase):
    async def test_phase_runs_every_fault_from_one_plan_then_checks_egress(self):
        vault = make_vault(make_world())
        world = vault.world
        order = []
        world.check_egress = AsyncMock(side_effect=lambda: order.append("egress"))
        def step(name):
            async def run(*args):
                order.append((name, args[4]))
            return run
        with patch("run.rolling_restarts", new=step("rolling")), \
             patch("run.kill_during_sync", new=step("sync")), \
             patch("run.kill_during_download", new=step("download")), \
             patch("run.storage_window", new=step("storage")):
            from run import exercise_lifecycle
            with redirect_stdout(io.StringIO()):
                await exercise_lifecycle(vault, GROUP, 0, "pw", 8195, random.Random(1))
        plan = lifecycle(8195, 5, GROUP)
        self.assertEqual(order, [("rolling", plan), ("sync", plan), ("download", plan),
                                 ("storage", plan), "egress"])
        self.assertEqual([p["phase"] for p in vault.timing.records],
                         ["rolling restarts", "kill during sync", "kill during download"])
        self.assertEqual(vault.timing.current, "storage window")


if __name__ == "__main__":
    unittest.main()
