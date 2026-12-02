"""Offline vaults, sync pacing, explicit downloads, history, access
levels and held joins, as the Kind campaign drives them over the real API."""
import ast
from pathlib import Path
from contextlib import redirect_stdout
import hashlib
import io
import random
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from faults import (READ_WRITE, RESTRICTED_LEVELS, MemberPlan, lifecycle, member_plans,
                    vault_groups)
from run import (DIAL_SLACK_SECONDS, JOIN_PENDING, OTHERS_VERSION_REFUSAL, OWNER_APPROVAL,
                 OFFLINE, OWNER_INVITES, PACE_LONGEST_SECONDS, PACING, rust_constant,
                 READ_ONLY_REFUSAL, REVISION_NOT_FOUND, VERIFICATION_HOLD_SECONDS, ApiError, Peer,
                 World, admit, create_online, document, held_key, press_download,
                 prune_history, require_access_levels, require_admitted, require_download, require_converged,
                 require_paced, require_same_history, vault_part, verify_held_join)
from fixtures import GROUP, FakeVaultMixin, home, make_peer, make_vault

CONNECTING = {"kind": "connecting", "step": "tor"}


def quiet():
    return redirect_stdout(io.StringIO())


class FieldDisclosureContract(unittest.TestCase):
    """Scenario calls must exercise the actual field-based API, including refusals.

    A permissive fake must not let the campaign fail only after minutes on Tor.
    This checks the literal command sites, not the transport implementation.
    """
    def test_every_secret_write_is_a_document_and_every_reveal_names_a_field(self):
        trees = [ast.parse(Path(__file__).with_name(name).read_text())
                 for name in ("run.py", "recover.py")]
        seen = set()
        for call in (node for tree in trees for node in ast.walk(tree)):
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr == "invoke" and call.args
                    and isinstance(call.args[0], ast.Constant)):
                continue
            kind = call.args[0].value
            self.assertNotEqual(kind, "set_file", "files are attachment fields now")
            if kind not in ("set_value", "reveal"):
                continue
            seen.add(kind)
            fields = {kw.arg: kw.value for kw in call.keywords}
            with self.subTest(kind=kind, line=call.lineno):
                if kind == "set_value":
                    value = fields.get("value")
                    self.assertTrue(isinstance(value, ast.Call) and getattr(value.func, "id", None) == "document",
                                    "write a document of named fields through document()")
                else:
                    field = fields.get("field")
                    self.assertIsInstance(field, ast.Constant, "reveal one explicit field")
                    self.assertIsInstance(field.value, str)
                    self.assertTrue(field.value)
        self.assertEqual(seen, {"set_value", "reveal"})


class MemberPlans(unittest.TestCase):
    def test_every_vault_seats_a_reader_and_a_contributor_between_its_writers(self):
        for seed in range(200):
            vaults = vault_groups(seed)
            plans = member_plans(seed, vaults)
            self.assertEqual(plans, member_plans(seed, vaults))
            for group, plan in zip(vaults, plans):
                levels = dict(plan.levels)
                self.assertEqual(list(levels), list(group[1:]))
                self.assertEqual((levels[group[1]], levels[group[-1]]), (READ_WRITE, READ_WRITE))
                self.assertEqual(sorted((levels[group[2]], levels[group[3]])),
                                 sorted(RESTRICTED_LEVELS))
                self.assertEqual(plan.readers, frozenset(
                    n for n in group[1:] if levels[n] == "read_only"))

    def test_one_held_join_per_campaign(self):
        rounds = set()
        for seed in range(200):
            vaults = vault_groups(seed)
            plans = member_plans(seed, vaults)
            held = [(g, p) for g, p in zip(vaults, plans) if p.held is not None]
            self.assertEqual(len(held), 1, seed)
            group, plan = held[0]
            self.assertIn(plan.held, group[1:])
            rounds.add(plans.index(held[0][1]))
        self.assertGreater(len(rounds), 1)

    def test_storage_window_never_picks_a_reader(self):
        for seed in range(200):
            self.assertNotEqual(lifecycle(seed, 5, GROUP, readers=(6,)).storage, 6)
        # Without readers the seeded plans are unchanged.
        self.assertEqual(lifecycle(8195, 5, GROUP), lifecycle(8195, 5, GROUP, readers=()))

    def test_record_carries_only_numbers_and_levels(self):
        plan = member_plans(8195, vault_groups(8195))[0]
        self.assertEqual(set(plan.record()), {"levels", "held"})


def scripted_peer(replies, number=0):
    """A real Peer whose API stream answers each request with the next reply."""
    lines = [json_line(r) for r in replies]
    script = ("import sys\n"
              "print(4242, flush=True)\n"
              f"for line in {lines!r}:\n"
              "    sys.stdin.readline(); print(line, flush=True)\n"
              "sys.stdin.read()\n")
    return make_peer(number, kubectl=[sys.executable, "-c", script])


def json_line(reply):
    import json
    if isinstance(reply, str):
        return json.dumps({"status": "error", "error": reply})
    return json.dumps({"status": "success", "value": reply})


class OfflineByDefault(unittest.IsolatedAsyncioTestCase):
    async def test_online_follows_each_command_that_sets_it(self):
        offline, connecting = home(connectivity=OFFLINE), home(connectivity=CONNECTING)
        peer = scripted_peer([offline, connecting, offline, connecting, offline])
        await peer.attach()
        self.addAsyncCleanup(peer.close)
        seen, opened = [], []
        for kind in ("open", "go_online", "lock", "join", "list"):
            await peer.invoke(kind)
            seen.append(peer.online)
            opened.append(peer.opened)
        self.assertEqual(seen, [False, True, False, True, True])
        # What another vault's fault restores: whether a vault is open here.
        self.assertEqual(opened, [True, True, False, True, True])

    async def test_a_vault_that_opens_online_fails_the_campaign(self):
        peer = Peer(SimpleNamespace(), 0)
        peer.invoke = AsyncMock(return_value=home(connectivity=CONNECTING))
        with self.assertRaisesRegex(AssertionError, "opened online"):
            await peer.open("password")

    async def test_go_online_that_stays_offline_fails_the_campaign(self):
        peer = Peer(SimpleNamespace(), 0)
        peer.invoke = AsyncMock(return_value=home(connectivity=OFFLINE))
        with self.assertRaisesRegex(AssertionError, "left the vault offline"):
            await peer.open("password")

    async def test_create_starts_offline_then_goes_online(self):
        world = SimpleNamespace(world=SimpleNamespace(tor_entry=lambda number: {}))
        peer = SimpleNamespace(number=2, invoke=AsyncMock(side_effect=[
            {"kind": "directory", "status": "open", "shared": []}, home(connectivity=OFFLINE),
            home(connectivity=CONNECTING)]))
        await create_online(world, peer, "password")
        self.assertEqual([c.args[0] for c in peer.invoke.await_args_list],
                         ["create", "create_shared", "go_online"])
        peer.invoke = AsyncMock(return_value=home(connectivity=CONNECTING))
        with self.assertRaisesRegex(AssertionError, "started online"):
            await create_online(world, peer, "password")

    async def test_an_online_vault_answering_sync_offline_fails_the_campaign(self):
        world = make_vault()
        peer = Peer(world, 3)
        peer.process = SimpleNamespace(returncode=None)
        peer.invoke = AsyncMock(return_value={"kind": "offline", "action": "sync"})
        world.peers = [peer]
        await world.pull_all()
        peer.online, peer.last_sync = True, None
        with self.assertRaisesRegex(AssertionError, "answered Sync offline"):
            await world.pull_all()


class BankedSync(unittest.TestCase):
    def test_a_queued_sync_waits_at_most_one_pace_window(self):
        for seconds in (1, 25, PACE_LONGEST_SECONDS):
            require_paced({"kind": "queued", "starts_in_seconds": seconds}, "peer 1")
        for seconds in (0, PACE_LONGEST_SECONDS + 1):
            with self.assertRaisesRegex(AssertionError, "past one pace window"):
                require_paced({"kind": "queued", "starts_in_seconds": seconds}, "peer 1")
        require_paced({"kind": "running", "members": []}, "peer 1")

    def test_one_window_is_the_longest_named_window_and_its_margin(self):
        # A full vault's longest window (vor-vault FULL_SHORTEST_SECONDS plus
        # SPREAD_SECONDS), the caller's one-second margin, rounding up.
        longest = (rust_constant(PACING, r"pub const FULL_SHORTEST_SECONDS: u64 = (\d+);")
                   + rust_constant(PACING, r"pub const SPREAD_SECONDS: u64 = (\d+);"))
        self.assertEqual(PACE_LONGEST_SECONDS, longest + 1 + 1)


class BankedDial(unittest.IsolatedAsyncioTestCase):
    async def dial(self, reports, step):
        clock = [100.0]
        peer = make_peer(4)
        peer.invoke = AsyncMock(side_effect=[home(sync=r) for r in reports])
        async def sleep(seconds):
            clock[0] += step
        with patch("run.time.monotonic", side_effect=lambda: clock[0]), \
             patch("run.asyncio.sleep", new=sleep), quiet():
            return await peer.press_sync(), peer

    async def test_a_banked_press_is_followed_until_it_dials(self):
        queued = {"kind": "queued", "starts_in_seconds": 30}
        report, peer = await self.dial([queued, queued, {"kind": "asking", "seconds": 0}], 10)
        self.assertEqual(report["kind"], "asking")
        self.assertEqual([c.args[0] for c in peer.invoke.await_args_list], ["sync", "list", "list"])

    async def test_a_banked_press_still_queued_after_its_countdown_fails(self):
        queued = {"kind": "queued", "starts_in_seconds": 30}
        with self.assertRaisesRegex(AssertionError, "did not dial"):
            await self.dial([queued] * 10, 30 + DIAL_SLACK_SECONDS)

    async def test_a_press_that_dials_at_once_is_not_followed(self):
        report, peer = await self.dial([{"kind": "running", "members": []}], 1)
        self.assertEqual(report["kind"], "running")
        self.assertEqual(peer.invoke.await_count, 1)


class FakeWorld(FakeVaultMixin):
    """A vault whose shared world places sources and names no bridges."""
    def __init__(self, peers):
        self.peers, self.labels = peers, []
        self.round = 0
        self.world = SimpleNamespace(run="run", write_source=self.write_source,
                                     tor_entry=self.tor_entry, command=None)

    async def until(self, label, probe, timeout=None, poll_seconds=None):
        for _ in range(50):
            result = await probe()
            if result:
                self.labels.append(label)
                return result
        raise TimeoutError(label)

    async def pull_all(self):
        pass

    async def write_source(self, peer, path, payload):
        return path

    def tor_entry(self, number):
        return {}


def file_directory(name, **fields):
    return home(**file_part(name, **fields))


def file_part(name, here="absent", jobs=(), auto_download=False, sharer="d1"):
    return {"toggles": {"auto_download": auto_download}, "file_jobs": list(jobs), "entries": [
        {"key": name, "revisions": ["f1"], "versions": [
            {"revision": "f1", "kind": "value",
             "files": [{"id": "shared-id", "name": "f.bin", "here": here, "from": sharer}]}]}]}


class Recorder:
    """A peer answering from a scripted table of handlers."""
    def __init__(self, number, handlers):
        self.number, self.handlers, self.calls = number, handlers, []

    async def invoke(self, kind, **fields):
        self.calls.append((kind, fields))
        answer = self.handlers[kind]
        result = answer(**fields) if callable(answer) else answer
        if isinstance(result, ApiError):
            raise result
        return result

    async def listed(self, shared):
        return vault_part(await self.invoke("list"), shared)

    async def row(self, name, versions=1):
        part = await self.listed(0)
        return next((r for r in part.get("entries", [])
                     if r["key"] == name and len(r["versions"]) == versions), None)

    async def finish_job(self, reply, expected_kind, vault):
        return {"kind": expected_kind, "path": "/saved"}

    def kinds(self):
        return [kind for kind, _ in self.calls]


class Convergence(unittest.IsolatedAsyncioTestCase):
    async def test_an_earlier_value_waits_for_its_replacement(self):
        values = iter(["earlier", "latest"])
        peer = Recorder(5, {
            "list": home(entries=[{"key": "k", "versions": [{"revision": "r"}]}]),
            "reveal": lambda **_: {"value": next(values)},
        })
        world = FakeWorld({5: peer})
        await require_converged(world, [5], "replacement", {"k": "latest"})
        self.assertEqual(peer.kinds().count("reveal"), 2)

    async def test_a_value_that_never_converges_still_fails(self):
        peer = Recorder(5, {
            "list": home(entries=[{"key": "k", "versions": [{"revision": "r"}]}]),
            "reveal": {"value": "wrong"},
        })
        with self.assertRaises(TimeoutError):
            await require_converged(FakeWorld({5: peer}), [5], "replacement", {"k": "latest"})


class ExplicitDownloads(unittest.IsolatedAsyncioTestCase):
    async def test_download_starts_only_when_pressed(self):
        peer = Recorder(1, {"list": file_directory("f"), "download": {"job": 3}})
        world = FakeWorld({1: peer})
        await press_download(world, 5, 1, "f")
        self.assertEqual(peer.kinds()[-1], "download")
        self.assertEqual(peer.calls[-1][1]["file"], "shared-id")

    async def test_a_file_stored_or_downloading_before_the_press_fails(self):
        cases = [file_directory("f", here="private"), file_directory("f", here="stored"), file_directory("f", auto_download=True),
                 file_directory("f", jobs=[{"name": "f", "direction": "receiving",
                                            "status": {"kind": "running"}}])]
        for directory in cases:
            peer = Recorder(1, {"list": directory, "download": {"job": 3}})
            with self.assertRaisesRegex(AssertionError, "before Download was pressed"):
                await press_download(FakeWorld({1: peer}), 5, 1, "f")
            self.assertNotIn("download", peer.kinds())

    async def test_unavailable_file_state_fails_the_press(self):
        peer = Recorder(1, {"list": file_directory("f", here="unknown"), "download": {"job": 3}})
        with self.assertRaisesRegex(AssertionError, "file state is unavailable"):
            await press_download(FakeWorld({1: peer}), 5, 1, "f")
        self.assertNotIn("download", peer.kinds())

    async def test_a_kept_download_resumes_without_another_press(self):
        digest = hashlib.sha256(b"x").hexdigest()
        shared = file_directory("f", here="private")
        private = file_part("Downloads/f.bin", here="stored")
        private["entries"][0]["versions"][0].update(revision="private-revision")
        private["entries"][0]["versions"][0]["files"][0]["id"] = "private-id"
        peer = Recorder(1, {"list": {**shared, "private": private},
                            "save_copy": {"job": 4}})
        world = FakeWorld({1: peer})
        async def command(*args, input=None):
            return f"{digest}  /saved".encode() if "sha256sum" in args else b""
        world.world.command = command
        await require_download(world, 5, 1, "f", digest, press=False)
        self.assertNotIn("download", peer.kinds())
        saved = next(fields for kind, fields in peer.calls if kind == "save_copy")
        self.assertEqual(saved["vault"], "private")
        self.assertEqual(saved["file"], "private-id")
        self.assertEqual(saved["revision"], "private-revision")
        # The member's pod stays in place from the press to the saved copy.
        self.assertEqual(world.kept, [(1,)])


def history_row(number, revision, current, replaced=(), missing=0):
    return {"number": number, "revision": revision, "author": "d5", "saved": 1, "kind": "value",
            "current": current, "replaced": list(replaced), "missing": missing, "clock": {}}


def listed(entries):
    """A `list` and a `history` answering from `entries`, each with its
    `history` and `removed`."""
    def history(key, vault):
        entry = next(entry for entry in entries() if entry["key"] == key)
        return {"kind": "history", "key": key, "versions": entry["history"],
                "removed": entry["removed"]}
    return lambda: {"entries": [{"key": entry["key"]} for entry in entries()]}, history


class History(unittest.IsolatedAsyncioTestCase):
    def peers(self, histories):
        peers = {}
        for n, rows in histories.items():
            listing, history = listed(lambda rows=rows: rows)
            peers[n] = Recorder(n, {"list": lambda listing=listing: home(**listing()), "history": history})
        return peers

    async def test_members_agree_only_on_identical_complete_histories(self):
        entry = {"key": "k", "removed": 0, "history": [history_row(1, "a", True)]}
        world = FakeWorld(self.peers({5: [entry], 6: [entry]}))
        kept = await require_same_history(world, (5, 6), "agreed")
        self.assertEqual(kept, {"k": ([history_row(1, "a", True)], 0)})
        for other in ({**entry, "removed": 1},
                      {**entry, "history": [{**history_row(1, "a", True), "kind": "file"}]},
                      {**entry, "history": [history_row(1, "a", True, missing=1)]}):
            world = FakeWorld(self.peers({5: [entry], 6: [other]}))
            with self.assertRaises(TimeoutError):
                await require_same_history(world, (5, 6), "agreed")

    async def test_owner_prunes_and_every_member_follows(self):
        group = (5, 6, 1, 7, 0)
        state = {"removed": set(), "limit": None}
        full = [history_row(1, "r1", False), history_row(2, "r2", False, [1]),
                history_row(3, "r3", False, [1]), history_row(4, "r4", True, [2, 3])]
        def listing():
            gone = set(state["removed"])
            if state["limit"]:
                gone |= {r["revision"] for r in full if not r["current"]}
            rows = [{**r, "replaced": [None if full[p - 1]["revision"] in gone else p
                                       for p in r["replaced"]]}
                    for r in full if r["revision"] not in gone]
            return [{"key": "group-0-secret", "history": rows, "removed": len(gone)}]
        entries, history = listed(listing)
        def directory():
            kept = {"kind": "at_most", "limit": 1} if state["limit"] else {"kind": "all"}
            return home(versions_kept=kept, **entries())
        def reveal(revision, field, vault):
            if revision in state["removed"]:
                return ApiError(0, "reveal", REVISION_NOT_FOUND)
            return {"value": "initial"}
        def remove(key, revisions, vault):
            state["removed"].update(revisions)
            return {}
        def limit(limit, vault):
            state["limit"] = limit
            return {}
        refuse = ApiError(0, "remove_versions", OWNER_APPROVAL)
        peers = {n: Recorder(n, {"list": directory, "history": history, "reveal": reveal,
                                 "remove_versions": remove if n == 5 else refuse,
                                 "set_version_limit": limit}) for n in group}
        for peer in peers.values():
            peer.rejects_revision = lambda revision, p=peer: Peer.rejects_revision(p, revision)
        world = FakeWorld(peers)
        with quiet():
            await prune_history(world, group, 0)
        self.assertEqual(peers[5].calls[peers[5].kinds().index("remove_versions")],
                         ("remove_versions", {"vault": {"shared": 0}, "key": "group-0-secret",
                                              "revisions": ["r1"]}))
        self.assertLess(peers[5].kinds().index("remove_versions"),
                        peers[5].kinds().index("set_version_limit"))
        self.assertIn(("set_version_limit", {"vault": {"shared": 0}, "limit": 1}), peers[5].calls)
        for number in group[1:]:
            self.assertEqual(peers[number].kinds().count("remove_versions"), 1)

    async def test_a_secret_without_its_four_seeded_versions_fails(self):
        entry = {"key": "group-0-secret", "removed": 0, "history": [history_row(1, "a", True)]}
        world = FakeWorld(self.peers({n: [entry] for n in GROUP}))
        with self.assertRaisesRegex(AssertionError, "four seeded versions"):
            await prune_history(world, GROUP, 0)


class AccessLevels(unittest.IsolatedAsyncioTestCase):
    def world(self, overrides=None):
        group = (5, 6, 1, 7, 0)
        secret = {"key": "group-0-secret", "revisions": ["s1"],
                  "versions": [{"revision": "s1", "kind": "value"}]}
        own = {"value": None, "revisions": []}
        def listing():
            entries = [secret]
            if own["value"]:
                entries.append({"key": "group-0-contributed", "revisions": own["revisions"],
                                "versions": [{"revision": own["revisions"][0], "kind": "value"}]})
            return home(entries=entries)
        def history(key, vault):
            return {"kind": "history", "key": key, "removed": 0,
                    "versions": [{"revision": "c1", "current": False},
                                 {"revision": own["revisions"][0], "current": True}]}
        def contributor_write(key, value, expected, vault):
            if key == "group-0-secret":
                return ApiError(1, "set_value", OTHERS_VERSION_REFUSAL)
            own["value"], own["revisions"] = value, ["c2" if expected else "c1"]
            return {}
        def reveal(revision, field, vault):
            text = next(f["value"] for f in own["value"]["fields"] if f["name"] == field) if revision.startswith("c") else "initial"
            return {"value": text}
        reader_refusal = ApiError(6, "write", READ_ONLY_REFUSAL)
        handlers = {
            6: {"set_value": reader_refusal, "delete": reader_refusal,
                "share": ApiError(6, "share", OWNER_INVITES),
                "set_version_limit": ApiError(6, "limit", OWNER_APPROVAL)},
            1: {"set_value": contributor_write,
                "delete": ApiError(1, "delete", OTHERS_VERSION_REFUSAL),
                "share": ApiError(1, "share", OWNER_INVITES),
                "set_version_limit": ApiError(1, "limit", OWNER_APPROVAL),
                "remove_versions": ApiError(1, "remove", OWNER_APPROVAL)},
            7: {"share": ApiError(7, "share", OWNER_INVITES),
                "set_version_limit": ApiError(7, "limit", OWNER_APPROVAL)},
        }
        for number, changes in (overrides or {}).items():
            handlers[number].update(changes)
        peers = {n: Recorder(n, {"list": listing, "history": history, "reveal": reveal,
                                 **handlers.get(n, {})})
                 for n in group}
        world = FakeWorld(peers)
        plan = MemberPlan(levels=((7, READ_WRITE), (6, "read_only"), (1, "contributor"),
                                  (0, READ_WRITE)))
        return world, group, plan, peers

    async def test_each_level_is_refused_what_it_forbids_and_keeps_what_it_allows(self):
        world, group, plan, peers = self.world()
        with quiet():
            await require_access_levels(world, group, 0, plan)
        # Refused on the owner's entry, then its own entry added and edited.
        self.assertEqual(peers[1].kinds().count("set_value"), 3)
        self.assertIn("contributor's own edit on member 0", world.labels)

    async def test_a_reader_whose_write_is_accepted_fails(self):
        world, group, plan, _ = self.world({6: {"set_value": {}}})
        with quiet(), self.assertRaisesRegex(AssertionError, "reader 6 adds an entry: accepted"):
            await require_access_levels(world, group, 0, plan)

    async def test_a_refusal_for_another_reason_fails(self):
        world, group, plan, _ = self.world({1: {"delete": ApiError(1, "delete", READ_ONLY_REFUSAL)}})
        with quiet(), self.assertRaisesRegex(AssertionError, "another reason"):
            await require_access_levels(world, group, 0, plan)


def membership(local, members, invitations=()):
    return {"membership": {"local": local, "members": members, "invitations": list(invitations)}}


def member(device, role, code="1111", status="unverified"):
    return {"device": device, "role": role, "verification": {"code": code, "status": status}}


class HeldJoin(unittest.IsolatedAsyncioTestCase):
    async def test_admission_carries_the_level_and_holds_before_sharing(self):
        world = FakeWorld({})
        world.round = 2
        invitations = iter([[], [{"invitation": "new", "ready": True}]])
        owner = Recorder(5, {"set_value": {}, "share": {"invitation": "synthetic"},
                            "members": lambda **_: membership("owner", [], next(invitations))})
        joiner = Recorder(1, {"create": {"kind": "directory", "status": "open", "shared": []},
                              "join": home(connectivity=CONNECTING)})
        joiner.network_ready = joiner.member = joiner.ready = AsyncMock(return_value=True)
        with patch("run.verify_held_join", new_callable=AsyncMock) as held, \
             patch("run.require_admitted", new_callable=AsyncMock) as admitted:
            await admit(world, owner, joiner, "password", "contributor", exercise_hold=True)
        self.assertEqual(world.kept, [(1, 5)])
        self.assertEqual(owner.calls, [("set_value", {"vault": {"shared": 0}, "key": held_key(2),
                                                      "value": document(value="before verification"), "expected": []}),
                                       ("members", {"shared": 0}),
                                       ("share", {"shared": 0, "access": "contributor"}),
                                       ("members", {"shared": 0})])
        held.assert_awaited_once_with(world, owner, joiner, exercise_hold=True)
        admitted.assert_awaited_once_with(owner, joiner, "contributor", verified=True)

    def held_world(self, joining_states, owner_code="2222"):
        states = iter(joining_states)
        last = {}
        def listing():
            last["state"] = next(states, last.get("state"))
            return home(**last["state"])
        joiner = Recorder(1, {"list": listing, "reveal": ApiError(1, "reveal", JOIN_PENDING)})
        owner = Recorder(5, {"members": membership("d5", [], [{"invitation": "i", "held": {
            "device": "d1", "code": owner_code}}]), "mark_verified": {},
            "list": home(entries=[{"key": held_key(0), "versions": [{"revision": "h1"}]}])})
        return FakeWorld({}), owner, joiner

    async def run_hold(self, world, owner, joiner):
        clock = [0.0]
        async def sleep(seconds):
            clock[0] += seconds
        with patch("run.time.monotonic", side_effect=lambda: clock[0]), \
             patch("run.asyncio.sleep", new=sleep), quiet():
            await verify_held_join(world, owner, joiner)

    async def test_a_held_joiner_reaches_nothing_until_the_owner_marks_its_code(self):
        waiting = {"status": "joining", "sync": {"kind": "awaiting_verification", "seconds": 1},
                   "join_code": "2222"}
        world, owner, joiner = self.held_world([{"status": "joining", "sync": {"kind": "asking"},
                                                 "join_code": "2222"}, waiting])
        await self.run_hold(world, owner, joiner)
        self.assertEqual(owner.calls[-1], ("mark_verified", {"shared": 0, "device": "d1"}))
        reveals = joiner.kinds().count("reveal")
        self.assertGreaterEqual(reveals, VERIFICATION_HOLD_SECONDS // 4)

    async def test_content_before_verification_fails(self):
        waiting = {"status": "joining", "sync": {"kind": "awaiting_verification", "seconds": 1},
                   "join_code": "2222"}
        entered = {"status": "unlocked", "sync": {"kind": "running"}, "entries": []}
        world, owner, joiner = self.held_world([waiting, waiting, entered])
        with self.assertRaisesRegex(AssertionError, "before its join code was verified"):
            await self.run_hold(world, owner, joiner)
        self.assertNotIn("mark_verified", owner.kinds())

    async def test_a_different_code_on_the_owner_fails(self):
        waiting = {"status": "joining", "sync": {"kind": "awaiting_verification", "seconds": 1},
                   "join_code": "2222"}
        world, owner, joiner = self.held_world([waiting], owner_code="3333")
        with self.assertRaisesRegex(AssertionError, "another join code"):
            await self.run_hold(world, owner, joiner)

    async def test_both_devices_show_one_code_and_the_invited_level(self):
        owner = Recorder(5, {"members": membership("d5", [member("d5", "admin"),
                                                          member("d1", "read_only", status="verified")])})
        joiner = Recorder(1, {"members": membership("d1", [member("d5", "admin"), member("d1", "read_only")]),
                              "list": home(role="read_only")})
        await require_admitted(owner, joiner, "read_only", verified=True)
        with self.assertRaisesRegex(AssertionError, "marks differ"):
            await require_admitted(owner, joiner, "read_only", verified=False)
        with self.assertRaisesRegex(AssertionError, "invited as contributor"):
            await require_admitted(owner, joiner, "contributor", verified=True)
        joiner.handlers["members"] = membership("d1", [member("d5", "admin", code="9999")])
        with self.assertRaisesRegex(AssertionError, "different join codes"):
            await require_admitted(owner, joiner, "read_only", verified=True)


if __name__ == "__main__":
    unittest.main()
