"""Shared fixtures for the orchestration tests: a world, a vault, a session,
a campaign's egress policy, and the replies and checks its fakes give."""
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from egress import BridgeEndpoint, CampaignPolicy, Endpoint, Obfs4Bridge, compose_policy
from faults import bridge_plan, vault_groups
from run import Peer, Vault, World

GROUP = (5, 6, 1, 7, 0)

# A pod listing after one client's pod was recreated and is ready again.
RECREATED = json.dumps({"items": [{"metadata": {"name": "peer-2", "uid": "replacement"},
    "status": {"conditions": [{"type": "Ready", "status": "True"}]}}]}).encode()

NOW = datetime(2020, 1, 1, 23, tzinfo=timezone.utc)
FINGERPRINT = '316E643333645F6D79216558614D3931657A5F5F'
OTHER_FINGERPRINT = 'A' * 40
CERT = 'YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg'
RELAY = Endpoint('46.232.251.183', 9001)


def relays():
    return dict(valid_after='2020-01-01 22:00:00.0+00:00',
                valid_until='2020-01-02 01:00:00.0+00:00',
                fresh_until='2020-01-02 00:00:00.0+00:00',
                consensuses=[dict(valid_after='2020-01-01 22:00:00.0+00:00',
                                  fresh_until='2020-01-02 00:00:00.0+00:00',
                                  valid_until='2020-01-02 01:00:00.0+00:00', sha256='a' * 64)],
                fallbacks_sha256='b' * 64,
                tor_endpoints=[dict(address=RELAY.address, port=RELAY.port)])


def two_bridges():
    return (Obfs4Bridge(BridgeEndpoint('10.96.0.20', 443), FINGERPRINT, CERT),
            Obfs4Bridge(BridgeEndpoint('10.96.0.21', 443), OTHER_FINGERPRINT, CERT))


def policy_document(bridged=(1, 4), bridges=None):
    return compose_policy(relays(), two_bridges() if bridges is None else bridges, bridged)


def policy(bridged=(1, 4)):
    return CampaignPolicy.decode(policy_document(bridged), NOW)


def planned_policy(seed):
    return policy(bridge_plan(seed, vault_groups(seed)).bridged)


def home(**part):
    """An open home's directory holding one shared vault, number 0, whose
    part of the directory is `part`."""
    return {"kind": "directory", "status": "open", "shared": [{"shared": 0, **part}]}


def synthetic_reply(kind, **_):
    """What the campaign reads of each reply: a new or opened vault is
    offline, and a joined or online one is connecting."""
    if kind == 'members':
        return {'membership': {'invitations': []}}
    offline = kind in ('create', 'create_shared', 'open')
    return {'invitation': 'synthetic', **home(sync={'kind': 'idle'},
            connectivity={'kind': 'offline'} if offline else {'kind': 'connecting', 'step': 'tor'})}


async def recorded_until(vault, *args, **kwargs):
    """Every vault's waits, recorded on its world."""
    return await vault.world.until(*args, **kwargs)


@contextmanager
def admission_checks():
    """The campaign's admission checks read real membership replies. With
    the vault's checks stubbed out, its seeded fault steps never run."""
    with patch('run.require_admitted', new_callable=AsyncMock), \
         patch('run.verify_held_join', new_callable=AsyncMock), \
         patch.object(Vault, 'until', new=recorded_until), \
         patch.object(Vault, 'require_performed'):
        yield


def make_world(timeout=1, kubectl=None):
    world = World(SimpleNamespace(kubeconfig="synthetic", timeout=timeout))
    if kubectl is not None:
        world.kubectl = kubectl
    return world


def make_vault(world=None, number=0, group=GROUP, plan=None, password="pw"):
    return Vault(world or make_world(), number, group, plan, password)


def make_peer(number, vault=None, kubectl=None):
    return Peer(vault or make_vault(make_world(kubectl=kubectl)), number)


def campaign_args(seed, directory, parallel=0):
    """What `scenario` reads from its command line."""
    return SimpleNamespace(kubeconfig="synthetic", timeout=1, seed=seed, parallel=parallel,
                           summary=f"{directory}/summary.json")


def fake_session(number, invoke, **fields):
    """A vault's process on one client, answering every request with `invoke`."""
    defaults = dict(attach=AsyncMock(), process=None, opened=False,
                    ready=AsyncMock(return_value=True), member=AsyncMock(),
                    network_ready=AsyncMock(), close=AsyncMock())
    return SimpleNamespace(number=number, invoke=invoke, **{**defaults, **fields})


class FakeVaultMixin:
    """What a fake vault offers the flows beside its peers and waits."""
    def enter(self, phase):
        self.phases = getattr(self, "phases", []) + [phase]

    def perform(self, step):
        self.performed = getattr(self, "performed", []) + [step]

    @asynccontextmanager
    async def keep(self, *numbers):
        self.kept = getattr(self, "kept", []) + [tuple(sorted(set(numbers)))]
        yield
