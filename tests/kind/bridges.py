#!/usr/bin/env python3
"""The Kind campaign's in-cluster obfs4 bridges and the egress policy that uses them.

Each bridge (`bridges.yaml`) is upstream Tor with lyrebird, publishing nothing,
behind its own ClusterIP Service. Its line is read from the bridge's own files
and the Service address, which stay the same while the bridge is scaled down
and back up on its retained volume.

Campaign preparation, in order:

    kubectl apply -f tests/kind/bridges.yaml
    kubectl -n vor-chaos rollout status statefulset/bridge
    python3 tests/kind/egress.py prepare --cache ... --fallbacks ... --output relays.json
    python3 tests/kind/bridges.py compose --kubeconfig K --relays relays.json \\
        --seed S --output policy.json
    python3 tests/kind/egress.py render --manifest policy.json \\
        --workload tests/kind/peers.yaml | kubectl apply --server-side -f -
    python3 tests/kind/run.py --kubeconfig K --seed S --summary kind-summary.json

The egress ConfigMap holds every relay of the consensus, larger than the
annotation a client-side apply records, so the workload is applied server-side.

The seed chooses the bridged clients (`faults.bridge_plan`), so the policy and
the campaign use the same seed; `run.py` refuses a policy rendered for another.
"""
import argparse
import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import re

from egress import BridgeEndpoint, CampaignPolicy, Obfs4Bridge, compose_policy
from faults import bridge_plan, vault_groups

BRIDGE_DATA = '/var/lib/tor'
FINGERPRINT_FILE = f'{BRIDGE_DATA}/fingerprint'
BRIDGELINE_FILE = f'{BRIDGE_DATA}/pt_state/obfs4_bridgeline.txt'
BRIDGE_PORT_NAME = 'obfs4'


def bridge_identity(service, fingerprint_text, bridgeline_text):
    """One bridge from its Service and the identity files Tor and lyrebird wrote."""
    spec = service['spec']
    ports = [port['port'] for port in spec.get('ports', []) if port.get('name') == BRIDGE_PORT_NAME]
    if len(ports) != 1:
        raise ValueError(f'bridge service needs exactly one {BRIDGE_PORT_NAME} port')
    endpoint = BridgeEndpoint(spec.get('clusterIP'), ports[0])
    fingerprint = re.fullmatch(r'\S+ ([0-9A-F]{40})\n?', fingerprint_text)
    if fingerprint is None:
        raise ValueError('invalid bridge fingerprint file')
    lines = [line for line in bridgeline_text.splitlines() if line and not line.startswith('#')]
    if len(lines) != 1:
        raise ValueError('bridge line file must hold exactly one bridge line')
    cert = re.fullmatch(r'Bridge obfs4 <IP ADDRESS>:<PORT> <FINGERPRINT> '
                        r'cert=([A-Za-z0-9+/]{70}) iat-mode=0', lines[0])
    if cert is None:
        raise ValueError('bridge line is not an iat-mode=0 obfs4 line')
    return Obfs4Bridge(endpoint, fingerprint[1], cert[1])


async def collect(command):
    """Every running bridge, in StatefulSet order, through `command` (kubectl)."""
    workload = json.loads(await command('get', 'statefulset', 'bridge', '-o', 'json'))
    count = workload['spec'].get('replicas')
    if type(count) is not int or count < 1:
        raise ValueError('the campaign needs at least one bridge')
    bridges = []
    for number in range(count):
        name = f'bridge-{number}'
        service = json.loads(await command('get', 'service', name, '-o', 'json'))
        fingerprint = await command('exec', name, '-c', 'tor', '--', 'cat', FINGERPRINT_FILE)
        line = await command('exec', name, '-c', 'tor', '--', 'cat', BRIDGELINE_FILE)
        bridges.append(bridge_identity(service, fingerprint.decode(), line.decode()))
    return tuple(bridges)


async def compose(args):
    # run.py imports this module; its kubectl runner is imported only here.
    from run import World
    bridges = await collect(World(args).command)
    plan = bridge_plan(args.seed, vault_groups(args.seed))
    document = compose_policy(json.loads(args.relays.read_text()), bridges, plan.bridged)
    now = datetime.now(timezone.utc)
    CampaignPolicy.decode(document, now).relays.require_fresh(now)
    args.output.write_text(json.dumps(document, sort_keys=True) + '\n')
    # Endpoints and the plan only: bridge certificates stay in the policy file.
    print(json.dumps({'bridges': [b.endpoint.address + ':' + str(b.endpoint.port) for b in bridges],
                      'plan': plan.record()}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    composing = commands.add_parser('compose')
    composing.add_argument('--kubeconfig', required=True)
    composing.add_argument('--relays', type=Path, required=True)
    composing.add_argument('--seed', type=int, required=True)
    composing.add_argument('--output', type=Path, required=True)
    composing.add_argument('--timeout', type=int, default=90)
    asyncio.run(compose(parser.parse_args()))
