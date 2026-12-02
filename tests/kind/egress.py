"""Inputs for the existing Kind campaign's deny-by-default egress wrapper.

Read only an Arti-accepted public consensus and the in-cluster bridges' public
lines, never application or Tor identity state. The preparation host supplies
this policy before restricted pods start. Each pod allows either the public
relays or, when the campaign gives it bridges, only those bridges.
"""
import argparse
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import socket
import subprocess

COUNTERS = ('app_dns', 'app_other', 'app_tor', 'probe_dns', 'probe_other', 'probe_tor', 'unattributed_other')
DENIAL_SOURCES = ('denied', 'unattributed')
DENIAL_SETS = tuple(f'{source}_{kind}{version}' for source in DENIAL_SOURCES
                    for kind in ('addr', 'port') for version in (4, 6))


@dataclass(frozen=True)
class EgressCounters:
    values: tuple

    @classmethod
    def decode(cls, document):
        found = {}
        for item in document['nftables']:
            counter = item.get('counter')
            if counter is None or counter.get('family') != 'inet' or counter.get('table') != 'vor_egress':
                continue
            name, value = counter['name'], counter['packets']
            if name not in COUNTERS or name in found or type(value) is not int or value < 0:
                raise ValueError('invalid egress counter')
            found[name] = value
        if set(found) != set(COUNTERS):
            raise ValueError('missing egress counters')
        return cls(tuple(found[name] for name in COUNTERS))

    def require_clean(self):
        if self.values[0] or self.values[1]:
            raise ValueError(f'application attempted denied egress: dns={self.values[0]}, other={self.values[1]}')

    def require_probes(self):
        if self.values[3] < 4 or self.values[4] < 2:
            raise ValueError('negative egress probes did not hit the firewall')

    def require_monotonic(self, previous):
        if any(current < old for current, old in zip(self.values, previous.values)):
            raise ValueError('egress counters decreased within a pod lifetime')

    def record(self):
        return dict(zip(COUNTERS, self.values))


def firewall_batches(endpoints):
    """Install a bounded netlink transaction at a time, denying until complete.

    Constant sets are populated before any rule references them. The application
    starts only after the complete policy and negative probes succeed.
    """
    endpoints = sorted(set(endpoints))
    if not endpoints:
        raise ValueError('empty Tor allowlist')
    sets = [f'set tor{version} {{ type ipv{version}_addr . inet_service; flags constant; }}'
            for version in (4,6)]
    for source in DENIAL_SOURCES:
        for version in (4,6):
            sets.extend([
                f'set {source}_addr{version} {{ type ipv{version}_addr . inet_proto; flags dynamic; size 256; }}',
                f'set {source}_port{version} {{ type ipv{version}_addr . inet_proto . inet_service; flags dynamic; size 256; }}',
            ])
    yield '\n'.join(['create table inet vor_egress', 'table inet vor_egress {', *sets,
        *(f'counter {name} {{ }}' for name in COUNTERS),
        'chain output { type filter hook output priority 0; policy drop; }', '}'])
    for version in (4,6):
        values = [f'{entry.address} . {entry.port}' for entry in endpoints
                  if ipaddress.ip_address(entry.address).version == version]
        for start in range(0,len(values),256):
            yield f'add element inet vor_egress tor{version} {{ ' + ', '.join(values[start:start+256]) + ' }'
    chains = []
    for owner in ('app', 'probe'):
        denial = 'jump record_denied' if owner == 'app' else 'reject with icmpx type admin-prohibited'
        chains.append(f'''chain {owner}_egress {{
            oifname "lo" meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} counter name {owner}_dns {denial}
            oifname "lo" accept
            ip daddr . tcp dport @tor4 counter name {owner}_tor accept
            ip6 daddr . tcp dport @tor6 counter name {owner}_tor accept
            meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} counter name {owner}_dns {denial}
            counter name {owner}_other {denial}
        }}''')
    recorders = []
    for source in DENIAL_SOURCES:
        recorders.append(f'''chain record_{source} {{
            meta nfproto ipv4 update @{source}_addr4 {{ ip daddr . meta l4proto }}
            meta nfproto ipv6 update @{source}_addr6 {{ ip6 daddr . meta l4proto }}
            meta nfproto ipv4 meta l4proto {{ tcp, udp }} update @{source}_port4 {{ ip daddr . meta l4proto . th dport }}
            meta nfproto ipv6 meta l4proto {{ tcp, udp }} update @{source}_port6 {{ ip6 daddr . meta l4proto . th dport }}
            reject with icmpx type admin-prohibited
        }}''')
    yield '\n'.join(['table inet vor_egress {', *recorders, *chains,
        '''chain output {
            meta skuid 0 jump probe_egress
            meta skuid 10001 jump app_egress
            counter name unattributed_other jump record_unattributed
        }''', '}'])


@dataclass(frozen=True, order=True)
class Endpoint:
    address: str
    port: int

    def __post_init__(self):
        address = ipaddress.ip_address(self.address)
        if not address.is_global or address.is_multicast or type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError('relay endpoint must be a public IP and a nonzero port')
        object.__setattr__(self, 'address', str(address))

    @classmethod
    def parse(cls, text):
        pattern = r'\[([0-9a-fA-F:]+)\]:([0-9]+)' if text.startswith('[') else r'([0-9.]+):([0-9]+)'
        match = re.fullmatch(pattern, text)
        if match is None:
            raise ValueError('invalid relay socket address')
        endpoint = cls(match[1], int(match[2]))
        if (ipaddress.ip_address(endpoint.address).version == 6) != text.startswith('['):
            raise ValueError('IPv6 endpoints require exactly one bracket pair')
        return endpoint


# Kubernetes service and pod addresses. Documentation ranges such as the
# negative-probe target are outside them.
CLUSTER_NETWORKS = tuple(ipaddress.ip_network(network) for network in
                         ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'))


@dataclass(frozen=True, order=True)
class BridgeEndpoint:
    """An in-cluster bridge's service address: the only egress a bridged pod has."""
    address: str
    port: int

    def __post_init__(self):
        try:
            address = ipaddress.ip_address(self.address)
        except ValueError as error:
            raise ValueError('bridge endpoint must be an IP address') from error
        if not any(address in network for network in CLUSTER_NETWORKS):
            raise ValueError('bridge endpoint must be an in-cluster unicast address')
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError('bridge endpoint needs a nonzero port')
        object.__setattr__(self, 'address', str(address))


@dataclass(frozen=True)
class Obfs4Bridge:
    """One in-cluster obfs4 bridge, as a bridged client is given it."""
    endpoint: BridgeEndpoint
    fingerprint: str
    cert: str

    def __post_init__(self):
        if not isinstance(self.endpoint, BridgeEndpoint):
            raise ValueError('invalid bridge endpoint')
        if not isinstance(self.fingerprint, str) or not re.fullmatch('[0-9A-F]{40}', self.fingerprint):
            raise ValueError('invalid bridge fingerprint')
        if not isinstance(self.cert, str) or not re.fullmatch('[A-Za-z0-9+/]{70}', self.cert):
            raise ValueError('invalid obfs4 certificate')

    @classmethod
    def decode(cls, item):
        if not isinstance(item, dict) or set(item) != {'address', 'port', 'fingerprint', 'cert'}:
            raise ValueError('invalid bridge fields')
        return cls(BridgeEndpoint(item['address'], item['port']), item['fingerprint'], item['cert'])

    def record(self):
        return {'address': self.endpoint.address, 'port': self.endpoint.port,
                'fingerprint': self.fingerprint, 'cert': self.cert}

    def line(self):
        address = self.endpoint.address
        if ipaddress.ip_address(address).version == 6:
            address = f'[{address}]'
        return f'obfs4 {address}:{self.endpoint.port} {self.fingerprint} cert={self.cert} iat-mode=0'


TIME_FORMAT = '%Y-%m-%d %H:%M:%S.%f%z'
# tor-dircommon 0.48 DirTolerance (proposal 212). A correct Arti client may
# select a relay from an accepted consensus for three days after nominal expiry.
# This affects allowed relay endpoints, not campaign freshness or its deadline.
POST_VALID_TOLERANCE = timedelta(days=3)


def consensus_window(item):
    """Decode one recorded consensus: its validity interval, checked."""
    if not isinstance(item, dict) or set(item) != {'valid_after', 'fresh_until', 'valid_until', 'sha256'}:
        raise ValueError('invalid consensus record fields')
    if not isinstance(item['sha256'], str) or not re.fullmatch('[0-9a-f]{64}', item['sha256']):
        raise ValueError('invalid egress source digest')
    try:
        after, fresh, until = (datetime.strptime(item[field], TIME_FORMAT)
                               for field in ('valid_after', 'fresh_until', 'valid_until'))
    except (TypeError, ValueError) as error:
        raise ValueError('invalid consensus validity') from error
    if not after < fresh <= until:
        raise ValueError('invalid egress freshness interval')
    return after, fresh, until


def union_window(windows):
    return (min(w[0] for w in windows), max(w[1] for w in windows), max(w[2] for w in windows))


@dataclass(frozen=True)
class EgressManifest:
    endpoints: tuple
    valid_until: datetime
    fresh_until: datetime
    digest: str

    @classmethod
    def decode(cls, document, now):
        required = {'valid_after', 'valid_until', 'fresh_until', 'consensuses',
                    'fallbacks_sha256', 'tor_endpoints'}
        if not isinstance(document, dict) or set(document) != required:
            raise ValueError('invalid egress manifest fields')
        if (not isinstance(document['fallbacks_sha256'], str)
                or not re.fullmatch('[0-9a-f]{64}', document['fallbacks_sha256'])):
            raise ValueError('invalid egress source digest')
        records = document['consensuses']
        if not isinstance(records, list) or not records:
            raise ValueError('manifest names no consensus')
        windows = [consensus_window(item) for item in records]
        if len({item['sha256'] for item in records}) != len(records):
            raise ValueError('duplicate consensus record')
        try:
            after, fresh, until = (datetime.strptime(document[field], TIME_FORMAT)
                                   for field in ('valid_after', 'fresh_until', 'valid_until'))
            # The policy window is exactly the union of its consensuses' validity.
            if (after, fresh, until) != union_window(windows):
                raise ValueError('manifest window differs from its consensuses')
            if not after <= now < until:
                raise ValueError('egress manifest is not currently valid')
            if not isinstance(document['tor_endpoints'], list):
                raise ValueError('invalid endpoint collection')
            endpoints = []
            for item in document['tor_endpoints']:
                if not isinstance(item, dict) or set(item) != {'address','port'}:
                    raise ValueError('invalid endpoint fields')
                endpoints.append(Endpoint(item['address'], item['port']))
        except (TypeError, KeyError) as error:
            raise ValueError('invalid egress manifest') from error
        if not endpoints or len(set(endpoints)) != len(endpoints):
            raise ValueError('empty or duplicate egress endpoints')
        digest = hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest()
        return cls(tuple(sorted(endpoints)), until, fresh, digest)

    def require_fresh(self, now):
        if now >= self.fresh_until:
            raise ValueError('Tor consensus is valid but no longer fresh; refresh before starting a campaign')


@dataclass(frozen=True)
class CampaignPolicy:
    """Every pod's egress: the relay manifest, the bridges, and who uses them.

    A bridged client's allowlist is exactly the bridge endpoints; every other
    client's is exactly the relay manifest's.
    """
    relays: EgressManifest
    bridges: tuple
    bridged: frozenset
    digest: str

    @classmethod
    def decode(cls, document, now):
        if not isinstance(document, dict) or set(document) != {'relays', 'bridges', 'bridged_peers'}:
            raise ValueError('invalid egress policy fields')
        relays = EgressManifest.decode(document['relays'], now)
        if not isinstance(document['bridges'], list) or not isinstance(document['bridged_peers'], list):
            raise ValueError('invalid egress policy collections')
        bridges = tuple(Obfs4Bridge.decode(item) for item in document['bridges'])
        if (len({b.endpoint for b in bridges}) != len(bridges)
                or len({b.fingerprint for b in bridges}) != len(bridges)):
            raise ValueError('duplicate bridge')
        bridged = document['bridged_peers']
        if any(type(peer) is not int or peer < 0 for peer in bridged) or bridged != sorted(set(bridged)):
            raise ValueError('bridged clients must be distinct, sorted client numbers')
        if bridged and not bridges:
            raise ValueError('bridged clients need bridges')
        digest = hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest()
        return cls(relays, bridges, frozenset(bridged), digest)

    def entry(self, peer):
        return 'bridges' if peer in self.bridged else 'relays'

    def allowlist(self, peer):
        if peer in self.bridged:
            return tuple(bridge.endpoint for bridge in self.bridges)
        return self.relays.endpoints

    def bridge_lines(self):
        return '\n'.join(bridge.line() for bridge in self.bridges)


def compose_policy(relays, bridges, bridged):
    """The policy document for a relay manifest, the bridges, and the bridged clients."""
    return {'relays': relays, 'bridges': [bridge.record() for bridge in bridges],
            'bridged_peers': sorted(bridged)}


# The pod's own name, from the downward API; never chosen by the inspector.
POD_NAME_ENV = 'POD_NAME'


def pod_peer(name):
    match = re.fullmatch('peer-(0|[1-9][0-9]*)', name)
    if match is None:
        raise ValueError('egress policy runs only in a client pod')
    return int(match[1])


class EgressLedger:
    """Evidence belongs to pod lifetimes, never merely reusable StatefulSet names."""
    def __init__(self):
        self.active = {}
        self.retired = set()

    def observe(self, peer, uid, policy, counters):
        if not uid or uid in self.retired:
            raise ValueError('invalid pod lifetime')
        previous = self.active.get(peer)
        if previous is not None:
            old_uid, old_policy, old_counters = previous
            if uid != old_uid:
                raise ValueError('pod lifetime changed without final inspection')
            if policy != old_policy:
                raise ValueError('egress policy changed within pod lifetime')
            counters.require_monotonic(old_counters)
        counters.require_clean()
        counters.require_probes()
        self.active[peer] = (uid, policy, counters)

    def retire(self, peer, uid):
        if peer not in self.active or self.active[peer][0] != uid:
            raise ValueError('cannot retire an unobserved pod lifetime')
        self.retired.add(uid)
        del self.active[peer]


def relay_endpoints(consensus, fallbacks):
    endpoints = set()
    for line in consensus.splitlines():
        fields = line.split()
        if fields and fields[0] == 'r':
            # Both network-status flavors end in IPv4, ORPort, DirPort.
            if len(fields) not in (8, 9):
                raise ValueError('invalid relay record')
            endpoints.add(Endpoint(fields[-3], int(fields[-2])))
        elif fields and fields[0] == 'a':
            if len(fields) != 2:
                raise ValueError('invalid alternate relay address')
            endpoints.add(Endpoint.parse(fields[1]))
    if not endpoints:
        raise ValueError('consensus has no relay endpoints')
    bootstrap = {Endpoint.parse(value) for value in re.findall(r'"([^"\n]+:[0-9]+)"', fallbacks)}
    if not bootstrap:
        raise ValueError('pinned Arti fallback list has no endpoints')
    return sorted(endpoints | bootstrap)


def accepted_consensuses(cache, now):
    """Accepted past/current consensuses still within Arti's expiry tolerance."""
    cache = cache.resolve()
    with sqlite3.connect(f'file:{cache}/dir.sqlite3?mode=ro', uri=True) as database:
        rows = database.execute('''SELECT valid_after, valid_until, filename
            FROM Consensuses JOIN ExtDocs USING(digest)
            WHERE pending=0 AND flavor='microdesc' ''').fetchall()
    for after, until, filename in rows:
        if not datetime.strptime(after, TIME_FORMAT) <= now < datetime.strptime(until, TIME_FORMAT) + POST_VALID_TOLERANCE:
            continue
        if Path(filename).name != filename:
            raise ValueError('invalid consensus filename')
        text = (cache / 'dir_blobs' / filename).read_bytes()
        fresh_lines = re.findall(r'^fresh-until (.+)$', text.decode(), re.MULTILINE)
        if len(fresh_lines) != 1:
            raise ValueError('missing or ambiguous consensus freshness')
        fresh = datetime.strptime(fresh_lines[0], '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
        record = {'valid_after': after, 'valid_until': until,
                  'fresh_until': fresh.isoformat(sep=' ', timespec='microseconds'),
                  'sha256': hashlib.sha256(text).hexdigest()}
        consensus_window(record)
        yield record, text.decode()


def prepare(caches, fallback_file, now):
    """Allow the relays of every consensus a correct Tor client may use now.

    A client may use an older accepted consensus served by a lagging mirror,
    including the three-day post-expiry tolerance in Arti. Unaccepted and
    older documents contribute nothing. At least one consensus must still be
    nominally valid, and the newest must be fresh; the campaign window is not
    extended by the relay-selection tolerance.
    """
    found = {}
    for cache in caches:
        for record, text in accepted_consensuses(cache, now):
            found[record['sha256']] = (record, text)
    if not any(consensus_window(record)[0] <= now < consensus_window(record)[2]
               for record, _ in found.values()):
        raise ValueError('no currently valid Arti-accepted consensus')
    fallbacks = fallback_file.read_bytes()
    endpoints = set()
    for _, text in found.values():
        endpoints.update(relay_endpoints(text, fallbacks.decode()))
    records = sorted((record for record, _ in found.values()),
                     key=lambda record: consensus_window(record))
    # Each window bound is copied verbatim from the consensus that sets it.
    def bound(field, position, choose):
        return choose(records, key=lambda record: consensus_window(record)[position])[field]
    document = {
        'valid_after': bound('valid_after', 0, min), 'fresh_until': bound('fresh_until', 1, max),
        'valid_until': bound('valid_until', 2, max),
        'consensuses': records,
        'fallbacks_sha256': hashlib.sha256(fallbacks).hexdigest(),
        'tor_endpoints': [{'address': endpoint.address, 'port': endpoint.port}
                          for endpoint in sorted(endpoints)],
    }
    EgressManifest.decode(document, now).require_fresh(now)
    return document


def policy_digest(document):
    def stable(value):
        if isinstance(value, list):
            return [stable(item) for item in value if not (isinstance(item, dict) and 'metainfo' in item)]
        if isinstance(value, dict):
            # Only diagnostic contents are mutable. Types, bounds and all allow
            # rules remain fingerprinted, including the immutable Tor sets.
            item = value.get('set')
            if (isinstance(item, dict) and item.get('family') == 'inet'
                and item.get('table') == 'vor_egress' and item.get('name') in DENIAL_SETS):
                value = {**value, 'set': {k:v for k,v in item.items() if k != 'elem'}}
            return {key: stable({k:v for k,v in item.items() if k not in ('packets','bytes')})
                    if key == 'counter' and isinstance(item, dict) else stable(item)
                    for key,item in value.items() if key != 'handle'}
        return value
    return hashlib.sha256(json.dumps(stable(document),sort_keys=True).encode()).hexdigest()


# Kubelet caches an immutable ConfigMap by name, so a recreated ConfigMap that
# reuses a name can serve stale contents. The name is the manifest's content
# hash: equal names always mean equal manifests.
EGRESS_CONFIGMAP_PLACEHOLDER = 'EGRESS_CONFIGMAP'
EGRESS_CONFIGMAP_PREFIX = 'vor-egress-'
EGRESS_NAMESPACE = 'vor-chaos'


def configmap_name(manifest_text):
    return EGRESS_CONFIGMAP_PREFIX + hashlib.sha256(manifest_text.encode()).hexdigest()


def egress_configmap(manifest_text):
    return {'apiVersion': 'v1', 'kind': 'ConfigMap', 'immutable': True,
            'metadata': {'name': configmap_name(manifest_text), 'namespace': EGRESS_NAMESPACE},
            'data': {'manifest.json': manifest_text}}


def render_workload(template, manifest_text):
    """The workload with its content-addressed ConfigMap, after the Namespace."""
    if template.count(EGRESS_CONFIGMAP_PLACEHOLDER) != 1:
        raise ValueError('workload must reference the egress ConfigMap exactly once')
    namespace, separator, rest = template.partition('\n---\n')
    if not separator or 'kind: Namespace' not in namespace:
        raise ValueError('workload must begin with its Namespace')
    rest = rest.replace(EGRESS_CONFIGMAP_PLACEHOLDER, configmap_name(manifest_text))
    configmap = json.dumps(egress_configmap(manifest_text), sort_keys=True)
    return f'{namespace}\n---\n{configmap}\n---\n{rest}'


def snapshot():
    result = subprocess.run(['nft','-j','list','table','inet','vor_egress'],
                            check=True, capture_output=True, text=True)
    document = json.loads(result.stdout)
    denials = {item['set']['name']: item['set'].get('elem', [])
               for item in document['nftables'] if 'set' in item
               and item['set'].get('name') in DENIAL_SETS}
    if set(denials) != set(DENIAL_SETS) or any(len(entries) > 256 for entries in denials.values()):
        raise ValueError('missing or oversized denial evidence')
    return policy_digest(document), EgressCounters.decode(document), denials


def negative_probes():
    # Same probes during installation, inspection and the disposable kernel test.
    targets = [(socket.AF_INET,'127.0.0.1',53), (socket.AF_INET6,'::1',53),
               (socket.AF_INET,'198.51.100.1',44444)]
    for family, host, port in targets:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(family, kind) as connection:
                connection.settimeout(0.5)
                try:
                    connection.connect((host,port))
                    if kind == socket.SOCK_DGRAM:
                        connection.send(b'vor-egress-negative-probe')
                    else:
                        raise RuntimeError('negative egress probe escaped the policy')
                except OSError:
                    pass


def pod_evidence(policy, manifest, peer):
    return dict(policy=policy, manifest=manifest.digest, peer=f'peer-{peer}',
                entry=manifest.entry(peer))


def install(manifest_path, evidence_path, peer):
    manifest = CampaignPolicy.decode(json.loads(manifest_path.read_text()), datetime.now(timezone.utc))
    # Preparation requires freshness; reinstalling an immutable policy uses its
    # validity interval, just as inspection does. Tor refreshes after freshness.
    # Existing tables are an error. Never erase accumulated evidence to reinstall.
    for batch in firewall_batches(manifest.allowlist(peer)):
        subprocess.run(['nft','-f','-'], input=batch, text=True, check=True)
    negative_probes()
    policy, counters, _ = snapshot()
    counters.require_clean()
    counters.require_probes()
    evidence = pod_evidence(policy, manifest, peer)
    with evidence_path.open('x') as output:
        json.dump(evidence, output, sort_keys=True)
    evidence_path.chmod(0o400)


def inspect(manifest_path, evidence_path, peer):
    manifest = CampaignPolicy.decode(json.loads(manifest_path.read_text()), datetime.now(timezone.utc))
    evidence = json.loads(evidence_path.read_text())
    policy, counters, denials = snapshot()
    if evidence != pod_evidence(policy, manifest, peer):
        raise ValueError('egress policy or manifest changed')
    try:
        counters.require_clean()
    except ValueError as error:
        # Test-only routing metadata, never packet payloads. Recording is bounded;
        # counters remain authoritative even after the diagnostic sets fill up.
        raise ValueError(f'{error}; denied destinations: {json.dumps(denials,sort_keys=True)}') from error
    counters.require_probes()
    return dict(evidence, counters=counters.record(), denials=denials)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    preparation = commands.add_parser('prepare')
    # Repeat for each Arti cache; every accepted, still-valid consensus counts.
    preparation.add_argument('--cache', type=Path, action='append', required=True)
    preparation.add_argument('--fallbacks', type=Path, required=True)
    preparation.add_argument('--output', type=Path, required=True)
    rendering = commands.add_parser('render')
    rendering.add_argument('--manifest', type=Path, required=True)
    rendering.add_argument('--workload', type=Path, required=True)
    for name in ('install','inspect'):
        command = commands.add_parser(name)
        command.add_argument('--manifest', type=Path, required=True)
        command.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'prepare':
        manifest = prepare(args.cache, args.fallbacks, datetime.now(timezone.utc))
        EgressManifest.decode(manifest, datetime.now(timezone.utc))
        args.output.write_text(json.dumps(manifest, sort_keys=True) + '\n')
        print(json.dumps({'tor_endpoint_count': len(manifest['tor_endpoints']),
                          'consensuses': [(c['valid_after'], c['valid_until'], c['sha256'])
                                          for c in manifest['consensuses']]}))
    elif args.command == 'render':
        print(render_workload(args.workload.read_text(), args.manifest.read_text()), end='')
    elif args.command == 'install':
        install(args.manifest,args.evidence,pod_peer(os.environ[POD_NAME_ENV]))
    else:
        print(json.dumps(inspect(args.manifest,args.evidence,pod_peer(os.environ[POD_NAME_ENV])),
                         sort_keys=True))
