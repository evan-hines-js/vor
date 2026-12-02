"""Controlled inputs for the existing Kind campaign's egress wrapper."""
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
import sqlite3
import tempfile
import unittest
import json
import os
import socket
import subprocess
import sys
from egress import Endpoint, prepare, relay_endpoints, EgressCounters, firewall_batches, EgressManifest, EgressLedger, policy_digest, negative_probes, install, inspect, snapshot, configmap_name, egress_configmap, render_workload, EGRESS_CONFIGMAP_PLACEHOLDER, compose_policy

def consensus_text(after, fresh, until, relay):
    return (f'valid-after {after}\nfresh-until {fresh}\nvalid-until {until}\n'
            f'r relay identity {after} {relay} 9001 0\n')


CONSENSUS = 'valid-after 2020-01-01 22:00:00\nfresh-until 2020-01-02 00:00:00\nvalid-until 2020-01-02 01:00:00\nr relay identity 2020-01-01 22:00:00 46.232.251.183 9001 0\na [2a03:4000:2b:41f::1]:9001\n'
FALLBACKS = 'fallback("identity", "key", &["46.232.251.183:9001", "109.70.100.245:443"])'


class EgressInputs(unittest.TestCase):
    def test_denied_application_traffic_is_failure_even_when_probes_pass(self):
        def snapshot(app_dns=0, app_other=0, app_tor=12):
            values = dict(app_dns=app_dns, app_other=app_other, app_tor=app_tor,
                          probe_dns=4, probe_other=2, probe_tor=0, unattributed_other=0)
            return {'nftables': [{'counter': {'family':'inet','table':'vor_egress',
                    'name':name,'packets':value,'bytes':value*80}} for name,value in values.items()]}
        baseline = EgressCounters.decode(snapshot())
        baseline.require_clean()
        baseline.require_probes()
        for dns, other in ((1,0),(0,1),(10,20)):
            with self.assertRaisesRegex(ValueError, 'denied'):
                EgressCounters.decode(snapshot(dns,other)).require_clean()
        missing = snapshot()
        missing['nftables'].pop()
        with self.assertRaises(ValueError):
            EgressCounters.decode(missing)
        reset = EgressCounters.decode(snapshot(app_tor=0))
        with self.assertRaisesRegex(ValueError, 'decreased'):
            reset.require_monotonic(baseline)

    def test_only_public_unicast_and_nonzero_ports(self):
        for address in ('127.0.0.1', '10.1.2.3', '::1', 'fe80::1', '0.0.0.0', '224.0.0.1', 'ff02::1', 'example.com'):
            with self.subTest(address=address), self.assertRaises(ValueError):
                Endpoint(address, 443)
        for port in (0, -1, 65536):
            with self.assertRaises(ValueError):
                Endpoint('46.232.251.183', port)

    def test_address_boundary_rejects_malformed_brackets(self):
        for value in ('[[2a03:4000:2b:41f::1]]:443', '[46.232.251.183]:443', '[2a03:4000:2b:41f::1:443'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Endpoint.parse(value)

    def test_merge_deduplicates_only_exact_endpoints(self):
        endpoints = relay_endpoints(CONSENSUS, FALLBACKS)
        self.assertEqual(len(endpoints), 3)
        self.assertIn(Endpoint('46.232.251.183', 9001), endpoints)
        self.assertNotIn(Endpoint('46.232.251.183', 443), endpoints)
        for consensus, fallbacks in (('', FALLBACKS), (CONSENSUS, ''), ('r malformed', FALLBACKS)):
            with self.assertRaises(ValueError):
                relay_endpoints(consensus, fallbacks)

    def test_only_accepted_current_consensus_can_be_used(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'dir_blobs').mkdir()
            (root/'dir_blobs'/'consensus').write_text(CONSENSUS)
            fallback = root/'fallbacks.rs'
            fallback.write_text(FALLBACKS)
            with sqlite3.connect(root/'dir.sqlite3') as db:
                db.executescript('CREATE TABLE Consensuses(valid_after,valid_until,flavor,pending,digest); CREATE TABLE ExtDocs(digest,filename);')
                db.execute('INSERT INTO Consensuses VALUES(?,?,?,?,?)', ('2020-01-01 22:00:00.0+00:00','2020-01-02 01:00:00.0+00:00','microdesc',1,'test'))
                db.execute('INSERT INTO ExtDocs VALUES(?,?)', ('test','consensus'))
            now = datetime(2020,1,1,23,tzinfo=timezone.utc)
            with self.assertRaisesRegex(ValueError, 'accepted'):
                prepare([root], fallback, now)
            with sqlite3.connect(root/'dir.sqlite3') as db:
                db.execute('UPDATE Consensuses SET pending=0')
            document = prepare([root], fallback, now)
            self.assertEqual(len(document['tor_endpoints']), 3)
            self.assertEqual([c['valid_until'] for c in document['consensuses']],
                             ['2020-01-02 01:00:00.0+00:00'])
            with self.assertRaisesRegex(ValueError, 'fresh'):
                prepare([root], fallback, datetime(2020,1,2,0,30,tzinfo=timezone.utc))
            for instant in (datetime(2020,1,1,21,tzinfo=timezone.utc), datetime(2020,1,2,1,tzinfo=timezone.utc)):
                with self.assertRaisesRegex(ValueError, 'no currently valid'):
                    prepare([root], fallback, instant)
            with sqlite3.connect(root/'dir.sqlite3') as db:
                db.execute("UPDATE ExtDocs SET filename='../outside'")
            with self.assertRaisesRegex(ValueError, 'filename'):
                prepare([root], fallback, now)


def consensus_cache(root, documents):
    """An Arti-shaped cache holding each (valid_after, valid_until, text, pending)."""
    (root/'dir_blobs').mkdir(parents=True)
    with sqlite3.connect(root/'dir.sqlite3') as db:
        db.executescript('CREATE TABLE Consensuses(valid_after,valid_until,flavor,pending,digest); CREATE TABLE ExtDocs(digest,filename);')
        for number, (after, until, text, pending) in enumerate(documents):
            (root/'dir_blobs'/f'consensus-{number}').write_text(text)
            db.execute('INSERT INTO Consensuses VALUES(?,?,?,?,?)', (after, until, 'microdesc', pending, f'd{number}'))
            db.execute('INSERT INTO ExtDocs VALUES(?,?)', (f'd{number}', f'consensus-{number}'))
    return root


class ConsensusUnion(unittest.TestCase):
    """A correct Tor client may use any accepted consensus valid while it runs."""
    OLDER = ('2020-01-01 21:00:00.0+00:00', '2020-01-02 00:00:00.0+00:00',
             consensus_text('2020-01-01 21:00:00', '2020-01-01 22:00:00', '2020-01-02 00:00:00', '31.70.66.140'), 0)
    NEWER = ('2020-01-01 22:00:00.0+00:00', '2020-01-02 01:00:00.0+00:00',
             consensus_text('2020-01-01 22:00:00', '2020-01-01 23:00:00', '2020-01-02 01:00:00', '46.232.251.183'), 0)
    EXPIRED = ('2020-01-01 19:00:00.0+00:00', '2020-01-01 22:00:00.0+00:00',
               consensus_text('2020-01-01 19:00:00', '2020-01-01 20:00:00', '2020-01-01 22:00:00', '185.220.101.1'), 0)
    PENDING = ('2020-01-01 22:00:00.0+00:00', '2020-01-02 01:00:00.0+00:00',
               consensus_text('2020-01-01 22:00:00', '2020-01-01 23:00:00', '2020-01-02 01:00:00', '198.98.51.189'), 1)
    NOW = datetime(2020,1,1,22,30,tzinfo=timezone.utc)

    def prepared(self, *caches):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fallback = root/'fallbacks.rs'
            fallback.write_text(FALLBACKS)
            roots = [consensus_cache(root/f'cache-{n}', documents) for n, documents in enumerate(caches)]
            return prepare(roots, fallback, self.NOW)

    def test_relay_only_in_an_older_still_valid_consensus_is_allowed(self):
        document = self.prepared([self.OLDER], [self.NEWER])
        manifest = EgressManifest.decode(document, self.NOW)
        self.assertIn(Endpoint('31.70.66.140', 9001), manifest.endpoints)
        self.assertIn(Endpoint('46.232.251.183', 9001), manifest.endpoints)
        self.assertEqual([(c['valid_after'], c['valid_until']) for c in document['consensuses']],
                         [self.OLDER[:2], self.NEWER[:2]])
        self.assertEqual((document['valid_after'], document['valid_until']),
                         (self.OLDER[0], self.NEWER[1]))

    def test_nominally_expired_consensus_matches_artis_three_day_tolerance(self):
        document = self.prepared([self.EXPIRED, self.NEWER])
        manifest = EgressManifest.decode(document, self.NOW)
        self.assertIn(Endpoint('185.220.101.1', 9001), manifest.endpoints,
                      "Arti may select guards from an accepted consensus after nominal expiry")
        self.assertEqual(manifest.valid_until,
                         datetime(2020,1,2,1,tzinfo=timezone.utc),
                         "old relays must not extend the campaign's deadline")

    def test_non_relay_addresses_remain_denied(self):
        manifest = EgressManifest.decode(self.prepared([self.OLDER, self.NEWER]), self.NOW)
        for endpoint in (Endpoint('8.8.8.8', 443), Endpoint('31.70.66.140', 443)):
            self.assertNotIn(endpoint, manifest.endpoints)

    def test_outside_tolerance_and_unaccepted_consensuses_contribute_nothing(self):
        too_old = ('2019-12-29 19:30:00.0+00:00', '2019-12-29 22:30:00.0+00:00',
                   consensus_text('2019-12-29 19:30:00', '2019-12-29 20:30:00',
                                  '2019-12-29 22:30:00', '185.220.101.1'), 0)
        document = self.prepared([too_old, self.PENDING, self.NEWER])
        manifest = EgressManifest.decode(document, self.NOW)
        self.assertNotIn(Endpoint('185.220.101.1', 9001), manifest.endpoints)
        self.assertNotIn(Endpoint('198.98.51.189', 9001), manifest.endpoints)
        self.assertEqual(len(document['consensuses']), 1)
        with self.assertRaisesRegex(ValueError, 'no currently valid'):
            self.prepared([self.EXPIRED])

    def test_newest_consensus_must_be_fresh_at_preparation(self):
        with self.assertRaisesRegex(ValueError, 'fresh'):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root/'fallbacks.rs').write_text(FALLBACKS)
                prepare([consensus_cache(root/'c', [self.NEWER])], root/'fallbacks.rs',
                        datetime(2020,1,1,23,30,tzinfo=timezone.utc))

    def test_manifest_window_must_match_its_recorded_consensuses(self):
        document = self.prepared([self.OLDER, self.NEWER])
        for changes in (dict(valid_until=self.OLDER[1]), dict(valid_after=self.NEWER[0]),
                        dict(consensuses=[]),
                        dict(consensuses=document['consensuses'][:1] * 2)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                EgressManifest.decode(document | changes, self.NOW)
        later = datetime(2020,1,2,0,30,tzinfo=timezone.utc)
        self.assertEqual(EgressManifest.decode(document, later).valid_until,
                         datetime(2020,1,2,1,tzinfo=timezone.utc))


class EgressEvidence(unittest.TestCase):
    def manifest(self):
        return dict(valid_after='2020-01-01 22:00:00.0+00:00',
                    valid_until='2020-01-02 01:00:00.0+00:00',
                    fresh_until='2020-01-02 00:00:00.0+00:00',
                    consensuses=[dict(valid_after='2020-01-01 22:00:00.0+00:00',
                                      fresh_until='2020-01-02 00:00:00.0+00:00',
                                      valid_until='2020-01-02 01:00:00.0+00:00', sha256='a'*64)],
                    fallbacks_sha256='b'*64,
                    tor_endpoints=[dict(address='46.232.251.183', port=9001)])

    def test_large_policy_uses_bounded_transactions_and_denies_until_complete(self):
        endpoints = [Endpoint('46.232.251.183',port) for port in range(1,1026)]
        batches = list(firewall_batches(endpoints))
        self.assertIn('policy drop;',batches[0])
        self.assertNotIn('accept',batches[0])
        for batch in batches[1:-1]:
            self.assertLessEqual(batch.count('46.232.251.183 .'),256)
            self.assertNotIn('accept',batch)
        self.assertEqual(sum(batch.count('46.232.251.183 .') for batch in batches),1025)
        self.assertIn('jump app_egress',batches[-1])

    def test_failed_population_cannot_enable_traffic_or_publish_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest, evidence = Path(directory)/'manifest.json', Path(directory)/'evidence.json'
            document = self.manifest()
            document['tor_endpoints'] = [dict(address='46.232.251.183',port=port) for port in range(1,1026)]
            manifest.write_text(json.dumps(compose_policy(document, (), ())))
            with patch('egress.datetime') as clock, patch('egress.subprocess.run') as nft, \
                 patch('egress.negative_probes') as probes, patch('egress.snapshot') as capture:
                clock.now.return_value = datetime(2020,1,1,23,tzinfo=timezone.utc)
                clock.strptime.side_effect = datetime.strptime
                nft.side_effect = [None,None,subprocess.CalledProcessError(1,['nft'])]
                with self.assertRaises(subprocess.CalledProcessError):
                    install(manifest,evidence,0)
                self.assertFalse(evidence.exists())
                probes.assert_not_called()
                capture.assert_not_called()
                for call in nft.call_args_list:
                    self.assertNotIn('accept',call.kwargs['input'])

    def test_manifest_is_validated_before_installing_any_policy(self):
        now = datetime(2020,1,1,23,tzinfo=timezone.utc)
        manifest = EgressManifest.decode(self.manifest(), now)
        self.assertEqual(manifest.endpoints, (Endpoint('46.232.251.183',9001),))
        for changes in (dict(tor_endpoints=[]), dict(consensuses=[dict(self.manifest()['consensuses'][0], sha256='not a digest')]),
                        dict(valid_until='2020-01-01 22:30:00.0+00:00'),
                        dict(valid_after='2020-01-02 00:00:00.0+00:00'),
                        dict(tor_endpoints=[dict(address='example.com',port=443)]),
                        dict(tor_endpoints=[dict(address='46.232.251.183',port=True)])):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                EgressManifest.decode(self.manifest() | changes, now)

    def test_existing_policy_can_be_installed_until_validity_expires(self):
        now = datetime(2020,1,2,0,30,tzinfo=timezone.utc)
        manifest = EgressManifest.decode(self.manifest(),now)
        with self.assertRaisesRegex(ValueError,'fresh'):
            manifest.require_fresh(now)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)/'manifest.json'
            evidence = Path(directory)/'evidence.json'
            source.write_text(json.dumps(compose_policy(self.manifest(), (), ())))
            with patch('egress.datetime') as clock, patch('egress.subprocess.run') as nft, \
                 patch('egress.negative_probes'), patch('egress.snapshot') as capture:
                clock.now.return_value = now
                clock.strptime.side_effect = datetime.strptime
                capture.return_value = ('policy', EgressCounters((0,0,12,4,2,0,0)), {})
                install(source,evidence,0)
                self.assertTrue(evidence.exists())
                nft.reset_mock()
                clock.now.return_value = datetime(2020,1,2,1,tzinfo=timezone.utc)
                with self.assertRaisesRegex(ValueError,'currently valid'):
                    install(source,Path(directory)/'expired.json',0)
                nft.assert_not_called()

    def test_policy_fingerprint_ignores_only_runtime_accounting(self):
        import copy
        document = {'nftables': [
            {'metainfo': {'version': 'test'}},
            {'table': {'family':'inet','name':'vor_egress','handle':1}},
            {'counter': {'name':'app_other','packets':0,'bytes':0,'handle':2}},
            {'rule': {'chain':'output','handle':3,'expr':[{'drop':None}]}}]}
        changed = copy.deepcopy(document)
        changed['nftables'][2]['counter'].update(packets=12,bytes=100)
        changed['nftables'][3]['rule']['handle'] = 7
        self.assertEqual(policy_digest(document), policy_digest(changed))
        changed['nftables'][3]['rule']['expr'] = [{'accept':None}]
        self.assertNotEqual(policy_digest(document), policy_digest(changed))

    def test_denial_records_are_not_policy_but_allowlists_and_limits_are(self):
        import copy
        base = {'nftables':[{'set':{'family':'inet','table':'vor_egress',
            'name':'denied_port4','type':['ipv4_addr','inet_proto','inet_service'],
            'flags':['dynamic'],'size':256}}]}
        observed = copy.deepcopy(base)
        observed['nftables'][0]['set']['elem'] = [{'concat':['198.51.100.1','tcp',443]}]
        self.assertEqual(policy_digest(base),policy_digest(observed))
        observed['nftables'][0]['set']['size'] = 512
        self.assertNotEqual(policy_digest(base),policy_digest(observed))
        for value in (base,observed): value['nftables'][0]['set']['name']='tor4'
        observed['nftables'][0]['set']['size']=256
        self.assertNotEqual(policy_digest(base),policy_digest(observed))

    def test_restarts_cannot_erase_failed_or_missing_egress_evidence(self):
        clean = EgressCounters((0,0,12,4,2,0,0))
        ledger = EgressLedger()
        ledger.observe('peer-0','uid-one','policy',clean)
        with self.assertRaisesRegex(ValueError,'lifetime'):
            ledger.observe('peer-0','uid-two','policy',clean)
        with self.assertRaisesRegex(ValueError,'policy'):
            ledger.observe('peer-0','uid-one','changed',clean)
        with self.assertRaisesRegex(ValueError,'denied'):
            ledger.observe('peer-0','uid-one','policy',EgressCounters((1,0,13,4,2,0,0)))
        with self.assertRaisesRegex(ValueError,'decreased'):
            ledger.observe('peer-0','uid-one','policy',EgressCounters((0,0,0,4,2,0,0)))
        ledger.retire('peer-0','uid-one')
        ledger.observe('peer-0','uid-two','policy',clean)
        with self.assertRaisesRegex(ValueError,'lifetime'):
            ledger.observe('peer-0','uid-one','policy',clean)
        with self.assertRaises(ValueError):
            ledger.retire('peer-7','unknown')


class ContentAddressedConfig(unittest.TestCase):
    """Kubelet caches immutable ConfigMaps by name; a name must identify its contents."""
    def test_name_is_the_manifest_content_hash(self):
        manifest = '{"valid_after": "a"}\n'
        name = configmap_name(manifest)
        self.assertEqual(name, 'vor-egress-' + __import__('hashlib').sha256(manifest.encode()).hexdigest())
        self.assertNotEqual(name, configmap_name('{"valid_after": "b"}\n'))
        self.assertLessEqual(len(name), 253)

    def test_configmap_is_immutable_and_named_by_its_contents(self):
        manifest = '{"valid_after": "a"}\n'
        document = egress_configmap(manifest)
        self.assertIs(document['immutable'], True)
        self.assertEqual(document['metadata'], {'name': configmap_name(manifest), 'namespace': 'vor-chaos'})
        self.assertEqual(document['data'], {'manifest.json': manifest})

    def test_workload_references_exactly_the_rendered_configmap(self):
        template = Path(__file__).with_name('peers.yaml').read_text()
        self.assertEqual(template.count(EGRESS_CONFIGMAP_PLACEHOLDER), 1)
        manifest = '{"valid_after": "a"}\n'
        rendered = render_workload(template, manifest)
        self.assertNotIn(EGRESS_CONFIGMAP_PLACEHOLDER, rendered)
        documents = rendered.split('\n---\n')
        self.assertIn('kind: Namespace', documents[0])
        self.assertEqual(json.loads(documents[1]), egress_configmap(manifest))
        self.assertEqual(rendered.count(configmap_name(manifest)), 2)

    def test_template_without_exactly_one_placeholder_is_rejected(self):
        for template in ('kind: Namespace\n', f'a: {EGRESS_CONFIGMAP_PLACEHOLDER}\n---\nb: {EGRESS_CONFIGMAP_PLACEHOLDER}\n'):
            with self.assertRaises(ValueError):
                render_workload(template, '{}\n')


@unittest.skipUnless(os.environ.get('VOR_EGRESS_KERNEL_TEST') == '1', 'requires disposable Linux network namespace')
class KernelEgress(unittest.TestCase):
    def counters(self):
        result = subprocess.run(['nft','-j','list','counters','table','inet','vor_egress'], check=True, capture_output=True, text=True)
        return EgressCounters.decode(json.loads(result.stdout))

    def test_actual_packets_are_denied_and_application_attempt_is_a_failure(self):
        # A missing policy must fail inspection, never look like zero violations.
        with self.assertRaises(subprocess.CalledProcessError):
            self.counters()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        manifest, evidence = Path(directory.name)/'manifest.json', Path(directory.name)/'evidence.json'
        manifest.write_text(json.dumps(compose_policy(EgressEvidence().manifest(), (), ())))
        clock = patch('egress.datetime')
        fake = clock.start()
        self.addCleanup(clock.stop)
        # A restarting client may still use this accepted, valid consensus.
        fake.now.return_value = datetime(2020,1,2,0,30,tzinfo=timezone.utc)
        fake.strptime.side_effect = datetime.strptime
        install(manifest,evidence,0)
        inspect(manifest,evidence,0)
        # A second install must not reset counters, even with a new evidence path.
        with self.assertRaises(subprocess.CalledProcessError):
            install(manifest,evidence.with_name('replacement.json'),0)
        # A namespace may emit background packets before any application runs.
        # An unrelated UID must remain denied but cannot impersonate UID 10001.
        unrelated_before = self.counters().record()['unattributed_other']
        subprocess.run([sys.executable,'-c', '''import socket
try:
    socket.create_connection(('127.0.0.1',53),timeout=0.5)
except OSError:
    pass
'''], preexec_fn=lambda: os.setuid(10002), check=True)
        self.counters().require_clean()
        self.assertGreater(self.counters().record()['unattributed_other'],unrelated_before)
        policy, _, denials = snapshot()
        self.assertEqual(policy,json.loads(evidence.read_text())['policy'])
        self.assertTrue(denials.get('unattributed_port4'),
                        'unattributed blocked traffic has no destination evidence')
        self.assertFalse(denials['denied_port4'],
                         'unattributed traffic must not be mislabelled as app traffic')
        baseline = self.counters()
        baseline.require_probes()
        baseline.require_clean()
        # Same UID as production Vor, without using the privileged probe chain.
        subprocess.run([sys.executable,'-c', '''import socket
try:
    socket.create_connection(('127.0.0.1',53),timeout=0.5)
except OSError:
    pass
'''], preexec_fn=lambda: os.setuid(10001), check=True)
        attempted = self.counters()
        attempted.require_monotonic(baseline)
        with self.assertRaisesRegex(ValueError, 'denied'):
            attempted.require_clean()
        self.assertEqual(attempted.record()['app_dns'], 1)
        policy, counters, denials = snapshot()
        self.assertEqual(policy,json.loads(evidence.read_text())['policy'])
        self.assertTrue(denials['denied_port4'], 'denied DNS endpoint was not recorded')
        subprocess.run([sys.executable,'-c', '''import socket
for port in range(20000,20300):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        try:
            sock.sendto(b'bounded-denial-probe',('198.51.100.1',port))
        except OSError:
            pass
'''], preexec_fn=lambda: os.setuid(10001), check=True)
        after_policy, after, denials = snapshot()
        self.assertEqual(after_policy,policy)
        self.assertGreaterEqual(after.record()['app_other']-counters.record()['app_other'],300)
        self.assertEqual(len(denials['denied_port4']),256)

        with self.assertRaisesRegex(ValueError, 'denied'):
            inspect(manifest,evidence,0)
        subprocess.run(['nft','add','rule','inet','vor_egress','output','counter'],check=True)
        with self.assertRaisesRegex(ValueError, 'policy'):
            inspect(manifest,evidence,0)


if __name__ == '__main__':
    unittest.main()
