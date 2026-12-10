"""Corroborate Docker DNS history using an independent, sequenced journal feed."""
from contextlib import contextmanager
import io
import json
import os
import unittest
from unittest.mock import patch

from faultlens import docker_event_journal as feed
from faultlens.commands import Result
from faultlens.dns_investigation import detail
from faultlens.docker_network_history import NetworkHistory, events
from tests.test_configured_container import IDENTIFIER, OTHER, START
from tests.test_docker_dns import answers, report, upstream
from tests.test_docker_network_history import NetworkRunner, event
from tests.test_docker_network_watch import lifecycle
from tests.test_problem_workflows import A, B
from faultlens.workflows import collect

INV = 'b'*32
NETWORK = 'd'*64
ENDPOINT = 'e'*64
OTHER_NETWORK = '1'*64
OTHER_ENDPOINT = '2'*64


def journal_entry(row, sequence, *, boot=A, invocation=INV, **override):
    stamp = row['TimeNano'] // 1000
    event_tuple = [row[key] for key in ('TimeNano', 'Type', 'Action', 'ID', 'Container')]
    return {'MESSAGE': feed.PREFIX + json.dumps({'sequence': sequence, 'event': event_tuple}),
            '_SYSTEMD_USER_UNIT': feed.UNIT, '_SYSTEMD_INVOCATION_ID': invocation,
            '_TRANSPORT': 'stdout', '_UID': str(os.geteuid()), '_EXE': '/usr/bin/python3.12', '_BOOT_ID': boot,
            '__REALTIME_TIMESTAMP': str(stamp+1000), '__MONOTONIC_TIMESTAMP': str(stamp+1000-START),
            '__CURSOR': f's={boot}-{invocation}-{sequence}', **override}


def sample(seconds, rows, has_ip=True):
    end = START+seconds*1_000_000
    inventory = {'172.18.0.4': [(OTHER, NETWORK, ENDPOINT)]} if has_ip else {}
    return NetworkHistory(A, end, seconds*1_000_000, inventory, set(),
                          events('\n'.join(map(json.dumps, rows)), START, end), START)


def journal_ip(trigger, sequence, *, seconds=6, joined=3, container=OTHER, network=NETWORK, endpoint=ENDPOINT, **override):
    stamp = START+seconds*1_000_000
    value = {'sequence': sequence, 'observed_us': stamp, 'observed_monotonic_us': seconds*1_000_000,
             'assignments': [['172.18.0.4', container, network, endpoint, (START+joined*1_000_000)*1000]]}
    row = journal_entry(trigger, sequence)
    return {**row, 'MESSAGE': feed.PREFIX+json.dumps(value), '__CURSOR': row['__CURSOR']+'-ip',
            '__REALTIME_TIMESTAMP': str(stamp+1000), '__MONOTONIC_TIMESTAMP': str(stamp+1000-START), **override}


class JournalRunner(NetworkRunner):
    def __init__(self, journal, *, rows=None):
        super().__init__(rows or [report(address='127.0.0.1')], [], [], daemon=[upstream(8)])
        self.lifecycle_journal = journal

    def read_journal_window(self, start, end, *, boot_id=None, query=None, system=False):
        if query != 'docker_lifecycle_journal':
            return super().read_journal_window(start, end, boot_id=boot_id, query=query, system=system)
        self.window_calls.append((start, end, boot_id, query, system))
        return Result('completed', '\n'.join(json.dumps(row) for row in self.lifecycle_journal
                                            if start <= int(row['__REALTIME_TIMESTAMP']) <= end
                                            and (boot_id is None or row['_BOOT_ID'] == boot_id)), 0)


class DockerEventJournalTests(unittest.TestCase):
    def setUp(self):
        self.joined = event(3)
        self.anchor = event(5, container=IDENTIFIER)
        self.stored = sample(6, [self.joined, self.anchor])

    def investigate(self, rows, samples=None, *, reports=None, daemon=None, end=12, **options):
        snapshots = [self.stored] if samples is None else samples
        runner = JournalRunner(rows, rows=reports)
        if daemon is not None:
            runner.daemon = daemon
        with (patch('faultlens.docker_network_archive.load', return_value=(snapshots, {'state': 'Available'})),
              patch('faultlens.docker_network_history.collect', return_value=(None, {'state': 'Unknown'}))):
            data = collect(runner, mode='period', since_us=START, until_us=START+end*1_000_000, **options)
        return data, runner

    def test_journal_release_fills_archive_gap_and_links_removed_replica(self):
        rows = [journal_entry(self.anchor, 4), journal_entry(lifecycle(9, 'die'), 5)]
        data, runner = self.investigate(rows, boot_id=A, system_journal=True)
        self.assertIn((START, START+12_000_000, A, 'docker_lifecycle_journal', True), runner.window_calls)
        upstream_case = answers(data)[OTHER]
        self.assertEqual('Archived Docker IP matched', upstream_case['state'])
        assignment = upstream_case['attempts'][0]['network_assignment']
        self.assertEqual(OTHER, assignment['container_id'])
        self.assertEqual(START+9_000_000, assignment['release_realtime_us'])
        self.assertEqual(rows[1]['__CURSOR'], assignment['journal_events'][0]['cursor'])
        fields = detail(data['dns_investigation']['cases'][0])
        self.assertIn('System journal event overlap verified', fields['Docker upstream attempts'][0])

    def test_missing_sequence_or_changed_invocation_keeps_the_gap(self):
        for row in (journal_entry(lifecycle(9, 'die'), 3), journal_entry(lifecycle(9, 'die'), 2, invocation='e'*32)):
            with self.subTest(row=row):
                data, _ = self.investigate([journal_entry(self.anchor, 1), row])
                self.assertEqual('Unknown', answers(data)[OTHER]['state'])
                fields = detail(data['dns_investigation']['cases'][0])
                self.assertTrue(any('did not establish' in line for line in fields['System journal coverage']))

    def test_another_boot_or_forwarded_application_message_cannot_bridge(self):
        die, anchor = lifecycle(9, 'die'), journal_entry(self.anchor, 1)
        for row in (journal_entry(die, 2, boot=B), {**journal_entry(die, 2), '_UID': '424242'},
                    {**journal_entry(die, 2), '_TRANSPORT': 'journal', 'CONTAINER_ID_FULL': OTHER},
                    {**journal_entry(die, 2), '_EXE': '/tmp/python3'}):
            with self.subTest(row=row):
                data, _ = self.investigate([anchor, row])
                self.assertEqual('Unknown', answers(data)[OTHER]['state'])

    def test_journal_events_alone_do_not_establish_an_ip_and_disable_flag_suppresses_query(self):
        rows = [journal_entry(self.joined, 1), journal_entry(lifecycle(9, 'die'), 2)]
        data, _ = self.investigate(rows, samples=[])
        self.assertEqual('Unknown', answers(data)[OTHER]['state'])
        _, runner = self.investigate(rows, search_events=False)
        self.assertFalse(any(call[3] == 'docker_lifecycle_journal' for call in runner.window_calls))

    def test_journal_release_before_attempt_prevents_using_a_stale_ip(self):
        newer = sample(10, [self.joined, self.anchor])
        data, _ = self.investigate([journal_entry(self.anchor, 1), journal_entry(lifecycle(7, 'die'), 2)],
                                  samples=[self.stored, newer])
        result = answers(data)[OTHER]
        self.assertEqual('Unknown', result['state'])
        self.assertIn('release', result['attempts'][0]['network_assignment']['reason'])

    def test_forwarder_records_ordered_events_for_the_journal(self):
        rows = event(3), lifecycle(9, 'die')

        class Stream:
            @contextmanager
            def stream_docker_network_events(self, *, lifecycle):
                self.lifecycle = lifecycle
                yield map(json.dumps, rows)

        output, runner = io.StringIO(), Stream()
        self.assertEqual(1, feed.forward(output, runner))
        self.assertTrue(runner.lifecycle)
        records = [json.loads(line.removeprefix(feed.PREFIX)) for line in output.getvalue().splitlines()]
        self.assertEqual([1, 2], [row['sequence'] for row in records])
        self.assertEqual(['connect', 'die'], [row['event'][2] for row in records])

    def test_journal_ip_and_later_release_match_a_removed_replica_without_local_archive(self):
        ip = journal_ip(self.joined, 1)
        rows = [journal_entry(self.joined, 1), ip, journal_entry(lifecycle(9, 'die'), 2)]
        data, _ = self.investigate(rows, samples=[])
        case = answers(data)[OTHER]
        self.assertEqual('Journal Docker IP matched', case['state'])
        assignment = case['attempts'][0]['network_assignment']
        self.assertEqual(OTHER, assignment['container_id'])
        self.assertEqual(ip['__CURSOR'], assignment['journal_ip']['cursor'])
        self.assertEqual(START+9_000_000, assignment['release_realtime_us'])
        self.assertIn('IP assignment recorded in the system journal',
                      detail(data['dns_investigation']['cases'][0])['Docker upstream attempts'][0])

    def test_snapshot_after_attempt_can_confirm_a_lease_with_a_verified_start(self):
        start = lifecycle(7, 'start')
        rows = [journal_entry(self.joined, 1), journal_entry(start, 2), journal_ip(start, 2, seconds=9)]
        data, _ = self.investigate(rows, samples=[])
        self.assertEqual('Journal Docker IP matched', answers(data)[OTHER]['state'])

    def test_before_snapshot_needs_coverage_through_attempt(self):
        rows = [journal_entry(self.joined, 1), journal_ip(self.joined, 1)]
        for sequence in (None, 3):
            with self.subTest(sequence=sequence):
                tail = [] if sequence is None else [journal_entry(lifecycle(9, 'die'), sequence)]
                data, _ = self.investigate(rows+tail, samples=[])
                self.assertEqual('Unknown', answers(data)[OTHER]['state'])

    def test_orphan_wrong_network_and_untrusted_ip_records_cannot_infer_ownership(self):
        note = journal_ip(self.joined, 1)
        for rows in ([note], [journal_entry(self.joined, 1), journal_ip(self.joined, 1, network='1'*64)],
                     [journal_entry(self.joined, 1), {**note, '_UID': '424242'}]):
            with self.subTest(rows=rows):
                data, _ = self.investigate([*rows, journal_entry(lifecycle(9, 'die'), 2)], samples=[])
                self.assertEqual('Unknown', answers(data)[OTHER]['state'])
                self.assertTrue(data['dns_investigation']['coverage']['docker_lifecycle_journal']['rejected_records'])

    def test_reused_ip_observed_after_new_connect_cannot_be_attributed_to_earlier_replica(self):
        replaced = event(9, container=IDENTIFIER)
        rows = [journal_entry(self.joined, 1), journal_entry(lifecycle(7, 'die'), 2),
                journal_entry(replaced, 3), journal_ip(replaced, 3, seconds=10, joined=9, container=IDENTIFIER)]
        data, _ = self.investigate(rows, samples=[])
        self.assertEqual('Unknown', answers(data)[OTHER]['state'])

    def test_forwarder_emits_verified_endpoint_separately_from_lifecycle_sequence(self):
        @contextmanager
        def stream(*, lifecycle):
            yield [json.dumps(self.joined)]

        runner = JournalRunner([])
        runner.stream_docker_network_events = stream
        output = io.StringIO()
        with patch('faultlens.docker_network_history.collect', return_value=(self.stored, {'state': 'Available'})):
            self.assertEqual(1, feed.forward(output, runner))
        lifecycle_record, snapshot = [json.loads(line.removeprefix(feed.PREFIX)) for line in output.getvalue().splitlines()]
        self.assertEqual(1, snapshot['sequence'])
        self.assertEqual(lifecycle_record['sequence'], snapshot['sequence'])
        self.assertEqual([['172.18.0.4', OTHER, NETWORK, ENDPOINT, self.joined['TimeNano']]],
                         snapshot['assignments'])

    def test_forwarder_does_not_record_later_attachment_for_an_older_connect(self):
        newer = sample(10, [self.joined, event(4, 'disconnect'), event(7)])
        trigger = newer.events[0]
        with patch('faultlens.docker_network_history.collect', return_value=(newer, {'state': 'Available'})):
            self.assertIsNone(feed.capture_assignment(JournalRunner([]), trigger))

    def reused_ip_rows(self):
        release = event(9, 'disconnect')
        new = event(10, container=IDENTIFIER)
        return [journal_entry(self.joined, 1), journal_ip(self.joined, 1),
                journal_entry(release, 2), journal_entry(new, 3), journal_ip(new, 3, seconds=11, joined=10, container=IDENTIFIER),
                journal_entry({**lifecycle(14, 'die'), 'ID': IDENTIFIER}, 4)]

    def test_reused_ip_links_each_attempt_to_the_attachment_that_covered_it(self):
        reports = [report(address='127.0.0.1'), report(IDENTIFIER, address='127.0.0.1', seconds=12)]
        daemon = [upstream(8), upstream(11, server='udp:192.0.2.12:53')]
        data, _ = self.investigate(self.reused_ip_rows(), samples=[], reports=reports, daemon=daemon, end=16)
        result = answers(data)
        old, = result[OTHER]['attempts']
        new, = result[IDENTIFIER]['attempts']
        self.assertEqual((OTHER, '192.0.2.9'), (old['network_assignment']['container_id'], old['upstream']['address']))
        self.assertEqual(START+9_000_000, old['network_assignment']['release_realtime_us'])
        self.assertEqual((IDENTIFIER, '192.0.2.12'), (new['network_assignment']['container_id'], new['upstream']['address']))
        self.assertEqual(START+10_000_000, new['network_assignment']['connect_realtime_us'])
        wrong, = result[IDENTIFIER]['other_ip_owners']
        self.assertEqual(OTHER, wrong['network_assignment']['container_id'])
        case = next(case for case in data['dns_investigation']['cases']
                    if case['evidence'][0]['replica']['identifier'] == IDENTIFIER)
        self.assertIn(OTHER, detail(case)['Source IP assigned to another replica'][0])

    def test_reused_ip_with_missing_disconnect_keeps_competing_attachments_uncertain(self):
        rows = [row for row in self.reused_ip_rows() if row['__CURSOR'] != f's={A}-{INV}-2']
        data, _ = self.investigate(rows, samples=[], reports=[report(IDENTIFIER, address='127.0.0.1', seconds=12)],
                                   daemon=[upstream(11)], end=16)
        result = answers(data)[IDENTIFIER]
        self.assertEqual('Unknown', result['state'])
        self.assertIn('competing attachments', result['reason'])

    def test_attempt_at_release_or_new_connection_keeps_sub_microsecond_order_uncertain(self):
        for seconds, message in ((9, 'release'), (10, 'connection')):
            with self.subTest(seconds=seconds):
                data, _ = self.investigate(self.reused_ip_rows(), samples=[], daemon=[upstream(seconds)],
                                           reports=[report(address='127.0.0.1', seconds=12)], end=16)
                result = answers(data)[OTHER]
                self.assertEqual('Unknown', result['state'])
                self.assertIn(message, result['reason'])
                self.assertIn('same timestamp', result['reason'])

    def test_disconnect_on_other_network_does_not_close_the_recorded_attachment(self):
        unrelated = event(9, 'disconnect', network='1'*64)
        rows = [journal_entry(self.joined, 1), journal_ip(self.joined, 1), journal_entry(unrelated, 2)]
        data, _ = self.investigate(rows, samples=[])
        result = answers(data)[OTHER]
        self.assertEqual('Unknown', result['state'])
        self.assertIn('No confirmed release', result['reason'])

    def test_attempt_between_release_and_reuse_has_no_confirmed_owner(self):
        new = event(11, container=IDENTIFIER)
        rows = [journal_entry(self.joined, 1), journal_ip(self.joined, 1), journal_entry(event(9, 'disconnect'), 2),
                journal_entry(new, 3), journal_ip(new, 3, seconds=12, joined=11, container=IDENTIFIER)]
        data, _ = self.investigate(rows, samples=[], daemon=[upstream(10)],
                                   reports=[report(address='127.0.0.1', seconds=12)], end=16)
        result = answers(data)[OTHER]
        self.assertEqual('Unknown', result['state'])
        self.assertIn('No journaled Docker attachment covers', result['reason'])

    def overlapping_networks(self, endpoint=OTHER_ENDPOINT):
        duplicate = event(5, container=IDENTIFIER, network=OTHER_NETWORK)
        return [journal_entry(self.joined, 1), journal_ip(self.joined, 1), journal_entry(duplicate, 2),
                journal_ip(duplicate, 2, seconds=7, joined=5, container=IDENTIFIER, network=OTHER_NETWORK, endpoint=endpoint),
                journal_entry(event(9, 'disconnect'), 3),
                journal_entry(event(11, 'disconnect', container=IDENTIFIER, network=OTHER_NETWORK), 4)]

    def test_matching_ip_on_overlapping_networks_remains_uncertain_without_attempt_scope(self):
        data, _ = self.investigate(self.overlapping_networks(), samples=[])
        result = answers(data)[OTHER]
        self.assertEqual('Unknown', result['state'])
        self.assertIn('assignments overlap', result['reason'])
        fields = detail(data['dns_investigation']['cases'][0])
        self.assertEqual(2, len(fields['Candidate Docker endpoints']))
        self.assertTrue(any(OTHER_NETWORK in line and OTHER_ENDPOINT in line for line in fields['Candidate Docker endpoints']))

    def test_resolver_scope_selects_the_replica_on_an_overlapping_network(self):
        for scope in ({'network-id': OTHER_NETWORK, 'endpoint-id': OTHER_ENDPOINT},
                      {'network-id': OTHER_NETWORK}, {'endpoint_id': OTHER_ENDPOINT}):
            with self.subTest(scope=scope):
                reports = [report(address='127.0.0.1'), report(IDENTIFIER, address='127.0.0.1')]
                data, _ = self.investigate(self.overlapping_networks(), samples=[], reports=reports,
                                           daemon=[upstream(8, scope=scope)])
                assignments = answers(data)
                matched, = assignments[IDENTIFIER]['attempts']
                proof = matched['network_assignment']
                self.assertEqual((IDENTIFIER, OTHER_NETWORK, OTHER_ENDPOINT),
                                 (proof['container_id'], proof['network_id'], proof['endpoint_id']))
                self.assertEqual([], assignments[OTHER]['attempts'])
                case = next(case for case in data['dns_investigation']['cases']
                            if case['evidence'][0]['replica']['identifier'] == IDENTIFIER)
                self.assertIn(OTHER_ENDPOINT, detail(case)['Docker network and endpoint'][0])

    def test_contradictory_network_endpoint_and_container_cannot_fall_back_to_replica_id(self):
        for scope, identity in (({'network-id': OTHER_NETWORK, 'endpoint-id': ENDPOINT}, OTHER),
                                ({'network-id': OTHER_NETWORK, 'endpoint-id': OTHER_ENDPOINT}, OTHER),
                                ({'network-id': OTHER_NETWORK[:12]}, OTHER),
                                ({'network-id': OTHER_NETWORK, 'network_id': NETWORK}, OTHER)):
            with self.subTest(scope=scope):
                data, _ = self.investigate(self.overlapping_networks(), samples=[],
                                           daemon=[upstream(8, identifier=identity, scope=scope)])
                result = answers(data)[OTHER]
                self.assertEqual('Unknown', result['state'])
                self.assertTrue(result['attempts'][0]['network_assignment']['blocks_address_match'])

    def test_endpoint_id_reported_on_two_networks_is_uncertain_without_network_id(self):
        data, _ = self.investigate(self.overlapping_networks(endpoint=ENDPOINT), samples=[],
                                   daemon=[upstream(8, scope={'endpoint-id': ENDPOINT})])
        result = answers(data)[OTHER]
        self.assertEqual('Unknown', result['state'])
        self.assertIn('could not be tied to one network', result['reason'])

    def test_journal_capture_records_same_ip_on_distinct_networks_from_verified_inventory(self):
        duplicate = event(5, container=IDENTIFIER, network=OTHER_NETWORK)
        observed = sample(7, [self.joined, duplicate])
        observed.owners['172.18.0.4'].append((IDENTIFIER, OTHER_NETWORK, OTHER_ENDPOINT))
        with patch('faultlens.docker_network_history.collect', return_value=(observed, {'state': 'Available'})):
            first = feed.capture_assignment(JournalRunner([]), observed.events[0])
            second = feed.capture_assignment(JournalRunner([]), observed.events[1])
        self.assertEqual([('172.18.0.4', OTHER, NETWORK, ENDPOINT, self.joined['TimeNano'])], first['assignments'])
        self.assertEqual([('172.18.0.4', IDENTIFIER, OTHER_NETWORK, OTHER_ENDPOINT, duplicate['TimeNano'])],
                         second['assignments'])

    def test_start_inventory_can_preserve_the_same_ip_on_two_networks_for_one_container(self):
        duplicate, start = event(5, network=OTHER_NETWORK), lifecycle(6, 'start')
        observed = sample(7, [self.joined, duplicate, start])
        observed.owners['172.18.0.4'].append((OTHER, OTHER_NETWORK, OTHER_ENDPOINT))
        with patch('faultlens.docker_network_history.collect', return_value=(observed, {'state': 'Available'})):
            payload = feed.capture_assignment(JournalRunner([]), observed.events[-1])
        snapshot = journal_ip(start, 3, seconds=7)
        snapshot['MESSAGE'] = feed.PREFIX + json.dumps({'sequence': 3, **payload})
        rows = [journal_entry(self.joined, 1), journal_entry(duplicate, 2), journal_entry(start, 3), snapshot,
                journal_entry(lifecycle(9, 'die'), 4)]
        data, _ = self.investigate(rows, samples=[], daemon=[upstream(8, scope={'endpoint-id': OTHER_ENDPOINT})])
        proof = answers(data)[OTHER]['attempts'][0]['network_assignment']
        self.assertEqual((OTHER_NETWORK, OTHER_ENDPOINT), (proof['network_id'], proof['endpoint_id']))
        self.assertEqual(2, data['dns_investigation']['coverage']['docker_lifecycle_journal']['ip_observations'])

    def test_duplicate_ip_within_one_network_cannot_be_recorded_as_a_unique_endpoint(self):
        duplicate = event(5, container=IDENTIFIER)
        observed = sample(7, [self.joined, duplicate])
        observed.owners['172.18.0.4'].append((IDENTIFIER, NETWORK, OTHER_ENDPOINT))
        with patch('faultlens.docker_network_history.collect', return_value=(observed, {'state': 'Available'})):
            self.assertIsNone(feed.capture_assignment(JournalRunner([]), observed.events[0]))
