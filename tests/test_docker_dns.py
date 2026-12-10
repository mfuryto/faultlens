"""Exercise native Docker resolver journal records through Investigate."""
from io import StringIO
import json
import unittest

from faultlens.commands import Result
from faultlens.dns_investigation import detail
from faultlens.workflows import collect, render
from tests.test_compose_replica import docker_report, replica_journal
from tests.test_configured_container import IDENTIFIER, OTHER, START
from tests.test_dns_investigation import DNSRunner
from tests.test_problem_workflows import A, B


def upstream(seconds, *, server='udp:192.0.2.9:53', source='udp:172.18.0.4:50100',
             name='API.example.', identifier=None, json_format=False, scope=None, **metadata):
    fields = {'time': '2026-12-10T10:00:00Z', 'level': 'error',
              'msg': '[resolver] failed to query external DNS server', 'client-addr': source,
              'dns-server': server, 'error': 'i/o timeout', 'question': f';{name}\tIN\t A'}
    if identifier:
        fields['container'] = identifier
    if scope:
        fields.update(scope)
    message = json.dumps(fields) if json_format else ' '.join(f'{key}={json.dumps(value)}' for key, value in fields.items())
    sender = {'_COMM': 'dockerd', '_UID': '0', '_EXE': '/usr/bin/dockerd', '_SYSTEMD_UNIT': 'docker.service'}
    transport = metadata.pop('_TRANSPORT', 'stdout')
    record = replica_journal(message, seconds, **{**sender, **metadata})
    record['_TRANSPORT'] = transport
    return record


def report(identifier=OTHER, address='172.18.0.4', seconds=10):
    message = f'lookup api.example on 127.0.0.11:53: read udp {address}:41000->127.0.0.11:53: i/o timeout'
    row = docker_report(MESSAGE=message, CONTAINER_ID_FULL=identifier, CONTAINER_ID=identifier[:12])
    return {**row, '__REALTIME_TIMESTAMP': str(START+seconds*1_000_000),
            '__MONOTONIC_TIMESTAMP': str(seconds*1_000_000), '__CURSOR': f's=replica-{identifier}-{seconds}'}


class DockerDNSRunner(DNSRunner):
    def __init__(self, tail, daemon=(), denied=False):
        super().__init__(tail)
        self.daemon = daemon
        self.denied = denied

    def read_journal_window(self, start, end, *, boot_id=None, query=None, system=False):
        if query != 'docker_dns_events':
            return super().read_journal_window(start, end, boot_id=boot_id, query=query, system=system)
        self.window_calls.append((start, end, boot_id, query, system))
        if self.denied:
            return Result('completed', '', 1)
        return Result('completed', '\n'.join(json.dumps(row) for row in self.daemon
                                            if (not boot_id or row['_BOOT_ID'] == boot_id)
                                            and start <= int(row['__REALTIME_TIMESTAMP']) <= end), 0)


def investigate(runner, **options):
    return collect(runner, mode='period', since_us=START, until_us=START+120_000_000, **options)


def answers(data):
    return {case['evidence'][0]['replica']['identifier']: case['historical_resolver']['upstream']
            for case in data['dns_investigation']['cases']}


def endpoints(answer):
    return [item['upstream']['address'] for item in answer['attempts']]


class DockerUpstreamTests(unittest.TestCase):
    def test_exact_ids_keep_replicas_separate_and_report_all_retained_servers(self):
        first = upstream(6, identifier=OTHER)
        second = upstream(7, identifier=OTHER, server='udp:[2001:db8::53]:53', json_format=True)
        competitor = upstream(8, identifier=IDENTIFIER, server='udp:192.0.2.22:53')
        runner = DockerDNSRunner([report(), report(IDENTIFIER), first], [first, second, competitor])
        data = investigate(runner, boot_id=A, system_journal=True)
        result = answers(data)
        self.assertEqual('Replica ID matched', result[OTHER]['state'])
        self.assertEqual(['192.0.2.9', '2001:db8::53'], endpoints(result[OTHER]))
        self.assertEqual(['192.0.2.22'], endpoints(result[IDENTIFIER]))
        self.assertEqual(first['MESSAGE'], result[OTHER]['attempts'][0]['message'])
        self.assertIn((START, START+120_000_000, A, 'docker_dns_events', True), runner.window_calls)
        output = StringIO()
        render(data, output)
        self.assertIn('[2001:db8::53]:53/udp', output.getvalue())

    def test_native_unscoped_record_can_support_a_likely_replica_without_matching_ports(self):
        runner = DockerDNSRunner([report(), report(IDENTIFIER, address='172.18.0.5')], [upstream(8)])
        result = answers(investigate(runner))
        self.assertEqual('Likely replica', result[OTHER]['state'])
        self.assertIn('transaction and replica attribution remain uncertain', result[OTHER]['reason'])
        self.assertEqual(['192.0.2.9'], endpoints(result[OTHER]))
        self.assertEqual('Unknown', result[IDENTIFIER]['state'])

    def test_shared_or_loopback_source_addresses_leave_only_candidates(self):
        for rows, source in (([report(), report(IDENTIFIER)], 'udp:172.18.0.4:50100'),
                             ([report(address='127.0.0.1')], 'udp:127.0.0.1:50100')):
            with self.subTest(source=source):
                data = investigate(DockerDNSRunner(rows, [upstream(8, source=source)]))
                self.assertEqual('Unknown', answers(data)[OTHER]['state'])
                row = next(case for case in data['dns_investigation']['cases']
                           if case['evidence'][0]['replica']['identifier'] == OTHER)
                self.assertIn('192.0.2.9:53/udp', detail(row)['Nearby Docker upstream candidates'][0])

    def test_other_boot_question_later_failure_and_other_id_cannot_supply_upstream(self):
        rows = [upstream(8, boot=B, identifier=OTHER), upstream(7, name='other.example.', identifier=OTHER),
                upstream(11, identifier=OTHER), upstream(9, identifier=IDENTIFIER)]
        result = answers(investigate(DockerDNSRunner([report()], rows)))[OTHER]
        self.assertEqual('Unknown', result['state'])
        self.assertEqual([], result['attempts'])

    def test_forwarded_container_messages_and_malformed_or_conflicting_daemon_records_are_rejected(self):
        original = upstream(6, identifier=OTHER)
        conflict = {**original, 'MESSAGE': original['MESSAGE'].replace('192.0.2.9', '192.0.2.10')}
        forwarded = upstream(7, identifier=OTHER, _TRANSPORT='journal', CONTAINER_ID_FULL=OTHER)
        forged = upstream(8, identifier=OTHER, _EXE='/tmp/dockerd')
        malformed = upstream(9, server='udp:192.0.2.9:99999')
        data = investigate(DockerDNSRunner([report(), original], [conflict, forwarded, forged, malformed]))
        result = answers(data)[OTHER]
        self.assertEqual([], result['attempts'])
        self.assertTrue(result['partial'])

    def test_failed_dedicated_query_keeps_tail_evidence_and_shows_gap(self):
        data = investigate(DockerDNSRunner([report(), upstream(8, identifier=OTHER)], denied=True))
        self.assertEqual('unavailable', data['dns_investigation']['coverage']['docker_dns_events']['state'])
        self.assertTrue(answers(data)[OTHER]['partial'])
        self.assertEqual(['192.0.2.9'], endpoints(answers(data)[OTHER]))
