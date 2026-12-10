"""Keep the failed lookup, retained container settings and live resolver distinct."""
from io import StringIO
import unittest

from faultlens import resolver_context
from faultlens.commands import Result
from faultlens.dns_investigation import MAX_DNS_INSPECTIONS, detail, replica_selector
from faultlens.workflows import render
from tests.test_compose_replica import DiscoveryRunner, docker_report, investigate, resolver_report
from tests.test_configured_container import IDENTIFIER, LABELS, OTHER, result
from tests.test_dns_investigation import DNSRunner, TIMEOUT


def container_config(identifier=OTHER, **overrides):
    return {'Id': identifier, 'Created': '2026-12-10T10:00:01Z', 'State': {'Running': False, 'Pid': 0},
            'Config': {'Labels': LABELS}, 'HostConfig': {'Dns': ['192.0.2.9', '2001:db8::53']}, **overrides}


class RetainedDocker(DNSRunner):
    def __init__(self, rows, metadata):
        super().__init__(rows)
        self.metadata = metadata
        self.inspections = []

    def read_container_metadata(self, runtime, identifier, owner):
        self.inspections.append((runtime, identifier, owner))
        return self.metadata(identifier)


class HistoricalResolverTests(unittest.TestCase):
    def test_journal_reports_the_failing_replica_endpoint_when_container_is_gone(self):
        message = TIMEOUT.replace('127.0.0.53', '127.0.0.11')
        runner = RetainedDocker([docker_report(MESSAGE=message)], lambda _: Result('completed', '', 22))
        report = investigate(runner)
        case = report['dns_investigation']['cases'][0]
        history = case['historical_resolver']
        self.assertEqual('127.0.0.11', history['endpoint']['address'])
        self.assertEqual(case['evidence'][0]['reference'], history['endpoint']['reference'])
        self.assertEqual('Unknown', history['configuration']['state'])
        self.assertIn('upstream server is unknown', detail(case)['Resolver reported at failure'])
        output = StringIO()
        render(report, output)
        self.assertIn('Resolver reported at failure | 127.0.0.11', output.getvalue())

    def test_stopped_replica_retains_dns_overrides_without_proving_the_lookup_endpoint(self):
        runner = RetainedDocker([docker_report(MESSAGE='getaddrinfo EAI_AGAIN api.example')],
                                lambda identifier: result(container_config(identifier, Config={
                                    'Labels': LABELS, 'Env': ['EXAMPLE_SECRET=private-value']})))
        case = investigate(runner)['dns_investigation']['cases'][0]
        history = case['historical_resolver']
        self.assertNotIn('endpoint', history)
        self.assertEqual([('Docker', OTHER, 0)], runner.inspections)
        self.assertEqual(OTHER, history['configuration']['container_id'])
        self.assertEqual(['192.0.2.9', '2001:db8::53'], history['configuration']['nameservers'])
        self.assertNotIn('private-value', str(history))
        self.assertTrue(detail(case)['Resolver reported at failure'].startswith('Unknown'))
        self.assertIn('Effective resolver and upstream use remain unverified', detail(case)['Historical Docker DNS settings'])

    def test_unrelated_later_or_invalid_settings_do_not_replace_journal_evidence(self):
        invalid = (
            container_config(IDENTIFIER),
            container_config(Created='2026-12-10T10:00:11Z'),
            container_config(Config={'Labels': {}}),
            container_config(HostConfig={'Dns': ['192.0.2.9', 'dns.example']}),
        )
        for metadata in invalid:
            with self.subTest(metadata=metadata):
                runner = RetainedDocker([docker_report()], lambda _: result(metadata))
                history = investigate(runner)['dns_investigation']['cases'][0]['historical_resolver']
                self.assertEqual('127.0.0.53', history['endpoint']['address'])
                self.assertEqual('Unknown', history['configuration']['state'])
                self.assertNotIn('nameservers', history['configuration'])

    def test_partial_or_inconsistent_record_cannot_attribute_the_endpoint_or_trigger_inspection(self):
        for overrides in ({'CONTAINER_PARTIAL_MESSAGE': 'true'}, {'CONTAINER_ID': IDENTIFIER[:12]}):
            with self.subTest(overrides=overrides):
                runner = RetainedDocker([docker_report(**overrides)], lambda _: result(container_config()))
                history = investigate(runner)['dns_investigation']['cases'][0]['historical_resolver']
                self.assertNotIn('endpoint', history)
                self.assertEqual('Unknown', history['configuration']['state'])
                self.assertEqual([], runner.inspections)

    def test_inspection_is_bounded_and_reused_for_the_same_id(self):
        rows = [{**docker_report(CONTAINER_ID_FULL=identifier, CONTAINER_ID=identifier[:12]),
                 '__CURSOR': f's=dns-{index}', '__MONOTONIC_TIMESTAMP': str(10_000_000+index)}
                for index, identifier in enumerate([OTHER, OTHER] + [f'{i:064x}' for i in range(1, 7)])]
        runner = RetainedDocker(rows, lambda identifier: result(container_config(identifier)))
        cases = investigate(runner)['dns_investigation']['cases']
        self.assertEqual(MAX_DNS_INSPECTIONS, len(runner.inspections))
        self.assertEqual(MAX_DNS_INSPECTIONS, len(set(runner.inspections)))
        self.assertEqual(1, runner.inspections.count(('Docker', OTHER, 0)))
        self.assertTrue(all(case['historical_resolver']['endpoint'] for case in cases))
        self.assertTrue(any('lookup limit' in case['historical_resolver']['configuration'].get('reason', '') for case in cases))

    def test_inconsistent_report_and_empty_dns_overrides_leave_the_resolver_unknown(self):
        message = TIMEOUT.replace('->127.0.0.53', '->192.0.2.9')
        runner = RetainedDocker([docker_report(MESSAGE=message)],
                                lambda _: result(container_config(HostConfig={'Dns': None})))
        case = investigate(runner)['dns_investigation']['cases'][0]
        self.assertNotIn('endpoint', case['historical_resolver'])
        self.assertIn('No explicit overrides recorded', detail(case)['Historical Docker DNS settings'])
        self.assertTrue(detail(case)['Resolver reported at failure'].startswith('Unknown'))

    def test_current_resolver_shows_historical_endpoint_and_distinct_live_nameserver(self):
        runner = RetainedDocker([docker_report()], lambda _: result(container_config()))
        case = investigate(runner)['dns_investigation']['cases'][0]
        ref = resolver_context.parse_replica_evidence(':'.join(map(str, replica_selector(case))))
        current = resolver_report(DiscoveryRunner(), ref, target=None)
        fields = resolver_context.detail(resolver_context.with_journal(current, case))
        self.assertIn('127.0.0.53', fields['Resolver reported at failure'])
        self.assertIn('192.0.2.9', fields['Historical Docker DNS settings'])
        self.assertIn('192.0.2.52', fields['Configured nameservers'][0])
