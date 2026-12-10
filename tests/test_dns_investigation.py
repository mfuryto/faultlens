"""Investigate resolver and service evidence with bounded synthetic journal windows."""
import io
import json
import unittest

from faultlens.cli import main
from faultlens.commands import Result
from faultlens.journal import UNIT_FAILURE_RESULT, UNIT_STARTED
from faultlens.tui_model import Settings
from faultlens.workflows import collect, story
from faultlens.workspace import workflow_entries
from tests.test_incidents import record
from tests.test_problem_workflows import A, B, END, START, Runner

RESOLVER = 'systemd-resolved.service'
INVOCATION = 'e' * 32
APP = 'web.service'
TIMEOUT = 'dial tcp: lookup api.example on 127.0.0.53:53: read udp 127.0.0.1:40000->127.0.0.53:53: i/o timeout'


def journal(message, seconds, *, boot=A, **fields):
    return record(message, realtime=START+seconds*1_000_000, monotonic=seconds*1_000_000,
                  _BOOT_ID=boot, _TRANSPORT='journal', __CURSOR=f's={boot[0]}-{seconds}', **fields)


def lifecycle(seconds, action=UNIT_FAILURE_RESULT, **fields):
    return journal('Resolver lifecycle', seconds, _PID='1', _UID='0', _COMM='systemd', UNIT=RESOLVER,
                   MESSAGE_ID=action, INVOCATION_ID='c'*32, **fields)


def application(message, seconds, *, unit=APP, **fields):
    return journal(message, seconds, _SYSTEMD_UNIT=unit, _SYSTEMD_INVOCATION_ID=INVOCATION, **fields)


class DNSRunner(Runner):
    def __init__(self, tail, resolver=()):
        super().__init__(tail)
        self.resolver = resolver

    def read_journal_window(self, start, end, *, boot_id=None, query=None, system=False):
        if query != 'resolver_events':
            return super().read_journal_window(start, end, boot_id=boot_id, query=query, system=system)
        self.window_calls.append((start, end, boot_id, query, system))
        if query in self.fail:
            return Result('completed', '', 1)
        rows = [row for row in self.resolver if (not boot_id or row['_BOOT_ID'] == boot_id)
                and start <= int(row['__REALTIME_TIMESTAMP']) <= end]
        return Result('completed', '\n'.join(map(json.dumps, rows)), 0)


def investigate(runner, **options):
    return collect(runner, mode='period', since_us=START, until_us=END, **options)


class DNSInvestigationTests(unittest.TestCase):
    def test_ties_a_local_stub_failure_to_service_without_counting_duplicate_records(self):
        resolved = lifecycle(10)
        runner = DNSRunner([resolved, application(TIMEOUT, 11)], [resolved, lifecycle(125)])
        report = investigate(runner, boot_id=A, system_journal=True)
        result = report['dns_investigation']
        self.assertEqual(2, result['matching_cases'])
        linked = result['cases'][0]
        self.assertEqual(('Local resolver implicated', APP, INVOCATION),
                         (linked['assessment'], linked['unit'], linked['invocation']))
        self.assertEqual(['application', 'failed'], [row['kind'] for row in linked['evidence']])
        self.assertIn('wider impact unverified', linked['uncertainty'])
        self.assertIn((START, END, A, 'resolver_events', True), runner.window_calls)

    def test_service_error_and_name_not_found_do_not_establish_a_resolver_outage(self):
        tail = [application('lookup missing.example on 127.0.0.53:53: no such host', 15),
                application('getaddrinfo: Temporary failure in name resolution', 14),
                application('lookup api.example on 192.0.2.9:53: i/o timeout', 13),
                journal('lookup fabricated.example: no such host', 12, UNIT=APP)]
        report = investigate(DNSRunner(tail, [lifecycle(10)]))
        cases = [case for case in report['dns_investigation']['cases'] if case['unit'] != RESOLVER]
        self.assertEqual(3, len(cases))
        self.assertEqual('Name lookup failed in this service', cases[0]['assessment'])
        self.assertTrue(all(len(case['evidence']) == 1 for case in cases))
        self.assertIn('search domains', cases[0]['first_check'])

    def test_correlation_requires_same_boot_preceding_time_and_no_intervening_restart(self):
        for seconds, resolver in ((20, [lifecycle(5, boot=B)]), (20, [lifecycle(25)]),
                                  (20, [lifecycle(5), lifecycle(12, UNIT_STARTED)]), (75, [lifecycle(2)])):
            with self.subTest(resolver=resolver):
                data = investigate(DNSRunner([application(TIMEOUT, seconds)], resolver))
                result = next(case for case in data['dns_investigation']['cases'] if case['unit'] == APP)
                self.assertEqual('Service lookup failed; resolver link uncertain', result['assessment'])

    def test_inconsistent_lookup_endpoint_cannot_corroborate_a_local_resolver_failure(self):
        inconsistent = TIMEOUT.replace('->127.0.0.53:53', '->192.0.2.1:53')
        result = investigate(DNSRunner([application(inconsistent, 11)], [lifecycle(10)]))['dns_investigation']
        service = next(case for case in result['cases'] if case['unit'] == APP)
        self.assertEqual('DNS timeout', service['symptom'])
        self.assertIsNone(service['server'])
        self.assertEqual(1, len(service['evidence']))

    def test_dnssec_requires_matching_name_and_genuine_resolver_sender(self):
        fields = {'_SYSTEMD_UNIT': RESOLVER, '_COMM': 'systemd-resolve'}
        resolver = journal('DNSSEC validation failed for question api.example IN A: no-signature', 10, **fields)
        fake = journal('DNSSEC validation failed for question other.example IN A: no-signature', 11,
                       _SYSTEMD_UNIT='fake.service', _COMM='systemd-resolve')
        tail = [fake, application('lookup API.example. on 127.0.0.53:53: server misbehaving', 13),
                application('lookup other.example on 127.0.0.53:53: server misbehaving', 14)]
        result = investigate(DNSRunner(tail, [resolver]))['dns_investigation']
        self.assertEqual(['api.example'], [case['name'] for case in result['cases'] if len(case['evidence']) == 2])

    def test_stub_disable_can_precede_started_record_from_its_own_invocation(self):
        stub = journal('Another process is already listening on UDP socket 127.0.0.53:53.\n'
                       'Turning off local DNS stub support.', 9, _SYSTEMD_UNIT=RESOLVER,
                       _COMM='systemd-resolve', _SYSTEMD_INVOCATION_ID='c'*32)
        result = investigate(DNSRunner([application(TIMEOUT, 11)], [stub, lifecycle(10, UNIT_STARTED)]))
        self.assertEqual('Local resolver implicated', result['dns_investigation']['cases'][0]['assessment'])

    def test_unavailable_resolver_query_keeps_service_result_and_limits_first_check(self):
        runner = DNSRunner([application(TIMEOUT, 11)])
        runner.fail.add('resolver_events')
        report = investigate(runner)
        result = report['dns_investigation']
        self.assertTrue(result['partial'])
        self.assertEqual('unavailable', result['coverage']['resolver_events']['state'])
        self.assertIn('Recorded DNS', story(report)['answer'])
        self.assertIn('used by this service', story(report)['next'])
        answer, first, *_ = workflow_entries(report, Settings())
        case = result['cases'][0]
        self.assertEqual('Investigation answer', answer.cells[0])
        self.assertEqual(('First check', case['assessment'], case['unit'], story(report)['next']), first.cells)
        self.assertEqual(case['uncertainty'], first.detail['Uncertainty'])
        disabled = investigate(runner, search_events=False)
        self.assertEqual('not_requested', disabled['dns_investigation']['coverage']['resolver_events']['state'])

    def test_cli_explains_unknown_when_no_failure_matched(self):
        output = io.StringIO()
        self.assertEqual(0, main(['investigate','--since-us',str(START),'--until-us',str(END)],
                                 runner=DNSRunner([]), stdout=output))
        self.assertIn('Resolver and lookup health are unknown', output.getvalue())


class DNSInvestigationUITests(unittest.IsolatedAsyncioTestCase):
    async def test_details_open_invocation_and_matched_records(self):
        from textual.widgets import Input
        from faultlens.textual_app import DetailDialog, FaultlensApp, ResolverContextDialog, SourceDialog

        report = investigate(DNSRunner([application(TIMEOUT, 11)], [lifecycle(10)]))
        app = FaultlensApp(initial_collect=False)
        entry = next(row for row in workflow_entries(report, Settings()) if row.kind == 'dns_investigation')
        async with app.run_test(size=(110, 36)) as pilot:
            app.open_entry(entry, report)
            self.assertIsInstance(app.screen, SourceDialog)
            await pilot.press('enter')
            self.assertIsInstance(app.screen, DetailDialog)
            self.assertEqual(INVOCATION, app.screen.entry.detail['Invocation'])
            self.assertEqual(2, len(app.screen.entry.detail['Journal evidence']))
            await pilot.click('#resolver-context')
            self.assertIsInstance(app.screen, ResolverContextDialog)
            self.assertEqual(APP, app.screen.query_one('#resolver-target', Input).value)
