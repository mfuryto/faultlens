"""Health evidence comes from completed responses in the right invocation."""

import io
import json
import unittest

from faultlens.application_health import assess_application, targeted_reader
from faultlens.commands import Result
from faultlens.journal import UNIT_STARTED, entries, evidence_record
from faultlens.service_diagnostics import after_fix
from faultlens.workflows import render
from tests.test_invocation_resources import NEW, OLD, US, case_from
from tests.test_problem_workflows import A, B
from tests.test_restart_recovery import RecoveryRunner
from tests.test_service_resources import GROUP, HOST, UNIT
from tests.test_workload_baselines import local_zone


def response(runner, offset, *, code='200', path='/readyz', identity=NEW, role='server',
             host=HOST, unit=UNIT, caddy=False, priority='6'):
    row = runner.manager(offset, '', identity)
    row.pop('INVOCATION_ID')
    row.update(_HOSTNAME=host, _COMM='caddy' if caddy else 'worker', _PID='42',
               _SYSTEMD_UNIT=unit, _SYSTEMD_CGROUP=GROUP, _SYSTEMD_INVOCATION_ID=identity, PRIORITY=priority)
    if caddy:
        row['MESSAGE'] = json.dumps({'logger': 'http.log.access', 'msg': 'handled request',
                                     'request': {'method': 'GET', 'uri': path}, 'status': code})
    else:
        row.update(HTTP_ROLE=role, HTTP_REQUEST_METHOD='GET', HTTP_RESPONSE_STATUS_CODE=code, HTTP_ROUTE=path)
    return row


class ApplicationRunner(RecoveryRunner):
    def __init__(self, *, signals=(), targeted=(), **options):
        super().__init__((5, 5, 5), **options)
        self.rows.extend(response(self, offset, **params) for offset, params in signals)
        self.targeted = [response(self, offset, **params) for offset, params in targeted]
        self.unit_calls = []

    def read_service_journal(self, unit, *, since_us=None, until_us=None, boot_id=None):
        self.unit_calls.append((unit, since_us, until_us, boot_id))
        values = [row for row in self.targeted if row['_SYSTEMD_UNIT'] == unit and row['_BOOT_ID'] == boot_id
                  and since_us <= int(row['__REALTIME_TIMESTAMP']) <= until_us]
        return Result('completed', '\n'.join(map(json.dumps, values)), 0)


def investigation(**options):
    with local_zone('UTC'):
        return ApplicationRunner(**options).investigate()


def assessment(**options):
    return case_from(investigation(**options))['recovery_assessment']['application']


def normalized(row):
    return evidence_record(entries(json.dumps(row), row['_BOOT_ID'])[0][0])


class ApplicationHealthTests(unittest.TestCase):
    def test_health_response_is_separate_from_resource_normalization(self):
        report = investigation(signals=[(150, {'path': '/readyz?private=value'})])
        case = case_from(report)
        self.assertEqual('Resources normalized', case['recovery_assessment']['outcome'])
        result = case['recovery_assessment']['application']
        self.assertEqual(('health_response', 'Health endpoint responded'), (result['state'], result['label']))
        self.assertEqual([('readiness', 200)], [(row['kind'], row['status']) for row in result['signals']])
        self.assertNotIn('private=value', json.dumps(result))
        text = io.StringIO()
        render(report, text)
        self.assertIn('Application response | Health endpoint responded', text.getvalue())
        self.assertIn('readiness | HTTP 200', text.getvalue())

    def test_caddy_completed_server_access_record_and_status_zero(self):
        check = assessment(signals=[(145, {'caddy': True, 'code': 204, 'path': '/api/data?id=9'}),
                                    (160, {'caddy': True, 'code': 0, 'path': '/readyz'})])
        self.assertEqual('response', check['state'])
        self.assertEqual([204], [row['status'] for row in check['signals']])
        self.assertIn('Proxy observations', check['limit'])

    def test_old_invocation_wrong_unit_client_record_and_early_response_are_ignored(self):
        check = assessment(signals=[(5, {}), (110, {'identity': OLD}), (115, {'unit': 'other.service'}),
                                    (120, {'role': 'client'}), (125, {'host': 'other.test'}),
                                    (130, {'code': '100'})])
        self.assertEqual('unverified', check['state'])
        self.assertEqual([], check['signals'])

    def test_cross_boot_and_clock_discontinuity_cannot_support_application_response(self):
        with local_zone('UTC'):
            runner = ApplicationRunner()
            start = next(row for row in runner.rows if row.get('INVOCATION_ID') == NEW)
            from_other_boot = dict(response(runner, 130), _BOOT_ID=B)
            bad_clock = response(runner, 150)
            bad_clock['__MONOTONIC_TIMESTAMP'] = start['__MONOTONIC_TIMESTAMP']
            check = assess_application(UNIT, normalized(start), None,
                                       [normalized(from_other_boot), normalized(bad_clock)], True,
                                       (runner.anchor + 180) * US)
        self.assertEqual('uncertain', check['state'])
        self.assertEqual([], check['signals'])

    def test_tied_manager_starts_leave_later_http_evidence_uncertain(self):
        with local_zone('UTC'):
            runner = ApplicationRunner()
            start = next(row for row in runner.rows if row.get('INVOCATION_ID') == NEW)
            tied = runner.manager(45, UNIT_STARTED, OLD)
            tied['__CURSOR'] = 's=synthetic-tied'
            check = assess_application(UNIT, normalized(start), None,
                                       [normalized(tied), normalized(response(runner, 150))], True,
                                       (runner.anchor + 180) * US)
        self.assertEqual('uncertain', check['state'])
        self.assertIn('restart timestamp', check['reason'])

    def test_redirect_liveness_and_error_are_not_successful_application_responses(self):
        for signals, state in (([(150, {'code': '302'})], 'limited'),
                               ([(150, {'path': '/livez'})], 'limited'),
                               ([(150, {'code': '503'})], 'error'),
                               ([(145, {}), (155, {'code': '500', 'path': '/api'})], 'mixed')):
            with self.subTest(state=state):
                self.assertEqual(state, assessment(signals=signals)['state'])

    def test_response_and_later_failure_remain_visible_and_later_invocation_is_not_borrowed(self):
        result = case_from(investigation(signals=[(140, {}), (250, {})], fail_at=233))['recovery_assessment']
        self.assertEqual('Service failed again', result['outcome'])
        self.assertEqual('interrupted', result['application']['state'])
        self.assertEqual(1, len(result['application']['signals']))

    def test_reads_targeted_unit_scope_only_if_needed_and_bounded(self):
        with local_zone('UTC'):
            runner = ApplicationRunner(targeted=[(160, {}), (260, {'identity': OLD})], fail_at=233)
            check = case_from(runner.investigate())['recovery_assessment']['application']
            self.assertEqual('interrupted', check['state'])
            self.assertEqual([(UNIT, (runner.anchor + 45) * US + 1, (runner.anchor + 233) * US - 1, A)],
                             runner.unit_calls)
            runner = ApplicationRunner(signals=[(150, {})], targeted=[(160, {})])
            self.assertEqual('health_response', case_from(runner.investigate())['recovery_assessment']['application']['state'])
            self.assertEqual([], runner.unit_calls)
            reader = targeted_reader(runner)
            for _ in range(3):
                reader(UNIT, A, runner.anchor * US, runner.until * US)
            _, note = reader(UNIT, A, runner.anchor * US, runner.until * US)
            self.assertIn('read limit reached', note)
            self.assertEqual(3, len(runner.unit_calls))

    def test_targeted_reader_rejects_response_outside_selected_boot(self):
        with local_zone('UTC'):
            runner = ApplicationRunner()
            foreign = dict(response(runner, 150), _BOOT_ID=B)
            runner.read_service_journal = lambda *args, **kwargs: Result('completed', json.dumps(foreign), 0)
            records, note = targeted_reader(runner)(UNIT, A, runner.anchor * US, runner.until * US)
        self.assertEqual([], records)
        self.assertIn('invalid or unexpected records', note)

    def test_newer_readiness_rejection_supersedes_an_earlier_success(self):
        check = assessment(signals=[(150, {}), (170, {'code': '404'})])
        self.assertEqual('limited', check['state'])
        self.assertEqual([200, 404], [item['status'] for item in check['signals']])

    def test_check_after_fix_can_show_a_retained_application_response(self):
        with local_zone('UTC'):
            runner = ApplicationRunner(signals=[(150, {})])
            start = next(row for row in runner.rows if row.get('INVOCATION_ID') == NEW)
            signal = next(row for row in runner.rows if row.get('HTTP_ROLE') == 'server')
            report = {'unit': UNIT, 'journal_scope': {'since_us': runner.anchor * US, 'until_us': runner.until * US},
                      'status': {'state': 'unavailable', 'properties': {}},
                      'journal': {'state': 'available', 'record_limit_reached': False, 'unsupported_messages': 0},
                      'journal_records': [normalized(start), normalized(signal)]}
            result = after_fix(report, {'component': UNIT, 'boot_id': A, 'realtime_us': (runner.anchor - 15) * US})
        self.assertIn('Health endpoint responded', result['Functional verification'])
        self.assertIn('HTTP 200', result['Observed HTTP responses (UTC)'][0])
