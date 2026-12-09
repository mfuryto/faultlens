"""Regression coverage for historical changes and incident scope."""
from datetime import datetime
import io
import unittest
from unittest.mock import patch

from faultlens.journal import UNIT_FAILURE_RESULT, UNIT_STARTED, UNIT_STARTING, UNIT_STOPPED
from faultlens.system_changes import MAX_ROWS, PACKAGE_LOGS, local_times, original_records
from faultlens.workflows import collect, render
from tests.test_problem_workflows import A, B, START, END, Runner, event
from tests.test_service_recovery import FAILED, STARTED, lifecycle


class Logs:
    def __init__(self, content=None):
        self.content = content or {}

    def read(self, path, limit):
        if path not in self.content:
            raise FileNotFoundError(path)
        return self.content[path]


def assess(rows, logs=None, **options):
    return collect(Runner(rows), sources=logs or Logs(), mode='period',
                   since_us=START, until_us=END, **options)


def sequence():
    return [lifecycle(UNIT_STARTING, 10, invocation=FAILED),
            lifecycle(UNIT_FAILURE_RESULT, 20, invocation=FAILED),
            lifecycle(UNIT_STARTED, 25, invocation=STARTED)]


class SystemChangesTests(unittest.TestCase):
    def test_supported_start_failure_sequence_opens_both_originals(self):
        report = assess(sequence())
        start, recovery = report['system_changes']['rows']
        self.assertEqual('Supported sequence', start['assessment'])
        self.assertEqual('After failure', recovery['assessment'])
        self.assertEqual('Unknown', report['root_cause'])
        originals = original_records(report, start)
        self.assertEqual([UNIT_STARTING, UNIT_FAILURE_RESULT],
                         [record['metadata']['message_id'] for record in originals])

    def test_identity_order_and_spoofed_manager(self):
        rows = [lifecycle(UNIT_STARTING, 10, invocation=STARTED),
                lifecycle(UNIT_STARTING, 11, invocation=FAILED, boot=B),
                lifecycle(UNIT_STARTING, 12, invocation=FAILED, uid='1000'),
                lifecycle(UNIT_STOPPED, 13, unit='different.service'),
                lifecycle(UNIT_STARTING, 14, invocation=FAILED, monotonic=20_000_000),
                lifecycle(UNIT_FAILURE_RESULT, 20, invocation=FAILED)]
        changes = assess(rows)['system_changes']['rows']
        self.assertEqual(4, len(changes))
        self.assertEqual(2, sum(row['assessment'] == 'No incident link' for row in changes))
        uncertainties = [row['reason'] for row in changes if row['assessment'] == 'Uncertain']
        self.assertTrue(any('different invocations' in reason for reason in uncertainties))
        self.assertTrue(any('unique order' in reason for reason in uncertainties))
        self.assertTrue(all(row['boot_id'] == A for row in assess(rows, boot_id=A)['system_changes']['rows']))

    def test_package_versions_window_rotation_coverage_and_no_boot_attribution(self):
        def stamp(offset):
            return datetime.fromtimestamp(START // 1_000_000 + offset).strftime('%Y-%m-%d %H:%M:%S')
        logs = Logs({PACKAGE_LOGS[1]: f'{stamp(15)} upgrade worker:amd64 1.0-1 1.1-1\n'
                    f'{stamp(-1)} install outside:amd64 <none> 3\ninvalid time upgrade x 1 2\n'})
        report = assess(sequence(), logs, boot_id=A)
        overview = report['system_changes']
        package, = [row for row in overview['rows'] if row['category'] == 'Package action']
        self.assertEqual(('1.0-1', '1.1-1'), (package['previous'], package['new']))
        self.assertIsNone(package['boot_id'])
        self.assertEqual('Uncertain', package['assessment'])
        self.assertEqual(1, package['source']['line'])
        self.assertIn('Missing', overview['package_coverage'][PACKAGE_LOGS[0]])
        self.assertIn('Partial', overview['package_coverage'][PACKAGE_LOGS[1]])
        output = io.StringIO()
        render(report, output)
        self.assertIn('System changes', output.getvalue())
        self.assertIn('worker:amd64 | upgrade | Uncertain', output.getvalue())

    def test_ambiguous_package_times_are_omitted_and_cap_preserves_supported_links(self):
        log = '\n'.join(f'2026-01-01 00:00:00 upgrade pkg{i} 1 2' for i in range(MAX_ROWS + 2))
        logs = Logs({PACKAGE_LOGS[0]: log})
        with patch('faultlens.system_changes.local_times', return_value={START, END}):
            changes = assess([], logs)['system_changes']
        self.assertEqual([], changes['rows'])
        self.assertIn('ambiguous', changes['package_coverage'][PACKAGE_LOGS[0]])
        with patch('faultlens.system_changes.local_times', return_value={START}):
            changes = assess(sequence(), logs)['system_changes']
        self.assertTrue(changes['row_limit_reached'])
        self.assertEqual(MAX_ROWS, len(changes['rows']))
        self.assertEqual('Supported sequence', changes['rows'][0]['assessment'])
        self.assertEqual(set(), local_times('2026-02-30 12:00:00'))


def runtime_message(offset, expected_message, *, comm, exe, unit=None, transport='syslog'):
    row = event(A, offset, offset * 1_000_000, expected_message)
    row.update(_COMM=comm, _EXE=exe, _TRANSPORT=transport)
    if unit is not None:
        row['_SYSTEMD_UNIT'] = unit
    return row


class RuntimeHistoryTests(unittest.TestCase):
    def test_cron_dispatch_and_networkd_carrier_retain_originals_and_no_causal_link(self):
        cron = runtime_message(10, '(worker) CMD (/bin/true private-argument)',
                               comm='CRON', exe='/usr/sbin/cron')
        carrier = runtime_message(11, 'enp1s0: Lost carrier', comm='systemd-network',
                                  exe='/usr/lib/systemd/systemd-networkd', unit='systemd-networkd.service',
                                  transport='journal')
        report = assess([cron, carrier])
        rows = report['system_changes']['rows']
        self.assertEqual([('enp1s0', 'Carrier lost reported'), ('worker', 'Cron command dispatch reported')],
                         [(row['component'], row['change']) for row in rows])
        self.assertEqual([carrier['MESSAGE'], cron['MESSAGE']],
                         [original_records(report, row)[0]['message'] for row in rows])
        self.assertTrue(all(row['assessment'] == 'Uncertain' for row in rows))
        output = io.StringIO()
        render(report, output)
        changes = output.getvalue().split('System changes', 1)[1]
        self.assertNotIn('private-argument', changes)

    def test_misleading_runtime_messages_and_out_of_scope_events_are_ignored(self):
        reports = [
            runtime_message(12, '(worker) CMD (/bin/true)', comm='CRON', exe='/tmp/cron'),
            runtime_message(13, '(worker) CMD (/bin/true)', comm='logger', exe='/usr/sbin/cron'),
            runtime_message(14, 'enp1s0: Gained carrier', comm='systemd-network',
                            exe='/usr/lib/systemd/systemd-networkd', unit='other.service'),
            runtime_message(15, 'enp1s0: Lost carrier (reason unknown)', comm='systemd-network',
                            exe='/usr/lib/systemd/systemd-networkd', unit='systemd-networkd.service'),
            runtime_message(-1, '(worker) CMD (/bin/true)', comm='CRON', exe='/usr/sbin/cron'),
        ]
        self.assertEqual([], assess(reports)['system_changes']['rows'])

    def test_distinguishes_mount_and_timer_activity_from_service_or_job_completion(self):
        rows = [lifecycle(UNIT_STARTED, 10, unit='backup.timer'),
                lifecycle(UNIT_STOPPED, 11, unit='media.mount', job='done'),
                lifecycle(UNIT_FAILURE_RESULT, 12, unit='data.automount'),
                lifecycle(UNIT_STARTED, 13, unit='unreliable.mount', job='failed'),
                lifecycle(UNIT_STARTED, 14, unit='spoofed.timer', uid='1000')]
        rows[1]['JOB_TYPE'] = 'stop'
        report = assess(rows)
        changes = report['system_changes']['rows']
        self.assertEqual(['data.automount', 'media.mount', 'backup.timer'],
                         [row['component'] for row in changes])
        self.assertIn('does not establish job execution', changes[2]['missing'])
        self.assertIn('independent mount state', changes[1]['missing'])
        self.assertTrue(all(original_records(report, row) for row in changes))
