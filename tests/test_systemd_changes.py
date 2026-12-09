"""Regression tests for the journal evidence behind systemd changes."""
import json
import unittest

from faultlens.commands import Result
from faultlens.journal import (INVALID_CONFIGURATION, MANAGER_RELOAD_MESSAGES, SYSTEMD_EVENT_IDS, UNIT_FAILURE_RESULT,
                               UNIT_RELOADED, UNIT_RELOADING, UNIT_START_FAILED)
from faultlens.system_changes import original_records
from faultlens.systemd_changes import COMMAND_VANISHED, FATAL_CONFIGURATION
from faultlens.workflows import collect
from tests.test_problem_workflows import A, B, START, END, Runner
from tests.test_service_recovery import FAILED, STARTED, lifecycle
from tests.test_system_changes import Logs


class ChangeRunner(Runner):
    def read_journal_window(self, start, end, *, boot_id=None, query=None, system=False):
        rows = [row for row in self.rows if (boot_id is None or row['_BOOT_ID'] == boot_id)
                and start <= int(row['__REALTIME_TIMESTAMP']) <= end]
        if query == 'systemd_events':
            rows = [row for row in rows if row['MESSAGE_ID'] in SYSTEMD_EVENT_IDS or row['MESSAGE'] in MANAGER_RELOAD_MESSAGES]
        elif query == 'kernel_warnings':
            rows = []
        return Result('completed', '\n'.join(map(json.dumps, rows)), 0)


def reload(message_id, offset, *, invocation=FAILED, job_id='41', job_result=None, **fields):
    row = lifecycle(message_id, offset, invocation=invocation, job=job_result)
    row.update(JOB_TYPE='reload', JOB_ID=job_id, **fields)
    return row


def assess(rows, **options):
    return collect(ChangeRunner(rows), sources=Logs(), mode='period', since_us=START, until_us=END, **options)


class SystemdChangesTests(unittest.TestCase):
    def test_failed_reload_matches_one_job_and_deduplicates_tail_and_targeted_query(self):
        report = assess([reload(UNIT_RELOADING, 10), reload(UNIT_RELOADED, 15, job_result='timeout')])
        row, = report['system_changes']['rows']
        self.assertEqual('Supported sequence', row['assessment'])
        self.assertEqual('timeout', row['configuration']['JOB_RESULT'])
        self.assertIn('same job ID', row['reason'])
        self.assertEqual({UNIT_RELOADING, UNIT_RELOADED}, {
            item['metadata']['message_id'] for item in original_records(report, row)})
        query = report['investigations'][0]['event_search']['queries'][1]
        self.assertEqual(2, query['candidates_examined'])
        self.assertEqual('Unknown', report['root_cause'])

    def test_mismatched_or_ambiguous_job_cannot_support_reload_sequence(self):
        for start in (reload(UNIT_RELOADING, 10, job_id='42'),
                      reload(UNIT_RELOADING, 10, invocation=STARTED),
                      reload(UNIT_RELOADING, 10, job_id='4294967296'),
                      reload(UNIT_RELOADING, 10, __MONOTONIC_TIMESTAMP='15000000')):
            with self.subTest(start=start):
                report = assess([start, reload(UNIT_RELOADED, 15, job_result='failed')])
                rows = report['system_changes']['rows']
                self.assertEqual('Reload job failed', rows[0]['assessment'])
                self.assertEqual(1, len(original_records(report, rows[0])))
                self.assertTrue(any(row['completion'] == 'Reload result unknown' for row in rows))

    def test_successful_reload_does_not_explain_later_same_invocation_failure(self):
        report = assess([reload(UNIT_RELOADING, 10), reload(UNIT_RELOADED, 15, job_result='done'),
                         lifecycle(UNIT_FAILURE_RESULT, 20, invocation=FAILED)])
        row, = report['system_changes']['rows']
        self.assertEqual('Reload job completed', row['completion'])
        self.assertEqual('Uncertain', row['assessment'])
        self.assertEqual(3, len(original_records(report, row)))

    def test_unit_change_and_diagnostic_are_distinct_from_explicit_blocked_start(self):
        issue = lifecycle(INVALID_CONFIGURATION, 15, invocation=FAILED)
        issue.update(CONFIG_FILE='/etc/systemd/system/worker.service.d/override.conf', CONFIG_LINE='8')
        fatal = lifecycle('', 18, invocation=FAILED)
        fatal['MESSAGE'] = 'worker.service: ' + FATAL_CONFIGURATION
        vanished = lifecycle('', 12, invocation=FAILED)
        vanished['MESSAGE'] = 'worker.service: ' + COMMAND_VANISHED
        rows = assess([issue, fatal, vanished, lifecycle(UNIT_START_FAILED, 21, invocation=FAILED)])['system_changes']['rows']
        changes = {row['change']: row for row in rows}
        diagnostic = changes['Configuration diagnostic']
        self.assertEqual('8', diagnostic['configuration']['CONFIG_LINE'])
        self.assertEqual('Uncertain', diagnostic['assessment'])
        self.assertEqual('Uncertain', changes['Unit command configuration changed']['assessment'])
        self.assertEqual('Start blocked by configuration', changes['Fatal unit configuration']['assessment'])

    def test_manager_reload_spoofing_and_cross_boot_are_kept_separate(self):
        manager = lifecycle('', 10)
        manager.pop('UNIT')
        manager['MESSAGE'] = 'Reloading.'
        forged = lifecycle(INVALID_CONFIGURATION, 11, uid='1000')
        invalid = lifecycle(INVALID_CONFIGURATION, 12)
        invalid.update(CONFIG_FILE='/etc/systemd/invalid\nfile', CONFIG_LINE=['1', '2'])
        failed = lifecycle(UNIT_FAILURE_RESULT, 20, boot=B)
        report = assess([manager, forged, invalid, failed])
        rows = {row['change']: row for row in report['system_changes']['rows']}
        self.assertEqual({'Manager reload started', 'Configuration diagnostic'}, set(rows))
        self.assertEqual('Uncertain', rows['Manager reload started']['assessment'])
        self.assertEqual('No incident link', rows['Configuration diagnostic']['assessment'])
        self.assertEqual({}, rows['Configuration diagnostic']['configuration'])
        self.assertEqual(A, rows['Manager reload started']['boot_id'])
