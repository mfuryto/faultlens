"""Regressions for package outcomes and evidence-qualified service joins."""
from datetime import datetime
import gzip
import io
import unittest

from faultlens.journal import UNIT_FAILURE_RESULT
from faultlens.package_history import HISTORY, TERMINAL, UNATTENDED, BYTE_LIMIT
from faultlens.system_changes import PACKAGE_LOGS, original_records
from faultlens.workflows import render
from tests.test_problem_workflows import A, B, START
from tests.test_service_recovery import FAILED, lifecycle
from tests.test_system_changes import Logs, assess


def stamp(offset):
    return datetime.fromtimestamp(START // 1_000_000 + offset).strftime('%Y-%m-%d  %H:%M:%S')


def apt(changes, *, start=5, end=30, command='/usr/bin/apt upgrade', error=False):
    return (f'Start-Date: {stamp(start)}\nCommandline: {command}\n{changes}\n'
            + ('Error: Sub-process returned an error code\n' if error else '')
            + (f'End-Date: {stamp(end)}\n' if end is not None else ''))


def terminal(body, *, start=5, end=30):
    return f'Log started: {stamp(start)}\n{body}\nLog ended: {stamp(end)}\n'


class PackageLogs(Logs):
    def read_bytes(self, path, limit):
        return self.read(path, limit)


class PackageHistoryTests(unittest.TestCase):
    def test_apt_versions_completed_error_and_truncated_transactions(self):
        logs = PackageLogs({HISTORY[0]:
            apt('Install: other:amd64 (2, automatic)\nUpgrade: worker:amd64 (1:1.0, 1:1.1)')
            + apt('Remove: removed:amd64 (4)', start=31, end=42, error=True)
            + apt('Purge: obsolete:amd64 (1)', start=45, end=None)})
        report = assess([], logs)
        rows = {row['component']: row for row in report['system_changes']['rows']}
        self.assertEqual(('1:1.0', '1:1.1'), (rows['worker:amd64']['previous'], rows['worker:amd64']['new']))
        self.assertEqual('Completed according to APT', rows['other:amd64']['completion'])
        self.assertEqual('APT reported an error', rows['removed:amd64']['completion'])
        self.assertEqual('Completion unverified', rows['obsolete:amd64']['completion'])
        self.assertTrue(all(row['assessment'] == 'Uncertain' for row in rows.values()))
        output = io.StringIO()
        render(report, output)
        self.assertIn('Completed according to APT', output.getvalue())

    def test_partial_apt_transaction_uses_exact_dpkg_completion_without_duplicate_action(self):
        logs = PackageLogs({HISTORY[0]: apt('Upgrade: worker:amd64 (1, 2), others:amd64 (3, 4)', error=True),
            PACKAGE_LOGS[0]: f'{stamp(9)} upgrade worker:amd64 1 2\n'
                             f'{stamp(11)} status installed worker:amd64 2\n'
                             f'{stamp(12)} upgrade others:amd64 3 4\n'
                             f'{stamp(13)} status unpacked others:amd64 4\n'})
        rows = {row['component']: row for row in assess([], logs)['system_changes']['rows']}
        self.assertEqual('Installed according to dpkg', rows['worker:amd64']['completion'])
        self.assertEqual('APT reported an error', rows['worker:amd64']['transaction_result'])
        self.assertEqual('APT reported an error', rows['others:amd64']['completion'])
        self.assertEqual(2, len(assess([], logs)['system_changes']['rows']))

    def test_unattended_outcome_and_compressed_history(self):
        prefix = lambda offset: ' '.join(stamp(offset).split()) + ',000 INFO '
        logs = PackageLogs({
            HISTORY[2]: gzip.compress(apt('Upgrade: worker:amd64 (1, 2)',
                                          command='/usr/bin/unattended-upgrade').encode()),
            UNATTENDED[0]: prefix(3)+'Starting unattended upgrades script\n'
                +prefix(4)+'Packages that will be upgraded: worker\n'
                +prefix(31)+'All upgrades installed\n',
            TERMINAL[2]: gzip.compress(b'0' * (BYTE_LIMIT + 1)),
        })
        report = assess([], logs)
        overview = report['system_changes']
        rows = {row['component']: row for row in overview['rows']}
        self.assertEqual('unattended-upgrade', rows['worker:amd64']['initiator'])
        self.assertEqual('Run reported success', rows['unattended-upgrade']['completion'])
        self.assertIn('over byte limit', overview['package_coverage'][TERMINAL[2]])
        self.assertEqual('Read', overview['package_coverage'][HISTORY[2]])

    def test_supported_package_service_link_opens_manager_record(self):
        logs = PackageLogs({HISTORY[0]: apt('Upgrade: worker:amd64 (1, 2)'),
            TERMINAL[0]: terminal('Setting up worker (2) ...\n'
                                  'Job for backend.service failed because the control process exited with error code.')})
        report = assess([lifecycle(UNIT_FAILURE_RESULT, 20, unit='backend.service', invocation=FAILED)], logs)
        row, = report['system_changes']['rows']
        self.assertEqual('Supported sequence', row['assessment'])
        self.assertIsNone(row['boot_id'])
        self.assertIn('backend.service', row['reason'])
        self.assertEqual([UNIT_FAILURE_RESULT], [item['metadata']['message_id'] for item in original_records(report, row)])

    def test_nearby_unrelated_late_spoofed_or_ambiguous_failures_are_uncertain(self):
        matching = lifecycle(UNIT_FAILURE_RESULT, 20, unit='backend.service', invocation=FAILED)
        text = 'Setting up worker (2) ...\nJob for backend.service failed.'
        cases = [
            (text, [lifecycle(UNIT_FAILURE_RESULT, 20, unit='worker.service')]),
            (text, [lifecycle(UNIT_FAILURE_RESULT, 31, unit='backend.service')]),
            (text, [lifecycle(UNIT_FAILURE_RESULT, 20, unit='backend.service', uid='1000')]),
            (text, [matching, lifecycle(UNIT_FAILURE_RESULT, 21, unit='backend.service', boot=B)]),
            ('Setting up worker (1) ...\nJob for backend.service failed.', [matching]),
            ('Setting up worker (2) ...\nProcessing triggers for unrelated (3) ...\nJob for backend.service failed.', [matching]),
        ]
        for body, evidence in cases:
            with self.subTest(body=body, evidence=evidence):
                logs = PackageLogs({HISTORY[0]: apt('Upgrade: worker:amd64 (1, 2)'),
                                    TERMINAL[0]: terminal(body)})
                row, = assess(evidence, logs)['system_changes']['rows']
                self.assertEqual('Uncertain', row['assessment'])
                self.assertIsNone(row['failure'])
