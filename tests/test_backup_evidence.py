"""Simulated local backup outcomes in the selected Investigate scope."""
import io
import json
import unittest

from faultlens.commands import Result
from faultlens.tui_model import Settings
from faultlens.workflows import render, story
from faultlens.workspace import workflow_entries
from tests.test_raid_history import A, B, RaidRunner, collect_period, kernel


def job(text, second, *, boot=A, invocation='a' * 32, **fields):
    return kernel(text, second, boot=boot, **{'_TRANSPORT': 'stdout', '_COMM': 'rclone', '_PID': '123',
                  '_EXE': '/usr/bin/rclone', '_SYSTEMD_UNIT': 'nightly-backup.service',
                  '_SYSTEMD_INVOCATION_ID': invocation, **fields})


def wrapper(text, second, **kwargs):
    return job(text, second, _COMM='bash', _EXE='/bin/bash', **kwargs)


class BackupTests(unittest.TestCase):
    def test_successful_wrapper_never_hides_revocation_or_leaks_token(self):
        report = collect_period(RaidRunner([job('Failed to copy: invalid_grant (secret-example)', 7),
                                            wrapper('Backup completed successfully', 9)]))
        backup = report['backup_evidence']
        self.assertTrue(backup['events'][0]['mixed'])
        self.assertIsNone(backup['last_reported_completion'])
        self.assertEqual('Authentication failed', backup['last_failure']['result'])
        self.assertNotIn('secret-example', json.dumps(report))
        out = io.StringIO()
        render(report, out)
        self.assertIn('wrapper exit status', ' '.join(out.getvalue().split()))
        entry, = [r for r in workflow_entries(report, Settings()) if r.cells[0] == 'Backup evidence']
        self.assertEqual('Review', entry.cells[1])
        self.assertIn('credentials', entry.detail['First check'])

    def test_transfer_stats_and_comparison_never_establish_restore(self):
        report = collect_period(RaidRunner([job('INFO  : x: Copied (new)', 4),
                                            job('Transferred: 1024 bytes, 100%', 5),
                                            job('Errors: 0', 6), job('NOTICE: 0 differences found', 7)]))
        backup = report['backup_evidence']
        self.assertEqual(4, len(backup['events']))
        self.assertFalse(backup['restore_verified'])
        self.assertIsNone(backup['last_reported_completion'])
        self.assertEqual('Unknown', backup['assessment'])

    def test_new_invocation_and_other_boot_do_not_inherit_previous_failure(self):
        for opts in ({'boot': B}, {'invocation': 'c' * 32}):
            report = collect_period(RaidRunner([job('ERROR : x: Failed to copy: Timeout', 4),
                                                wrapper('Backup succeeded', 10, **opts)]))
            backup = report['backup_evidence']
            self.assertFalse(backup['last_reported_completion']['mixed'])
            self.assertEqual('Transfer failure reported', backup['last_failure']['result'])

    def test_non_matching_sender_or_unknown_output_not_success(self):
        report = collect_period(RaidRunner([job('Errors: 1', 5, _EXE='/tmp/rclone'),
                                            wrapper('Backup succeeded', 6, _SYSTEMD_UNIT='example.service'),
                                            job('Unrecognized output', 8)]))
        self.assertEqual([], report['backup_evidence']['events'])

    def test_targeted_query_alone_can_report_failure_once(self):
        class BackupRunner(RaidRunner):
            def read_journal_window(self, start, end, *, boot_id=None, query=None, system=False):
                if query == 'backup_events':
                    return Result('completed', json.dumps(job('Failed to sync: unknown', 8)), 0)
                return super().read_journal_window(start, end, boot_id=boot_id, query=query, system=system)
        for rows in ([], [job('Failed to sync: unknown', 8)]):
            report = collect_period(BackupRunner(rows))
            self.assertEqual(1, len(report['backup_evidence']['events']))
            self.assertIn('transfer error', story(report)['answer'].lower())
