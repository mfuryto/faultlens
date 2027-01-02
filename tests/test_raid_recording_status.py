"""Optional user RAID recorder and period-specific gap reporting."""
import io
import os
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from faultlens.commands import CommandRunner, Result
from faultlens.raid_history import coverage_detail
from faultlens.raid_recording_status import SERVICE, TIMER, recording_gaps
from faultlens.tui_model import Settings
from faultlens.workflows import collect, render
from faultlens.workspace import workflow_entries
from tests.test_problem_workflows import A, B, START, Runner
from tests.test_raid_identity_archive import saved


def time_at(seconds):
    return START + seconds * 1_000_000


def manager(active='active', setting='enabled', *, outcome='success', started=1_000_000,
            load='loaded', exit_status=0):
    return Result('completed',
                  f'Id={TIMER}\nLoadState={load}\nActiveState={active}\nUnitFileState={setting}\n\n'
                  f'Id={SERVICE}\nLoadState=loaded\nActiveState=inactive\nResult={outcome}\n'
                  f'ExecMainStartTimestampMonotonic={started}\n', exit_status)


class RaidRecorderRunner(Runner):
    def __init__(self, result):
        super().__init__([])
        self.recorder_state = result

    def read_raid_recorder_state(self):
        return self.recorder_state


def investigated(result, observations, *, start=5, end=2000, boot=None, archive_state='available'):
    archive = {'state': archive_state, 'reason': 'Synthetic archive'}
    with patch('faultlens.raid_history.load_archive', return_value=(observations, archive)):
        return collect(RaidRecorderRunner(result), mode='period', since_us=time_at(start), until_us=time_at(end),
                       boot_id=boot, clock=lambda: time_at(3600) / 1_000_000)


class RaidRecordingStatusTests(unittest.TestCase):
    def test_current_timer_status_distinguishes_disabled_missing_and_unavailable(self):
        cases = (
            (manager(), 'Active'),
            (manager('inactive', 'disabled', started=0), 'Disabled'),
            (manager('inactive', 'enabled'), 'Enabled, inactive'),
            (manager('inactive', '', load='not-found', exit_status=4), 'Not installed'),
            (manager('inactive', 'masked-runtime', load='masked'), 'Masked'),
            (Result('unavailable'), 'Unavailable'),
        )
        for response, expected in cases:
            with self.subTest(state=expected):
                result = investigated(response, [])['raid_history']['identity_recording']
                self.assertEqual(expected, result['timer']['state'])
        timer = investigated(manager(started=0), [])['raid_history']['identity_recording']['timer']
        self.assertNotIn('last_run', timer)

    def test_unit_query_only_reads_the_fixed_units_for_the_current_user(self):
        with patch('faultlens.commands.Path.lstat', return_value=SimpleNamespace(
                st_uid=os.geteuid(), st_mode=stat.S_IFDIR | 0o700)), patch(
                'faultlens.commands.trusted_tool', return_value='/usr/bin/systemctl'), patch(
                'faultlens.commands._capture', return_value=manager()) as capture:
            CommandRunner().read_raid_recorder_state()
        argv, = capture.call_args.args
        self.assertEqual([TIMER, SERVICE], argv[-2:])
        self.assertEqual(['--user', '--no-pager', '--no-ask-password', 'show', '--all'], argv[1:6])
        self.assertTrue(capture.call_args.kwargs['user_runtime'])

    def test_investigate_shows_failure_freshness_and_recording_gaps_without_raid_events(self):
        rows = [saved(second=20), saved(second=920)]
        data = investigated(manager(outcome='exit-code'), rows)
        raid = data['raid_history']
        report = raid['identity_recording']
        self.assertEqual([], raid['events'])
        self.assertEqual('Failed (exit-code)', report['timer']['last_run'])
        self.assertEqual(2, report['observations_in_window'])
        self.assertEqual(1, report['gap_count'])
        self.assertIn('more than 20 minutes old', report['freshness'])
        entries = workflow_entries(data, Settings(), expanded=True)
        self.assertFalse(any(row.cells[0] == 'RAID identity recording' for row in entries))
        entry = next(row for row in entries if row.kind == 'raid_history')
        coverage = coverage_detail(entry.original)
        self.assertEqual('Active', coverage['User timer now'])
        self.assertIn('Before the first', coverage['Recording gaps'][0])
        output = io.StringIO()
        render(data, output)
        self.assertNotIn('RAID identity recording', output.getvalue())
        self.assertLess(output.getvalue().index('RAID history'), output.getvalue().index('Data coverage'))
        self.assertIn('Latest recorder run reported by systemd | Failed (exit-code)', output.getvalue())

    def test_gap_intervals_are_clipped_and_detect_boot_and_clock_changes(self):
        rows = [saved(second=10), saved(second=1215), saved(boot=B, second=30, absolute=1250),
                saved(boot=B, second=60, absolute=1500)]
        gaps = recording_gaps(rows, time_at(30), time_at(2800), 'available')
        self.assertEqual([(30, 1215), (1215, 1250), (1250, 1500), (1500, 2800)],
                         [((row['since_realtime_us'] - START)//1_000_000,
                           (row['until_realtime_us'] - START)//1_000_000) for row in gaps])
        self.assertEqual(['More than 20 minutes between saved identities', 'Boot boundary',
                          'Clock discontinuity', 'No identity observation after the last save'],
                         [row['reason'] for row in gaps])

    def test_detects_missing_member_observation_between_other_regular_observations(self):
        rows = [saved(second=10), saved(second=12, member='sdc1'), saved(second=912, member='sdc1'),
                saved(second=1810), saved(second=1812, member='sdc1')]
        report = investigated(manager(), rows, start=10, end=1812)['raid_history']['identity_recording']
        gap, = report['gaps']
        self.assertEqual((A, 'md23', 'sdb1'), (gap['boot_id'], gap['array'], gap['member']))
        self.assertIn('while other identities were recorded', gap['reason'])

    def test_selected_boot_has_no_coverage_from_other_boots(self):
        report = investigated(manager(), [saved(boot=B, second=920)], boot=A)['raid_history']['identity_recording']
        self.assertEqual(B, report['latest_capture']['boot_id'])
        self.assertEqual(0, report['observations_in_window'])
        gap, = report['gaps']
        self.assertEqual((time_at(5), time_at(2000)), (gap['since_realtime_us'], gap['until_realtime_us']))
        self.assertEqual('No saved identities for this boot scope', gap['reason'])

    def test_unknown_archive_and_unresolved_boot_are_reported_separately(self):
        report = investigated(manager(started=0), [], archive_state='unavailable')['raid_history']['identity_recording']
        self.assertEqual('Identity archive unavailable', report['gaps'][0]['reason'])
        self.assertEqual('No successful member observation is available.', report['freshness'])
        with patch('faultlens.raid_history.load_archive', return_value=(
                [saved()], {'state': 'available', 'reason': 'Synthetic archive'})):
            data = collect(RaidRecorderRunner(manager()), mode='before-restart', boot_index=-5)
        report = data['raid_history']['identity_recording']
        self.assertIsNone(report['observations_in_window'])
        self.assertEqual([], report['gaps'])
        self.assertIn('could not be resolved', report['window_basis'])
