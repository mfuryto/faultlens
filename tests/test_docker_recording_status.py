"""Verify optional user recorder status, archive gaps and investigation presentation."""
import io
import os
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from faultlens.commands import CommandRunner, Result
from faultlens.docker_network_history import NetworkHistory
from faultlens.docker_recording_status import SERVICE, TIMER, WATCH, recorder_states, recording_gaps
from faultlens.tui_model import Settings
from faultlens.workflows import collect, render
from faultlens.workspace import workflow_entries
from tests.test_problem_workflows import A, B, START, Runner


def time_at(seconds):
    return START+seconds*1_000_000


def observation(seconds, boot=A, *, monotonic=None):
    mono = seconds*1_000_000 if monotonic is None else monotonic*1_000_000
    return NetworkHistory(boot, time_at(seconds), mono, {}, set(), [], START)


def manager(active='active', setting='enabled', outcome='success', *, load='loaded', started=1_000_000, exit_status=0):
    return Result('completed',
                  f'Id={TIMER}\nLoadState={load}\nActiveState={active}\nUnitFileState={setting}\n\n'
                  f'Id={SERVICE}\nLoadState=loaded\nActiveState=inactive\nResult={outcome}\n'
                  f'ExecMainStartTimestampMonotonic={started}\n', exit_status)


class RecorderRunner(Runner):
    def __init__(self, result):
        super().__init__([])
        self.recorder_state = result

    def read_docker_recorder_state(self):
        return self.recorder_state


class DockerRecordingStatusTests(unittest.TestCase):
    def test_active_disabled_missing_and_unavailable_timers_remain_distinct(self):
        cases = ((manager(), 'Active'), (manager('inactive', 'disabled'), 'Disabled'),
                 (manager('inactive', 'enabled'), 'Enabled, inactive'),
                 (manager('inactive', 'masked-runtime', load='masked'), 'Masked'),
                 (manager('inactive', '', load='not-found', exit_status=4), 'Not installed'),
                 (Result('unavailable'), 'Unavailable'))
        for result, state in cases:
            with self.subTest(state=state):
                self.assertEqual(state, recorder_states(RecorderRunner(result))[0]['state'])
        self.assertNotIn('last_run', recorder_states(RecorderRunner(manager(started=0)))[0])
        self.assertEqual('Succeeded', recorder_states(RecorderRunner(manager()))[0]['last_run'])

    def test_unsafe_or_duplicate_systemd_fields_cannot_claim_timer_is_active(self):
        loaded = manager()
        for text in (loaded.stdout.replace('ActiveState=active', 'ActiveState=active\nActiveState=inactive'),
                     loaded.stdout.replace('UnitFileState=enabled', 'UnitFileState=enabled\x1b[31m')):
            self.assertEqual('Unavailable', recorder_states(RecorderRunner(Result('completed', text, 0)))[0]['state'])

    def test_fixed_user_manager_query_does_not_enable_or_start_timer(self):
        with patch('faultlens.commands.Path.lstat', return_value=SimpleNamespace(
                st_uid=os.geteuid(), st_mode=stat.S_IFDIR | 0o700)), \
                patch('faultlens.commands.trusted_tool', return_value='/usr/bin/systemctl'), \
                patch('faultlens.commands._capture', return_value=manager()) as capture:
            CommandRunner().read_docker_recorder_state()
        argv, = capture.call_args.args
        self.assertIn('--user', argv)
        self.assertIn('show', argv)
        self.assertEqual([TIMER, SERVICE, WATCH], argv[-3:])
        self.assertTrue(capture.call_args.kwargs['user_runtime'])
        with patch('faultlens.commands.Path.lstat', return_value=SimpleNamespace(
                st_uid=os.geteuid(), st_mode=stat.S_IFLNK | 0o777)), \
                patch('faultlens.commands.trusted_tool', return_value='/usr/bin/systemctl'), \
                patch('faultlens.commands._capture') as capture:
            self.assertEqual('unavailable', CommandRunner().read_docker_recorder_state().state)
            capture.assert_not_called()

    def test_gap_intervals_are_clipped_and_separate_boots_and_clock_changes(self):
        archive = [observation(10), observation(120), observation(390), observation(400, B),
                   observation(515, B, monotonic=450)]
        gaps = recording_gaps(archive, time_at(160), time_at(520), 'Available')
        self.assertEqual([(160, 390), (390, 400), (400, 515), (515, 520)],
                         [((gap['since_realtime_us']-START)//1_000_000, (gap['until_realtime_us']-START)//1_000_000)
                          for gap in gaps])
        self.assertEqual(['More than three minutes between observations', 'Boot boundary', 'Clock discontinuity',
                          'After the last retained observation'], [gap['reason'] for gap in gaps])
        leading = recording_gaps(archive, time_at(0), time_at(20), 'Available')
        self.assertEqual('Before the first retained observation', leading[0]['reason'])

    def test_investigate_shows_failed_timer_run_and_gaps_without_dns_reports(self):
        runner = RecorderRunner(manager(outcome='exit-code'))
        samples = [observation(0), observation(120), observation(450)]
        with patch('faultlens.docker_network_archive.load', return_value=(samples, {'state': 'Available', 'samples': 3})):
            data = collect(runner, mode='period', since_us=time_at(5), until_us=time_at(500), clock=lambda: time_at(700)/1e6)
        recording = data['docker_network_recording']
        self.assertEqual([], data['dns_investigation']['cases'])
        self.assertEqual('Failed (exit-code)', recording['timer']['last_run'])
        self.assertEqual(time_at(450), recording['latest_capture']['realtime_us'])
        self.assertEqual(2, recording['observations_in_window'])
        self.assertEqual(2, recording['gap_count'])
        self.assertIn('more than three minutes old', recording['freshness'])
        row = next(item for item in workflow_entries(data, Settings()) if item.cells[0] == 'Docker IP recording')
        self.assertEqual('Active', row.cells[1])
        self.assertEqual(2, len(row.detail['Recording gaps']))
        output = io.StringIO()
        render(data, output)
        self.assertIn('Latest recorder run reported by systemd | Failed (exit-code)', output.getvalue())
        self.assertIn('Recording gaps | ', output.getvalue())

    def test_selected_boot_without_samples_preserves_global_latest_as_separate_status(self):
        samples = [observation(450, B)]
        with patch('faultlens.docker_network_archive.load', return_value=(samples, {'state': 'Available', 'samples': 1})):
            data = collect(RecorderRunner(manager()), mode='period', since_us=time_at(5), until_us=time_at(500), boot_id=A)
        recording = data['docker_network_recording']
        self.assertEqual(B, recording['latest_capture']['boot_id'])
        self.assertEqual(0, recording['observations_in_window'])
        self.assertEqual([{'since_realtime_us': time_at(5), 'until_realtime_us': time_at(500),
                           'reason': 'No retained observations for this scope'}], recording['gaps'])

    def test_active_timer_without_archive_reports_uncertainty(self):
        with patch('faultlens.docker_network_archive.load',
                   return_value=([], {'state': 'Unknown', 'reason': 'No saved archive'})):
            data = collect(RecorderRunner(manager(started=0)), mode='period', since_us=time_at(5), until_us=time_at(500))
        recording = data['docker_network_recording']
        self.assertEqual('Active', recording['timer']['state'])
        self.assertEqual('No successful observation saved yet.', recording['freshness'])
        self.assertEqual('Archive unavailable', recording['gaps'][0]['reason'])
