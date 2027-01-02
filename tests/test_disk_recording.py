"""Daily recorder, per-disk gaps and UI status with synthetic disks and a fake user manager."""
import asyncio
from contextlib import redirect_stderr
import io
import json
import os
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from textual.widgets import DataTable, Static

from faultlens import disk_history, disk_recording
from faultlens.cli import main
from faultlens.commands import CommandRunner, Result
from faultlens.disk_recording import SERVICE, TIMER
from faultlens.textual_app import DetailDialog, DiskHistoryDialog, FaultlensApp
from faultlens.workspace import STORAGE
from tests.test_device_health import smart
from tests.test_disk_checks import reading
from tests.test_disk_history import DAY, NOW, WWN, LocalHistory, inventory
from tests.test_disk_inventory import Disks
from tests.test_textual_workspace import status_report

HOUR = DAY // 24


def manager(active='active', enabled='enabled', result='success'):
    return Result('completed',
                  f'Id={TIMER}\nLoadState=loaded\nActiveState={active}\nUnitFileState={enabled}\n\n'
                  f'Id={SERVICE}\nLoadState=loaded\nActiveState=inactive\nResult={result}\n'
                  'ExecMainStartTimestampMonotonic=1000000\n', 0)


class RecorderHistory(LocalHistory):
    def setUp(self):
        super().setUp()
        self.clock = self.enterContext(patch.object(disk_history, 'time'))
        self.clock.time_ns.return_value = NOW * 1000

    def capture(self, hours, values, *, manual=False):
        stamp = NOW - hours * HOUR
        checks = {}
        for disk, value in zip(self.source['rows'], values, strict=True):
            report = (reading(disk['binding'], value) if isinstance(value, str) else
                      reading(disk['binding'], metrics={'Current_Pending_Sector': value}))
            checks[disk['device']] = dict(report, checked_at_us=stamp)
        return disk_history.history(self.source, checks, recording=not manual, save=manual, now_us=stamp)

    def status(self, units=None):
        runner = Mock()
        runner.read_disk_recorder_state.return_value = units or manager()
        return disk_recording.view(self.source, {}, runner=runner)


class DiskRecordingTests(RecorderHistory, unittest.TestCase):
    def test_cli_collects_native_ata_nvme_with_verified_bindings_and_only_reports_counts(self):
        with TemporaryDirectory() as root:
            graph = Disks(root)
            graph.disk(wwid=WWN)
            graph.disk('nvme0n1', '259:0', wwid='eui.1234567812345678')
            graph.disk('sdb', '8:16', bus='usb1')
            graph.disk('sdc', '8:32', sequence=30)
            graph.disk('sdd', '8:48', sequence=31)
            self.source = graph.inventory()
            runner = Mock()
            def response(device):
                if device.name == 'sdc':
                    return Result('permission_denied')
                if device.name == 'sdd':
                    return Result('completed', smart(3, smartctl={'exit_status': 3, 'messages': [
                        {'string': 'Device is in STANDBY mode, exit(3)'}]}), 3)
                if device.protocol == 'ata':
                    return Result('completed', smart(temperature={'current': 32}), 0)
                return Result('completed', smart(protocol='NVMe', nvme_smart_health_information_log={
                    'media_errors': 5}), 0)
            runner.read_device_health.side_effect = response
            output = io.StringIO()
            with patch('faultlens.disk_inventory.collect', return_value=self.source), \
                    patch('faultlens.disk_inventory.recheck', side_effect=graph.recheck()) as recheck, \
                    patch('faultlens.device_health.time', self.clock):
                rc = main(['record-disk-health', '--json'], runner=runner, stdout=output, platform='linux')
        self.assertEqual(0, rc)
        data = json.loads(output.getvalue())
        self.assertEqual((2, 2, 1), (data['disks_recorded'], data['disks_missed'], data['disks_excluded']))
        self.assertEqual(8, recheck.call_count)
        self.assertEqual(4, runner.read_device_health.call_count)
        self.assertNotIn('sda', output.getvalue())
        self.assertNotIn(WWN, self.path.read_text())
        rows = {r['name']: r for r in self.status()['rows']}
        self.assertEqual('skipped', rows['sdd']['outcome'])
        self.assertEqual('unavailable', rows['sdc']['outcome'])
        self.assertEqual('Excluded', rows['sdb']['recording'])
        self.assertEqual('Recent', rows['sda']['recording'])
        self.assertEqual(5, rows['nvme0n1']['series'][0]['metrics']['media_errors'])

    def test_no_valid_checks_returns_nonzero_and_never_creates_measurements(self):
        self.source['rows'].extend(inventory('sdb', '8:16', WWN)['rows'])
        error = io.StringIO()
        with patch('faultlens.disk_inventory.collect', return_value=self.source), \
                patch('faultlens.device_health.collect') as read:
            self.assertEqual(1, main(['record-disk-health'], stderr=error))
        read.assert_not_called()
        self.assertIn('unverified: 2', error.getvalue())
        self.assertEqual([], json.loads(self.path.read_text())['rows'])
        self.assertIn('No eligible', self.status()['summary'])

    def test_rejects_extra_options_and_non_linux_before_reading_disks(self):
        with patch('faultlens.disk_inventory.collect') as read, redirect_stderr(io.StringIO()):
            for args in (['--unit', 'ssh.service'], ['--json', '--json'], ['--show-evidence']):
                with self.assertRaises(SystemExit):
                    main(['record-disk-health', *args])
            self.assertEqual(1, main(['record-disk-health'], platform='darwin'))
        read.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_manual_measurements_and_other_disks_do_not_fill_recorder_gaps(self):
        self.source['rows'].extend(inventory('sdb', '8:16', 'naa.5000000000000002')['rows'])
        self.capture(50, [1, 0])
        self.capture(26, ['skipped', 0])
        self.capture(24, [2, 0], manual=True)
        self.capture(2, [5, 0])
        result = self.status()
        self.assertIn('Gaps: 1', result['summary'])
        first, second = result['rows']
        self.assertEqual(('sda', 'Past gap', 'Worsening'), (first['name'], first['recording'], first['trend']))
        self.assertIn('Recorded', first['reason'])
        self.assertIn('over 30 hours', str(first['detail']['Recording coverage']))
        self.assertIn('Manual', str(first['detail']['Latest readings (UTC, up to 12)']))
        self.assertEqual(('sdb', 'Recent', 'No rise'), (second['name'], second['recording'], second['trend']))
        self.assertEqual(3, len(first['series']))

    def test_active_timer_can_have_zero_readings_or_a_failed_service(self):
        self.view({'temperature': 30}, day=1, save=True)
        result = self.status(manager(result='exit-code'))
        self.assertIn('Timer Active | Failed (exit-code)', result['summary'])
        self.assertIn('No recorder readings', result['summary'])
        self.assertEqual('No samples', result['rows'][0]['recording'])
        self.assertNotIn('last_run', json.loads(self.path.read_text()))
        self.assertIn('Timer Disabled', self.status(manager('inactive', 'disabled'))['summary'])
        self.assertIn('Timer Unavailable', self.status(Result('unavailable'))['summary'])

    def test_missed_read_preserves_last_measurement_and_manual_save_preserves_attempt(self):
        self.capture(15, [1])
        self.capture(2, ['unavailable'])
        row = self.status()['rows'][0]
        self.assertEqual('Missed', row['recording'])
        self.assertIn('Read unavailable', str(row['detail']['Recording coverage']))
        self.assertEqual(1, len(row['series']))
        self.capture(0, [3], manual=True)
        self.assertEqual('unavailable', self.status()['rows'][0]['outcome'])
        self.assertEqual(2, len(self.status()['rows'][0]['series']))

    def test_strict_gap_boundary_and_stale_recording_after_rename(self):
        self.capture(30, [1])
        self.assertEqual('Recent', self.status()['rows'][0]['recording'])
        self.source = inventory('sdb', '8:16', WWN)
        self.clock.time_ns.return_value += 1000
        row = self.status()['rows'][0]
        self.assertEqual('Stale', row['recording'])
        self.assertIn('1 gap over', str(row['detail']['Recording coverage']))
        self.source = inventory('sdb', '8:16', 'naa.5000000000000002')
        self.assertEqual('No samples', self.status()['rows'][0]['recording'])

    def test_invalid_recorder_metadata_is_not_replaced(self):
        self.capture(2, [1])
        original = json.loads(self.path.read_text())
        for key, value in [('excluded', True), ('outcomes', {'sda': 'saved'}), ('at_us', NOW+1)]:
            payload = json.dumps(dict(original, last_run=original['last_run'] | {key: value}))
            self.path.write_text(payload)
            self.assertTrue(self.capture(0, [3])['archive_error'])
            self.assertIn('Coverage unknown', self.status()['summary'])
            self.assertEqual(payload, self.path.read_text())

    def test_fixed_user_manager_query(self):
        with patch('faultlens.commands.Path.lstat', return_value=SimpleNamespace(
                st_uid=os.geteuid(), st_mode=stat.S_IFDIR | 0o700)), patch(
                'faultlens.commands.trusted_tool', return_value='/usr/bin/systemctl'), patch(
                'faultlens.commands._capture', return_value=manager()) as capture:
            CommandRunner().read_disk_recorder_state()
        argv, = capture.call_args.args
        self.assertEqual([TIMER, SERVICE], argv[-2:])
        self.assertEqual(['--user', '--no-pager', '--no-ask-password', 'show', '--all'], argv[1:6])
        self.assertTrue(capture.call_args.kwargs['user_runtime'])


class DiskRecordingUiTests(RecorderHistory, unittest.IsolatedAsyncioTestCase):
    async def test_recording_status_gaps_and_disk_details_without_a_probe(self):
        asyncio.get_running_loop().slow_callback_duration = 2
        self.capture(55, [1])
        self.capture(3, [4])
        app = FaultlensApp(initial_collect=False)
        app.snapshots[0] = dict(status_report(), disks=self.source)
        with patch.object(CommandRunner, 'read_disk_recorder_state', return_value=manager()), \
                patch('faultlens.device_health.collect') as probe:
            async with app.run_test(size=(114, 20)) as pilot:
                app.select_page(STORAGE)
                await pilot.pause()
                index = next(i for i, row in enumerate(app.entries[STORAGE]) if row.kind == 'disk_history')
                app.query_one(f'#grid-{STORAGE}', DataTable).move_cursor(row=index)
                await pilot.press('enter')
                self.assertIsInstance(app.screen, DiskHistoryDialog)
                self.assertIn('Timer Active | Gaps: 1', str(app.screen.query_one('#recording-status', Static).render()))
                self.assertEqual('Past gap', app.screen.query_one(DataTable).get_row_at(0)[3].plain)
                await pilot.click('#disk-recording')
                self.assertIsInstance(app.screen, DetailDialog)
                self.assertEqual('Succeeded', app.screen.entry.detail['Last systemd service result'])
                await pilot.press('escape')
                app.screen.query_one(DataTable).focus()
                await pilot.press('enter')
                self.assertIn('over 30 hours', str(app.screen.entry.detail['Recording coverage']))
                probe.assert_not_called()
