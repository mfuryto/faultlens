"""Sysstat replay uses existing bounded archives and UTC measurement endpoints."""

from datetime import datetime, timezone
import io
import json
import unittest
from unittest.mock import Mock, patch

from faultlens.cli import main
from faultlens.commands import CommandRunner, Result
from faultlens.sysstat_history import collect, parse, windows
from faultlens.tui_model import Settings
from faultlens.ui_collection import arguments
from faultlens.workflows import collect as investigate, render
from tests.test_problem_workflows import Runner
from tests.test_workload_baselines import local_zone


def epoch(hour=12, minute=0):
    return int(datetime(2026, 1, 8, hour, minute, tzinfo=timezone.utc).timestamp())


def timestamp(epoch_s, *, old=False):
    value = datetime.fromtimestamp(epoch_s, timezone.utc)
    result = dict(zip(('date', 'time'), value.strftime('%Y-%m-%d %H:%M:%S').split()))
    result.update({'utc': 1} if old else {'tz': 'UTC'})
    return result


def sample(stamp, *, interval=60, old=False):
    return {
        'timestamp': dict(timestamp(stamp, old=old), interval=interval),
        'cpu-load': [{'cpu': 'all', 'idle': 65.0, 'iowait': 20, 'steal': 5}, {'cpu': '0', 'idle': 20}],
        'memory': {'avail': 12000, 'memused-percent': 57.5},
        'swap-memory': {'swpused': 2048, 'swpused-percent': 12.5},
        'swap-pages': {'pswpin': 0, 'pswpout': 8.5},
        'disk': [{'disk-device': 'disk0', 'await': 10, 'util-percent': 90, 'rkB': 22.3}],
        'network': {'net-dev': [{'iface': 'eth0', 'rxkB': 42.75}],
                    'net-edev': [{'iface': 'eth0', 'rxerr': 0.4, 'rxdrop': 1.5}]},
        'psi': {'psi-io': {'some_avg': 22, 'full_avg': 6}},
    }


def archive(rows, *, file_date='2026-01-08', host='test.example', restarts=()):
    return json.dumps({'sysstat': {'hosts': [{'nodename': host, 'file-date': file_date, 'statistics': rows,
                                             'restarts': [{'boot': stamp} for stamp in restarts]}]}})


class SysstatReplayTests(unittest.TestCase):
    def test_supported_old_and_new_utc_formats_preserve_normalized_values(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                host, (row,), markers = parse(archive([sample(epoch(), old=legacy)]), '20260108', epoch() - 60, epoch())
                self.assertEqual(('test.example', []), (host, markers))
                values = row['measurements']
                self.assertEqual({'idle_percent': 65, 'iowait_percent': 20, 'steal_percent': 5, 'execution_percent': 10},
                                 values['cpu'])
                self.assertEqual(12000, values['memory']['available_kib'])
                self.assertEqual((2048, 8.5), (values['swap']['used_kib'], values['swap']['pages_out_per_s']))
                self.assertEqual({'disk0': {'await_ms': 10, 'utilization_percent': 90, 'read_kib_per_s': 22.3}},
                                 values['disk'])
                self.assertEqual(1.5, values['network']['eth0']['receive_drops_per_s'])
                self.assertEqual({'some_percent': 22, 'full_percent': 6}, values['pressure']['io'])

    def test_missing_activity_and_invalid_measurement_do_not_become_zero(self):
        row = sample(epoch())
        del row['memory']
        row['disk'][0]['await'] = -1
        _, (reading,), _ = parse(archive([row]), '20260108', epoch() - 60, epoch())
        self.assertNotIn('memory', reading['measurements'])
        self.assertNotIn('await_ms', reading['measurements']['disk']['disk0'])
        del row['cpu-load'][0]['steal']
        _, (reading,), _ = parse(archive([row]), '20260108', epoch() - 60, epoch())
        self.assertNotIn('execution_percent', reading['measurements']['cpu'])

    def test_stale_rotations_clock_order_and_uncertain_time_are_rejected(self):
        local = sample(epoch())
        local['timestamp']['tz'] = 'CET'
        for raw in (archive([sample(epoch())], file_date='2025-12-08'),
                    archive([sample(epoch()), sample(epoch())]), archive([local])):
            with self.subTest(raw=raw[:50]), self.assertRaises(ValueError):
                parse(raw, '20260108', epoch() - 60, epoch())

    def test_restart_intersection_and_prelude_records_are_excluded(self):
        end = epoch()
        raw = archive([sample(end - 120), sample(end - 60), sample(end)],
                      restarts=[timestamp(end - 90, old=True)])
        _, rows, markers = parse(raw, '20260108', end - 100, end)
        self.assertEqual([end], [row['timestamp_s'] for row in rows])
        self.assertEqual([end - 90], markers)

    def test_local_file_dates_and_utc_command_windows_split_differently(self):
        midnight = epoch(0)
        with local_zone('Europe/Oslo'):
            parts = list(windows(midnight - 3660, midnight + 60))
        self.assertEqual([
            ('20260107', midnight - 3660, midnight - 3601),
            ('20260108', midnight - 3600, midnight - 1),
            ('20260108', midnight, midnight + 60),
        ], parts)

    def test_partial_midnight_replay_and_missing_tool_keep_readable_coverage(self):
        midnight = epoch(0)
        runner = Mock()
        with local_zone('UTC'):
            runner.read_sysstat.side_effect = [Result('recording_missing'), Result('completed', archive([sample(midnight + 60)]), 0)]
            source = collect(runner, (midnight - 60) * 1000000, (midnight + 60) * 1000000)
            self.assertEqual('partial', source['state'])
            self.assertEqual(['Recording missing', 'Read'], [row['state'] for row in source['recordings']])
            self.assertEqual(60, source['coverage']['replay_window']['covered_seconds'])
            runner.read_sysstat.reset_mock(side_effect=True)
            runner.read_sysstat.return_value = Result('missing')
            source = collect(runner, (midnight - 60) * 1000000, (midnight + 60) * 1000000)
            runner.read_sysstat.assert_called_once()
            self.assertEqual('sadf unavailable', source['recordings'][0]['state'])
            self.assertEqual([], source['samples'])

    def test_native_command_pins_only_the_date_named_file_and_bounds_output(self):
        with patch('faultlens.recordings.open_sysstat_recording', return_value=18) as open_file, patch(
            'faultlens.commands.trusted_tool', return_value='/usr/bin/sadf'
        ), patch('faultlens.commands._capture', return_value=Result('completed', '{}', 0)) as capture, patch(
            'faultlens.commands.os.close'
        ) as close:
            result = CommandRunner().read_sysstat('20260108', epoch() - 60, epoch())
            self.assertEqual('completed', result.state)
            open_file.assert_called_once_with('20260108')
            self.assertEqual(['/usr/bin/sadf', '-j', '-s', '11:59:00', '-e', '12:00:00', '/proc/self/fd/18'],
                             capture.call_args.args[0][:7])
            self.assertTrue(capture.call_args.kwargs['utc'])
            self.assertEqual((18,), capture.call_args.kwargs['pass_fds'])
            self.assertLessEqual(capture.call_args.kwargs['limit'], 512 * 1024)
            close.assert_called_once_with(18)

    def test_investigate_is_explicit_and_shows_samples_without_journal_matches(self):
        start, end = epoch() - 120, epoch()
        runner = Runner([])
        runner.read_sysstat = Mock(return_value=Result('completed', archive([sample(end - 60), sample(end)]), 0))
        query = {'mode': 'period', 'since_us': start * 1000000, 'until_us': end * 1000000}
        with local_zone('UTC'):
            baseline = investigate(runner, **query)
            runner.read_sysstat.assert_not_called()
            self.assertNotIn('sysstat', baseline)
            output = io.StringIO()
            self.assertEqual(0, main(['investigate', '--sysstat-history', '--since-us', str(query['since_us']),
                                      '--until-us', str(query['until_us']), '--json'], runner=runner, stdout=output))
            report = json.loads(output.getvalue())
        self.assertEqual(2, len(report['sysstat']['samples']))
        self.assertEqual(baseline['root_cause_overview'], report['root_cause_overview'])
        out = io.StringIO()
        render(report, out)
        self.assertIn('Sysstat history', out.getvalue())
        self.assertIn('CPU steal (%) 5', out.getvalue())
        self.assertIn('--sysstat-history', arguments(5, Settings(investigation_mode='period', sysstat_history=True)))
        self.assertNotIn('--sysstat-history', arguments(5, Settings(sysstat_history=True)))


class SysstatWorkspaceTests(unittest.IsolatedAsyncioTestCase):
    async def test_settings_toggle_is_present_and_remains_off_until_selected(self):
        from textual.widgets import DataTable
        from faultlens.textual_app import FaultlensApp

        app = FaultlensApp(initial_collect=False)
        async with app.run_test(size=(100, 30)) as pilot:
            self.assertFalse(app.session.settings.sysstat_history)
            app.select_page(7)
            await pilot.pause()
            rows = app.entries[7]
            index = next(i for i, row in enumerate(rows) if row.original == 'sysstat_history')
            self.assertIn('existing Sysstat recordings', rows[index].detail['What it means'])
            table = app.query_one('#grid-7', DataTable)
            table.move_cursor(row=index)
            table.focus()
            await pilot.press('enter')
            self.assertTrue(app.session.settings.sysstat_history)

    async def test_investigate_opens_sysstat_coverage_then_a_readable_sample(self):
        from textual.widgets import DataTable
        from faultlens.textual_app import DetailDialog, FaultlensApp, SourceDialog

        end = epoch()
        runner = Runner([])
        runner.read_sysstat = Mock(return_value=Result('completed', archive([sample(end)]), 0))
        with local_zone('UTC'):
            report = investigate(runner, mode='period', since_us=(end - 60) * 1000000, until_us=end * 1000000,
                                 sysstat_history=True)
        app = FaultlensApp(initial_collect=False)
        app.snapshots[5] = report
        async with app.run_test(size=(100, 30)) as pilot:
            app.select_page(5)
            await pilot.pause()
            rows = app.entries[5]
            app.query_one('#grid-5', DataTable).move_cursor(row=next(i for i, row in enumerate(rows) if row.kind == 'sysstat'))
            await pilot.press('enter')
            source = app.screen
            self.assertIsInstance(source, SourceDialog)
            self.assertEqual('Sysstat history', source.heading)
            self.assertEqual('1.0 minutes of 1.0 minutes', source.entries[0].detail['Reported interval coverage'])
            source.query_one(DataTable).move_cursor(row=1)
            await pilot.press('enter')
            self.assertIsInstance(app.screen, DetailDialog)
            self.assertIn('CPU I/O wait (%) 20', app.screen.entry.detail['CPU'])
            self.assertIn('disk0 | I/O latency (ms) 10', app.screen.entry.detail['Disk'][0])
