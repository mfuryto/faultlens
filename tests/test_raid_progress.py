"""Synthetic sysfs and timed observations of Linux md rebuilds and resync."""
import io
import json
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, patch

from textual.widgets import Static

from faultlens import raid_progress, raid_status
from faultlens.cli import main
from faultlens.textual_app import DetailDialog, FaultlensApp, RaidProgressDialog
from faultlens.workspace import Entry
from tests.test_raid_status import MdFixture


def sample(*, done=100, total=10000, speed=0, limit='max', action='recover', inode=10):
    progress = raid_status.progress(f'{done}/{total}')
    return {'action': action, 'array_state': 'active', 'progress': progress,
            'sync': raid_progress.describe(action, progress, speed, limit),
            'kernel_identity': [1, inode, 1, 20], 'device': '9:7', 'members_complete': True,
            'level': 'raid6', 'expected_members': 5, 'members': [
                {'name': 'sda1', 'slot': 0, 'slot_known': True, 'flags': ['in_sync']}]}


def observe(*rows):
    moments = iter(range(0, 16 * len(rows), 16))
    samples = iter(rows)
    return raid_progress.watch('md7', read=lambda _array: next(samples),
                              clock=lambda: next(moments), sleep=lambda _seconds: None)


class RaidProgressTests(unittest.TestCase):
    def test_native_snapshot_uses_kernel_units_and_rounds_up_remaining_seconds(self):
        for action in ('recover', 'resync'):
            with self.subTest(action=action), TemporaryDirectory() as root:
                fixture = MdFixture(root)
                md = fixture.array('md7', 'raid6', 5, [(0, 'in_sync')], degraded=4, action=action,
                                   progress='1000 / 1009001')
                (md / 'sync_speed').write_text('1024\n')
                (md / 'sync_max').write_text('max\n')
                report = fixture.report()
                raid_status.validate(report)
                row = report['arrays'][0]
                self.assertEqual((1024, 493, 'estimate', 'observed'), tuple(
                    row['sync'][key] for key in ('speed_kib_s', 'eta_seconds', 'eta_confidence', 'state')))

    def test_delayed_and_configured_stop_are_distinct_from_missing_or_zero_speed(self):
        with TemporaryDirectory() as root:
            fixture = MdFixture(root)
            md = fixture.array('md7', 'raid6', 5, [(0, 'in_sync')], degraded=4, action='resync',
                                   progress='delayed')
            (md / 'sync_speed').write_text('0\n')
            (md / 'sync_max').write_text('max\n')
            row, = fixture.report()['arrays']
            self.assertEqual('paused', row['sync']['state'])
            self.assertIsNone(row['sync']['eta_seconds'])
            (md / 'sync_completed').write_text('200 / 500\n')
            (md / 'sync_max').write_text('200\n')
            row, = fixture.report()['arrays']
            self.assertEqual('paused', row['sync']['state'])
            self.assertIn('configured sync limit', row['sync']['reason'])
            (md / 'sync_max').write_text('max\n')
            (md / 'sync_speed').write_text('none\n')
            row, = fixture.report()['arrays']
            self.assertEqual('observed', row['sync']['state'])
            self.assertIsNone(row['sync']['speed_kib_s'])

    def test_unknown_and_bounded_sync_range_withhold_full_completion_estimate(self):
        for limit in (None, 500):
            with self.subTest(limit=limit):
                data = sample(limit=limit, speed=18)['sync']
                self.assertEqual(18, data['speed_kib_s'])
                self.assertEqual('unknown', data['eta_confidence'])
                self.assertIsNone(data['eta_seconds'])

    def test_possible_stall_requires_three_comparable_zero_speed_readings(self):
        row = sample()
        self.assertEqual('observed', row['sync']['state'])
        self.assertEqual('unknown', raid_progress.assess([(0, row), (31, row)])['state'])
        report = observe(row, row, row)
        self.assertEqual(('possible_stall', 32, 3), (report['assessment']['state'],
                         report['assessment']['elapsed_seconds'], report['samples']))
        self.assertIsNone(report['sync']['eta_seconds'])

    def test_progress_at_zero_reported_speed_is_treated_as_advancing(self):
        report = observe(sample(), sample(done=128), sample(done=164))
        self.assertEqual('advancing', report['assessment']['state'])
        self.assertEqual(1, report['assessment']['observed_speed_kib_s'])

    def test_positive_rate_without_visible_progress_withholds_estimate(self):
        row = sample(speed=100)
        self.assertIsNotNone(row['sync']['eta_seconds'])
        report = observe(row, row, row)
        self.assertEqual('unknown', report['assessment']['state'])
        self.assertIsNone(report['sync']['eta_seconds'])

    def test_changing_rate_keeps_observed_speed_but_withholds_estimate(self):
        report = observe(sample(speed=1), sample(done=132, speed=2), sample(done=164, speed=50))
        self.assertEqual('advancing', report['assessment']['state'])
        self.assertEqual(1, report['assessment']['observed_speed_kib_s'])
        self.assertEqual(50, report['sync']['speed_kib_s'])
        self.assertIsNone(report['sync']['eta_seconds'])

    def test_replacement_restart_changed_range_and_disappearing_array_are_uncertain(self):
        for changed in (sample(action='resync'), sample(inode=11), sample(total=20000),
                        sample(done=10), {'action': None, 'progress': None, 'sync': None}):
            with self.subTest(changed=changed):
                report = raid_progress.assess([(0, sample()), (16, sample()), (32, changed)])
                self.assertEqual('unknown', report['state'])

    def test_json_cli_uses_the_explicit_observation(self):
        out = io.StringIO()
        report = observe(sample(), sample(), sample())
        with patch('faultlens.raid_progress.watch', return_value=report) as watch:
            self.assertEqual(0, main(['raid-progress', '--array', 'md7', '--json'], stdout=out))
        watch.assert_called_once_with('md7')
        self.assertEqual(report, json.loads(out.getvalue()))


class RaidProgressWorkspaceTests(unittest.IsolatedAsyncioTestCase):
    async def test_watching_an_array_shows_possible_stall_and_unknown_time_left(self):
        app = FaultlensApp(initial_collect=False)
        row = {'name': 'md7', **sample()}
        report = observe(row, row, row)
        with patch('faultlens.ui_collection.collect_raid_progress', new_callable=AsyncMock, return_value=report) as read:
            async with app.run_test(size=(110, 34)) as pilot:
                await app.push_screen(DetailDialog(Entry(('md7',), row, {'Condition': 'Degraded'}, 'raid_array'), {}))
                await pilot.pause()
                read.assert_not_awaited()
                self.assertTrue(await pilot.click('#raid-progress'))
                await pilot.pause()
                self.assertIsInstance(app.screen, RaidProgressDialog)
                read.assert_awaited_once_with('md7')
                content = str(app.screen.query_one('#raid-progress-result', Static).render())
                self.assertIn('Possible stall', content)
                self.assertIn('32 s', content)
                self.assertIn('Estimated time left', content)
