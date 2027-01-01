"""Simulated explicit multi-disk checks, including interrupted and inconclusive reads."""
import asyncio
from copy import deepcopy
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from textual.widgets import DataTable, Static

from faultlens import device_health
from faultlens.system_resource_views import disk_assessment
from faultlens.textual_app import DetailDialog, DiskChecksDialog, FaultlensApp
from faultlens.workspace import STORAGE, storage_coverage, storage_table
from tests.test_device_health import smart
from tests.test_disk_inventory import Disks, mount
from tests.test_textual_workspace import status_report


def reading(binding, state='reported_pass', reason='Device reports a pass.', **fields):
    return {**device_health.unavailable(reason), 'state': state, 'device': binding['name'],
            'protocol': binding['protocol'], **fields}


class DiskAssessmentTests(unittest.TestCase):
    def test_follow_up_preserves_pass_and_distinguishes_unknown_verdict(self):
        for metrics, reason in [({'Reallocated_Sector_Ct': 3}, 'Reallocated sectors'),
                                ({'percentage_used': 100}, '100%'),
                                ({'available_spare': 9, 'available_spare_threshold': 10}, 'below 10%')]:
            with self.subTest(metrics=metrics):
                report = {'state': 'reported_pass', 'metrics': metrics, 'reason': 'Passed'}
                status, why, advice = disk_assessment(report)
                self.assertEqual('Review', status)
                self.assertIn(reason, why)
                self.assertIn('earlier readings', advice)
                self.assertEqual('reported_pass', report['state'])
                self.assertIn('unknown', disk_assessment(dict(report, state='unknown'))[1])
        self.assertEqual('Reported pass', disk_assessment(dict(report, metrics={
            'percentage_used': 99, 'available_spare': 10, 'available_spare_threshold': 10}))[0])

    def test_failing_status_is_not_hidden_by_other_warnings(self):
        for code in (0, 8):
            payload = smart(code, smart_status={'passed': False}, ata_smart_attributes={'table': [
                {'id': 197, 'name': 'Current_Pending_Sector', 'raw': {'value': 2}}]})
            state, reason, metrics, warnings = device_health.evidence(payload, code, 'ata')
            self.assertEqual(1, sum('failing SMART' in warning for warning in warnings))
            label, why, _ = disk_assessment(dict(state=state, reason=reason, metrics=metrics, warnings=warnings))
            self.assertEqual('Warning', label)
            self.assertIn('failing SMART', why)
            self.assertIn('Pending sectors 2', why)

    def test_no_active_action_for_unverified_or_unsupported_devices(self):
        with TemporaryDirectory() as root:
            graph = Disks(root)
            graph.disk(sequence=None)
            graph.disk('sdb', '8:16', bus='usb1')
            entries = storage_table({'disks': graph.inventory()})[1]
        self.assertFalse(any(entry.kind == 'check_disks' for entry in entries))
        self.assertIn('0 eligible', next(entry for entry in entries if entry.kind == 'disks').cells[2])


class CheckAllDisksTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 2
        self.data = status_report()
        with TemporaryDirectory() as root:
            graph = Disks(root)
            graph.disk('nvme0n1', '259:0')
            for index, letter in enumerate('abcd'):
                graph.disk('sd' + letter, f'8:{index*16}', sequence=10 + index)
            graph.disk('sde', '8:64', bus='usb1')
            graph.disk('sdf', '8:80', sequence=None)
            self.data['disks'] = graph.inventory(mount(1, '8:0', '/srv'))
        self.app = FaultlensApp(initial_collect=False)
        self.app.snapshots[0] = self.data
        self.targets = [row['binding'] for row in self.data['disks']['rows'] if row['binding']]

    async def select_action(self, pilot):
        self.app.select_page(STORAGE)
        await pilot.pause()
        entries = self.app.entries[STORAGE]
        index = next(i for i, entry in enumerate(entries) if entry.kind == 'check_disks')
        self.assertIn('5 of 7', entries[index].cells[2])
        self.assertNotIn('Check all disks', str(storage_coverage(entries)))
        self.app.query_one(f'#grid-{STORAGE}', DataTable).move_cursor(row=index)
        await pilot.pause()

    async def test_explicit_sequential_checks_review_order_details_and_retention(self):
        original = deepcopy(self.data)
        active = []
        async def collect(binding):
            active.append(binding['name'])
            await asyncio.sleep(0)
            self.assertEqual([binding['name']], active)
            active.clear()
            if binding['name'] == 'sda':
                return reading(binding, 'warning', 'SMART warning', metrics={'Current_Pending_Sector': 2},
                               warnings=['Pending sectors'])
            if binding['name'] == 'sdb':
                return reading(binding, 'skipped', 'Disk in standby.')
            if binding['name'] == 'sdc':
                return reading(binding, metrics={'Reallocated_Sector_Ct': 3})
            return reading(binding)

        with patch('faultlens.ui_collection.collect_disk_health', side_effect=collect) as read:
            async with self.app.run_test(size=(100, 24)) as pilot:
                await self.select_action(pilot)
                read.assert_not_awaited()
                await pilot.press('enter')
                await pilot.pause()
                dialog = self.app.screen
                self.assertIsInstance(dialog, DiskChecksDialog)
                self.assertEqual(self.targets, [call.args[0] for call in read.await_args_list])
                self.assertEqual(['Warning', 'Review', 'Skipped', 'Unsupported', 'Uncertain',
                                  'Reported pass', 'Reported pass'], [e.cells[2] for e in dialog.entries])
                self.assertIn('2 for review | 3 unresolved | 2 reported pass',
                              str(dialog.query_one('.dialog-title', Static).render()))
                self.assertIn('Pending sectors 2', dialog.query_one(DataTable).get_row_at(0)[2].plain)
                self.assertIn('standby', dialog.reason(dialog.entries[2]))
                await pilot.press('enter')
                self.assertIsInstance(self.app.screen, DetailDialog)
                self.assertIn('/srv', self.app.screen.entry.cells[3])
                await pilot.press('escape', 'down', 'enter')
                self.assertEqual('Reported pass', self.app.screen.entry.detail['Disk health'])
                self.assertIn('Reallocated', self.app.screen.entry.detail['Follow-up'])
                await pilot.press('escape', 'escape', 'up', 'enter')
                self.assertEqual('Disks', self.app.screen.heading)
                self.assertIn('Warning', [e.cells[2] for e in self.app.screen.entries])
                self.assertEqual(5, read.await_count)
                self.assertEqual(original, self.data)

    async def test_bad_reads_do_not_hide_later_warnings_or_leave_stale_passes(self):
        targets = self.targets
        self.app.disk_checks = {b['device']: reading(b) for b in targets}
        self.data['disks'].update(state='partial', coverage={'issues': ['Inventory truncated']})
        responses = [TimeoutError(), reading(targets[0]), reading(targets[2], metrics={'temperature': []}),
                     device_health.unavailable('Insufficient permissions.'),
                     reading(targets[4], 'warning', 'SMART error', warnings=['Retained log entries'])]
        with patch('faultlens.ui_collection.collect_disk_health', side_effect=responses):
            async with self.app.run_test(size=(90, 20)) as pilot:
                await self.select_action(pilot)
                await pilot.press('enter')
                dialog = self.app.screen
                self.assertIn('Partial inventory', str(dialog.query_one('.dialog-title', Static).render()))
                self.assertEqual('Warning', dialog.entries[0].cells[2])
                self.assertIn('Retained log', dialog.reason(dialog.entries[0]))
                for target, text in zip(targets, ['timed out', 'mismatch', 'verified', 'permissions']):
                    report = self.app.disk_checks[target['device']]
                    self.assertEqual('unavailable', report['state'])
                    self.assertIn(text, report['reason'])
                self.assertNotIn('Reported pass', [entry.cells[2] for entry in dialog.entries])

    async def test_retained_inventory_cannot_start_checks_and_retry_updates_only_selected_disk(self):
        reports = [reading(target, 'unknown', 'No complete SMART verdict.') for target in self.targets]
        reports.append(reading(self.targets[1], 'warning', 'SMART error', warnings=['Failing attribute']))
        with patch('faultlens.ui_collection.collect_disk_health', side_effect=reports) as read:
            async with self.app.run_test(size=(96, 24)) as pilot:
                await self.select_action(pilot)
                old = deepcopy(self.data)
                action = next(entry for entry in storage_table(old)[1] if entry.kind == 'check_disks')
                self.app.open_entry(action, old)
                await pilot.pause()
                read.assert_not_awaited()
                await pilot.press('enter', 'down', 'enter')
                self.assertEqual('sda', self.app.screen.entry.original['name'])
                await pilot.click('#device-health')
                await pilot.pause()
                await pilot.press('escape', 'escape')
                dialog = self.app.screen
                self.assertEqual(6, read.await_count)
                read.assert_awaited_with(self.targets[1])
                self.assertEqual('Warning', dialog.entries[0].cells[2])
                self.assertEqual('sda', dialog.entries[dialog.query_one(DataTable).cursor_row].original['name'])
                self.assertEqual(4, sum(e.cells[2] == 'Unknown' for e in dialog.entries))

    async def test_stop_keeps_only_finished_results_and_compact_view_can_resize(self):
        self.app.disk_checks = {b['device']: reading(b) for b in self.targets}
        cancelled = asyncio.Event()
        async def collect(binding):
            if binding == self.targets[0]:
                return reading(binding, 'warning', 'NVMe warning', metrics={'media_errors': 4})
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()

        with patch('faultlens.ui_collection.collect_disk_health', side_effect=collect) as read:
            async with self.app.run_test(size=(40, 10)) as pilot:
                await self.select_action(pilot)
                await pilot.press('enter')
                dialog = self.app.screen
                self.assertIn('2/5', str(dialog.query_one('#disk-progress', Static).render()))
                await pilot.press('escape')
                self.assertTrue(cancelled.is_set())
                self.assertEqual(2, read.await_count)
                self.assertEqual([self.targets[0]['device']], list(self.app.disk_checks))
                self.assertEqual(4, sum(e.cells[2] == 'Not checked' for e in dialog.entries))
                self.assertIn('Stopped', str(dialog.query_one('.dialog-title', Static).render()))
                self.assertIn('media errors 4', dialog.reason(dialog.entries[0]))
                self.assertEqual(2, len(dialog.query_one(DataTable).columns))
                self.assertGreaterEqual(dialog.query_one(DataTable).size.height, 2)
                await pilot.resize_terminal(110, 30)
                await pilot.pause()
                self.assertEqual(3, len(dialog.query_one(DataTable).columns))
                await pilot.press('escape')
                self.assertEqual(1, len(self.app.screen_stack))
