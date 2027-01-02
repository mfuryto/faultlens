"""Synthetic Storage checks, disk replacements and private local history."""
import asyncio
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from textual.widgets import Button, DataTable, Static

from faultlens import disk_history as history
from faultlens.textual_app import DetailDialog, DiskHistoryDialog, FaultlensApp
from faultlens.workspace import STORAGE
from tests.test_disk_checks import reading
from tests.test_disk_inventory import Disks
from tests.test_textual_workspace import status_report

NOW = 1_800_000_000_000_000
DAY = 86_400_000_000
WWN = 'naa.5000000000000001'


def inventory(name='sda', number='8:0', wwid=WWN):
    with TemporaryDirectory() as tmp:
        graph = Disks(tmp)
        graph.disk(name, number, wwid=wwid)
        return graph.inventory()


class LocalHistory:
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.base = Path(root.name)
        self.path = self.base / 'faultlens' / history.ARCHIVE
        self.enterContext(patch.object(history, 'state_base', return_value=self.base))
        self.source = inventory()

    def view(self, metrics=None, day=0, *, save=False, state='reported_pass', **fields):
        disk = self.source['rows'][0]
        checks = {}
        if metrics is not None:
            report = reading(disk['binding'], state, metrics=metrics, checked_at_us=NOW-day*DAY)
            report.update(fields)
            checks[disk['device']] = report
        return history.history(self.source, checks, save=save, now_us=NOW)


class DiskHistoryTests(LocalHistory, unittest.TestCase):
    def test_preview_private_save_and_duplicate(self):
        metrics = {'Current_Pending_Sector': 2}
        preview = self.view(metrics)
        self.assertEqual('Baseline', preview['rows'][0]['trend'])
        self.assertTrue(preview['can_save'])
        self.assertFalse(self.path.parent.exists())
        self.view(metrics, save=True, reason='Do not archive arbitrary text.')
        before = self.path.read_text()
        self.assertNotIn(WWN, before)
        self.assertNotIn('Do not archive', before)
        self.assertEqual(0o600, self.path.stat().st_mode & 0o777)
        self.assertEqual(0o700, self.path.parent.stat().st_mode & 0o777)
        self.assertFalse(self.view(metrics, save=True)['can_save'])
        self.assertEqual(before, self.path.read_text())
        self.assertEqual(1, len(self.view()['rows'][0]['series']))

    def test_repeated_increases_flat_pair_and_historical_only(self):
        for day, count in [(4, 0), (3, 2), (2, 5)]:
            row = self.view({'Reallocated_Sector_Ct': count}, day, save=True)['rows'][0]
        self.assertEqual('Worsening', row['trend'])
        self.assertIn('2 -> 5 (+3)', row['reason'])
        self.assertIn('2 of 2', row['detail']['Error increases'])
        self.assertIn('Reported pass', row['detail']['Last reading (UTC)'])
        flat = self.view({'Reallocated_Sector_Ct': 5}, 1)['rows'][0]
        self.assertEqual('Earlier rise', flat['trend'])
        for state in ('skipped', 'unavailable'):
            past = self.view({}, state=state, save=True)['rows'][0]
            self.assertIn('Historical only', past['detail']['Last reading (UTC)'])
            self.assertIn(state, str(past['detail']['Limits']))
            self.assertIn('Saved only', past['reason'])
            self.assertEqual(3, len(past['series']))

    def test_disk_renamed_and_rebooted_then_replaced(self):
        self.view({'Current_Pending_Sector': 1}, 1, save=True)
        self.source = inventory('sdb', '8:16', '0x5000000000000001')
        self.source['rows'][0]['binding']['boot_id'] = 'b'*32
        row = self.view({'Current_Pending_Sector': 4})['rows'][0]
        self.assertEqual('Worsening', row['trend'])
        self.assertEqual(['sda', 'sdb'], [p['device'] for p in row['series']])
        self.source = inventory(wwid='naa.5000000000000002')
        self.assertEqual('Baseline', self.view({'Current_Pending_Sector': 7})['rows'][0]['trend'])

    def test_duplicate_wwid_never_joins_or_saves(self):
        self.view({'Offline_Uncorrectable': 1}, 1, save=True)
        self.source['rows'].extend(inventory('sdb', '8:16', WWN)['rows'])
        rows = self.view({'Offline_Uncorrectable': 2}, save=True)['rows']
        self.assertTrue(all(not row['series'] and 'Multiple disks' in row['reason'] for row in rows))
        self.assertEqual(1, len(json.loads(self.path.read_text())['rows']))

    def test_boot_scoped_fallback_and_instance_change(self):
        self.source = inventory(wwid=None)
        self.view({'Current_Pending_Sector': 0}, 1, save=True)
        row = self.view({'Current_Pending_Sector': 2})['rows'][0]
        self.assertEqual('Worsening', row['trend'])
        self.assertIn('this boot', row['detail']['Disk match'])
        disk = self.source['rows'][0]
        disk['binding']['boot_id'] = 'c'*32
        self.assertEqual('No history', self.view()['rows'][0]['trend'])
        disk['binding']['boot_id'] = 'a'*32
        disk['binding']['diskseq'] = disk['diskseq'] = 45
        self.assertFalse(self.view()['rows'][0]['series'])

    def test_nvme_warning_bits_wear_and_media_errors_have_distinct_meanings(self):
        self.source = inventory('nvme0n1', '259:0', 'uuid.143b9a02-e690-4ef9-9a3a-000000000001')
        base = dict(percentage_used=55, available_spare=99, critical_warning=8, media_errors=1)
        self.view(base, 3, save=True)
        for change in (dict(percentage_used=56), dict(available_spare=96)):
            row = self.view(base | change)['rows'][0]
            self.assertEqual('Wear', row['trend'])
            self.assertIn('%', row['reason'])
        warning = self.view(base | dict(critical_warning=4))['rows'][0]
        self.assertEqual('Worsening', warning['trend'])
        self.assertIn('degraded reliability', warning['reason'])
        self.assertIn('namespaces', str(warning['detail']['Limits']))
        error = self.view(base | dict(media_errors=7, percentage_used=56))['rows'][0]
        self.assertIn('Media errors 1 -> 7', error['reason'])
        self.assertIn('55% -> 56%', str(error['detail']))
        self.assertEqual('No rise', self.view(base)['rows'][0]['trend'])

    def test_missing_counters_reset_and_context_alone_are_inconclusive(self):
        self.source = inventory('nvme0n1', '259:0', 'eui.1111222233334444')
        self.view(dict(media_errors=7, unsafe_shutdowns=3, temperature=25), 2, save=True)
        for values, expected in [(dict(media_errors=2), 'reset'),
                                 (dict(unsafe_shutdowns=8, temperature=70), 'No comparable')]:
            row = self.view(values)['rows'][0]
            self.assertEqual('Uncertain', row['trend'])
            self.assertIn(expected, row['reason'])
        self.view(dict(temperature=41), 1, save=True)
        self.assertEqual('Uncertain', self.view(dict(media_errors=9))['rows'][0]['trend'])

    def test_mismatch_bad_values_and_invalid_times_never_become_samples(self):
        for metrics in ({'temperature': True}, {'temperature': -101}, {'media_errors': 1},
                        {'Current_Pending_Sector': 2**48}, {}, {'other': 1}):
            self.assertFalse(self.view(metrics, save=True)['rows'][0]['series'])
        for fields in ({'device': 'sdb'}, {'protocol': 'nvme'}, {'checked_at_us': NOW+1}, {'day': 91}):
            self.assertFalse(self.view({'temperature': 30}, save=True, **fields)['rows'][0]['series'])
        self.assertFalse(self.path.exists())

    def test_conflicting_or_out_of_order_reading_cannot_replace_newer_sample(self):
        self.view({'Reallocated_Sector_Ct': 0}, 1, save=True)
        for day in (1, 2):
            row = self.view({'Reallocated_Sector_Ct': 5}, day, save=True)['rows'][0]
            self.assertEqual('Uncertain', row['trend'])
            self.assertIn('clock', row['reason'])
            self.assertEqual(1, len(row['series']))

    def test_incomplete_verdict_retains_observed_rise_and_explains_limits(self):
        self.view({'Current_Pending_Sector': 2, 'Reallocated_Sector_Ct': 1}, 1, save=True)
        row = self.view({'Current_Pending_Sector': 4}, state='unknown')['rows'][0]
        self.assertEqual('Worsening', row['trend'])
        self.assertIn('missing', str(row['detail']['Limits']))
        self.assertIn('verdict unknown', str(row['detail']['Limits']))
        warning = self.view({'Current_Pending_Sector': 2, 'Reallocated_Sector_Ct': 1},
                            state='warning')['rows'][0]
        self.assertEqual('No rise', warning['trend'])
        self.assertIn('warning', warning['reason'])

    def test_failed_save_and_clock_rollback_keep_prior_readings(self):
        self.view({'Current_Pending_Sector': 2}, 1, save=True)
        before = self.path.read_bytes()
        for target, error in [('replace_private', OSError), ('private_directory', FileNotFoundError),
                              ('fcntl.flock', BlockingIOError)]:
            with patch('faultlens.disk_history.' + target, side_effect=error):
                result = self.view({'Current_Pending_Sector': 3}, save=True)
                self.assertIn('unavailable', result['message'])
                self.assertEqual(before, self.path.read_bytes())
        result = history.history(self.source, {}, now_us=NOW-2*DAY)
        self.assertIn('unavailable', result['message'])
        self.assertEqual(before, self.path.read_bytes())

    def test_unverified_binding_and_changed_model_do_not_reuse_history(self):
        self.view({'Current_Pending_Sector': 2}, 1, save=True)
        row = self.source['rows'][0]
        row['model'] = 'Different model'
        self.assertEqual('Baseline', self.view({'Current_Pending_Sector': 9})['rows'][0]['trend'])
        row['binding']['name'] = 'sdb'
        self.assertIn('binding changed', self.view()['rows'][0]['reason'])
        row['binding'] = None
        self.assertEqual('Uncertain', self.view()['rows'][0]['trend'])

    def test_archive_limit_expiry_and_protected_invalid_files(self):
        with patch.object(history, 'MAX_ROWS', 2):
            for day in (3, 2, 1):
                self.view({'temperature': 30}, day, save=True)
            self.assertEqual(2, len(json.loads(self.path.read_text())['rows']))
        expired = history.history(self.source, {}, now_us=NOW+history.RETENTION_US)
        self.assertEqual([], expired['rows'][0]['series'])
        for payload in (b'{}', b'{"version":1,"version":1,"rows":[]}', b'{"version":1,"rows":[null]}'):
            self.path.write_bytes(payload)
            self.assertIn('unavailable', self.view({'temperature': 35}, save=True)['message'])
            self.assertEqual(payload, self.path.read_bytes())
        self.path.chmod(0o644)
        self.path.write_text('{"version":1,"rows":[]}')
        self.assertFalse(self.view({'temperature': 30}, save=True)['rows'])
        target = self.path.rename(self.base/'saved')
        self.path.symlink_to(target)
        self.assertFalse(self.view({'temperature': 30}, save=True)['rows'])
        self.assertEqual([], json.loads(target.read_text())['rows'])


class DiskHistoryWorkspaceTests(LocalHistory, unittest.IsolatedAsyncioTestCase):
    async def test_batch_preview_save_reopen_and_small_terminal(self):
        asyncio.get_running_loop().slow_callback_duration = 2
        self.view({'Current_Pending_Sector': 2}, 1, save=True)
        self.source['rows'].insert(0, inventory('sdb', '8:16', None)['rows'][0])
        app = FaultlensApp(initial_collect=False)
        data = status_report()
        data['disks'] = self.source
        original = deepcopy(data)
        app.snapshots[0] = data

        async def sample(proof):
            return reading(proof, checked_at_us=NOW, metrics={'Current_Pending_Sector': 4})

        with patch('faultlens.commands.CommandRunner.read_disk_recorder_state') as units, \
                patch('faultlens.disk_history.time') as clock, \
                patch('faultlens.ui_collection.collect_disk_health', side_effect=sample) as read:
            units.return_value.state = 'unavailable'
            clock.time_ns.return_value = NOW * 1000
            async with app.run_test(size=(110, 24)) as pilot:
                app.select_page(STORAGE)
                await pilot.pause()
                index = next(i for i, e in enumerate(app.entries[STORAGE]) if e.kind == 'check_disks')
                app.query_one(f'#grid-{STORAGE}', DataTable).move_cursor(row=index)
                await pilot.press('enter')
                await pilot.pause()
                await pilot.click('#disk-history')
                await pilot.pause()
                self.assertIsInstance(app.screen, DiskHistoryDialog)
                self.assertEqual(['Worsening', 'Baseline'], [r['trend'] for r in app.screen.rows])
                self.assertEqual(1, len(json.loads(self.path.read_text())['rows']))
                await pilot.press('enter')
                self.assertIsInstance(app.screen, DetailDialog)
                self.assertIn('2 -> 4', app.screen.entry.detail['Trend'])
                await pilot.press('escape')
                await pilot.click('#save-readings')
                await pilot.pause()
                self.assertEqual(3, len(json.loads(self.path.read_text())['rows']))
                self.assertTrue(app.screen.query_one('#save-readings', Button).disabled)
                await pilot.press('escape', 'escape')
                app.disk_checks.clear()
                await pilot.press('down', 'enter')
                await pilot.resize_terminal(40, 10)
                await pilot.pause()
                self.assertIsInstance(app.screen, DiskHistoryDialog)
                self.assertIn('Saved only', str(app.screen.query_one('#history-reason', Static).render()))
                self.assertEqual(2, read.await_count)
                self.assertEqual(original, data)
