"""Storage navigation and current evidence, using invented mounts and Linux md arrays."""
import asyncio
import unittest
from unittest.mock import AsyncMock

from textual.containers import VerticalScroll
from textual.widgets import Button, DataTable, Footer, Static, TabbedContent

from faultlens.filesystems import capacity
from faultlens.textual_app import DetailDialog, FaultlensApp, SourceDialog
from faultlens.tui_model import Settings
from faultlens.workspace import STORAGE, Entry, page_table, source_table, storage_coverage
from tests.system_resource_fixtures import fs_values
from tests.test_raid_redundancy import array_report
from tests.test_textual_workspace import status_report


def snapshot(*, degraded=False):
    data = status_report()
    data['filesystems']['raid'] = array_report('raid1', 2, missing=(1,) if degraded else ())
    return data


class StoragePresentationTests(unittest.TestCase):
    def test_alerts_open_the_affected_object_without_mixing_inventories(self):
        data = snapshot(degraded=True)
        fs = data['filesystems']
        var = next(row for row in fs['rows'] if row['target'] == '/var')
        var['capacity'] = capacity(fs_values(35, 97))
        _, rows = page_table(STORAGE, data, Settings())
        self.assertEqual(['raid_array', 'filesystem', 'raid_arrays', 'disks', 'disk_history', 'filesystems'], [row.kind for row in rows])
        array, mount, raid, disks, history, filesystems = rows
        self.assertIn('recording status', history.cells[2])
        self.assertIs(data['disks'], disks.original)
        self.assertIs(array.original, fs['raid']['arrays'][0])
        self.assertIn('No guaranteed margin', array.cells)
        self.assertIs(mount.original, var)
        self.assertEqual(('/var', 'Critical', 'Space 35.0% | inodes 97.0%'), mount.cells)
        self.assertIs(raid.original, fs['raid'])
        title, columns, mounts = source_table(filesystems, data)
        self.assertEqual('Filesystems', title)
        self.assertEqual(('Mount', 'Type / state', 'Space used', 'Inodes used'), columns)
        self.assertTrue(all(row.kind == 'filesystem' for row in mounts))
        self.assertIs(var, mounts[0].original)
        self.assertIn('inode', storage_coverage(rows)['Summary'])

    def test_empty_missing_and_unreadable_raid_are_distinct(self):
        data = snapshot()
        source = data['filesystems']
        raid = source['raid']
        raid.update(arrays=[], state='available', issues=[])
        _, rows = page_table(STORAGE, data, Settings())
        self.assertEqual('filesystems', rows[0].kind)
        self.assertEqual(('Linux RAID arrays', 'Listed', 'None visible'), rows[-1].cells)
        raid.update(state='unavailable', issues=['Cannot read sysfs'])
        _, rows = page_table(STORAGE, data, Settings())
        self.assertIn('Gap', rows[-1].cells)
        self.assertIn('Cannot read sysfs', rows[-1].detail['Coverage'])
        self.assertIn('Incomplete coverage', storage_coverage(rows)['Summary'])
        del source['raid']
        _, rows = page_table(STORAGE, data, Settings())
        self.assertEqual('filesystems', rows[0].kind)
        self.assertIn('No RAID inventory', rows[-1].cells[2])
        del data['filesystems']
        _, rows = page_table(STORAGE, data, Settings())
        self.assertEqual('Gap', rows[0].cells[1])

    def test_normal_inventory_moves_off_system_and_retained_reports_keep_both_sources(self):
        data = snapshot()
        kinds = {'filesystems', 'raid_arrays'}
        self.assertFalse(kinds.intersection(row.kind for row in page_table(0, data, Settings())[1]))
        retained = Entry(('Original',), data, kind='retained_report')
        rows = source_table(retained, data)[2]
        self.assertTrue(kinds.issubset(row.kind for row in rows))
        self.assertIs(data['filesystems']['raid'], next(row.original for row in rows if row.kind == 'raid_arrays'))


class StorageWorkspaceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 2

    async def test_top_tab_order_mouse_arrows_and_compact_layout(self):
        app = FaultlensApp(initial_collect=False)
        app.snapshots[0] = snapshot(degraded=True)
        async with app.run_test(size=(80, 24)) as pilot:
            tabs = app.query_one('#sections', TabbedContent)
            tab = tabs.get_tab(f'page-{STORAGE}')
            self.assertEqual('Storage', str(tab.label))
            self.assertLessEqual(tabs.get_tab('page-7').region.right, app.size.width)
            self.assertTrue(await pilot.click('#' + tab.id))
            self.assertEqual(STORAGE, app.page)
            hint = app.query_one(f'#selected-evidence-{STORAGE}', Static)
            self.assertIn('First check', str(hint.render()))
            self.assertLessEqual(hint.region.bottom, app.query_one(Footer).region.y)
            await pilot.press('left')
            self.assertEqual(2, app.page)
            await pilot.press('right', 'right')
            self.assertEqual(3, app.page)
            await pilot.resize_terminal(40, 10)
            await pilot.press('left')
            self.assertEqual(STORAGE, app.page)
            grid = app.query_one(f'#grid-{STORAGE}', DataTable)
            self.assertEqual(2, len(grid.columns))
            self.assertGreater(grid.size.height, 1)
            await pilot.press('enter')
            self.assertIsInstance(app.screen, DetailDialog)
            self.assertEqual('raid_array', app.screen.entry.kind)
            self.assertIn('Degraded', str(app.screen.query_one('.dialog-title', Static).render()))
            self.assertGreaterEqual(app.screen.query_one(VerticalScroll).size.height, 2)
            history = app.screen.query_one('#investigate-raid-array', Button)
            self.assertEqual('History', str(history.label))
            await pilot.resize_terminal(100, 30)
            await pilot.pause()
            self.assertEqual('Investigate RAID events', str(history.label))
            await pilot.press('escape')
            await pilot.pause()
            self.assertEqual(3, len(grid.columns))
            await pilot.press('s')
            self.assertIn('System and Storage', app.screen.entry.detail['Scope'])

    async def test_first_open_in_a_small_terminal_keeps_the_table_visible(self):
        app = FaultlensApp(initial_collect=False)
        app.snapshots[0] = snapshot(degraded=True)
        async with app.run_test(size=(40, 10)) as pilot:
            app.select_page(STORAGE)
            await pilot.pause()
            self.assertFalse(app.query_one(f'#summary-{STORAGE}', Static).display)
            self.assertFalse(app.query_one(f'#selected-evidence-{STORAGE}', Static).display)
            self.assertGreater(app.query_one(f'#grid-{STORAGE}', DataTable).size.height, 1)

    async def test_shared_refresh_and_pinned_evidence_return_to_storage(self):
        first, second = snapshot(), snapshot(degraded=True)
        collector = AsyncMock(side_effect=[first, second])
        app = FaultlensApp(collector=collector)
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            app.select_page(STORAGE)
            await pilot.pause()
            self.assertIs(first, app.data())
            self.assertEqual(1, collector.await_count)
            await pilot.press('v')
            self.assertEqual(6, app.page)
            self.assertIs(first, app.evidence_selection.report)
            self.assertEqual(STORAGE, app.evidence_selection.page)
            await pilot.press('down', 'down', 'enter')
            self.assertEqual(STORAGE, app.page)
            await pilot.press('r')
            await pilot.pause()
            self.assertEqual([0, 0], [call.args[0] for call in collector.await_args_list])
            self.assertIs(second, app.data())
            self.assertIs(second, app.data(0))
            self.assertIs(first, app.data(6))
            self.assertEqual('Degraded', app.entries[STORAGE][0].cells[1])
            app.select_page(0)
            await pilot.pause()
            self.assertTrue(any(row.kind == 'raid_arrays' and 'Review' in row.cells for row in app.entries[0]))
            self.assertEqual(2, collector.await_count)

    async def test_failed_read_requires_retry_and_does_not_claim_empty_storage(self):
        collector = AsyncMock(side_effect=[OSError(), snapshot()])
        app = FaultlensApp(collector=collector)
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            app.select_page(STORAGE)
            await pilot.pause()
            self.assertEqual(1, collector.await_count)
            self.assertEqual(('Collection status', 'Unavailable', 'Storage'), app.selected().cells)
            self.assertIn('System and Storage unavailable', app.notice)
            await pilot.press('r')
            await pilot.pause()
            self.assertEqual(2, collector.await_count)
            await pilot.press('enter')
            self.assertIsInstance(app.screen, SourceDialog)
            self.assertEqual('Linux RAID arrays', app.screen.heading)
