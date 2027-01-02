"""Whole-disk inventory, mount dependencies and opt-in health with synthetic sysfs."""
import asyncio
from copy import deepcopy
from functools import partial
import io
import json
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, Mock, patch

from textual.widgets import DataTable, Static

from faultlens import device_health, disk_inventory, system_resources
from faultlens.cli import main
from faultlens.commands import Result
from faultlens.system_resource_views import disk_view
from faultlens.textual_app import DetailDialog, DeviceHealthDialog, FaultlensApp, SourceDialog
from faultlens.workspace import STORAGE, storage_table
from tests.support import SyntheticRunner, SyntheticSources
from tests.test_device_health import smart
from tests.test_raid_filesystems import Graph, mount
from tests.test_textual_workspace import status_report


class Disks(Graph):
    def __init__(self, root):
        super().__init__(root)
        boot = self.proc / 'sys/kernel/random/boot_id'
        boot.parent.mkdir(parents=True)
        boot.write_text('a' * 32)

    def disk(self, name='sda', number='8:0', *, bus='ata1', sequence=20, wwid=None):
        if name.startswith('nvme'):
            path = self.sys / 'devices/pci0/nvme/nvme0' / name
        else:
            path = self.sys / 'devices/pci0' / bus / 'block' / name
        (path / 'slaves').mkdir(parents=True)
        if name.startswith('nvme'):
            (path.parent / 'transport').write_text('pcie')
        (path / 'device').mkdir()
        (path / 'device/model').write_text('Synthetic disk')
        (path / 'size').write_text('2097152')
        if sequence:
            (path / 'diskseq').write_text(str(sequence))
        if wwid:
            (path / 'wwid').write_text(wwid)
        (self.sys / 'block' / name).symlink_to(path)
        return self.export(path, number)

    def inventory(self, *mounts, reader=None):
        result = disk_inventory.collect(sys_root=self.sys, proc_root=self.proc, read_mounts=reader or (lambda: list(mounts)))
        return system_resources.validate(json.loads(json.dumps(result)), 'disks')

    def recheck(self):
        return partial(disk_inventory.recheck, sys_root=self.sys, proc_root=self.proc)


class DiskInventoryTests(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.graph = Disks(root.name)

    def test_native_guest_and_unmounted_disks_exclude_software_devices_and_partitions(self):
        graph = self.graph
        disk = graph.disk(wwid='naa.5000000000000001')
        graph.partition(disk, 'sda1', '8:1')
        graph.disk('nvme0n1', '259:0')
        graph.disk('mmcblk0', '179:0', bus='mmc0')
        graph.disk('vda', '252:0', bus='virtio0')
        graph.disk('sdb', '8:16', bus='usb1')
        graph.disk('loop0', '7:0', bus='virtual')
        graph.disk('dm-0', '253:0', bus='virtual')
        data = graph.inventory(mount(1, '8:1', '/home'), mount(2, '8:0', '/direct'))
        rows = {row['name']: row for row in data['rows']}
        self.assertEqual({'sda', 'sdb', 'mmcblk0', 'vda', 'nvme0n1'}, set(rows))
        self.assertEqual(['ata', 'nvme'], [rows[name]['protocol'] for name in ('sda', 'nvme0n1')])
        self.assertEqual(['not_checked'] * 2, [rows[name]['health'] for name in ('sda', 'nvme0n1')])
        self.assertEqual([], rows['nvme0n1']['filesystems'])
        self.assertEqual('naa.5000000000000001', rows['sda']['binding']['wwid'])
        self.assertEqual(['sda1', 'sda'], [n['name'] for n in rows['sda']['filesystems'][0]['path']])
        self.assertEqual(2, len(rows['sda']['filesystems']))
        self.assertEqual(1024**3, rows['sda']['size_bytes'])
        for name in ('mmcblk0', 'vda', 'sdb'):
            self.assertEqual('unsupported', rows[name]['health'])
            self.assertIsNone(rows[name]['binding'])

    def test_filesystem_above_lvm_crypt_and_raid_is_shown_on_both_disks(self):
        graph = self.graph
        first = graph.partition(graph.disk(), 'sda1', '8:1')
        second = graph.disk('sdb', '8:16')
        array = graph.raid()
        (array / 'slaves').mkdir()
        for member in (first, second):
            (array / 'slaves' / member.name).symlink_to(member)
            info = array / 'md' / ('dev-' + member.name)
            info.mkdir()
            (info / 'block').symlink_to(member)
            (info / 'state').write_text('in_sync')
        crypt = graph.block('dm-0', '253:0', slaves=[array], uuid='CRYPT-test', label='vault')
        graph.block('dm-1', '253:1', slaves=[crypt], uuid='LVM-test', label='vg-data')
        data = graph.inventory(mount(19, '253:1', '/data'))
        for row in data['rows']:
            self.assertEqual([{'name': 'md7', 'state': 'supported'}], row['arrays'])
            cells, detail = disk_view(row, data)
            self.assertIn('md7 | /data', cells)
            self.assertIn('Supported | LVM vg-data -> dm-crypt vault -> md7', detail['Mounted filesystems'][0])
        self.assertEqual('md7', graph.inventory()['rows'][0]['arrays'][0]['name'])
        (array / 'md/dev-sdb/state').write_text('spare')
        active, spare = graph.inventory(mount(19, '253:1', '/data'))['rows']
        self.assertEqual('supported', active['filesystems'][0]['state'])
        self.assertEqual('uncertain', spare['filesystems'][0]['state'])
        self.assertIn('spare', spare['filesystems'][0]['reason'])

    def test_overmounts_and_a_changed_mount_remain_uncertain(self):
        graph = self.graph
        graph.disk()
        graph.disk('sdb', '8:16')
        first = mount(1, '8:0', '/home')
        second = mount(2, '8:16', '/home')
        for report in (graph.inventory(first, second), graph.inventory(reader=Mock(side_effect=[[first], [second]]))):
            self.assertEqual('partial', report['state'])
            link = report['rows'][0]['filesystems'][0]
            self.assertEqual('uncertain', link['state'])
            cells, detail = disk_view(report['rows'][0], report)
            self.assertIn('/home (?)', cells)
            self.assertIn('Uncertain', detail['Mounted filesystems'][0])

    def test_identity_and_graph_changes_discard_or_downgrade_links(self):
        graph = self.graph
        disk = graph.disk()
        other = graph.disk('sdb', '8:16')
        mapper = graph.block('dm-0', '253:0', slaves=[disk])
        link = mapper / 'slaves/sda'
        original = disk_inventory.graph.read_block
        def change(number, *args, **kwargs):
            node = original(number, *args, **kwargs)
            if number == '253:0' and link.exists():
                link.unlink()
                (mapper / 'slaves/sdb').symlink_to(other)
            return node
        with patch.object(disk_inventory.graph, 'read_block', side_effect=change):
            first, second = graph.inventory(mount(1, '253:0', '/srv'))['rows']
        self.assertEqual('uncertain', first['filesystems'][0]['state'])
        self.assertFalse(second['filesystems'])
        def replace():
            (disk / 'diskseq').write_text('99')
            return [mount(3, '8:0', '/')]
        changed = graph.inventory(reader=replace)['rows'][0]
        self.assertEqual('uncertain', changed['health'])
        self.assertIsNone(changed['binding'])
        self.assertEqual([], changed['filesystems'])

    def test_missing_proof_and_missing_mount_table_keep_visible_disks(self):
        self.graph.disk(sequence=None)
        report = self.graph.inventory(reader=Mock(side_effect=PermissionError))
        self.assertEqual('partial', report['state'])
        row, = report['rows']
        self.assertEqual('uncertain', row['health'])
        self.assertIsNone(row['binding'])
        self.assertIn('unknown', disk_view(row, report)[1]['Mounted filesystems'][0])

    def test_disk_and_link_caps_are_visible_and_duplicates_are_rejected(self):
        self.graph.disk()
        self.graph.disk('sdb', '8:16')
        with patch.object(disk_inventory, 'MAX_DISKS', 1):
            report = self.graph.inventory(*(mount(i + 1, '8:0', f'/data{i}') for i in range(20)))
        row, = report['rows']
        self.assertEqual(16, len(row['filesystems']))
        self.assertEqual('partial', report['state'])
        self.assertGreaterEqual(len(report['coverage']['issues']), 2)
        for mutate in (lambda value: value['rows'].append(value['rows'][0]),
                       lambda value: value['rows'][0].update(health='reported_pass'),
                       lambda value: value['rows'][0]['binding'].update(name='sdb'),
                       lambda value: value['rows'][0]['filesystems'][0]['path'][0].update(device='8:16')):
            changed = deepcopy(report)
            mutate(changed)
            with self.assertRaises(ValueError):
                system_resources.validate(changed, 'disks')

    def test_status_json_has_separate_disk_worker_and_does_not_read_smart(self):
        self.graph.disk()
        runner = SyntheticRunner()
        runner.read_device_health = Mock(side_effect=AssertionError('Automatic SMART request'))
        original = runner.read_system_resources
        for result, expected in [(Result('completed', json.dumps(self.graph.inventory()), 0), 'available'),
                                 (Result('timeout'), 'unavailable'), (Result('completed', '{}', 0), 'unavailable')]:
            runner.read_system_resources = lambda kind, seconds: result if kind == 'disks' else original(kind, seconds)
            out = io.StringIO()
            self.assertEqual(0, main(['status', '--json'], runner=runner, sources=SyntheticSources(), stdout=out))
            data = json.loads(out.getvalue())
            self.assertEqual(expected, data['disks']['state'])
            self.assertEqual('available', data['filesystems']['state'])
            entry = next(e for e in storage_table(data)[1] if e.kind == 'disks')
            self.assertEqual('Listed' if expected == 'available' else 'Gap', entry.cells[1])
        runner.read_device_health.assert_not_called()

    def test_changed_wwid_prevents_read_and_replacement_during_read_discards_pass(self):
        disk = self.graph.disk(wwid='naa.5000000000000001')
        binding = self.graph.inventory()['rows'][0]['binding']
        runner = Mock()
        def replace(_target):
            (disk / 'diskseq').write_text('62')
            return Result('completed', smart(smart_status={'passed': True}), 0)
        runner.read_device_health.side_effect = replace
        with patch('faultlens.disk_inventory.recheck', side_effect=self.graph.recheck()):
            (disk / 'wwid').write_text('naa.5000000000000002')
            denied = device_health.collect(None, runner, disk=binding)
            self.assertEqual('unavailable', denied['state'])
            runner.read_device_health.assert_not_called()
            (disk / 'wwid').write_text(binding['wwid'])
            changed = device_health.collect(None, runner, disk=binding)
        self.assertEqual('unavailable', changed['state'])
        self.assertIsNone(changed['device'])
        self.assertFalse(changed['metrics'])

    def test_nvme_media_warning_survives_cli_and_passing_flag(self):
        self.graph.disk('nvme0n1', '259:0')
        row = self.graph.inventory()['rows'][0]
        runner = Mock()
        runner.read_device_health.return_value = Result('completed', smart(protocol='NVMe',
            smart_status={'passed': True}, nvme_smart_health_information_log={'media_errors': 4}), 0)
        out = io.StringIO()
        with patch('faultlens.disk_inventory.recheck', side_effect=self.graph.recheck()):
            self.assertEqual(0, main(['device-health', '--disk-evidence', json.dumps(row['binding']), '--json'],
                                     runner=runner, stdout=out))
        result = json.loads(out.getvalue())
        self.assertEqual('warning', result['state'])
        self.assertEqual(4, result['metrics']['media_errors'])
        self.assertEqual('nvme0n1', result['device'])
        for bad in ({'name': '../sda'}, {'device': 'bad'}, {'wwid': []}, {'diskseq': True}):
            with self.assertRaises(ValueError):
                disk_inventory.validate_binding({**row['binding'], **bad})


class DiskWorkspaceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 2
        self.data = status_report()
        with TemporaryDirectory() as root:
            graph = Disks(root)
            graph.disk()
            graph.disk('sdb', '8:16', bus='usb1')
            self.data['disks'] = graph.inventory(mount(1, '8:0', '/srv'))
        self.app = FaultlensApp(initial_collect=False, collector=AsyncMock(return_value=deepcopy(self.data)))
        self.app.snapshots[0] = self.data

    async def open_disks(self, pilot):
        app = self.app
        app.select_page(STORAGE)
        await pilot.pause()
        entries = app.entries[STORAGE]
        index = next(i for i, item in enumerate(entries) if item.kind == 'disks')
        app.query_one(f'#grid-{STORAGE}', DataTable).move_cursor(row=index)
        await pilot.press('enter')
        self.assertIsInstance(app.screen, SourceDialog)
        self.assertEqual('Disks', app.screen.heading)
        return app.screen

    async def test_explicit_check_updates_one_disk_and_refresh_clears_it(self):
        report = {'state': 'warning', 'device': 'sda', 'protocol': 'ata', 'reason': 'SMART warning',
                  'warnings': ['Pending sectors'], 'metrics': {'Current_Pending_Sector': 2},
                  'checked_at_us': 1760000000000000, 'limit': 'Current reading only.'}
        app = self.app
        original = deepcopy(self.data)
        with patch('faultlens.ui_collection.collect_disk_health', new_callable=AsyncMock, return_value=report) as read:
            async with app.run_test(size=(100, 30)) as pilot:
                disks = await self.open_disks(pilot)
                self.assertIn('Not checked', disks.entries[0].cells)
                self.assertIn('/srv', disks.entries[0].cells)
                await pilot.press('enter')
                self.assertIsInstance(app.screen, DetailDialog)
                self.assertIn('/srv (ext4)', str(app.screen.entry.detail['Mounted filesystems']))
                read.assert_not_awaited()
                await pilot.click('#device-health')
                await pilot.pause()
                self.assertIsInstance(app.screen, DeviceHealthDialog)
                read.assert_awaited_once_with(self.data['disks']['rows'][0]['binding'])
                self.assertIn('Pending sectors', str(app.screen.query_one('#device-health-result', Static).render()))
                await pilot.press('escape')
                self.assertIn('Warning', str(app.screen.query_one('#detail-body', Static).render()))
                await pilot.press('escape')
                self.assertIn('Warning', disks.entries[0].cells)
                self.assertIn('Unsupported', disks.entries[1].cells)
                await pilot.press('escape', 'enter')
                self.assertIn('Warning', app.screen.entries[0].cells)
                self.assertEqual(original, self.data)
                await pilot.press('escape', 'r')
                await pilot.pause()
                await self.open_disks(pilot)
                self.assertIn('Not checked', app.screen.entries[0].cells)
                self.assertEqual(1, read.await_count)

    async def test_wrong_disk_or_failed_repeat_does_not_leave_a_passing_result(self):
        passed = {**device_health.unavailable('SMART passed'), 'device': 'sda', 'protocol': 'ata',
                  'state': 'reported_pass'}
        with patch('faultlens.ui_collection.collect_disk_health', new_callable=AsyncMock,
                   side_effect=[passed, TimeoutError(), dict(passed, device='sdb')]):
            async with self.app.run_test(size=(80, 24)) as pilot:
                disks = await self.open_disks(pilot)
                for expected in ('Reported pass', 'Unavailable', 'Unavailable'):
                    await pilot.press('enter')
                    await pilot.click('#device-health')
                    await pilot.pause()
                    await pilot.press('escape', 'escape')
                    self.assertIn(expected, disks.entries[0].cells)

    async def test_unsupported_disk_and_compact_layout_preserve_uncertainty(self):
        async with self.app.run_test(size=(40, 10)) as pilot:
            disks = await self.open_disks(pilot)
            self.assertEqual(2, len(disks.query_one(DataTable).columns))
            self.assertGreaterEqual(disks.query_one(DataTable).size.height, 3)
            await pilot.press('down', 'enter')
            self.assertFalse(self.app.screen.query('#device-health'))
            self.assertIn('unknown', self.app.screen.entry.detail['Next check'])
            await pilot.press('escape')
            await pilot.resize_terminal(100, 30)
            await pilot.pause()
            self.assertEqual(4, len(disks.query_one(DataTable).columns))
            await pilot.press('s')
            self.assertIn('Evidence limits', self.app.screen.entry.detail)
