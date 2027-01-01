"""Simulated Linux md inventories through the collector, JSON and terminal UI."""
import asyncio
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from functools import partial
from unittest.mock import AsyncMock, Mock, patch

from textual.widgets import DataTable, Static

from faultlens import raid_member_health, raid_status, system_resources
from faultlens.cli import main
from faultlens.commands import Result
from faultlens.textual_app import DetailDialog, DeviceHealthDialog, FaultlensApp, SourceDialog
from faultlens.tui_model import Session
from faultlens.workspace import STORAGE
from tests.support import SyntheticRunner, SyntheticSources
from tests.system_resource_fixtures import storage_report


class MdFixture:
    def __init__(self, root):
        self.sys = Path(root) / 'sys'
        self.proc = Path(root) / 'proc'
        (self.sys / 'block').mkdir(parents=True)
        self.proc.mkdir()
        self.listing = self.proc / 'mdstat'
        self.listing.write_text('Personalities : \nunused devices: <none>\n')

    def array(self, name, level, count, slots, *, degraded=0, state='clean', action='idle', progress=None,
              layout=None, reshape='none', resync='none'):
        disk = self.sys / 'devices' / 'virtual' / 'block' / name
        md = disk / 'md'
        md.mkdir(parents=True)
        (self.sys / 'block' / name).symlink_to(disk, target_is_directory=True)
        (disk / 'dev').write_text('9:7\n')
        for key, value in {'level': level, 'layout': layout, 'reshape_position': reshape, 'resync_start': resync,
                           'array_state': state, 'raid_disks': count,
                           'degraded': degraded, 'sync_action': action, 'sync_completed': progress}.items():
            if value is not None:
                (md / key).write_text(str(value) + '\n')
        for index, (slot, flags) in enumerate(slots):
            item = md / ('dev-testdisk' + str(index))
            item.mkdir()
            (item / 'slot').write_text(str(slot) + '\n')
            if flags is not None:
                (item / 'state').write_text(flags + '\n')
        return md

    def report(self, mounts=()):
        return raid_status.collect(mounts, sys_root=self.sys, proc_root=self.proc)

    def bind_disk(self, md, *, protocol='ata', wwid='naa.5000000000000001', sequence=19):
        boot = self.proc / 'sys/kernel/random/boot_id'
        boot.parent.mkdir(parents=True, exist_ok=True)
        boot.write_text('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n')
        if protocol == 'nvme':
            disk = self.sys / 'devices/pci-test/nvme/nvme0/nvme0n1'
            number, partition_number = '259:0', '259:1'
            part_name = 'nvme0n1p1'
        else:
            disk = self.sys / 'devices/pci-test/ata1/block/sda'
            number, partition_number = '8:0', '8:1'
            part_name = 'sda1'
        partition = disk / part_name
        partition.mkdir(parents=True)
        if protocol == 'nvme':
            (disk.parent / 'transport').write_text('pcie\n')
        (disk / 'dev').write_text(number + '\n')
        if wwid is not None:
            (disk / 'wwid').write_text(wwid + '\n')
        if sequence is not None:
            (disk / 'diskseq').write_text(str(sequence) + '\n')
        (partition / 'dev').write_text(partition_number + '\n')
        (partition / 'partition').write_text('1\n')
        number_links = self.sys / 'dev/block'
        number_links.mkdir(parents=True, exist_ok=True)
        (number_links / partition_number).symlink_to(partition)
        member = md / f'dev-{part_name}'
        (md / 'dev-testdisk0').rename(member)
        (member / 'block').symlink_to(partition)
        return disk

    def recheck(self):
        return partial(raid_member_health.recheck, sys_root=self.sys, proc_root=self.proc)


def device_result(protocol='ATA'):
    return Result('completed', json.dumps({'smartctl': {'exit_status': 0}, 'device': {'protocol': protocol},
                                           'smart_status': {'passed': True}}), 0)


class RaidStatusTests(unittest.TestCase):
    def test_arrays_can_have_different_levels_and_member_counts(self):
        for level, count in [('raid0', 3), ('raid1', 2), ('raid4', 4), ('raid5', 5),
                             ('raid6', 7), ('raid10', 6), ('linear', 2)]:
            with self.subTest(level=level), TemporaryDirectory() as root:
                source = MdFixture(root)
                redundant = level not in {'raid0', 'linear'}
                source.array('md_data', level, count, [(i, 'in_sync') for i in range(count)],
                             degraded=0 if redundant else None, action='idle' if redundant else None)
                report = source.report([{'device': '9:7', 'target': '/data'},
                                        {'device': '253:7', 'target': '/other'}])
                raid_status.validate(report)
                row, = report['arrays']
                self.assertEqual(('available', 'active', level, count),
                                 (report['state'], row['assessment'], row['level'], row['expected_members']))
                self.assertEqual(list(range(count)), [disk['slot'] for disk in row['members']])
                self.assertEqual(['/data'], row['mounts'])

    def test_degraded_array_distinguishes_spare_fault_and_rebuilding_member(self):
        with TemporaryDirectory() as root:
            source = MdFixture(root)
            source.array('md7', 'raid6', 5, [(0, 'in_sync'), (1, 'in_sync'), (2, 'in_sync'),
                                           (3, 'spare,replacement'), ('none', 'faulty'), ('none', 'spare')],
                         degraded=2, state='active', action='recover', progress='250 / 1000')
            row, = source.report()['arrays']
        self.assertEqual('degraded', row['assessment'])
        self.assertEqual([4], row['missing_slots'])
        self.assertEqual(['spare', 'replacement'], row['members'][3]['flags'])
        self.assertEqual(['faulty'], row['members'][4]['flags'])
        self.assertEqual(25, row['progress']['percent'])

    def test_inactive_array_can_be_unmounted_and_missing_progress_stays_unknown(self):
        with TemporaryDirectory() as root:
            source = MdFixture(root)
            source.array('md4', 'raid1', 0, [('none', 'spare')], state='inactive', degraded=None, action=None)
            source.array('md5', 'raid5', 3, [(i, 'in_sync') for i in range(3)], action='check', progress='none')
            inactive, checking = source.report()['arrays']
        self.assertEqual(('inactive', []), (inactive['assessment'], inactive['mounts']))
        self.assertEqual(('check', None), (checking['action'], checking['progress']))
        self.assertIn('Operation progress unavailable.', checking['issues'])

    def test_missing_conflicting_or_changing_topology_is_uncertain(self):
        with TemporaryDirectory() as root:
            source = MdFixture(root)
            source.listing.write_text('Personalities : [raid1]\nmd99 : inactive testdisk[0](S)\n')
            source.array('md1', 'raid1', 2, [(0, 'in_sync'), (1, None)])
            source.array('md2', 'raid1', 2, [(0, 'in_sync')])
            changing = source.array('md3', 'raid1', 2, [(0, 'in_sync'), (1, 'spare')],
                                    degraded=1, action='recover', progress='20 / 100')
            real_topology = raid_status.topology

            def read(md):
                snapshot = real_topology(md)
                if snapshot['action'] == 'recover':
                    (changing / 'sync_action').write_text('idle\n')
                return snapshot

            with patch('faultlens.raid_status.topology', side_effect=read):
                report = source.report()
            empty, conflict, race, disappeared = report['arrays']
        self.assertEqual('partial', report['state'])
        for row in report['arrays']:
            self.assertEqual('unknown', row['assessment'])
        self.assertIsNone(empty['members'][1]['flags'])
        self.assertTrue(any('disagree' in issue for issue in conflict['issues']))
        self.assertIsNone(race['progress'])
        self.assertTrue(any('changed' in issue for issue in race['issues']))
        self.assertEqual('md99', disappeared['name'])

    def test_empty_and_unavailable_inventories_are_distinct(self):
        with TemporaryDirectory() as root:
            source = MdFixture(root)
            self.assertEqual('available', source.report()['state'])
            source.listing.unlink()
            self.assertEqual('unavailable', source.report()['state'])

    def test_filesystem_worker_wires_the_inventory(self):
        from faultlens import filesystems

        mounts = storage_report()
        with patch('faultlens.filesystems.os.open', return_value=3), patch('faultlens.filesystems.os.close'), \
                patch('faultlens.filesystems.read_at', return_value='1 0 9:7 / /data rw - ext4 /dev/md7 rw'), \
                patch('faultlens.filesystems.collect_rows', return_value=mounts), \
                patch('faultlens.raid_status.collect', return_value={'state': 'available', 'arrays': []}) as read:
            report = filesystems.collect()
        self.assertEqual('available', report['raid']['state'])
        self.assertEqual('9:7', read.call_args.args[0][0]['device'])

    def test_status_json_preserves_mounts_and_raid_evidence(self):
        runner = SyntheticRunner()
        usual = runner.read_system_resources
        storage = storage_report()
        with TemporaryDirectory() as root:
            source = MdFixture(root)
            source.array('md7', 'raid1', 2, [(0, 'in_sync')], degraded=1)
            storage['raid'] = source.report()
        runner.read_system_resources = lambda kind, interval: (
            Result('completed', json.dumps(storage), 0) if kind == 'filesystems' else usual(kind, interval))
        output = io.StringIO()
        self.assertEqual(0, main(['status', '--json'], sources=SyntheticSources(), runner=runner, stdout=output))
        result = json.loads(output.getvalue())['filesystems']
        self.assertEqual(storage['rows'], result['rows'])
        self.assertEqual('unavailable', result['raid']['arrays'][0].pop('service_impact')['state'])
        self.assertEqual(storage['raid'], result['raid'])
        storage['raid']['arrays'][0]['progress'] = {'completed_sectors': 100, 'total_sectors': 9, 'percent': 100}
        with self.assertRaises(ValueError):
            system_resources.validate(storage, 'filesystems')


class RaidWorkspaceTests(unittest.IsolatedAsyncioTestCase):
    async def test_storage_opens_raid_and_array_member_details(self):
        session = Session(sources=SyntheticSources(), runner=SyntheticRunner())
        session.refresh()
        with TemporaryDirectory() as root:
            source = MdFixture(root)
            mirror = source.array('md0', 'raid1', 2, [(0, 'in_sync'), (1, 'in_sync')])
            (mirror.parent / 'dev').write_text('9:0\n')
            rebuilding = source.array('md7', 'raid5', 4, [(0, 'in_sync'), (1, 'in_sync'), (2, 'in_sync'),
                                                        (3, 'spare')], degraded=1, action='recover', progress='1 / 4')
            (source.sys / 'dev/block').mkdir(parents=True)
            (source.sys / 'dev/block/9:7').symlink_to(rebuilding.parent)
            session.data['filesystems']['raid'] = source.report(
                [{'device': '9:7', 'target': '/data', 'mount_id': 1, 'filesystem_type': 'ext4'}])
        app = FaultlensApp(session=session, initial_collect=False)
        app.snapshots[0] = session.data
        async with app.run_test(size=(100, 30)) as pilot:
            async with asyncio.timeout(4):
                while not app.entries.get(0):
                    await pilot.pause(.01)
            app.select_page(STORAGE)
            await pilot.pause()
            self.assertEqual('raid_array', app.selected().kind)
            self.assertIn('Rebuilding | 25%', app.selected().cells[2])
            index = next(i for i, item in enumerate(app.entries[STORAGE]) if item.kind == 'raid_arrays')
            app.query_one(f'#grid-{STORAGE}', DataTable).move_cursor(row=index)
            await pilot.press('enter')
            self.assertIsInstance(app.screen, SourceDialog)
            self.assertIn('Rebuilding | 25%', app.screen.entries[0].cells)
            self.assertIn('No guaranteed margin', app.screen.entries[0].cells)
            self.assertIn('First check | Open Watch progress', str(app.screen.query_one('#source-hint', Static).render()))
            await pilot.press('enter')
            self.assertIsInstance(app.screen, DetailDialog)
            self.assertIn('/data (ext4) | Supported | md7', app.screen.entry.detail['Affected filesystems'])
            self.assertIn('testdisk3 | Slot 3 | spare', app.screen.entry.detail['Members'])

    async def test_member_health_requires_an_explicit_action_and_explains_unknown(self):
        session = Session(sources=SyntheticSources(), runner=SyntheticRunner())
        session.refresh()
        with TemporaryDirectory() as root:
            source = MdFixture(root)
            md = source.array('md7', 'raid1', 2, [(0, 'in_sync'), (1, 'in_sync')])
            source.bind_disk(md)
            raid = source.report()
        session.data['filesystems']['raid'] = raid
        app = FaultlensApp(session=session, initial_collect=False)
        app.snapshots[0] = session.data
        result = {'device': 'sda', 'protocol': 'ata', 'reason': 'The device reported a passing SMART status.',
                  'raid_link': {'array': 'md7', 'member': 'sda1', 'reason': 'Current RAID membership and disk WWID matched.'},
                  'metrics': {}, 'warnings': [], 'checked_at_us': 1760000000000000, 'limit': 'Current evidence.'}
        with patch('faultlens.ui_collection.collect_raid_member_health', new_callable=AsyncMock, return_value=result) as read:
            async with app.run_test(size=(110, 34)) as pilot:
                async with asyncio.timeout(4):
                    while not app.entries.get(0):
                        await pilot.pause(.01)
                app.select_page(STORAGE)
                await pilot.pause()
                self.assertEqual('raid_arrays', app.selected().kind)
                await pilot.press('enter', 'enter')
                await pilot.click('#raid-members')
                screen = app.screen
                self.assertIsInstance(screen, SourceDialog)
                self.assertIn('WWID reported', screen.entries[0].cells)
                self.assertIn('Uncertain', screen.entries[1].cells)
                screen.query_one(DataTable).move_cursor(row=1)
                await pilot.press('enter')
                self.assertFalse(app.screen.query('#device-health'))
                self.assertIn('could not be verified', app.screen.entry.detail['Coverage'])
                await pilot.press('escape')
                screen.query_one(DataTable).move_cursor(row=0)
                await pilot.press('enter')
                read.assert_not_awaited()
                await pilot.click('#device-health')
                await pilot.pause()
                self.assertIsInstance(app.screen, DeviceHealthDialog)
                binding = raid['arrays'][0]['members'][0]['disk_link']
                read.assert_awaited_once_with(binding)
                self.assertIn('WWID matched', str(app.screen.query_one('#device-health-result', Static).render()))


class RaidMemberHealthTests(unittest.TestCase):
    def test_partition_resolves_to_whole_ata_or_nvme_disk_in_existing_cli(self):
        for protocol, expected, wwid in [('ata', 'sda', 'naa.5000000000000001'),
                                         ('nvme', 'nvme0n1', 'eui.0001000000000001')]:
            with self.subTest(protocol=protocol), TemporaryDirectory() as root:
                source = MdFixture(root)
                md = source.array('md7', 'raid1', 1, [(0, 'in_sync')])
                source.bind_disk(md, protocol=protocol, wwid=wwid)
                binding = source.report()['arrays'][0]['members'][0]['disk_link']
                self.assertEqual(wwid, binding['wwid'])
                self.assertNotEqual(binding['member_device'], binding['disk_device'])
                runner = Mock()
                runner.read_device_health.return_value = device_result('NVMe' if protocol == 'nvme' else 'ATA')
                out = io.StringIO()
                with patch('faultlens.raid_member_health.recheck', side_effect=source.recheck()):
                    self.assertEqual(0, main(['device-health', '--raid-member-evidence', json.dumps(binding), '--json'],
                                             runner=runner, stdout=out))
                result = json.loads(out.getvalue())
                self.assertEqual(('reported_pass', 'verified', expected),
                                 (result['state'], result['raid_link']['state'], result['device']))
                self.assertEqual(expected, runner.read_device_health.call_args.args[0].name)

    def test_missing_wwid_requires_a_live_sequence_for_current_boot_binding(self):
        from faultlens.device_health import collect

        with TemporaryDirectory() as root:
            source = MdFixture(root)
            md = source.array('md7', 'raid1', 1, [(0, 'in_sync')])
            disk = source.bind_disk(md, wwid=None)
            binding = source.report()['arrays'][0]['members'][0]['disk_link']
            runner = Mock()
            runner.read_device_health.return_value = device_result()
            with patch('faultlens.raid_member_health.recheck', side_effect=source.recheck()):
                self.assertEqual('current_boot', collect(None, runner, raid_member=binding)['raid_link']['state'])
            (disk / 'diskseq').unlink()
            self.assertIsNone(source.report()['arrays'][0]['members'][0]['disk_link'])

    def test_replaced_disk_and_changed_boot_prevent_the_read(self):
        from faultlens.device_health import collect

        with TemporaryDirectory() as root:
            source = MdFixture(root)
            md = source.array('md7', 'raid1', 1, [(0, 'in_sync')])
            disk = source.bind_disk(md)
            binding = source.report()['arrays'][0]['members'][0]['disk_link']
            runner = Mock()
            with patch('faultlens.raid_member_health.recheck', side_effect=source.recheck()):
                (disk / 'wwid').write_text('naa.5000000000000002\n')
                self.assertEqual('uncertain', collect(None, runner, raid_member=binding)['raid_link']['state'])
                (disk / 'wwid').write_text(binding['wwid'] + '\n')
                (source.proc / 'sys/kernel/random/boot_id').write_text('b' * 32)
                self.assertEqual('uncertain', collect(None, runner, raid_member=binding)['raid_link']['state'])
            runner.read_device_health.assert_not_called()

    def test_removed_member_during_smart_read_discards_the_result(self):
        from faultlens.device_health import collect

        with TemporaryDirectory() as root:
            source = MdFixture(root)
            md = source.array('md7', 'raid1', 1, [(0, 'in_sync')])
            source.bind_disk(md)
            binding = source.report()['arrays'][0]['members'][0]['disk_link']

            def read(_target):
                (md / 'dev-sda1' / 'block').unlink()
                return device_result()

            runner = Mock()
            runner.read_device_health.side_effect = read
            with patch('faultlens.raid_member_health.recheck', side_effect=source.recheck()):
                report = collect(None, runner, raid_member=binding)
        self.assertEqual(('unavailable', 'uncertain', None, {}),
                         (report['state'], report['raid_link']['state'], report['device'], report['metrics']))
