"""Simulated sysfs dependency graphs and mount-change regression tests."""
from functools import partial
import json
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from faultlens import filesystems, raid_filesystems, raid_status
from faultlens.system_resource_views import raid_detail
from faultlens.textual_app import DetailDialog, FaultlensApp, SourceDialog
from faultlens.workspace import Entry
from tests.test_raid_status import MdFixture


def mount(identifier, device, target, *, fs='ext4', source='/dev/mapper/example'):
    return {'mount_id': identifier, 'device': device, 'target': target, 'filesystem_type': fs,
            'mount_source': source, 'root': '/'}


class Graph(MdFixture):
    def export(self, path, device):
        (path / 'dev').write_text(device + '\n')
        links = self.sys / 'dev/block'
        links.mkdir(parents=True, exist_ok=True)
        (links / device).symlink_to(path)
        return path

    def raid(self, name='md7', device='9:7'):
        md = self.array(name, 'raid1', 2, [(0, 'in_sync')], degraded=1)
        return self.export(md.parent, device)

    def block(self, name, device, *, slaves=(), uuid=None, label=None):
        path = self.sys / 'devices/virtual/block' / name
        (path / 'slaves').mkdir(parents=True)
        for slave in slaves:
            (path / 'slaves' / slave.name).symlink_to(slave)
        if uuid is not None:
            (path / 'dm').mkdir()
            (path / 'dm/uuid').write_text(uuid + '\n')
            (path / 'dm/name').write_text(label + '\n')
        return self.export(path, device)

    def partition(self, parent, name, device):
        path = parent / name
        path.mkdir()
        (path / 'partition').write_text('1\n')
        return self.export(path, device)


class RaidFilesystemTests(unittest.TestCase):
    def test_direct_lvm_and_encrypted_mounts_use_kernel_dependencies(self):
        with TemporaryDirectory() as root:
            graph = Graph(root)
            raid = graph.raid()
            crypt = graph.block('dm-0', '253:0', slaves=[raid], uuid='CRYPT-LUKS2-proof', label='cryptdata')
            graph.block('dm-1', '253:1', slaves=[crypt], uuid='LVM-proof', label='vg-home')
            mounts = [mount(1, '9:7', '/direct'), mount(2, '253:0', '/encrypted'),
                      mount(3, '253:1', '/home'), mount(4, '0:22', '/run', fs='tmpfs')]
            source = graph.report(mounts)
        raid_status.validate(json.loads(json.dumps(source)))
        result = source['arrays'][0]['filesystem_impact']
        self.assertEqual('supported', result['state'])
        self.assertEqual(['/direct', '/encrypted', '/home'], [row['target'] for row in result['filesystems']])
        home = result['filesystems'][-1]
        self.assertEqual(['lvm', 'crypt', 'raid'], [node['kind'] for node in home['path']])
        view = raid_detail(source['arrays'][0], source)
        self.assertIn('/home (ext4) | Supported | LVM vg-home -> dm-crypt cryptdata -> md7',
                      view['Affected filesystems'])

    def test_partitions_and_shared_lvm_volume_are_reported_for_each_backing_array(self):
        with TemporaryDirectory() as root:
            graph = Graph(root)
            first = graph.raid('md7', '9:7')
            other = graph.raid('md8', '9:8')
            part = graph.partition(first, 'md7p1', '259:1')
            logical = graph.block('dm-0', '253:0', slaves=[other, part], uuid='LVM-test', label='vg-srv')
            graph.block('dm-1', '253:1', slaves=[logical], uuid='CRYPT-plain-test', label='srv')
            source = graph.report([mount(1, '253:1', '/srv'), mount(2, '259:1', '/partition')])
        first, other = source['arrays']
        self.assertEqual(['/partition', '/srv'], [row['target'] for row in first['filesystem_impact']['filesystems']])
        link, = other['filesystem_impact']['filesystems']
        self.assertEqual('/srv', link['target'])
        self.assertEqual(['crypt', 'lvm', 'raid'], [node['kind'] for node in link['path']])
        self.assertEqual(['crypt', 'lvm', 'partition', 'raid'],
                         [node['kind'] for node in first['filesystem_impact']['filesystems'][-1]['path']])

    def test_missing_branch_is_coverage_gap_and_does_not_link_unrelated_mount(self):
        with TemporaryDirectory() as root:
            graph = Graph(root)
            raid = graph.raid()
            graph.block('dm-0', '253:0', slaves=[raid], uuid='LVM-test', label='vg-affected')
            unknown = graph.block('dm-1', '253:1')
            (unknown / 'slaves/md7').symlink_to(graph.sys / 'devices/nonexistent/md7')
            graph.block('sda', '8:0')
            source = graph.report([mount(1, '253:0', '/data'), mount(2, '253:1', '/guess'),
                                   mount(3, '8:0', '/other', source='/dev/md7'),
                                   mount(4, '0:31', '/anonymous', fs='btrfs', source='/dev/md7')])
        result = source['arrays'][0]['filesystem_impact']
        self.assertEqual('partial', result['state'])
        link, = result['filesystems']
        self.assertEqual(('/data', 'supported'), (link['target'], link['state']))
        self.assertIn('2 mount rows', result['issues'][0])

    def test_changed_mapper_path_is_shown_as_uncertain(self):
        with TemporaryDirectory() as root:
            graph = Graph(root)
            raid = graph.raid()
            mapper = graph.block('dm-0', '253:0', slaves=[raid])
            original = raid_filesystems.read_block

            def changed(device, sys_root):
                observed = original(device, sys_root)
                if device == '253:0' and (mapper / 'slaves/md7').is_symlink():
                    (mapper / 'slaves/md7').unlink()
                return observed

            with patch('faultlens.raid_filesystems.read_block', side_effect=changed):
                source = graph.report([mount(1, '253:0', '/srv')])
        result = source['arrays'][0]['filesystem_impact']
        self.assertEqual('unknown', result['state'])
        link, = result['filesystems']
        self.assertEqual('uncertain', link['state'])
        self.assertIn('could not be verified', link['reason'])
        self.assertIn('Uncertain', raid_detail(source['arrays'][0], source)['Affected filesystems'][0])

    def test_mount_replacement_downgrades_mapping_in_normal_filesystem_worker(self):
        with TemporaryDirectory() as root:
            graph = Graph(root)
            graph.raid()
            before = [mount(1, '9:7', '/srv')]
            collect_raid = partial(raid_status.collect, sys_root=graph.sys, proc_root=graph.proc)
            for replaced in ([mount(2, '9:7', '/srv')], [*before, mount(2, '0:27', '/srv', fs='overlay')]):
                with self.subTest(replaced=replaced), patch('faultlens.filesystems.mount_table',
                        side_effect=[before, replaced]), patch('faultlens.filesystems.collect_rows', return_value={'rows': []}), patch(
                        'faultlens.raid_status.collect', side_effect=collect_raid):
                    source = filesystems.collect()['raid']
                    link, = source['arrays'][0]['filesystem_impact']['filesystems']
                    self.assertEqual('uncertain', link['state'])
                    self.assertIn('mount changed', link['reason'])

    def test_malformed_dependency_endpoint_is_rejected(self):
        with TemporaryDirectory() as root:
            graph = Graph(root)
            graph.raid()
            result = graph.report([mount(1, '9:7', '/data')])
        result['arrays'][0]['filesystem_impact']['filesystems'][0]['path'][0]['device'] = '8:0'
        with self.assertRaises(ValueError):
            raid_status.validate(result)

    def test_reused_block_number_cannot_assign_mount_to_either_array(self):
        with TemporaryDirectory() as root:
            graph = Graph(root)
            graph.raid()
            graph.array('md8', 'raid1', 2, [(0, 'in_sync')], degraded=1)
            source = graph.report([mount(1, '9:7', '/data')])
        for row in source['arrays']:
            mapping = row['filesystem_impact']
            self.assertEqual('unknown', mapping['state'])
            self.assertEqual([], mapping['filesystems'])
            self.assertIn('same block device number', mapping['issues'][0])

    def test_overlapping_mounts_leave_visible_filesystem_uncertain(self):
        with TemporaryDirectory() as root:
            graph = Graph(root)
            graph.raid()
            source = graph.report([mount(1, '9:7', '/data'),
                                   mount(2, '0:27', '/data', fs='overlay')])
        result, = source['arrays'][0]['filesystem_impact']['filesystems']
        self.assertEqual('uncertain', result['state'])
        self.assertIn('visible mount is unresolved', result['reason'])


class RaidFilesystemUITests(unittest.IsolatedAsyncioTestCase):
    async def test_storage_array_detail_shows_indirect_mount(self):
        with TemporaryDirectory() as root:
            graph = Graph(root)
            raid = graph.raid()
            graph.block('dm-0', '253:0', slaves=[raid], uuid='LVM-test', label='vg-srv')
            source = graph.report([mount(1, '253:0', '/srv')])
        app = FaultlensApp(initial_collect=False)
        async with app.run_test(size=(112, 34)) as pilot:
            app.open_entry(Entry(('Linux RAID arrays',), source, kind='raid_arrays'), {})
            await pilot.pause()
            self.assertIsInstance(app.screen, SourceDialog)
            await pilot.press('enter')
            self.assertIsInstance(app.screen, DetailDialog)
            self.assertIn('LVM vg-srv -> md7', str(app.screen.entry.detail['Affected filesystems']))
