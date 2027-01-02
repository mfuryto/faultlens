"""Synthetic block, filesystem and journal evidence, with no live probes."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from faultlens import filesystems, system_resources
from faultlens.tui_model import Settings
from faultlens.workspace import storage_coverage, storage_table, workflow_entries
from tests.system_resource_fixtures import storage_report
from tests.test_raid_history import A, B, RaidRunner, collect_period, error, kernel


class Ext4Tests(unittest.TestCase):
    def test_stable_attributes_require_the_same_block_device(self):
        with TemporaryDirectory() as root:
            sys = Path(root)
            block = sys / 'devices/virtual/block/dm-2'
            stats = sys / 'fs/ext4/dm-2'
            for path in (block, stats, sys / 'dev/block'):
                path.mkdir(parents=True)
            (sys / 'dev/block/253:2').symlink_to(block)
            (block / 'dev').write_text('253:2')
            (stats / 'errors_count').write_text('3')
            (stats / 'first_error_time').write_text('120')
            self.assertEqual({'errors_count': 3, 'first_error_time': 120, 'last_error_time': None},
                             filesystems.ext4_counters('253:2', sys))
            (block / 'dev').write_text('253:3')
            self.assertIsNone(filesystems.ext4_counters('253:2', sys))
            self.assertIsNone(filesystems.ext4_counters('253:1', sys))

    def test_changed_mount_discards_counter(self):
        table = filesystems.mounts('1 0 8:1 / / rw - ext4 /dev/test rw')
        with patch.object(filesystems, 'mount_table', side_effect=[table, []]), \
             patch.object(filesystems, 'collect_rows', return_value=storage_report()), \
             patch.object(filesystems, 'ext4_counters', return_value={'errors_count': 4}), \
             patch('faultlens.raid_status.collect', return_value={'arrays': []}):
            self.assertIsNone(filesystems.collect()['rows'][0]['ext4'])

    def test_read_only_mount_with_retained_errors_is_not_a_space_warning(self):
        report = storage_report()
        row = report['rows'][0]
        row.update(read_only=True, ext4={'errors_count': 4, 'first_error_time': None, 'last_error_time': 124})
        system_resources.validate(report, 'filesystems')
        _, rows = storage_table({'filesystems': report})
        self.assertIn('Retained ext4 errors', storage_coverage(rows)['Summary'])
        self.assertNotIn('High space', storage_coverage(rows)['Summary'])
        self.assertIn('may be intentional', rows[0].detail['Observed'])
        row['ext4']['errors_count'] = False
        with self.assertRaises(ValueError):
            system_resources.validate(report, 'filesystems')

    def test_kernel_only_once_and_retained_count_distinguished_from_new_failure(self):
        rows = [kernel('EXT4-fs error (device dm-1): bad checksum', 10),
                kernel('Aborting journal on device dm-1-8.', 11),
                kernel('EXT4-fs (dm-1): Remounting filesystem read-only', 12),
                kernel('EXT4-fs (dm-1): error count since last fsck: 4', 13)]
        report = collect_period(RaidRunner(rows + [kernel(rows[0]['MESSAGE'], 14, _TRANSPORT='syslog')], rows))
        events = report['storage_incidents']['events']
        self.assertEqual(['Retained ext4 error count', 'Read-only remount', 'Filesystem journal failure',
                          'ext4 corruption signal'], [row['event'] for row in events])
        self.assertEqual({'dm-1'}, {row['device'] for row in events})
        entry, = [item for item in workflow_entries(report, Settings()) if item.cells[0] == 'Storage incidents']
        self.assertIn('Read-only remount', str(entry.detail))


class StorageCauseTests(unittest.TestCase):
    def test_match_name_and_block_id_but_never_infer_link_from_time(self):
        report = collect_period(RaidRunner([kernel('ata1: hard resetting link', 5),
                                            kernel('critical medium error, dev sdb1, sector 4', 6),
                                            kernel('critical medium error, dev sdb1, sector 4', 7, _KERNEL_DEVICE='b8:24'),
                                            kernel('critical medium error, dev sda1, sector 4', 8),
                                            kernel('ata2: hard resetting link', 9, boot=B),
                                            error(), kernel('ata3: hard resetting link', 11)]))
        event, = report['storage_incidents']['events']
        cause = event['assessment']
        self.assertEqual('Unknown', cause['cause'])
        link, media = cause['preceding']
        self.assertIn('Timing only', link['link'])
        self.assertEqual(4_000_000, media['before_us'])
        self.assertIn('WWN', cause['first_check'])

    def test_kernel_change_dma_io_then_corruption(self):
        from tests.test_kernel_history import banner, assess, OLD, NEW
        report, _ = assess([error(4, boot=A), kernel('DMAR: [DMA Read] Request device fault', 40, boot=B),
                            error(45, boot=B), kernel('EXT4-fs error (device sdb1): corrupt inode', 50, boot=B)],
                           {A: [banner(OLD, 1)], B: [banner(NEW, 30, B)]})
        cause = report['storage_incidents']['events'][0]['assessment']
        self.assertEqual(OLD, cause['kernel']['previous'])
        self.assertEqual(NEW, cause['kernel']['active'])
        self.assertEqual(['DMA or IOMMU fault', 'Block I/O error'], [item['signal'] for item in cause['preceding']])
        self.assertIn('PCI device', cause['first_check'])

    def test_raid_controller_scope_time_bound_and_ties(self):
        from tests.test_raid_history import disabled
        text = 'nvme nvme0: I/O 123 QID 1 timeout, reset controller'
        data = collect_period(RaidRunner([kernel(text, 1), kernel(text, 3, monotonic=200_000_000),
                                          kernel(text.replace('nvme0', 'nvme1'), 4, monotonic=190_000_000),
                                          disabled(10, member='nvme0n1p2', monotonic=200_000_000)]))
        event, = data['raid_history']['events']
        self.assertEqual([], event['storage_assessment']['preceding'])
        data = collect_period(RaidRunner([kernel(text, 5), disabled(10, member='nvme0n1p2')]))
        item, = data['raid_history']['events'][0]['storage_assessment']['preceding']
        self.assertIn('namespaces', item['link'])
