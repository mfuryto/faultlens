"""Simulated md counters and retained kernel reports."""
import unittest
from tempfile import TemporaryDirectory

from faultlens.raid_status import validate
from faultlens.system_resource_views import consistency_detail
from faultlens.workspace import storage_table
from tests.test_raid_history import events, kernel
from tests.test_raid_status import MdFixture


class ConsistencyTests(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.graph = MdFixture(root.name)
        self.md = self.graph.array('md7', 'raid1', 2, [(0, 'in_sync'), (1, 'in_sync')])

    def test_active_with_mismatches_is_highlighted_independently(self):
        (self.md / 'mismatch_cnt').write_text('8')
        (self.md / 'last_sync_action').write_text('check')
        report = self.graph.report()
        validate(report)
        row, = report['arrays']
        self.assertEqual('active', row['assessment'])
        self.assertEqual('check', row['consistency']['last_action'])
        _, entries = storage_table({'filesystems': {'raid': report, 'rows': [], 'state': 'available', 'limitations': []}})
        self.assertIn('Mismatch count 8', entries[0].cells[2])
        self.assertEqual('Review', entries[0].cells[1])
        row['consistency']['mismatch_sectors'] = True
        with self.assertRaises(ValueError):
            validate(report)

    def test_missing_invalid_zero_and_running_check(self):
        for value, action, state in (('bad', 'idle', 'unknown'), ('0', 'idle', 'zero_reported'),
                                     ('0', 'check', 'in_progress'), ('16', 'repair', 'mismatch')):
            (self.md / 'mismatch_cnt').write_text(value)
            (self.md / 'sync_action').write_text(action)
            row, = self.graph.report()['arrays']
            self.assertEqual(state, row['consistency']['state'])
            if value == '0':
                self.assertIn('not been verified', consistency_detail(row)['Consistency'])

    def test_missing_slot_is_independent_of_zero_counter(self):
        (self.md / 'raid_disks').write_text('3')
        (self.md / 'degraded').write_text('1')
        (self.md / 'mismatch_cnt').write_text('0')
        row, = self.graph.report()['arrays']
        self.assertEqual([2], row['missing_slots'])
        self.assertEqual('degraded', row['assessment'])

    def test_scrub_messages_never_establish_data_integrity(self):
        rows = events(kernel('md: data-check of RAID array md7', 10),
                      kernel('md: md7: data-check interrupted.', 20),
                      kernel('md: md7: repair done.', 30),
                      kernel('md: md7: check done.', 40, _TRANSPORT='stdout'))
        self.assertCountEqual(['check_started', 'check_interrupted', 'repair_done'], [r['event'] for r in rows])
        self.assertTrue(all(r['disk_link']['status'] == 'Unknown' for r in rows))
