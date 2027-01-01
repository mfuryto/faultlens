"""Simulated member-loss margins and concise storage summaries."""
from tempfile import TemporaryDirectory
import unittest

from faultlens.raid_status import validate
from faultlens.system_resource_views import raid_detail
from tests.test_raid_status import MdFixture


def array_report(level, count, *, missing=(), layout=None, action='idle', reshape='none',
                 resync='none', extra=(), mismatch=None, flags=None, mounts=()):
    with TemporaryDirectory() as root:
        fixture = MdFixture(root)
        members = [(slot, (flags or {}).get(slot, 'in_sync')) for slot in range(count) if slot not in missing]
        fixture.array('md7', level, count, members + list(extra), layout=layout,
                      degraded=len(missing) if mismatch is None else mismatch, action=action,
                      reshape=reshape, resync=resync)
        return fixture.report(mounts)


def row(*args, **kwargs):
    return array_report(*args, **kwargs)['arrays'][0]


class RaidRedundancyTests(unittest.TestCase):
    def test_mirror_and_parity_margin_use_in_sync_slots_and_parity_count(self):
        cases = (
            ('raid0', 4, (), 0), ('linear', 3, (), 0), ('raid1', 3, (), 2), ('raid1', 3, (0,), 1),
            ('raid4', 4, (0,), 0), ('raid5', 7, (4,), 0), ('raid6', 5, (), 2),
            ('raid6', 5, (4,), 1), ('raid6', 5, (2, 4), 0),
        )
        for level, devices, missing, margin in cases:
            with self.subTest(level=level, missing=missing):
                result = row(level, devices, missing=missing)['redundancy']
                self.assertEqual('known', result['state'])
                self.assertEqual(margin, result['additional_member_losses'])

    def test_spares_and_replacement_still_rebuilding_do_not_provide_margin(self):
        result = row('raid6', 5, missing=(3, 4), action='recover',
                     extra=((3, 'spare,replacement'), ('none', 'spare')))
        self.assertEqual(0, result['redundancy']['additional_member_losses'])
        self.assertEqual([4], result['missing_slots'])

    def test_raid10_near_layout_uses_the_weakest_chunk_group(self):
        cases = (
            (6, 3, (), 2),
            (6, 3, (0, 3), 1),
            (6, 3, (0, 1), 0),
            (5, 2, (4,), 0),
            (5, 2, (4, 0), None),
        )
        for count, near, missing, margin in cases:
            with self.subTest(count=count, near=near, missing=missing):
                result = row('raid10', count, layout=256 + near, missing=missing)['redundancy']
                self.assertEqual(margin, result['additional_member_losses'])

    def test_unknown_layout_reshape_and_pending_sync_withhold_tolerance(self):
        cases = ({'layout': None}, {'layout': 513}, {'layout': 66049}, {'layout': 258, 'action': 'reshape'},
                 {'layout': 258, 'reshape': '0'}, {'layout': 258, 'action': 'resync'},
                 {'layout': 258, 'resync': '0'}, {'layout': 258, 'resync': None})
        for options in cases:
            with self.subTest(options=options):
                result = row('raid10', 6, **options)['redundancy']
                self.assertEqual('unknown', result['state'])
                self.assertIsNone(result['additional_member_losses'])

    def test_missing_conflicting_or_blocked_member_evidence_leaves_margin_unknown(self):
        for options in ({'mismatch': 1}, {'flags': {1: None}}, {'flags': {1: 'in_sync,blocked'}}):
            with self.subTest(options=options):
                result = row('raid1', 3, **options)['redundancy']
                self.assertEqual('unknown', result['state'])
                self.assertIsNone(result['additional_member_losses'])

    def test_summary_shows_direct_impact_and_an_action_for_the_observed_state(self):
        source = array_report('raid5', 4, missing=(3,), action='recover',
                              extra=(('none', 'faulty'),),
                              mounts=({'device': '9:7', 'target': '/data'}, {'device': '253:0', 'target': '/other'}))
        detail = raid_detail(source['arrays'][0], source)
        self.assertEqual('No guaranteed margin', detail['Remaining redundancy'])
        self.assertIn('Faulty members | testdisk3', detail['Affected'])
        self.assertIn('Unoccupied slots | 3', detail['Affected'])
        self.assertIn('Direct mounts | /data', detail['Affected'])
        self.assertNotIn('/other', str(detail['Affected']))
        self.assertIn('Watch progress', detail['First check'])
        self.assertIn('backup', detail['First check'])

    def test_missing_mount_does_not_establish_that_no_filesystems_are_affected(self):
        source = array_report('raid1', 3, missing=(1,))
        detail = raid_detail(source['arrays'][0], source)
        self.assertIn('Filesystem impact is unknown', detail['Affected'][-1])
        self.assertIn('verify the missing or failed disk by WWN', detail['First check'])

    def test_kernel_reported_broken_array_is_visible_with_unknown_margin(self):
        with TemporaryDirectory() as root:
            fixture = MdFixture(root)
            fixture.array('md7', 'raid5', 4, [(0, 'in_sync')], state='broken', degraded=3)
            source = fixture.report()
        detail = raid_detail(source['arrays'][0], source)
        self.assertEqual('Broken', detail['Condition'])
        self.assertEqual('Unknown', detail['Remaining redundancy'])
        self.assertIn('Read RAID metadata', detail['First check'])

    def test_json_validation_accepts_older_rows_and_rejects_forged_margin(self):
        source = array_report('raid5', 4)
        validate(source)
        collected = source['arrays'][0]
        collected['redundancy']['additional_member_losses'] = 3
        with self.assertRaises(ValueError):
            validate(source)
        for key in ('redundancy', 'layout', 'reshaping', 'resync_pending'):
            collected.pop(key)
        validate(source)
        self.assertEqual('Unknown', raid_detail(collected, source)['Remaining redundancy'])
