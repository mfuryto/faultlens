"""Synthetic pre-disable comparisons from the private Storage archive."""
import io
import json
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from textual.widgets import Static

from faultlens.textual_app import FaultlensApp
from faultlens import disk_history, disk_inventory, raid_identity_archive
from faultlens.raid_history import detail
from faultlens.tui_model import Settings
from faultlens.workflows import render
from faultlens.workspace import source_table, workflow_entries
from tests.test_disk_checks import reading
from tests.test_disk_history import DAY, LocalHistory, inventory
from tests.test_problem_workflows import A, B, START
from tests.test_raid_history import RaidRunner, collect_period, disabled, operation
from tests.test_raid_identity import OLD_WWN, NEW_WWN, registered, wwn_fields
from tests.test_raid_identity_archive import saved
from tests.test_raid_status import MdFixture

LOSS = START + 20_000_000
HOUR = DAY // 24


class RaidTrendFixture(LocalHistory):
    def setUp(self):
        super().setUp()
        self.source = inventory(wwid=OLD_WWN)

    def check(self, before, metrics, *, manual=False):
        row = self.source['rows'][0]
        stamp = LOSS - before
        report = reading(row['binding'], checked_at_us=stamp, metrics=metrics)
        result = disk_history.history(self.source, {row['device']: report}, now_us=stamp,
                                      save=manual, recording=not manual)
        self.assertNotIn('archive_error', result)

    def investigate(self, *journal, bindings=()):
        with patch('faultlens.raid_history.load_archive', return_value=(bindings, {'state': 'available',
                   'reason': 'Simulated RAID bindings'})), patch('faultlens.device_health.collect') as probe:
            report = collect_period(RaidRunner(raid=journal), clock=lambda: (LOSS + DAY) / 1_000_000)
            probe.assert_not_called()
        return report

    def trend(self, *journal, bindings=()):
        event, = self.investigate(*journal, bindings=bindings)['raid_history']['events']
        return event['pre_failure_health']


class RaidMeasurementTests(RaidTrendFixture, unittest.TestCase):
    def test_daily_and_manual_readings_before_selection_follow_wwn_across_rename(self):
        self.check(26*HOUR, {'Current_Pending_Sector': 1})
        self.source = inventory('sdb', '8:16', 'naa.' + OLD_WWN[2:])
        self.source['rows'][0]['binding']['boot_id'] = B
        self.check(2*HOUR, {'Current_Pending_Sector': 4}, manual=True)
        self.check(0, {'Current_Pending_Sector': 99})
        self.check(-1_000_000, {'Current_Pending_Sector': 100})
        report = self.investigate(registered(3), disabled(), operation())
        history = report['raid_history']
        loss, rebuild = history['events']
        trend = loss['pre_failure_health']
        self.assertEqual(trend, rebuild['pre_failure_health'])
        self.assertEqual(('Worsening', 'Supported', 2, LOSS),
                         tuple(trend[k] for k in ('trend', 'confidence', 'count', 'disabled_at_us')))
        self.assertIn('Pending sectors 1 -> 4 (+3)', trend['reason'])
        self.assertEqual(['sda', 'sdb'], [s['device'] for s in trend['samples']])
        self.assertNotIn('wwn_digest', json.dumps(trend))
        self.assertNotIn(OLD_WWN, self.path.read_text())
        self.assertEqual('Unknown', report['root_cause'])
        self.assertEqual('not_requested', history['current_device_health']['state'])
        entry = next(e for e in workflow_entries(report, Settings()) if e.kind == 'raid_history')
        row = source_table(entry, report)[2][0]
        self.assertIn('Worsening', row.cells[-1])
        self.assertIn('Pending sectors', row.detail['Before member loss'])
        self.assertIn('Manual', str(row.detail['Selected Storage readings (UTC)']))
        output = io.StringIO()
        render(report, output)
        self.assertIn('Pending sectors 1 -> 4', output.getvalue())
        self.assertNotIn('Pending sectors 99', output.getvalue())

    def test_reused_name_conflicting_identities_and_other_boot_cannot_assign_points(self):
        self.source = inventory('sdb', '8:16', OLD_WWN)
        self.check(DAY, {'Reallocated_Sector_Ct': 1})
        self.check(HOUR, {'Reallocated_Sector_Ct': 9})
        for journal, bindings in [
                ([disabled()], []),
                ([disabled(**wwn_fields('sdb1', NEW_WWN))], []),
                ([disabled()], [saved(boot=B)]),
                ([disabled()], [saved(second=21)]),
                ([disabled()], [saved(second=1, absolute=18)]),
                ([registered(1), disabled()], [saved(ids={'wwn': NEW_WWN})]),
                ([disabled()], [saved(), saved(second=5, ids={'wwn': NEW_WWN})])]:
            with self.subTest(journal=journal, bindings=bindings):
                trend = self.trend(*journal, bindings=bindings)
                self.assertEqual('Unknown', trend['trend'])
                self.assertEqual([], trend['samples'])

    def test_nearby_binding_is_possible_and_does_not_prove_membership(self):
        self.check(2*HOUR, {'Offline_Uncorrectable': 0})
        self.check(HOUR, {'Offline_Uncorrectable': 2})
        trend = self.trend(disabled(), bindings=[saved()])
        self.assertEqual(('Possible', 'Worsening'), (trend['confidence'], trend['trend']))
        self.assertIn('same-boot', trend['match'])

    def test_two_storage_series_sharing_one_wwn_remain_unassigned(self):
        self.check(DAY, {'Reallocated_Sector_Ct': 1})
        self.source['rows'][0]['model'] = 'Different device'
        self.check(HOUR, {'Reallocated_Sector_Ct': 2})
        trend = self.trend(registered(5), disabled())
        self.assertEqual('Uncertain', trend['confidence'])
        self.assertEqual([], trend['samples'])

    def test_nvme_wear_is_separate_from_media_errors_and_controller_scope_is_visible(self):
        self.source = inventory('nvme0n1', '259:0', 'eui.1111222233334444')
        binding = saved(member='nvme0n1p1', disk='nvme0n1', ids={'wwn': 'eui.1111222233334444'})
        self.check(2*DAY, {'media_errors': 0, 'percentage_used': 10})
        self.check(DAY, {'media_errors': 0, 'percentage_used': 11})
        trend = self.trend(disabled(member='nvme0n1p1'), bindings=[binding])
        self.assertEqual('Wear', trend['trend'])
        self.check(HOUR, {'media_errors': 3, 'percentage_used': 11})
        trend = self.trend(disabled(member='nvme0n1p1'), bindings=[binding])
        self.assertIn('Media errors 0 -> 3', trend['reason'])
        self.assertEqual('Uncertain', trend['confidence'])
        self.assertIn('namespaces', str(trend['limits']))

    def test_serial_only_binding_uses_exact_boot_scoped_key(self):
        with TemporaryDirectory() as root:
            graph = MdFixture(root)
            md = graph.array('md23', 'raid1', 2, [(0, 'in_sync')])
            disk = graph.bind_disk(md, protocol='nvme', wwid=None)
            (graph.sys / 'block/nvme0n1').symlink_to(disk)
            (graph.sys / 'dev/block/259:0').symlink_to(disk)
            (disk.parent / 'serial').write_text('NVME-A')
            (disk.parent / 'model').write_text('Example Disk')
            archive = raid_identity_archive.Archive(self.base)
            raid_identity_archive.record(archive=archive, sys_root=graph.sys, proc_root=graph.proc,
                                         clock=lambda: (START+5_000_000)*1000, monotonic=lambda: 5_000_000_000)
            disk_row = disk_inventory.describe('nvme0n1', graph.sys, A)
            self.source = {'rows': [disk_row]}
            self.check(18_000_000, {'media_errors': 0})
            self.check(10_000_000, {'media_errors': 2})
            binding, = archive.load()
            self.assertEqual(disk_history.series_key(disk_row), binding['storage_key'])
            trend = self.trend(registered(3, device='nvme0n1', wwn=None, serial='NVME-A'),
                               disabled(member='nvme0n1p1'), bindings=[binding])
            self.assertEqual('Worsening', trend['trend'])
            other = self.trend(registered(3, device='nvme0n1', wwn=None, serial='NVME-B'),
                               disabled(member='nvme0n1p1'), bindings=[binding])
            self.assertEqual([], other['samples'])

    def test_lookback_gap_reset_and_stale_readings_cannot_give_an_all_clear(self):
        self.check(8*DAY, {'Reallocated_Sector_Ct': 0})
        self.check(5*DAY, {'Reallocated_Sector_Ct': 2})
        single = self.trend(registered(2), disabled())
        self.assertEqual(1, single['count'])
        self.assertEqual('Unknown', single['trend'])
        self.assertIn('last reading', str(single['limits']))
        self.check(2*DAY, {'Reallocated_Sector_Ct': 1})
        result = self.trend(registered(2), disabled())
        self.assertEqual('Unknown', result['trend'])
        self.assertIn('reset', str(result['limits']))
        self.assertIn('Intervals over 30 hours', str(result['limits']))
        self.check(HOUR, {'Reallocated_Sector_Ct': 4})
        self.assertEqual('Uncertain', self.trend(registered(2), disabled())['confidence'])

    def test_no_rise_repeated_change_and_earlier_rise(self):
        for hours, count, expected in [(49, 1, 'Unknown'), (29, 1, 'No rise'), (27, 2, 'Worsening'),
                                       (12, 3, 'Worsening'), (2, 3, 'Earlier rise')]:
            self.check(hours*HOUR, {'Current_Pending_Sector': count})
            result = self.trend(registered(2), disabled())
            self.assertEqual(expected, result['trend'])
        self.assertEqual(2, result['rising_intervals'])
        self.assertEqual(LOSS-12*HOUR, result['change_to_us'])

    def test_ties_post_event_and_corrupt_or_missing_archive(self):
        self.assertIn('No saved', self.trend(registered(2), disabled())['reason'])
        self.check(0, {'Current_Pending_Sector': 1})
        self.check(-1, {'Current_Pending_Sector': 5})
        self.assertEqual([], self.trend(registered(2), disabled())['samples'])
        self.path.write_bytes(b'not an archive')
        self.assertIn('could not be validated', self.trend(registered(2), disabled())['reason'])
        self.assertEqual(b'not an archive', self.path.read_bytes())

    def test_resync_and_competing_rebuilds_never_borrow_another_disks_trend(self):
        self.check(DAY, {'Current_Pending_Sector': 1})
        self.check(HOUR, {'Current_Pending_Sector': 4})
        history = self.investigate(registered(1), disabled(), disabled(21, member='sdc1'),
                                   operation(), operation(26, action='resync'))['raid_history']
        for event in history['events'][-2:]:
            self.assertNotIn('pre_failure_health', event)
            self.assertNotIn('Before member loss', detail(event))

    def test_manual_and_timer_records_with_missing_fields_cannot_suggest_stability(self):
        self.check(DAY, {'Current_Pending_Sector': 1})
        self.check(HOUR, {'temperature': 30}, manual=True)
        result = self.trend(registered(2), disabled())
        self.assertEqual(('Unknown', 'Uncertain'), (result['trend'], result['confidence']))
        self.assertIn('No comparable', str(result['limits']))

    def test_legacy_points_need_independent_series_evidence(self):
        self.check(DAY, {'Current_Pending_Sector': 1})
        self.check(HOUR, {'Current_Pending_Sector': 4})
        payload = json.loads(self.path.read_text())
        for point in payload['rows']:
            point.pop('wwn_digest')
        self.path.write_text(json.dumps(payload))
        self.assertEqual('Unknown', self.trend(registered(2), disabled())['trend'])
        binding = dict(saved(), storage_key=payload['rows'][0]['identity'])
        self.assertEqual('Worsening', self.trend(registered(2), disabled(), bindings=[binding])['trend'])


class RaidTrendWorkspaceTests(RaidTrendFixture, unittest.IsolatedAsyncioTestCase):
    async def test_highlight_changes_with_event_and_detail_keeps_current_health_separate(self):
        self.check(26*HOUR, {'Current_Pending_Sector': 1})
        self.check(2*HOUR, {'Current_Pending_Sector': 4})
        report = self.investigate(registered(3), disabled(), operation(action='resync'))
        app = FaultlensApp(initial_collect=False)
        entry = next(e for e in workflow_entries(report, Settings()) if e.kind == 'raid_history')
        async with app.run_test(size=(100, 24)) as pilot:
            app.open_entry(entry, report)
            await pilot.pause()
            hint = app.screen.query_one('#source-hint', Static)
            self.assertIn('Pending sectors 1 -> 4', str(hint.render()))
            await pilot.press('down')
            self.assertIn('No single disabled member', str(hint.render()))
            await pilot.press('up', 'enter')
            self.assertIn('Worsening', app.screen.entry.detail['Before member loss'])
            self.assertIn('Not checked', app.screen.entry.detail['Current device health'])
