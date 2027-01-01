"""Simulated historical disk health reports and a separate opt-in current read."""
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, patch

from textual.widgets import Static

from faultlens.raid_member_health import current_binding
from faultlens.textual_app import DeviceHealthDialog, FaultlensApp
from faultlens.tui_model import Settings
from faultlens.workspace import source_table, workflow_entries
from tests.test_raid_history import RaidRunner, collect_period, disabled, events, kernel, operation
from tests.test_raid_status import MdFixture
from tests.test_problem_workflows import B


def smart(text, second=10, *, device='sdb', **overrides):
    fields = {'_TRANSPORT': 'syslog', '_UID': '0', '_COMM': 'smartd', '_EXE': '/usr/sbin/smartd'}
    fields.update(overrides)
    return kernel(f'Device: /dev/{device}, {text}', second, **fields)


def health(rows):
    return rows[-1]['historical_health']


class RaidDiskHistoryTests(unittest.TestCase):
    def test_ata_parent_partition_and_recovery_use_historical_smart_evidence(self):
        report = collect_period(RaidRunner(raid=[smart('12 Currently unreadable (pending) sectors', device='sdb [SAT]'),
                                               disabled(), operation()]))
        history = report['raid_history']
        loss, rebuild = history['events']
        self.assertEqual('not_requested', history['current_device_health']['state'])
        for row in (loss, rebuild):
            linked = row['historical_health']
            self.assertEqual(('Possible', 'sdb1'), (linked['status'], linked['member']))
            warning, = linked['reports']
            self.assertEqual(('SMART sector warning', 'sdb', 'parent_name', 'before'),
                             tuple(warning[key] for key in ('kind', 'device', 'match', 'timing')))
        self.assertIn('earlier member disable', rebuild['historical_health']['reason'])
        self.assertEqual('Unknown', loss['disk_link']['status'])
        self.assertEqual('Unknown', report['root_cause'])

    def test_nvme_namespace_media_error_and_critical_warning(self):
        rows = events(kernel('nvme2n1: Read(0x2) @ LBA 15, 8 blocks, Unrecovered Read Error (sct 0x2 / sc 0x81) DNR', 9),
                      smart('Critical Warning (0x04): reliability degraded', device='nvme2n1 [NVMe]'),
                      disabled(member='nvme2n1p2'))
        result = health(rows)
        self.assertEqual('Possible', result['status'])
        self.assertEqual(['NVMe critical warning', 'NVMe namespace media error'],
                         [row['kind'] for row in result['reports']])

    def test_controllers_and_aliases_stay_uncertain(self):
        controller = kernel('nvme nvme2: I/O 5 QID 1 timeout, reset controller', 10)
        result = health(events(controller, disabled(member='nvme2n1p2')))
        self.assertEqual('Uncertain', result['status'])
        warning, = result['reports']
        self.assertEqual('controller_label', warning['match'])
        result = health(events(smart('ATA error count increased from 2 to 3', device='disk/by-id/ata-serial'),
                               disabled()))
        self.assertEqual('Uncertain', result['status'])
        self.assertIn('left unassigned', result['reason'])
        self.assertEqual([], result['reports'])

    def test_post_event_or_tied_warnings_do_not_establish_precedence(self):
        for second in (20, 22):
            with self.subTest(second=second):
                warning = smart('FAILED SMART self-check. BACK UP DATA NOW!', second)
                if second == 20:
                    warning['__CURSOR'] = 's=smart-tie'
                rows = events(warning, disabled())
                result = health(rows)
                self.assertEqual('Uncertain', result['status'])
                self.assertEqual('tied' if second == 20 else 'after', result['reports'][0]['timing'])

    def test_excludes_different_devices_boots_forged_senders_and_decreasing_counters(self):
        for warning in (
            smart('FAILED SMART self-check. BACK UP DATA NOW!', device='sdc'),
            smart('FAILED SMART self-check. BACK UP DATA NOW!', boot=B),
            smart('FAILED SMART self-check. BACK UP DATA NOW!', _UID='1000'),
            smart('FAILED SMART self-check. BACK UP DATA NOW!', _EXE='/tmp/smartd'),
            smart('FAILED SMART self-check. BACK UP DATA NOW!', _TRANSPORT='kernel'),
            smart('SMART/Health value: Media and Data Integrity Errors changed from 5 to 0', device='nvme2n1'),
            smart('Critical Warning (0x00): none', device='nvme2n1'),
        ):
            with self.subTest(warning=warning):
                member = 'nvme2n1p2' if '/dev/nvme' in warning['MESSAGE'] else 'sdb1'
                self.assertEqual('Unknown', health(events(warning, disabled(member=member)))['status'])

    def test_duplicate_reports_across_tail_and_targeted_query_count_once(self):
        for text in ('Self-Test Log error count increased from 2 to 3',
                     '4 Total offline uncorrectable sectors (changed +1)'):
            with self.subTest(text=text):
                warning = smart(text)
                report = collect_period(RaidRunner([warning], [warning, disabled()]))
                self.assertEqual(1, len(health(report['raid_history']['events'])['reports']))

    def test_resync_and_ambiguous_rebuild_leave_historical_health_unassigned(self):
        rows = events(smart('ATA error count increased from 2 to 3'), disabled(),
                      disabled(21, member='sdc1'), operation(), operation(26, action='resync'))
        for row in rows[-2:]:
            self.assertIsNone(row['historical_health']['member'])
            self.assertEqual([], row['historical_health']['reports'])

    def test_missing_current_member_cannot_select_a_disk_by_name_alone(self):
        with TemporaryDirectory() as root:
            source = MdFixture(root)
            with self.assertRaises((ValueError, OSError)):
                current_binding('md23', 'sdb1', sys_root=source.sys, proc_root=source.proc)


class RaidCurrentHealthTests(unittest.IsolatedAsyncioTestCase):
    async def test_current_pass_is_separate_and_only_read_on_request(self):
        report = collect_period(RaidRunner(raid=[smart('ATA error count increased from 2 to 3'), disabled()]))
        history = next(row for row in workflow_entries(report, Settings()) if row.kind == 'raid_history')
        entry, = source_table(history, report)[2]
        read_result = {'device': 'sdb', 'protocol': 'ata', 'reason': 'The device reported a passing SMART status.',
                       'metrics': {}, 'warnings': [], 'checked_at_us': 1760000000000000, 'limit': 'Current evidence.'}
        app = FaultlensApp(initial_collect=False)
        with patch('faultlens.ui_collection.collect_current_raid_member_health',
                   new_callable=AsyncMock, return_value=read_result) as read:
            async with app.run_test(size=(110, 35)) as pilot:
                app.open_entry(entry, report)
                await pilot.pause()
                read.assert_not_awaited()
                self.assertEqual('Possible', entry.detail['Historical SMART/NVMe link'])
                await pilot.click('#current-raid-health')
                await pilot.pause()
                self.assertIsInstance(app.screen, DeviceHealthDialog)
                read.assert_awaited_once_with('md23', 'sdb1')
                text = str(app.screen.query_one('#device-health-result', Static).render())
                self.assertIn('passing SMART status', text)
                self.assertIn('historical disk identity', text)
                self.assertEqual('Possible', entry.detail['Historical SMART/NVMe link'])
