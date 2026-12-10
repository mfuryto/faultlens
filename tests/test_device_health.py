"""One explicit, read-only SMART request with pinned device identity."""

import io
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, Mock, patch

from faultlens.cli import main
from faultlens.commands import CommandRunner, Result
from faultlens.device_health import Device, collect, evidence, pin_device, resolve_device, validate_selector


def smart(code=0, protocol='ATA', **fields):
    return json.dumps({'smartctl': {'exit_status': code}, 'device': {'protocol': protocol}, **fields})


class DeviceIdentityTests(unittest.TestCase):
    def test_selected_mount_partition_maps_to_its_native_parent(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            disk = root / 'devices/pci0000:00/ata1/host0/target0:0:0/0:0:0:0/block/sda'
            partition = disk / 'sda1'
            partition.mkdir(parents=True)
            (disk / 'dev').write_text('8:0\n')
            (partition / 'dev').write_text('8:1\n')
            (partition / 'partition').write_text('1\n')
            link = root / 'dev/block/8:1'
            link.parent.mkdir(parents=True)
            link.symlink_to(partition)
            device = resolve_device('8:1', sys_root=root)
            self.assertEqual(('sda', 'ata', (8, 0)), (device.name, device.protocol, device.number))
            (partition / 'dev').write_text('8:2\n')
            with self.assertRaises(ValueError):
                resolve_device('8:1', sys_root=root)

    def test_nvme_transport_and_native_topology_are_checked(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            controller = root / 'devices/pci0000:00/0000:00:00.0/nvme/nvme0'
            disk = controller / 'nvme0n1'
            disk.mkdir(parents=True)
            (disk / 'dev').write_text('259:0\n')
            link = root / 'class/block/nvme0n1'
            link.parent.mkdir(parents=True)
            link.symlink_to(disk)
            (controller / 'transport').write_text('pcie\n')
            self.assertEqual('nvme', resolve_device('nvme0n1', sys_root=root).protocol)
            (controller / 'transport').write_text('tcp\n')
            with self.assertRaises(ValueError):
                resolve_device('nvme0n1', sys_root=root)

    def test_paths_and_unsafe_selectors_are_rejected(self):
        for selector in ('/dev/sda', '../sda', 'sda;id', '0:1', 'nvme0n1p1', '-d', 'sda1'):
            with self.subTest(selector=selector), self.assertRaises(ValueError):
                validate_selector(selector)

    def test_pin_requires_a_root_owned_block_node_with_the_same_number(self):
        target = Device('sda', 'ata', (8, 0), (1, 1))
        with patch('faultlens.device_health.os.open', return_value=19) as opened, patch(
            'faultlens.device_health.os.fstat', return_value=Mock(st_mode=stat.S_IFBLK, st_uid=0, st_rdev=os.makedev(8, 1))
        ), patch('faultlens.device_health.os.close') as close:
            with self.assertRaises(ValueError):
                pin_device(target)
            self.assertTrue(opened.call_args.args[1] & os.O_PATH)
            self.assertTrue(opened.call_args.args[1] & os.O_NOFOLLOW)
            close.assert_called_once_with(19)


class DeviceHealthTests(unittest.TestCase):
    def test_absent_or_incomplete_evidence_never_becomes_passing(self):
        complete = smart(0, smart_status={'passed': True}, temperature={'current': 34},
                         ata_smart_attributes={'table': [
                             {'id': 5, 'name': 'Reallocated_Sector_Ct', 'raw': {'value': 2}},
                             {'id': 197, 'name': 'Vendor_specific', 'raw': {'value': 20}},
                         ]})
        state, _, metrics, _ = evidence(complete, 0, 'ata')
        self.assertEqual(('reported_pass', {'temperature': 34, 'Reallocated_Sector_Ct': 2}), (state, metrics))
        self.assertEqual('unknown', evidence(smart(0), 0, 'ata')[0])
        self.assertEqual('unavailable', evidence(smart(4, smart_status={'passed': True}), 4, 'ata')[0])
        with self.assertRaises(ValueError):
            evidence(smart(0, 'NVMe', smart_status={'passed': True}), 0, 'ata')

    def test_low_power_or_unknown_power_mode_are_distinct_from_a_failed_open(self):
        for code, message, expected in (
            (3, 'Device is in STANDBY mode, exit(3)\n', 'skipped'),
            (5, 'CHECK POWER MODE returned unknown value 0x22, exit(5)', 'skipped'),
            (3, 'Open device failed: Permission denied', 'unavailable'),
        ):
            with self.subTest(code=code, message=message):
                raw = smart(code)
                report = json.loads(raw)
                report['smartctl']['messages'] = [{'string': message}]
                state, reason, metrics, _ = evidence(json.dumps(report), code, 'ata')
                self.assertEqual(expected, state)
                self.assertEqual({}, metrics)
                if expected == 'unavailable':
                    self.assertIn('permissions', reason)

    def test_nvme_warnings_outweigh_passing_flag_and_vendor_fields_are_filtered(self):
        raw = smart(0, 'NVMe', smart_status={'passed': True}, serial_number='PRIVATE-SERIAL',
                    nvme_smart_health_information_log={'critical_warning': 4, 'temperature': 38,
                                                     'percentage_used': 105, 'media_errors': 2})
        state, _, metrics, warnings = evidence(raw, 0, 'nvme')
        self.assertEqual('warning', state)
        self.assertEqual({'critical_warning': 4, 'temperature': 38, 'percentage_used': 105, 'media_errors': 2}, metrics)
        self.assertIn('degraded reliability', warnings[0])
        self.assertNotIn('PRIVATE-SERIAL', str(metrics))

    def test_power_transition_and_replaced_identity_do_not_report_a_pass(self):
        asleep = Device('sda', 'ata', (8, 0), (1, 1), power_transition=True)
        awake = Device('sda', 'ata', (8, 0), (1, 1))
        replaced = Device('sda', 'ata', (8, 0), (1, 2))
        runner = Mock()
        with patch('faultlens.device_health.resolve_device', return_value=asleep):
            self.assertEqual('skipped', collect('sda', runner)['state'])
        runner.read_device_health.assert_not_called()
        runner.read_device_health.return_value = Result('completed', smart(0, smart_status={'passed': True}), 0)
        with patch('faultlens.device_health.resolve_device', side_effect=[awake, replaced]):
            result = collect('sda', runner)
        self.assertEqual('unavailable', result['state'])
        self.assertIn('changed', result['reason'])

    def test_changed_mount_disqualifies_evidence_and_missing_mount_prevents_a_read(self):
        target = Device('sda', 'ata', (8, 0), (1, 1))
        runner = Mock()
        runner.read_device_health.return_value = Result('completed', smart(0, smart_status={'passed': True}), 0)
        with patch('faultlens.device_health.mount_matches', return_value=False):
            self.assertIn('mount could not be rechecked', collect('8:1', runner, mount_id=20)['reason'])
        runner.read_device_health.assert_not_called()
        with patch('faultlens.device_health.resolve_device', return_value=target), patch(
            'faultlens.device_health.mount_matches', side_effect=[True, False]
        ):
            result = collect('8:1', runner, mount_id=20)
        self.assertEqual('unavailable', result['state'])
        self.assertEqual({}, result['metrics'])

    def test_native_commands_use_a_pinned_node_and_only_passive_flags(self):
        for protocol, arguments in (('ata', ['-n', 'standby,3,5']), ('nvme', [])):
            target = Device('sda' if protocol == 'ata' else 'nvme0n1', protocol, (8, 0), (1, 1))
            with self.subTest(protocol=protocol), patch('faultlens.device_health.pin_device', return_value=25), patch(
                'faultlens.commands.trusted_tool', return_value='/usr/sbin/smartctl'
            ), patch('faultlens.commands._capture', return_value=Result('completed', '{}', 0)) as read, patch(
                'faultlens.commands.os.close'
            ) as close:
                CommandRunner().read_device_health(target)
                self.assertEqual(['/usr/sbin/smartctl', '-j', '-d', protocol, *arguments, '-H', '-A',
                                  '/proc/self/fd/25'], read.call_args.args[0])
                self.assertEqual((25,), read.call_args.kwargs['pass_fds'])
                self.assertEqual(4, read.call_args.kwargs['timeout'])
                close.assert_called_once_with(25)

    def test_cli_returns_a_current_snapshot_only_for_an_explicit_device(self):
        output = io.StringIO()
        target = Device('nvme0n1', 'nvme', (259, 0), (1, 1))
        runner = Mock()
        runner.read_device_health.return_value = Result('completed', smart(0, 'NVMe', smart_status={'passed': True}), 0)
        with patch('faultlens.device_health.resolve_device', return_value=target):
            code = main(['device-health', '--device', 'nvme0n1', '--json'], runner=runner, stdout=output)
        report = json.loads(output.getvalue())
        self.assertEqual((0, 'device-health', 'reported_pass'), (code, report['command'], report['state']))
        runner.read_device_health.assert_called_once_with(target)


class DeviceHealthWorkspaceTests(unittest.IsolatedAsyncioTestCase):
    async def test_filesystem_detail_reads_device_health_only_after_explicit_action(self):
        from textual.widgets import Static
        from faultlens.textual_app import DetailDialog, DeviceHealthDialog, FaultlensApp
        from faultlens.workspace import Entry

        app = FaultlensApp(initial_collect=False)
        mount = {'filesystem_type': 'ext4', 'device': '8:1', 'mount_id': 20}
        entry = Entry(('/srv',), mount, {'Observed': 'Sampled mount'}, 'filesystem')
        report = {'device': 'sda', 'protocol': 'ata', 'reason': 'The disk reported a low-power mode.',
                  'metrics': {}, 'warnings': [], 'checked_at_us': 1760000000000000, 'limit': 'Current evidence.'}
        with patch('faultlens.ui_collection.collect_device_health', new_callable=AsyncMock, return_value=report) as read:
            async with app.run_test(size=(100, 27)) as pilot:
                await app.push_screen(DetailDialog(entry, {}))
                await pilot.pause()
                read.assert_not_awaited()
                await pilot.click('#device-health')
                await pilot.pause()
                self.assertIsInstance(app.screen, DeviceHealthDialog)
                read.assert_awaited_once_with('8:1', 20)
                shown = str(app.screen.query_one('#device-health-result', Static).render())
                self.assertIn('low-power mode', shown)
                self.assertIn('/dev/sda', shown)
