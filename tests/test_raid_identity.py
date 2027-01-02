"""Simulated disk registrations, replacement and historical RAID attribution."""
import io
import json
import unittest

from faultlens.cli import main
from faultlens.raid_history import detail
from tests.test_raid_disk_history import smart
from tests.test_raid_history import RaidRunner, disabled, error, events, operation
from tests.test_problem_workflows import B, END, START

OLD = '5-000abc-000000001'
NEW = '5-000abc-000000002'
OLD_WWN = '0x5000abc000000001'
NEW_WWN = '0x5000abc000000002'
WARNING = '3 Currently unreadable (pending) sectors'


def registration(second, *, serial='DISK-A', wwn=OLD, device='sdb', **fields):
    extra = f'WWN:{wwn}, ' if wwn else ''
    return smart(f'Example Disk, S/N:{serial}, {extra}FW:01, 1 TB', second, device=device, **fields)


def smart_record(text, second, **fields):
    return smart(text, second, **{'_PID': '500', **fields})


def registered(second, **fields):
    return registration(second, **{'_PID': '500', **fields})


def wwn_fields(device, value, *, block='b8:17'):
    return {'_KERNEL_DEVICE': block, '_UDEV_SYSNAME': device,
            '_UDEV_DEVLINK': ['/dev/disk/by-path/synthetic', f'/dev/disk/by-id/wwn-{value}']}


class RaidIdentityTests(unittest.TestCase):
    def test_known_replacement_does_not_inherit_earlier_smart_or_io_errors(self):
        old_loss, new_loss = events(registered(2), smart_record(WARNING, 4), error(5),
                                    disabled(7), registered(9, serial='DISK-B', wwn=NEW), disabled(14))
        self.assertEqual('Supported', old_loss['historical_health']['status'])
        self.assertEqual(OLD_WWN, old_loss['historical_identity']['identifiers']['wwn'])
        self.assertEqual(NEW_WWN, new_loss['historical_identity']['identifiers']['wwn'])
        result = new_loss['historical_health']
        self.assertEqual('Uncertain', result['status'])
        self.assertEqual(1, result['identity_excluded_count'])
        self.assertEqual(1, detail(new_loss)['Reports excluded by disk identity'])
        self.assertEqual([], result['reports'])
        self.assertEqual([], new_loss['disk_link']['io_errors'])
        self.assertEqual([], new_loss['storage_assessment']['preceding'])
        self.assertEqual('Block I/O error', old_loss['storage_assessment']['preceding'][0]['signal'])
        row, = events(registered(2), smart_record(WARNING, 4), registered(9, serial='DISK-B', wwn=NEW),
                      smart_record('ATA error count increased from 0 to 1', 11), disabled(14))
        self.assertEqual('Supported', row['historical_health']['status'])
        matched, = row['historical_health']['reports']
        self.assertEqual(NEW_WWN, matched['identifiers']['wwn'])

    def test_rebuild_uses_identity_at_disable_even_when_replacement_is_now_registered(self):
        loss, rebuild = events(registered(2), smart_record(WARNING, 4), disabled(7),
                               registered(9, serial='DISK-B', wwn=NEW), operation(14))
        self.assertEqual(loss['historical_identity'], rebuild['historical_identity'])
        self.assertEqual(OLD_WWN, rebuild['historical_identity']['identifiers']['wwn'])
        self.assertIn('earlier member disable', rebuild['historical_health']['reason'])

    def test_serial_only_identifies_partition_parent_and_keeps_serial_case(self):
        row, = events(registered(2, wwn=None, serial='Nv-Case_123', device='nvme1n1 [NVMe]'),
                      smart_record('Critical Warning (0x04): reliability degraded', 4, device='nvme1n1'),
                      disabled(7, member='nvme1n1p2'))
        self.assertEqual('Nv-Case_123', row['historical_identity']['identifiers']['serial'])
        self.assertNotIn('wwn', row['historical_identity']['identifiers'])
        self.assertEqual('Supported', row['historical_health']['status'])
        self.assertIn('Serial Nv-Case_123', detail(row)['Recorded identifiers'])

    def test_known_wwn_joins_smartd_alias_to_member_without_current_symlinks(self):
        row, = events(registered(2), smart_record(WARNING, 4, device=f'disk/by-id/wwn-{OLD_WWN}'), disabled(7))
        linked, = row['historical_health']['reports']
        self.assertEqual('Supported', row['historical_health']['status'])
        self.assertEqual('stable_identity', linked['match'])
        self.assertEqual(OLD_WWN, linked['identifiers']['wwn'])

    def test_udev_wwn_is_used_only_for_the_named_kernel_device(self):
        warn = smart_record(WARNING, 4, device=f'disk/by-id/wwn-{OLD_WWN}')
        for sysname, state in (('sdb1', 'Supported'), ('sdc1', 'Uncertain')):
            with self.subTest(sysname=sysname):
                row, = events(warn, disabled(7, **wwn_fields(sysname, OLD_WWN)))
                self.assertEqual(state, row['historical_health']['status'])
                self.assertEqual(state == 'Supported', bool(row['historical_identity']['identifiers']))

    def test_removed_disk_needs_new_identity_before_old_evidence_can_be_reused(self):
        for change in (smart_record('removed ATA device: device missing', 6),
                       smart_record('reconnected ATA device', 6),
                       smart_record('open() of ATA device failed: device missing', 6)):
            with self.subTest(change=change):
                row, = events(registered(2), smart_record(WARNING, 4), change, disabled(7))
                self.assertEqual('Uncertain', row['historical_identity']['status'])
                self.assertEqual([], row['historical_health']['reports'])

    def test_first_identity_observed_after_error_is_not_applied_retroactively(self):
        row, = events(smart_record(WARNING, 4), registered(6, serial='DISK-B', wwn=NEW), disabled(7))
        self.assertEqual(NEW_WWN, row['historical_identity']['identifiers']['wwn'])
        self.assertEqual('Uncertain', row['historical_health']['status'])
        self.assertEqual([], row['historical_health']['reports'])

    def test_conflicting_or_tied_identities_remain_unassigned(self):
        first = registered(2)
        conflict = registered(3, serial='DISK-B', wwn=NEW)
        conflict['__MONOTONIC_TIMESTAMP'] = first['__MONOTONIC_TIMESTAMP']
        row, = events(first, conflict, smart_record(WARNING, 4), disabled(7))
        self.assertEqual('Uncertain', row['historical_identity']['status'])
        self.assertEqual([], row['historical_health']['reports'])

    def test_ignores_forged_registration_and_keeps_boot_and_daemon_separate(self):
        warning = smart_record(WARNING, 4)
        for row in (registered(2, _UID='1000'), registered(2, _EXE='/tmp/smartd'), registered(2, boot=B)):
            with self.subTest(record=row):
                loss, = events(row, warning, disabled(7))
                self.assertEqual('Unknown', loss['historical_identity']['status'])
                self.assertEqual('Possible', loss['historical_health']['status'])
        loss, = events(registered(2, _PID='499'), warning, disabled(7))
        self.assertEqual('Uncertain', loss['historical_health']['status'])
        self.assertEqual([], loss['historical_health']['reports'])

    def test_cli_json_retains_event_disk_and_current_health_separately(self):
        output = io.StringIO()
        runner = RaidRunner(raid=[registered(2), smart_record(WARNING, 4), disabled(7)])
        self.assertEqual(0, main(['investigate', '--since-us', str(START), '--until-us', str(END), '--json'],
                                 runner=runner, stdout=output))
        history = json.loads(output.getvalue())['raid_history']
        self.assertEqual(OLD_WWN, history['events'][0]['historical_identity']['identifiers']['wwn'])
        self.assertEqual('not_requested', history['current_device_health']['state'])
