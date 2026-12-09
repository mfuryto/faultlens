"""Regressions for installed versions, boot context and component-local fault links."""
import json
import unittest
from unittest.mock import patch

from faultlens.commands import CommandRunner, Result
from faultlens.kernel_history import MAX_RECORDS
from faultlens.package_history import HISTORY
from faultlens.system_changes import original_records
from faultlens.workflows import collect
from tests.test_package_history import apt
from tests.test_problem_workflows import A, B, START, END, Runner, event
from tests.test_system_changes import Logs

OLD = '6.12.7-amd64'
NEW = '6.12.8-amd64'
DEVICE = '0000:00:14.3'


def kernel(message, offset, *, boot=A, mono=None):
    row = event(boot, offset, offset * 1_000_000 if mono is None else mono, message)
    row.update(_TRANSPORT='kernel')
    return row


def banner(release, offset, boot=A):
    return kernel(f'Linux version {release} (build@host) #1 SMP', offset, boot=boot, mono=0)


class HistoryRunner(Runner):
    def __init__(self, rows, history):
        super().__init__(rows)
        self.history = history
        self.history_calls = []

    def read_kernel_history(self, boot, until, *, system=False):
        self.history_calls.append((boot, until, system))
        rows = self.history.get(boot, [])
        return Result('completed', '\n'.join(json.dumps(row) for row in rows), 0)


def assess(rows, history=None, *, logs=None, **options):
    runner = HistoryRunner(rows, history or {})
    report = collect(runner, sources=logs or Logs(), mode='period', since_us=START, until_us=END, **options)
    return report, runner


def version_rows(report):
    return [row for row in report['system_changes']['rows'] if row['category'] == 'Kernel runtime']


class KernelHistoryTests(unittest.TestCase):
    def test_exact_installed_image_and_booted_release_are_distinct_and_link_panic(self):
        panic = kernel('Kernel panic - not syncing: synthetic', 55, mono=25_000_000)
        logs = Logs({HISTORY[0]: apt(f'Install: linux-image-{NEW}:amd64 (1.4)', start=1, end=8)
                                  + apt('Upgrade: firmware-iwlwifi (20240101, 20250101)', start=10, end=12)})
        report, runner = assess([panic], {A: [banner(NEW, 30), panic]}, logs=logs, system_journal=True, boot_id=A)
        active, = version_rows(report)
        self.assertEqual(NEW, active['runtime_version'])
        self.assertEqual('Supported sequence', active['assessment'])
        self.assertEqual(2, len(original_records(report, active)))
        packages = {row['package_kind']: row for row in report['system_changes']['rows'] if 'package_kind' in row}
        self.assertEqual('1.4', packages['Kernel image']['new'])
        self.assertEqual(NEW, packages['Kernel image']['matching_boot_release'])
        self.assertEqual('Supported sequence', packages['Kernel image']['assessment'])
        self.assertNotIn('matching_boot_release', packages['Firmware package'])
        self.assertEqual('Uncertain', packages['Firmware package']['assessment'])
        self.assertEqual([(A, END, True)], runner.history_calls)
        self.assertEqual('Unknown', report['root_cause'])

    def test_install_without_boot_or_after_boot_does_not_assign_kernel(self):
        panic = kernel('Kernel panic - not syncing: synthetic', 55)
        for release in (NEW, OLD):
            logs = Logs({HISTORY[0]: apt(f'Upgrade: linux-image-{NEW}:amd64 (1.1, 1.4)', start=20, end=30)})
            report, _ = assess([panic], {A: [banner(release, -20)]}, logs=logs)
            package = next(row for row in report['system_changes']['rows'] if row.get('package_kind') == 'Kernel image')
            self.assertNotIn('matching_boot_release', package)
            self.assertEqual('Uncertain', package['assessment'])
            self.assertEqual(release, version_rows(report)[0]['runtime_version'])

    def test_boot_context_can_predate_incident_without_cross_boot_causality(self):
        first = kernel('Synthetic kernel message', 5)
        second = kernel('Kernel panic - not syncing: synthetic', 55, boot=B)
        report, _ = assess([first, second], {A: [banner(OLD, -90, A)], B: [banner(NEW, 30, B)]})
        rows = {row['boot_id']: row for row in version_rows(report)}
        self.assertEqual('Uncertain', rows[A]['assessment'])
        self.assertEqual('Supported sequence', rows[B]['assessment'])
        self.assertEqual(OLD, rows[B]['previous_runtime_version'])
        self.assertEqual({A,B}, {entry['reference']['boot_id'] for entry in original_records(report, rows[B])})

    def test_iwlwifi_requires_same_device_latest_version_and_failure_in_window(self):
        older = kernel(f'iwlwifi {DEVICE}: loaded firmware version 64.1 old.ucode op_mode iwlmvm', 1)
        newer = kernel(f'iwlwifi {DEVICE}: loaded firmware version 77.abcd.0 test.ucode op_mode iwlmvm', 10)
        unrelated = kernel('iwlwifi 0000:01:00.0: Microcode SW error detected. Restarting', 20)
        later = kernel(f'iwlwifi {DEVICE}: Microcode SW error detected. Restarting', 30)
        report, _ = assess([unrelated, later], {A: [older, newer, unrelated, later]})
        rows = version_rows(report)
        linked = next(row for row in rows if row['assessment'] == 'Supported sequence')
        self.assertEqual('77.abcd.0', linked['runtime_version'])
        self.assertEqual('64.1', linked['previous_runtime_version'])
        self.assertIn(DEVICE, linked['component'])
        self.assertTrue(any(row['runtime_version'] is None and row['assessment']=='Uncertain' for row in rows))
        self.assertEqual(3, len(original_records(report, linked)))

    def test_driver_specific_fault_and_unversioned_registration(self):
        driver = kernel('NVRM: loading NVIDIA UNIX Open Kernel Module for x86_64 595.71.05 Release Build', 5)
        xid = kernel('NVRM: Xid (PCI:0000:03:00): 79, GPU has fallen off the bus.', 15)
        usb = kernel('usbcore: registered new interface driver usbhid', 8)
        report, _ = assess([xid], {A: [driver, usb, xid]})
        rows = {row['component']: row for row in version_rows(report)}
        self.assertEqual('595.71.05', rows['NVIDIA']['runtime_version'])
        self.assertEqual('Supported sequence', rows['NVIDIA']['assessment'])
        self.assertEqual('0000:03:00', rows['NVIDIA']['device'])
        self.assertEqual('Version unreported', rows['usbhid']['completion'])

    def test_ambiguous_versions_forged_record_and_capped_context(self):
        panic = kernel('Kernel panic - not syncing: synthetic', 55)
        forged = banner(NEW, 10)
        forged['_TRANSPORT'] = 'journal'
        report, _ = assess([panic, forged])
        row, = version_rows(report)
        self.assertIsNone(row['runtime_version'])
        self.assertEqual('Uncertain', row['assessment'])
        report, _ = assess([panic], {A: [banner(OLD, 1), banner(NEW, 2)]})
        self.assertTrue(all(row['assessment']=='Uncertain' for row in version_rows(report)))
        history = [banner(NEW, 0)] + [kernel('usbcore: registered new interface driver usbhid', index)
                                      for index in range(1,MAX_RECORDS+1)]
        report, _ = assess([panic], {A: history})
        self.assertIn('record limit', report['system_changes']['kernel_coverage']['Kernel history '+A])
        self.assertFalse(any(row['assessment']=='Supported sequence' for row in version_rows(report)))

    def test_boot_context_remains_visible_when_the_change_list_is_capped(self):
        changes = ', '.join(f'package{index}:amd64 (1, 2)' for index in range(60))
        report, _ = assess([kernel('Synthetic context', 10)], {A: [banner(NEW, -90)]},
                           logs=Logs({HISTORY[0]: apt('Upgrade: '+changes)}))
        self.assertTrue(report['system_changes']['row_limit_reached'])
        self.assertEqual(NEW, version_rows(report)[0]['runtime_version'])

    def test_native_query_only_reads_bounded_kernel_reports_for_the_selected_boot(self):
        with patch('faultlens.commands.trusted_tool', return_value='/usr/bin/journalctl'), patch(
                'faultlens.commands._capture', return_value=Result('completed','',0)) as capture:
            CommandRunner().read_kernel_history(A, END, system=True)
            argv, = capture.call_args.args
            self.assertIn('_TRANSPORT=kernel', argv)
            self.assertIn('--boot='+A, argv)
            self.assertIn('--system', argv)
            self.assertIn(f'--lines={MAX_RECORDS+1}', argv)
            self.assertTrue(any(arg.startswith('--until=@') for arg in argv))
