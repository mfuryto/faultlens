"""Boot-local RAID history and disk correlations with simulated journal records."""
import io
import json
import unittest
from unittest.mock import patch

from faultlens.cli import main
from faultlens.commands import CommandRunner, Result
from faultlens.tui_model import Settings
from faultlens.workflows import collect, story
from faultlens.workspace import source_table, workflow_entries
from tests.test_problem_workflows import A, B, END, START, Runner, event


def kernel(message, second, *, boot=A, monotonic=None, priority='3', **fields):
    row = event(boot, second, second * 1_000_000 if monotonic is None else monotonic, message)
    row.update(PRIORITY=priority, **fields)
    return row


def disabled(second=20, *, member='sdb1', array='md23', level='', **fields):
    return kernel(f'md/raid{level}:{array}: Disk failure on {member}, disabling device.', second, **fields)


def operation(second=25, *, array='md23', action='recovery', **fields):
    return kernel(f'md: {action} of RAID array {array}', second, priority='6', **fields)


def error(second=10, *, device='sdb1', block_id='b8:17', **fields):
    return kernel(f'I/O error, dev {device}, sector 32 op 0x0:(READ)', second, _KERNEL_DEVICE=block_id, **fields)


class RaidRunner(Runner):
    def __init__(self, tail=(), raid=()):
        super().__init__(tail)
        self.raid = raid

    def read_journal_window(self, start, end, *, boot_id=None, query=None, system=False):
        if query != 'raid_events':
            return super().read_journal_window(start, end, boot_id=boot_id, query=query, system=system)
        self.window_calls.append((start, end, boot_id, query, system))
        if query in self.fail:
            return Result('unavailable')
        rows = [row for row in self.raid if (not boot_id or row['_BOOT_ID'] == boot_id)
                and start <= int(row['__REALTIME_TIMESTAMP']) <= end]
        return Result('completed', '\n'.join(map(json.dumps, rows)), 0)


def collect_period(runner, **options):
    return collect(runner, mode='period', since_us=START, until_us=END, **options)


def events(*rows):
    return collect_period(RaidRunner(raid=rows))['raid_history']['events']


class RaidHistoryTests(unittest.TestCase):
    def test_links_loss_and_rebuild_across_sources_once_with_exact_scope(self):
        failure = disabled()
        runner = RaidRunner([error(), failure], [failure, operation(), operation(121), operation(30, boot=B)])
        report = collect_period(runner, boot_id=A, system_journal=True)
        loss, rebuild = report['raid_history']['events']
        self.assertEqual(('member_disabled', 'md23', 'sdb1'), (loss['event'], loss['array'], loss['member']))
        self.assertEqual('recovery_started', rebuild['event'])
        self.assertIsNone(rebuild['member'])
        self.assertEqual('Possible', rebuild['disk_link']['status'])
        self.assertEqual('Possible', loss['disk_link']['status'])
        self.assertEqual(['b8:17'], [row['block_id'] for row in rebuild['disk_link']['io_errors']])
        self.assertEqual(failure['MESSAGE'], rebuild['disk_link']['member_disables'][0]['message'])
        self.assertEqual(START + 25_000_000, rebuild['raid_report']['reference']['realtime_us'])
        self.assertIn((START, END, A, 'raid_events', True), runner.window_calls)
        self.assertEqual('Unknown', report['root_cause'])

    def test_info_only_boot_and_resync_without_attributed_disk_failure(self):
        report = collect_period(RaidRunner(raid=[operation(action='resync')]))
        row, = report['raid_history']['events']
        self.assertEqual('resync_started', row['event'])
        self.assertEqual('Unknown', row['disk_link']['status'])
        self.assertEqual(A, report['investigations'][0]['selected_boot']['boot_id'])
        self.assertEqual([], report['investigations'][0]['journal_records'])

    def test_cross_boot_later_and_different_devices_do_not_link(self):
        for stray in (error(10, boot=B), error(21), error(10, device='sdb'),
                      error(10, device='md23')):
            with self.subTest(stray=stray):
                row, = events(stray, disabled())
                self.assertEqual([], row['disk_link']['io_errors'])
                self.assertEqual('Unknown', row['disk_link']['status'])

    def test_tied_time_and_conflicting_block_ids_leave_disk_link_uncertain(self):
        for errors in ([error(monotonic=20_000_000)], [error(), error(11, block_id='b8:33')]):
            with self.subTest(errors=errors):
                row, = events(*errors, disabled())
                self.assertEqual('Uncertain', row['disk_link']['status'])

    def test_rebuild_does_not_select_one_of_multiple_members_or_reuse_a_stopped_array(self):
        cases = (
            ('Uncertain', [disabled(21, member='sdc1')]),
            ('Unknown', [kernel('md: md23 stopped.', 21)]),
            ('Unknown', [operation(21)]),
        )
        for status, between in cases:
            with self.subTest(between=between):
                rows = events(error(), disabled(), *between, operation())
                self.assertEqual(status, rows[-1]['disk_link']['status'])
                self.assertEqual([], rows[-1]['disk_link']['io_errors'])

    def test_extracts_named_arrays_without_guessing_level_and_requires_kernel_signature(self):
        raid1 = disabled(level='1', array='md_data', member='nvme0n1p3')
        raid1['MESSAGE'] += '\nmd/raid1:md_data: Operation continuing on 2 devices.'
        rows = events(raid1, disabled(21, level='10', _TRANSPORT='syslog'),
                      operation(22, action='requested-resync'), operation(23, action='data-check'),
                      operation(24, action='delaying recovery'), disabled(25, level='10'))
        self.assertEqual([('md_data', 'nvme0n1p3'), ('md23', None), ('md23', 'sdb1')],
                         [(row['array'], row['member']) for row in rows])

    def test_coverage_gap_does_not_erase_tail_record_or_imply_healthy_array(self):
        runner = RaidRunner([disabled()])
        runner.fail.add('raid_events')
        report = collect_period(runner)
        history = report['raid_history']
        self.assertEqual('partial', history['state'])
        self.assertEqual(1, len(history['events']))
        self.assertIn('disabled member', story(report)['answer'])
        self.assertIn('raid events coverage is incomplete.', history['gaps'])

    def test_conflicting_copies_of_a_cursor_are_excluded(self):
        tail = disabled()
        inconsistent = dict(tail, MESSAGE=tail['MESSAGE'].replace('sdb1', 'sdc1'))
        result = collect_period(RaidRunner([tail], [inconsistent, operation()]))['raid_history']
        rebuild, = result['events']
        self.assertEqual('Unknown', rebuild['disk_link']['status'])
        self.assertIn('Conflicting copies of journal records were excluded.', result['gaps'])

    def test_tail_only_still_shows_member_loss_without_targeted_query(self):
        runner = RaidRunner([disabled()], [operation()])
        result = collect_period(runner, search_events=False)['raid_history']
        loss, = result['events']
        self.assertEqual('member_disabled', loss['event'])
        self.assertEqual('not_requested', result['coverage']['raid_events']['state'])
        self.assertFalse(any(call[3] == 'raid_events' for call in runner.window_calls))

    def test_targeted_query_keeps_informational_records_and_scope(self):
        with patch('faultlens.commands.trusted_tool', return_value='/usr/bin/journalctl'), patch(
                'faultlens.commands._capture', return_value=Result('completed', '', 0)) as capture:
            CommandRunner().read_journal_window(START, END, boot_id=A, query='raid_events', system=True)
        args, = capture.call_args.args
        self.assertIn('_TRANSPORT=kernel', args)
        self.assertIn('--boot=' + A, args)
        self.assertIn('--system', args)
        self.assertFalse(any(arg.startswith('--priority') for arg in args))
        self.assertTrue(any(arg.startswith('--grep=') and 'recovery of RAID array' in arg for arg in args))

    def test_investigate_table_and_cli_show_time_event_device_and_uncertainty(self):
        runner = RaidRunner(raid=[disabled(), operation()])
        report = collect_period(runner)
        entry = next(item for item in workflow_entries(report, Settings()) if item.kind == 'raid_history')
        title, columns, rows = source_table(entry, report)
        self.assertEqual('RAID history', title)
        self.assertEqual('Disk link', columns[-1])
        self.assertEqual(('md23 / sdb1', 'Member disabled'), rows[0].cells[1:3])
        self.assertTrue(rows[0].cells[-1].startswith('Unknown'))
        self.assertIn('2026-01-01T00:00:20', rows[0].cells[0])
        self.assertIn('disabling device', rows[0].detail['RAID report'])
        output = io.StringIO()
        self.assertEqual(0, main(['investigate', '--since-us', str(START), '--until-us', str(END)],
                                 runner=runner, stdout=output))
        self.assertIn('md23 / sdb1 | Member disabled | Disk link Unknown', output.getvalue())
