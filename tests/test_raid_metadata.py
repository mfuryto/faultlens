"""Synthetic mdadm evidence, membership changes and operator entry points."""
import io
import json
from pathlib import Path
import unittest
from unittest.mock import AsyncMock, Mock, patch

from textual.widgets import Input, Static

from faultlens import raid_metadata as raid
from faultlens.cli import main
from faultlens.commands import CommandRunner, Result
from faultlens.textual_app import DetailDialog, FaultlensApp, RaidMetadataDialog
from faultlens.workspace import Entry

UUID = '12345678:90abcdef:01234567:89abcdef'
OTHER = 'abcdef01:23456789:90abcdef:01234567'


def examine(events=42, uuid=UUID, *, checksum='3af2442a - correct', version='1.2'):
    key = 'UUID' if version.startswith('0.90') else 'Array UUID'
    return (f'/proc/self/fd/3:\n Magic : a92b4efc\n Version : {version}\n {key} : {uuid}\n'
            f' Checksum : {checksum}\n Events : {events}\n Device Role : Active device 0\n')


def block(name, device):
    return raid.Block(name, device, (1, 23))


def inventory(*, sync='idle', candidate='sdc1', kernel_uuid=UUID):
    return (block('md7', '9:7'),
            {'members': [{'name': 'sda1', 'flags': ['in_sync']}, {'name': 'sdb1', 'flags': ['in_sync']}],
             'members_complete': True, 'array_state': 'clean', 'action': sync, 'level': 'raid5'},
            '1.2', kernel_uuid, [block('sda1', '8:1'), block('sdb1', '8:17')],
            block(candidate, '8:33') if candidate else None)


def runner_for(outputs, array_uuid=UUID):
    runner = Mock()

    def read(name, device, *, detail):
        if detail:
            return Result('completed', f'MD_UUID={array_uuid}\nMD_DEVICES=3\n', 0)
        return outputs[name] if isinstance(outputs[name], Result) else Result('completed', outputs[name], 0)

    runner.read_raid_metadata.side_effect = read
    return runner


class MdMetadataTests(unittest.TestCase):
    def test_parser_uses_uuid_checksum_native_version_and_legacy_counter(self):
        self.assertEqual(UUID, raid.examine(examine())['array_uuid'])
        self.assertEqual('Active device 0', raid.examine(examine())['recorded_role'])
        self.assertEqual(2**32 + 4, raid.examine(examine('1.4', version='0.90.00'))['events'])
        self.assertEqual(UUID, raid.kernel_uuid('12345678-90ab-cdef-0123-456789abcdef'))
        for text in (examine(checksum='3af2442a - expected 11111111'), examine(version='imsm'),
                     examine(events='18446744073709551616'), examine() + f'Array UUID : {OTHER}\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                raid.examine(text)

    def test_current_members_distinct_from_detached_candidate_and_older_counter(self):
        runner = runner_for({'sda1': examine(), 'sdb1': examine(), 'sdc1': examine(17)})
        with patch('faultlens.raid_metadata.snapshot', return_value=inventory()):
            report = raid.collect('md7', 'sdc1', runner)
        self.assertEqual(UUID, report['array_uuid'])
        self.assertEqual(['current', 'current', 'previous_indicated'],
                         [row['membership'] for row in report['members']])
        self.assertEqual(['matching', 'matching', 'older'], [row['counter_state'] for row in report['members']])
        self.assertEqual((17, 42), (report['members'][2]['events'], report['members'][2]['reference_events']))
        self.assertTrue(all(not call.kwargs['detail'] for call in runner.read_raid_metadata.call_args_list))

    def test_detail_export_fallback_and_foreign_uuid(self):
        runner = runner_for({'sda1': examine(), 'sdb1': examine(), 'sdc1': examine(1, OTHER)})
        with patch('faultlens.raid_metadata.snapshot', return_value=inventory(kernel_uuid=None)):
            report = raid.collect('md7', 'sdc1', runner)
        row = report['members'][2]
        self.assertEqual((UUID, OTHER, 'different_array', 'unknown'),
                         (report['array_uuid'], row['array_uuid'], row['membership'], row['counter_state']))
        self.assertEqual(2, sum(call.kwargs['detail'] for call in runner.read_raid_metadata.call_args_list))

    def test_disputed_or_rebuilding_peers_leave_candidate_counter_unresolved(self):
        cases = [('idle', examine(43)), ('recover', examine()), ('idle', Result('permission_denied'))]
        for action, second in cases:
            with self.subTest(action=action, second=second):
                runner = runner_for({'sda1': examine(), 'sdb1': second, 'sdc1': examine(17)})
                with patch('faultlens.raid_metadata.snapshot', return_value=inventory(sync=action)):
                    report = raid.collect('md7', 'sdc1', runner)
                row = report['members'][2]
                self.assertEqual(('previous_indicated', 'unknown', None),
                                 (row['membership'], row['counter_state'], row['reference_events']))

    def test_changed_candidate_identity_invalidates_results(self):
        runner = runner_for({'sda1': examine(), 'sdb1': examine(), 'sdc1': examine(17)})
        changed = (*inventory()[:-1], block('sdc1', '8:49'))
        with patch('faultlens.raid_metadata.snapshot', side_effect=[inventory(), changed]):
            report = raid.collect('md7', 'sdc1', runner)
        self.assertEqual(('unavailable', None, []), (report['state'], report['array_uuid'], report['members']))
        self.assertIn('changed', report['issues'][0])

    def test_candidate_counter_moving_during_read_is_uncertain(self):
        runner = runner_for({'sda1': examine(), 'sdb1': examine(), 'sdc1': examine(17)})
        read = runner.read_raid_metadata.side_effect
        samples = iter([17, 42])
        runner.read_raid_metadata.side_effect = lambda name, device, *, detail: (
            Result('completed', examine(next(samples)), 0) if name == 'sdc1' else read(name, device, detail=detail))
        with patch('faultlens.raid_metadata.snapshot', return_value=inventory()):
            report = raid.collect('md7', 'sdc1', runner)
        row = report['members'][2]
        self.assertEqual(('unknown', None), (row['counter_state'], row['events']))
        self.assertIn('changed', row['reason'])

    def test_real_snapshot_reader_uses_simulated_sysfs_member_and_candidate_links(self):
        from tempfile import TemporaryDirectory
        from tests.test_raid_status import MdFixture

        with TemporaryDirectory() as directory:
            fixture = MdFixture(directory)
            md = fixture.array('md7', 'raid1', 2, [(0, 'in_sync')], degraded=1)
            fixture.bind_disk(md)
            (md / 'uuid').write_text('12345678-90ab-cdef-0123-456789abcdef\n')
            (md / 'metadata_version').write_text('1.2\n')
            (fixture.sys / 'dev/block/9:7').symlink_to(md.parent)
            candidate = fixture.sys / 'devices/pci-test/ata2/block/sdb/sdb1'
            candidate.mkdir(parents=True)
            (candidate / 'dev').write_text('8:17\n')
            (fixture.sys / 'dev/block/8:17').symlink_to(candidate)
            (fixture.sys / 'class/block').mkdir(parents=True)
            (fixture.sys / 'class/block/sdb1').symlink_to(candidate)
            runner = runner_for({'sda1': examine(), 'sdb1': examine(17)})
            report = raid.collect('md7', 'sdb1', runner, sys_root=fixture.sys)
            self.assertEqual(('sdb1', 'previous_indicated', 'older'),
                             tuple(report['members'][1][key] for key in ('name', 'membership', 'counter_state')))
            missing = raid.collect('md7', 'sdc1', runner, sys_root=fixture.sys)
            self.assertEqual(UUID, missing['array_uuid'])
            self.assertEqual('unknown', missing['members'][1]['membership'])
            self.assertIn('identity is unavailable', missing['members'][1]['reason'])

    def test_block_link_is_pinned_by_sysfs_major_minor_and_block_identity(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as directory:
            sys_root = Path(directory)
            target = sys_root / 'devices' / 'virtual' / 'block' / 'sdc1'
            target.mkdir(parents=True)
            (target / 'dev').write_text('8:33\n')
            (sys_root / 'dev/block').mkdir(parents=True)
            link = sys_root / 'dev/block/8:33'
            link.symlink_to(target)
            self.assertEqual('8:33', raid.block(link, sys_root).device)
            (target / 'dev').write_text('8:34\n')
            with self.assertRaises((OSError, ValueError)):
                raid.block(link, sys_root)

    def test_native_commands_use_only_detail_export_or_examine_on_a_pinned_descriptor(self):
        with patch('faultlens.commands.trusted_tool', return_value='/usr/sbin/mdadm'), \
                patch('faultlens.device_health.pin_block', return_value=9) as pin, \
                patch('faultlens.commands._capture', return_value=Result('completed', '', 0)) as capture, \
                patch('faultlens.commands.os.close') as close:
            for detail, options in ((True, ['--detail', '--export']), (False, ['--examine'])):
                CommandRunner().read_raid_metadata('md7' if detail else 'sda1', '9:7' if detail else '8:1', detail=detail)
                self.assertEqual(['/usr/sbin/mdadm', *options, '--config=none', '/proc/self/fd/9'],
                                 capture.call_args.args[0])
                self.assertEqual((9,), capture.call_args.kwargs['pass_fds'])
                close.assert_called_with(9)
            pin.assert_called_with('sda1', (8, 1))
            with self.assertRaises(ValueError):
                CommandRunner().read_raid_metadata('/dev/sda1', '8:1')

    def test_json_command_returns_confirmed_previous_member_evidence(self):
        runner = runner_for({'sda1': examine(), 'sdb1': examine(), 'sdc1': examine(17)})
        out = io.StringIO()
        with patch('faultlens.raid_metadata.snapshot', return_value=inventory()):
            code = main(['raid-metadata', '--array', 'md7', '--candidate', 'sdc1', '--json'], runner=runner, stdout=out)
        report = json.loads(out.getvalue())
        self.assertEqual((0, 'raid-metadata', 'older'), (code, report['command'], report['members'][2]['counter_state']))


class RaidMetadataWorkspaceTests(unittest.IsolatedAsyncioTestCase):
    async def test_read_requires_explicit_action_and_displays_the_comparison(self):
        app = FaultlensApp(initial_collect=False)
        entry = Entry(('md7',), {'name': 'md7', 'members': []}, {'Condition': 'Degraded'}, 'raid_array')
        runner = runner_for({'sda1': examine(), 'sdb1': examine(), 'sdc1': examine(17)})
        with patch('faultlens.raid_metadata.snapshot', return_value=inventory()):
            report = raid.collect('md7', 'sdc1', runner)
        with patch('faultlens.ui_collection.collect_raid_metadata', new_callable=AsyncMock, return_value=report) as read:
            async with app.run_test(size=(110, 34)) as pilot:
                await app.push_screen(DetailDialog(entry, {}))
                await pilot.pause()
                self.assertTrue(await pilot.click('#raid-metadata'))
                await pilot.pause()
                self.assertIsInstance(app.screen, RaidMetadataDialog)
                read.assert_not_awaited()
                app.screen.query_one(Input).value = 'sdc1'
                self.assertTrue(await pilot.click('#read-raid-metadata'))
                await pilot.pause()
                read.assert_awaited_once_with('md7', 'sdc1')
                result = str(app.screen.query_one('#raid-metadata-result', Static).render())
                self.assertIn(UUID, result)
                self.assertIn('Older than in-sync peers', result)
