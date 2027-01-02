"""Simulated RAID recording and replay across boots, names and replacements."""
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, patch

from textual.widgets import Static

from faultlens.cli import main
from faultlens.raid_history import detail
from faultlens.raid_identity_archive import ARCHIVE, Archive, links, record
from faultlens.textual_app import FaultlensApp, SourceDialog
from faultlens.workspace import Entry
from tests.test_problem_workflows import A, B, START
from tests.test_raid_history import RaidRunner, collect_period, disabled, kernel
from tests.test_raid_identity import OLD_WWN, NEW_WWN, registered, wwn_fields
from tests.test_raid_status import MdFixture


def saved(*, boot=A, second=5, absolute=None, array='md23', member='sdb1', disk='sdb', ids=None):
    return {'boot_id': boot, 'realtime_us': START + (second if absolute is None else absolute) * 1_000_000,
            'monotonic_us': second * 1_000_000, 'array': array, 'member': member, 'disk': disk,
            'identifiers': {'wwn': OLD_WWN} if ids is None else ids}


def incident(rows, journal):
    coverage = {'state': 'available', 'reason': 'Simulated saved identity', 'observations': len(rows)}
    with patch('faultlens.raid_history.load_archive', return_value=(rows, coverage)):
        report = collect_period(RaidRunner(raid=journal))
    return report['raid_history']


class RaidIdentityRecordingTests(unittest.TestCase):
    def test_records_native_members_to_private_archive_and_retains_pre_reboot_name(self):
        with TemporaryDirectory() as root:
            base = Path(root)
            archive = Archive(base)
            old = MdFixture(base / 'old')
            old_md = old.array('md7', 'raid1', 2, [(0, 'in_sync')])
            old.bind_disk(old_md)
            first = record(archive=archive, sys_root=old.sys, proc_root=old.proc,
                           clock=lambda: START * 1000, monotonic=lambda: 1000)
            self.assertEqual('recorded', first['state'])

            new = MdFixture(base / 'new')
            md = new.array('md8', 'raid1', 2, [(0, 'in_sync')])
            disk = new.bind_disk(md)
            (disk / 'sda1').rename(disk / 'sda2')
            (md / 'dev-sda1').rename(md / 'dev-sda2')
            for link in (new.sys / 'dev/block/8:1', md / 'dev-sda2/block'):
                link.unlink()
                link.symlink_to(disk / 'sda2')
            (new.proc / 'sys/kernel/random/boot_id').write_text(B + '\n')
            second = record(archive=archive, sys_root=new.sys, proc_root=new.proc,
                            clock=lambda: (START + 60_000_000) * 1000, monotonic=lambda: 2000)
            self.assertEqual(2, second['observations_retained'])
            entries = Archive(base).load()
            self.assertEqual([(A, 'md7', 'sda1'), (B, 'md8', 'sda2')],
                             [(row['boot_id'], row['array'], row['member']) for row in entries])
            self.assertEqual(entries[0]['identifiers'], entries[1]['identifiers'])
            self.assertEqual(0o600, (base / 'faultlens' / ARCHIVE).stat().st_mode & 0o777)

    def test_records_serial_with_model_when_native_nvme_wwn_is_missing(self):
        with TemporaryDirectory() as root:
            source = MdFixture(root)
            md = source.array('md7', 'raid1', 2, [(0, 'in_sync')])
            disk = source.bind_disk(md, protocol='nvme', wwid=None)
            (disk.parent / 'serial').write_text('NVME-22\n')
            (disk.parent / 'model').write_text('Example NVMe\n')
            archive = Archive(Path(root))
            result = record(archive=archive, sys_root=source.sys, proc_root=source.proc)
            self.assertEqual('recorded', result['state'])
            self.assertEqual({'serial': 'NVME-22', 'model': 'Example NVMe'}, archive.load()[0]['identifiers'])

    def test_does_not_record_diskseq_alone_and_leaves_existing_archive_untouched(self):
        with TemporaryDirectory() as root:
            source = MdFixture(root)
            md = source.array('md7', 'raid1', 2, [(0, 'in_sync')])
            source.bind_disk(md, wwid=None)
            archive = Archive(Path(root))
            archive.append([saved()])
            result = record(archive=archive, sys_root=source.sys, proc_root=source.proc)
            self.assertEqual('unavailable', result['state'])
            self.assertEqual([saved()], archive.load())

    def test_rejects_malformed_existing_archive_without_replacing_it(self):
        with TemporaryDirectory() as root:
            archive = Archive(Path(root))
            archive.append([saved()])
            path = Path(root) / 'faultlens' / ARCHIVE
            invalid = '{"version":1,"rows":[{"rogue":true}]}'
            path.write_text(invalid)
            with self.assertRaises(ValueError):
                archive.append([saved(second=7)])
            self.assertEqual(invalid, path.read_text())

    def test_cli_records_only_on_explicit_command(self):
        output = io.StringIO()
        with patch('faultlens.raid_identity_archive.record', return_value={
                'state': 'recorded', 'members_recorded': 1, 'members_skipped': 0, 'observations_retained': 1}) as write:
            self.assertEqual(0, main(['record-raid-identity', '--json'], stdout=output, platform='linux'))
        write.assert_called_once_with()
        self.assertEqual('recorded', json.loads(output.getvalue())['state'])


class RaidIdentityReplayTests(unittest.TestCase):
    def test_journal_wwn_recognizes_a_different_member_name_in_another_boot(self):
        old = saved(member='sda1', disk='sda')
        other = saved(member='sdb1', disk='sdb', ids={'wwn': NEW_WWN})
        event = disabled(20, boot=B, member='sdc1', **wwn_fields('sdc1', OLD_WWN, block='b8:33'))
        history = incident([old, other], [event])
        row, = history['events']
        link = row['archived_identity']
        self.assertEqual('Supported', link['status'])
        self.assertEqual(['sda1'], [item['member'] for item in link['related_observations']])
        self.assertIsNone(link['event_observation'])
        self.assertIn(A, detail(row)['Other saved names and boots'][0])

    def test_name_reuse_after_reboot_does_not_identify_historical_disk(self):
        archived = saved()
        row, = incident([archived], [disabled(20, boot=B)])['events']
        self.assertEqual('Unknown', row['historical_identity']['status'])
        self.assertEqual('Unknown', row['archived_identity']['status'])
        self.assertEqual([], row['archived_identity']['related_observations'])

    def test_same_boot_snapshot_only_supports_possible_identity_and_prior_names(self):
        rows = [saved(boot=B, member='sda1', disk='sda'), saved(second=8)]
        event, = incident(rows, [disabled(20)])['events']
        self.assertEqual('Unknown', event['historical_identity']['status'])
        link = event['archived_identity']
        self.assertEqual('Possible', link['status'])
        self.assertEqual('sdb1', link['event_observation']['member'])
        other, = link['related_observations']
        self.assertEqual(('sda1', 'Possible'), (other['member'], other['match']))
        self.assertEqual('Unknown', event['historical_health']['status'])

    def test_future_stale_discontinuous_and_conflicting_observations_do_not_assign_event(self):
        samples = (
            [saved(second=25)],
            [saved(second=5, absolute=100)],
            [saved(second=5), saved(second=24, ids={'wwn': NEW_WWN})],
        )
        for rows in samples:
            with self.subTest(rows=rows):
                event, = incident(rows, [disabled(20)])['events']
                self.assertIsNone(event['archived_identity']['event_observation'])
        halt = kernel('md: md23 stopped.', 10)
        event, = incident([saved()], [halt, disabled(20)])['events']
        self.assertIsNone(event['archived_identity']['event_observation'])
        old = saved(second=20)
        ref = saved(second=1900)
        self.assertIsNone(links([old], 'md23', 'sdb1', ref,
                                {'status': 'Unknown', 'identifiers': {}})['event_observation'])

    def test_same_serial_and_model_is_possible_but_conflicting_wwn_is_uncertain(self):
        aliases = {'serial': 'DISK-A', 'model': 'Example Disk'}
        row, = incident([saved(boot=B, member='sda1', disk='sda', ids=aliases)],
                        [registered(2, wwn=None), disabled(20)])['events']
        self.assertEqual('Possible', row['archived_identity']['status'])
        row, = incident([saved(boot=B, member='sda1', disk='sda', ids={**aliases, 'wwn': NEW_WWN})],
                        [registered(2), disabled(20)])['events']
        self.assertEqual('Uncertain', row['archived_identity']['status'])
        conflicting = [saved(boot=B, second=5 + i, ids={**aliases, 'wwn': value})
                       for i, value in enumerate((OLD_WWN, NEW_WWN))]
        row, = incident(conflicting, [registered(2, wwn=None), disabled(20)])['events']
        self.assertEqual('Uncertain', row['archived_identity']['status'])
        self.assertEqual({'Uncertain'}, {entry['match'] for entry in row['archived_identity']['related_observations']})


class RaidIdentityRecordingUITests(unittest.IsolatedAsyncioTestCase):
    async def test_save_from_raid_overview_requires_an_explicit_click(self):
        app = FaultlensApp(initial_collect=False)
        reply = {'state': 'recorded', 'members_recorded': 2, 'members_skipped': 1}
        with patch('faultlens.ui_collection.collect_arguments', new_callable=AsyncMock, return_value=reply) as record_now:
            async with app.run_test(size=(110, 34)) as pilot:
                raid = {'arrays': [], 'state': 'available', 'issues': [], 'limitations': []}
                app.push_screen(SourceDialog(Entry(('Linux RAID arrays',), raid, kind='raid_arrays'), {}))
                await pilot.pause()
                record_now.assert_not_awaited()
                await pilot.click('#record-raid-identity')
                await pilot.pause()
                record_now.assert_awaited_once_with(['record-raid-identity', '--json'])
                hint = app.screen.query_one('#source-hint', Static).render()
                self.assertIn('Saved 2 member identities', str(hint))
