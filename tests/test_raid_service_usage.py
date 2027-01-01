"""Simulated RAID service attribution through mount and descriptor identities."""
import io
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from faultlens import raid_service_usage as usage
from faultlens.cli import main
from faultlens.commands import CommandRunner, Result
from faultlens.textual_app import DetailDialog, FaultlensApp, ServiceDialog, SourceDialog
from faultlens.workspace import Entry
from tests.support import SyntheticRunner, SyntheticSources
from tests.system_resource_fixtures import storage_report
from tests.test_raid_filesystems import Graph, mount
from tests.test_service import service_report

DEVICE = '253:0'
LOCAL = {'mount_id': 17, 'device': DEVICE, 'target': '/data', 'filesystem_type': 'ext4'}


def mount_line(mount_id=17, target='/data'):
    return f'{mount_id} 1 {DEVICE} / {target} rw - ext4 /dev/dm-0 rw\n'


def observed(mount_id=17, kind='mount_id'):
    return {'unit': 'example.service', 'mount_id': mount_id, 'pid': 41, 'evidence': kind}


class ProcFixture:
    def __init__(self, root):
        self.root = Path(root)
        (self.root / 'self/ns').mkdir(parents=True)
        (self.root / 'self/ns/mnt').symlink_to('mnt:[1]')
        (self.root / 'self/mountinfo').write_text(mount_line())
        self.real_stat = os.stat

    def process(self, *, namespace=1, group='/system.slice/example.service', mount_id=17):
        path = self.root / '41'
        (path / 'ns').mkdir(parents=True)
        (path / 'ns/mnt').symlink_to(f'mnt:[{namespace}]')
        (path / 'fdinfo').mkdir()
        (path / 'fd').mkdir()
        (path / 'fdinfo/4').write_text(f'pos:\t0\nflags:\t00\nmnt_id:\t{mount_id}\nino:\t9\n')
        (path / 'stat').write_text('41 (synthetic) S ' + ' '.join(['1'] * 25))
        (path / 'cgroup').write_text('0::' + group + '\n')
        (path / 'mountinfo').write_text(mount_line(mount_id, '/var/lib/private'))
        return path

    def collect(self):
        def metadata(name, *args, **kwargs):
            if name == '4' and kwargs.get('dir_fd') is not None:
                return SimpleNamespace(st_dev=os.makedev(253, 0), st_ino=9, st_mode=stat.S_IFREG)
            return self.real_stat(name, *args, **kwargs)

        with patch('faultlens.raid_service_usage.os.stat', side_effect=metadata):
            return usage.collect([[17, DEVICE]], proc_root=self.root)


def raid_report(root):
    graph = Graph(root)
    md = graph.raid()
    graph.block('dm-0', DEVICE, slaves=[md], uuid='LVM-test', label='vg-data')
    return graph.report([mount(17, DEVICE, '/data')])


class RaidServiceUsageTests(unittest.TestCase):
    def test_current_open_file_and_system_service_cgroup_support_the_mount_link(self):
        with TemporaryDirectory() as root:
            proc = ProcFixture(root)
            proc.process()
            result = proc.collect()
        self.assertEqual([observed()], result['matches'])
        self.assertEqual({17: LOCAL}, usage.validate(result, {17: DEVICE}))
        self.assertEqual([], result['issues'])

    def test_private_namespace_only_supplies_possible_filesystem_evidence(self):
        with TemporaryDirectory() as root:
            proc = ProcFixture(root)
            proc.process(namespace=2, mount_id=51)
            result = proc.collect()
        self.assertEqual([observed(kind='namespace_device')], result['matches'])
        self.assertNotIn('/var/lib/private', json.dumps(result))

    def test_cgroup_move_or_descriptor_replacement_discards_association(self):
        with TemporaryDirectory() as root:
            proc = ProcFixture(root)
            proc.process()
            with patch('faultlens.raid_service_usage.identity', side_effect=[
                    (1, ('example.service', '/system.slice/example.service')),
                    (1, ('other.service', '/system.slice/other.service'))]):
                result = proc.collect()
            self.assertEqual([], result['matches'])
            self.assertTrue(any('cgroup' in issue for issue in result['issues']))
            with patch('faultlens.raid_service_usage.fd_identity', side_effect=[(17, 9), (17, 42)]):
                result = proc.collect()
            self.assertEqual([], result['matches'])
            self.assertTrue(any('descriptors' in issue for issue in result['issues']))

    def test_nested_container_and_unrelated_mount_are_not_attributed_to_host_service(self):
        cases = ({'group': '/system.slice/docker.service/docker-example.scope'}, {'mount_id': 91})
        for options in cases:
            with self.subTest(options=options), TemporaryDirectory() as root:
                proc = ProcFixture(root)
                proc.process(**options)
                self.assertEqual([], proc.collect()['matches'])

    def test_changed_mount_and_uncertain_raid_path_do_not_promote_usage(self):
        with TemporaryDirectory() as root:
            array, = raid_report(root)['arrays']
        for evidence in ('mount_id', 'namespace_device'):
            with self.subTest(evidence=evidence):
                report = {'mounts': [LOCAL], 'issues': [], 'matches': [observed(kind=evidence)]}
                result = usage.correlate(array, report, {17: LOCAL})
                link, = result['services']
                self.assertEqual('supported' if evidence == 'mount_id' else 'uncertain', link['state'])
        report = {'mounts': [LOCAL], 'issues': [], 'matches': [observed()]}
        changed = usage.correlate(array, report, {17: {**LOCAL, 'target': '/changed'}})
        self.assertEqual([], changed['services'])
        self.assertEqual('partial', changed['state'])
        array['filesystem_impact']['filesystems'][0]['state'] = 'uncertain'
        result = usage.correlate(array, report, {17: LOCAL})
        self.assertEqual('uncertain', result['services'][0]['state'])

    def test_worker_is_bounded_and_receives_device_numbers_without_path_or_shell(self):
        with patch('faultlens.commands._capture', return_value=Result('completed', '{}', 0)) as capture:
            CommandRunner().read_raid_service_usage([[17, DEVICE]])
        argv, = capture.call_args.args
        self.assertEqual(['-I', '-B', '-S'], argv[1:4])
        self.assertEqual(['raid-services', '[[17,"253:0"]]'], argv[-2:])
        with self.assertRaises(ValueError):
            CommandRunner().read_raid_service_usage([[17, '/data']])

    def test_status_json_correlates_services_and_keeps_raid_on_service_worker_failure(self):
        with TemporaryDirectory() as root:
            storage = storage_report()
            storage['raid'] = raid_report(root)
        runner = SyntheticRunner()
        original = runner.read_system_resources
        runner.read_system_resources = lambda kind, interval: (
            Result('completed', json.dumps(storage), 0) if kind == 'filesystems' else original(kind, interval))
        cases = (Result('completed', json.dumps({'mounts': [LOCAL], 'issues': [], 'matches': [observed()]}), 0),
                 Result('timeout'),
                 Result('completed', json.dumps({'mounts': [LOCAL], 'issues': [],
                                                 'matches': [observed(), observed()]}), 0))
        expected = ('available', 'unavailable', 'unavailable')
        for response, state in zip(cases, expected):
            with self.subTest(state=response.state), patch.object(
                    runner, 'read_raid_service_usage', return_value=response, create=True) as read:
                output = io.StringIO()
                self.assertEqual(0, main(['status', '--json'], runner=runner, sources=SyntheticSources(), stdout=output))
                array, = json.loads(output.getvalue())['filesystems']['raid']['arrays']
                self.assertEqual('degraded', array['assessment'])
                self.assertEqual('supported', array['filesystem_impact']['state'])
                impact = array['service_impact']
                self.assertEqual(state, impact['state'])
                if state == 'available':
                    self.assertEqual('example.service', impact['services'][0]['unit'])
                else:
                    self.assertEqual('unavailable', impact['state'])
                    self.assertEqual([], impact['services'])
                read.assert_called_once_with([[17, DEVICE]])


class RaidServiceUsageUITests(unittest.IsolatedAsyncioTestCase):
    async def test_storage_lists_mount_evidence_and_opens_the_service_view(self):
        with TemporaryDirectory() as root:
            source = raid_report(root)
        array, = source['arrays']
        array['service_impact'] = usage.correlate(array, {'matches': [observed()], 'issues': []}, {17: LOCAL})
        collector = AsyncMock(return_value=service_report('example.service'))
        app = FaultlensApp(initial_collect=False, service_collector=collector)
        async with app.run_test(size=(120, 38)) as pilot:
            app.open_entry(Entry(('Linux RAID arrays',), source, kind='raid_arrays'), {})
            await pilot.pause()
            await pilot.press('enter')
            self.assertIsInstance(app.screen, DetailDialog)
            self.assertIn('example.service | /data | Observed', str(app.screen.entry.detail['Potentially affected services']))
            await pilot.click('#raid-services')
            await pilot.pause()
            self.assertIsInstance(app.screen, SourceDialog)
            self.assertEqual(('example.service', 'Observed use', '/data'), app.screen.entries[0].cells)
            await pilot.press('enter')
            await pilot.pause()
            self.assertIsInstance(app.screen, ServiceDialog)
            collector.assert_awaited_once_with('example.service')
