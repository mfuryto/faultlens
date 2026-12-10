"""Container selection through the loaded unit after its launcher has exited."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from faultlens import configured_container as configured, container_workload as workload, resolver_context as resolver
from faultlens.commands import CommandRunner, Result
from faultlens.http_identity import Process
from tests.test_resolver_context import root_snapshot, write

UNIT = 'web.service'
INVOCATION = 'c'*32
IDENTIFIER = 'a'*64
OTHER = 'b'*64
START = 1796896800_000000
LABELS = dict(zip(configured.metadata.COMPOSE_LABELS,
                  ('stack', 'web', '/srv/project/compose.yml', '/srv/project', 'False')))


def result(value):
    return Result('completed', json.dumps(value), 0)


def listed(identifier=IDENTIFIER, labels=None):
    return {'Id': identifier, 'State': 'running', 'Labels': LABELS if labels is None else labels}


class Runner:
    def __init__(self, runtime='Docker'):
        self.runtime = runtime
        self.calls = []
        self.rows = [listed()]
        self.pid = 51
        self.started = '2026-12-10T10:00:02Z'
        self.labels = LABELS
        self.fields = dict(Id=UNIT, LoadState='loaded', ActiveState='active', InvocationID=INVOCATION,
                           NeedDaemonReload='no', FragmentPath='/etc/systemd/system/web.service', SourcePath='',
                           WorkingDirectory='/srv/project', User='', MainPID='0', InactiveExitTimestampMonotonic='100',
                           RootDirectory='', RootImage='')
        self.argv = ['/usr/bin/docker', 'compose', '-p', 'stack', '-f', 'compose.yml', 'up', '-d', 'web']
        self.status = [1, 0]
        if runtime == 'Podman':
            self.fields.update(SourcePath='/etc/containers/systemd/web.container', FragmentPath='/run/systemd/generator/web.service')
            self.argv = ['/usr/bin/podman', 'run', '--name=systemd-web', '--replace', '-d', 'image']

    def read_http_service(self, unit):
        return Result('unavailable')

    def read_container_unit(self, unit):
        self.calls.append(('unit', unit))
        return Result('completed', '\n'.join(f'{key}={value}' for key, value in self.fields.items()), 0)

    def read_container_exec(self, unit):
        self.calls.append(('exec', unit))
        return result({'type': 'a(sasbttttuii)', 'data': [
            [self.argv[0], self.argv, False, START, 110, START+3_000000, 310, 42, *self.status]]})

    def read_compose_containers(self, project, service, *directory):
        self.calls.append(('list', project, service, *directory))
        return result(self.rows)

    def read_container_metadata(self, runtime, reference, owner):
        self.calls.append(('inspect', runtime, reference, owner))
        return result({'Id': IDENTIFIER, 'Name': '/stack-web-1' if runtime == 'Docker' else 'systemd-web',
                       'State': {'Pid': self.pid, 'Running': True, 'StartedAt': self.started},
                       'Config': {'Labels': self.labels}})


class ConfiguredContainerTests(unittest.TestCase):
    def verify(self, runner):
        payload = Process(51, 1, 125, '/docker/'+IDENTIFIER if runner.runtime == 'Docker' else '/machine.slice/libpod-'+IDENTIFIER+'.scope')
        with TemporaryDirectory() as directory:
            root = Path(directory)
            write(root, resolver.RESOLV_CONF, 'nameserver 192.0.2.53\n')
            with patch.object(resolver, 'read_process', return_value=payload), \
                    patch.object(resolver, 'boot_identity', return_value='d'*32), \
                    patch.object(resolver, 'process_root', side_effect=lambda pid: root_snapshot(root)), \
                    patch.object(workload, 'process_ids', side_effect=lambda: (p for p in [51])), \
                    patch.object(configured.metadata, 'start_matches', return_value=True):
                return resolver.collect(UNIT, runner=runner)

    def test_compose_selects_regular_service_after_launcher_exited(self):
        runner = Runner()
        runner.rows.append(listed(OTHER, {**LABELS, 'com.docker.compose.oneoff': 'True'}))
        report = self.verify(runner)
        self.assertEqual('container workload', report['selected_by'])
        self.assertEqual(51, report['pid'])
        self.assertEqual(INVOCATION, report['invocation'])
        self.assertIn('project stack, service web', report['selection_sources'][0])
        self.assertEqual(2, runner.calls.count(('list', 'stack', 'web')))
        self.assertEqual(2, runner.calls.count(('inspect', 'Docker', IDENTIFIER, 0)))

    def test_quadlet_uses_the_generated_name_and_checks_the_payload(self):
        runner = Runner('Podman')
        report = self.verify(runner)
        self.assertEqual(51, report['pid'])
        self.assertEqual('Podman', report['runtime'])
        self.assertIn('/etc/containers/systemd/web.container', report['selection_sources'][0])
        self.assertEqual(2, runner.calls.count(('inspect', 'Podman', 'systemd-web', 0)))

    def test_compose_working_directory_can_anchor_project_without_name_flag(self):
        runner = Runner()
        runner.argv = ['/usr/bin/docker', 'compose', 'up', '-d']
        report = self.verify(runner)
        self.assertEqual(51, report['pid'])
        self.assertEqual(2, runner.calls.count(('list', '', '', '/srv/project')))
        self.assertIn('project directory /srv/project', report['selection_sources'][1])
        runner.rows.append(listed(OTHER, {**LABELS, 'com.docker.compose.project': 'other-stack'}))
        self.assertIn('Several running Compose', self.verify(runner)['reason'])

    def test_compose_replicas_and_conflicting_inspect_labels_remain_uncertain(self):
        runner = Runner(); runner.rows.append(listed(OTHER))
        multiple = self.verify(runner)
        self.assertEqual('Unknown', multiple['state'])
        self.assertIn('Several running Compose', multiple['reason'])
        self.assertFalse(any(call[0] == 'inspect' for call in runner.calls))
        runner = Runner(); runner.labels = {**LABELS, 'com.docker.compose.project.config_files': '/srv/project/old.yml'}
        conflict = self.verify(runner)
        self.assertNotIn('nameservers', conflict)
        self.assertIn('contradicts', conflict['reason'])

    def test_preexisting_container_and_failed_or_stale_units_are_not_associated(self):
        for change, reason in (({'started': '2026-12-10T09:55:00Z'}, 'outside'),
                               ({'status': [1, 1]}, 'successful completed launcher')):
            runner = Runner()
            for key, value in change.items():
                setattr(runner, key, value)
            self.assertIn(reason, self.verify(runner)['reason'])
        runner = Runner('Podman'); runner.fields['NeedDaemonReload'] = 'yes'
        self.assertIn('configuration or active invocation is uncertain', self.verify(runner)['reason'])
        self.assertFalse(any(call[0] == 'inspect' for call in runner.calls))

    def test_changed_unit_is_discarded_after_reading(self):
        runner = Runner()
        existing = runner.read_container_unit

        def changing(unit):
            answer = existing(unit)
            runner.fields['InvocationID'] = OTHER[:32]
            return answer

        runner.read_container_unit = changing
        report = self.verify(runner)
        self.assertIn('changed during the read', report['reason'])
        self.assertNotIn('nameservers', report)

    def test_execstart_query_is_read_only_and_uses_the_system_manager(self):
        with patch('faultlens.commands.trusted_tool', return_value='/usr/bin/busctl'), \
                patch('faultlens.commands._capture', return_value=result({})) as capture:
            CommandRunner().read_container_exec('web@site.service')
        args = capture.call_args.args[0]
        self.assertIn('--auto-start=no', args)
        self.assertIn('/org/freedesktop/systemd1/unit/web_40site_2eservice', args)
        self.assertEqual(['org.freedesktop.systemd1.Service', 'ExecStart'], args[-2:])
