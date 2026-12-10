"""Resolver process selection stays anchored to a live systemd service."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from faultlens import container_workload as workload, resolver_context as resolver
from faultlens.commands import CommandRunner, Result
from faultlens.http_identity import Process
from tests.test_resolver_context import root_snapshot, write

ID = 'a'*64
OTHER = 'b'*64
UNIT = 'web.service'
GROUP = '/system.slice/'+UNIT
MAIN = Process(42, 1, 10, GROUP)


class Sources:
    def __init__(self, args=None):
        self.args = args or {}

    def read(self, path, limit):
        return '\0'.join(self.args[int(path.split('/')[2])])+'\0'


def choose(processes, *, executables=None, args=None, roots=None, cid=None, inspect=None, owners=None):
    by_pid = {row.pid: row for row in (MAIN, *processes)}
    executables, roots = executables or {}, roots or {}

    @contextmanager
    def root_of(pid):
        yield None, roots.get(pid, ((1, 2), (3, 4), (5, 6)))

    with patch.object(workload, 'process_ids', side_effect=lambda: (pid for pid in by_pid)), \
            patch.object(workload, 'cidfile', return_value=cid), \
            patch.object(workload.metadata, 'launcher_owner', side_effect=lambda source, pid: (owners or {}).get(pid, 1000)), \
            patch.object(workload, 'runtime_executable', side_effect=executables.get):
        return workload.select(MAIN, GROUP, Sources(args), lambda source, pid: by_pid[pid], root_of, inspect)


def inspected(identifier=ID, *, name='api', pid=51, running=True):
    return Result('completed', json.dumps({'Id': identifier, 'Name': '/'+name,
        'State': {'Running': running, 'Pid': pid, 'StartedAt': '2026-12-10T10:00:00.123456789Z'},
        'Config': {'Env': ['SECRET=unrelated']}}), 0)


class ContainerWorkloadTests(unittest.TestCase):
    def test_docker_name_is_resolved_to_live_id_and_matching_pid_cgroup(self):
        init = Process(51, 1, 12, '/system.slice/docker-'+ID+'.scope')
        worker = Process(52, 51, 13, init.group)
        calls = []

        def inspect(*request):
            calls.append(request)
            return inspected()

        value = choose([worker, init], executables={42: 'docker'}, inspect=inspect,
                       args={42: ['docker', 'run', '--name=api', 'image']})
        self.assertEqual([('Docker', 'api', 1000)], calls)
        self.assertEqual(init, value.process)
        self.assertIn('references api', value.evidence[0])
        self.assertIn(ID, value.evidence[1])
        self.assertIn('matching full container ID', value.evidence[2])
        self.assertNotIn('SECRET', repr(value))

    def test_podman_metadata_pid_can_anchor_a_private_namespace_without_cgroup_id(self):
        init = Process(51, 1, 12, '/user.slice/application.scope')
        child = Process(52, 51, 13, init.group)
        options = {'executables': {42: 'podman'}, 'args': {42: ['podman', 'start', '-a', 'api']},
                   'inspect': lambda *request: inspected()}
        with patch.object(workload.metadata, 'private_init', return_value=True), \
                patch.object(workload.metadata, 'start_matches', return_value=True):
            value = choose([init, child], **options)
            self.assertEqual(init, value.process)
            self.assertEqual('Podman', value.runtime)
            self.assertEqual(2, value.members)
            self.assertIn('private PID namespace', value.evidence[2])
            mismatch = choose([init, child], roots={child.pid: ((7, 8), (3, 4), (5, 6))}, **options)
            self.assertIsNone(mismatch.process)
            self.assertIn('different roots or namespaces', mismatch.reason)
        with patch.object(workload.metadata, 'private_init', return_value=True), \
                patch.object(workload.metadata, 'start_matches', return_value=False):
            value = choose([init], **options)
            self.assertIsNone(value.process)
            self.assertIn('matching start time', value.reason)
        wrong_owner = choose([init], owners={init.pid: 1001}, **options)
        self.assertIsNone(wrong_owner.process)
        self.assertIn('same effective user', wrong_owner.reason)

    def test_mismatch_missing_or_stopped_metadata_is_not_used_as_a_pid(self):
        main = Process(51, 1, 12, '/docker/'+OTHER)
        options = {'executables': {42: 'docker'}, 'args': {42: ['docker', 'attach', 'api']}}
        for response, reason in ((inspected(), 'disagrees'), (inspected(name='other'), 'did not match'),
                                 (inspected(running=False), 'stable running'), (Result('missing_socket'), 'unavailable')):
            with self.subTest(reason=reason):
                value = choose([main], inspect=lambda *request: response, **options)
                self.assertIsNone(value.process)
                self.assertIn(reason, value.reason)

    def test_metadata_command_uses_only_fixed_local_sockets_and_validated_selectors(self):
        from types import SimpleNamespace
        import stat

        def attributes(path):
            if path.name.endswith('.sock'):
                owner = 0 if path.name == 'docker.sock' else 1000
                return SimpleNamespace(st_uid=owner, st_mode=stat.S_IFSOCK | 0o660)
            return SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)

        runner = CommandRunner()
        with patch.object(Path, 'lstat', attributes), patch('faultlens.commands.trusted_tool', return_value='/usr/bin/curl'), \
                patch('faultlens.commands._capture', return_value=inspected()) as capture:
            for runtime, path in (('Docker', '/run/docker.sock'), ('Podman', '/run/user/1000/podman/podman.sock')):
                runner.read_container_metadata(runtime, 'api', 1000)
                arguments = capture.call_args.args[0]
                self.assertIn(path, arguments)
                self.assertEqual('http://localhost/v1.40/containers/api/json', arguments[-1])
                self.assertEqual('--disable', arguments[1])
            with self.assertRaises(ValueError):
                runner.read_container_metadata('Docker', '../api', 0)
            self.assertEqual(2, capture.call_count)
    def test_docker_cidfile_finds_payload_in_a_sibling_cgroup(self):
        payload = Process(51, 1, 12, '/system.slice/docker-'+ID+'.scope')
        unrelated = Process(43, 1, 1, '/system.slice/docker-'+OTHER+'.scope')
        selected = choose([unrelated, payload], executables={42: 'docker'}, cid=ID,
                          args={42: ['docker', 'run', '--rm', '--name=web', '--cidfile', '/run/web.cid', 'image']})
        self.assertEqual(payload, selected.process)
        self.assertEqual('Docker', selected.runtime)

        stale = choose([Process(51, 1, 8, payload.group)], executables={42: 'docker'}, cid=ID,
                       args={42: ['docker', 'run', '--cidfile=/run/web.cid', 'image']})
        self.assertIsNone(stale.process)
        self.assertIn('before this launcher started', stale.reason)

    def test_podman_monitor_ties_full_id_to_container_outside_service_cgroup(self):
        payload = Process(61, 42, 12, '/machine.slice/libpod-'+ID+'.scope')
        selected = choose([payload], executables={42: 'conmon'}, args={42: ['conmon', '-c', ID]})
        self.assertEqual(payload, selected.process)
        self.assertEqual('Podman', selected.runtime)

    def test_payloads_in_service_cgroup_can_share_configuration_context(self):
        group = GROUP+'/libpod-'+ID+'.scope'
        payload, worker = Process(61, 1, 12, group), Process(62, 61, 13, group)
        selected = choose([worker, payload])
        self.assertEqual(payload, selected.process)
        self.assertEqual(2, selected.members)
        split = choose([worker, payload], roots={worker.pid: ((7, 8), (3, 4), (5, 6))})
        self.assertIsNone(split.process)
        self.assertIn('different roots or namespaces', split.reason)

    def test_several_owned_containers_remain_ambiguous_even_with_common_context(self):
        candidates = [Process(pid, 1, pid, GROUP+'/docker-'+identifier+'.scope')
                      for pid, identifier in ((58, ID), (59, OTHER))]
        selected = choose(candidates)
        self.assertIsNone(selected.process)
        self.assertIn('Several', selected.reason)

    def test_runtime_without_exact_anchor_never_falls_back_to_runtime_configuration(self):
        candidate = Process(51, 1, 12, '/docker/'+ID)
        for args in (['docker', 'start', '-a', ID[:12]], ['docker', 'run', 'image', '--cidfile', '/run/web.cid']):
            with self.subTest(args=args):
                selected = choose([candidate], executables={42: 'docker'}, args={42: args}, cid=ID)
                self.assertIsNone(selected.process)
                self.assertIn('launcher', selected.reason)
        exact = choose([candidate], executables={42: 'docker'}, args={42: ['docker', 'start', '-a', ID]})
        self.assertEqual(candidate, exact.process)

    def test_cidfile_rejects_symlinks_and_untrusted_paths(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            direct = write(root, '/run/web.cid', ID+'\n')
            direct.parent.chmod(0o755)
            direct.chmod(0o644)
            alias = root/'run/link.cid'
            alias.symlink_to(direct)

            def selected(pid):
                return root_snapshot(root)

            self.assertEqual(ID, workload.cidfile(os.getpid(), '/run/web.cid', selected))
            self.assertIsNone(workload.cidfile(os.getpid(), '/run/link.cid', selected))
            self.assertIsNone(workload.cidfile(os.getpid(), '/run/../run/web.cid', selected))
            direct.chmod(0o666)
            self.assertIsNone(workload.cidfile(os.getpid(), '/run/web.cid', selected))

    def test_resolver_reads_selected_payload_root_and_rechecks_service(self):
        main_group = GROUP
        payload = Process(51, 1, 12, '/system.slice/docker-'+ID+'.scope')
        state = Result('completed', f'Id={UNIT}\nActiveState=active\nControlGroup={main_group}\nMainPID={MAIN.pid}\n'
                       f'InvocationID={OTHER[:32]}\nInactiveExitTimestampMonotonic=20\nExecMainStartTimestampMonotonic=21\n', 0)

        class Runner:
            def read_http_service(self, unit):
                self.unit = unit
                return state

        with TemporaryDirectory() as directory:
            root = Path(directory)
            launcher = root/'launcher'
            container = root/'container'
            write(launcher, resolver.RESOLV_CONF, 'nameserver 192.0.2.1\n')
            write(container, resolver.RESOLV_CONF, 'nameserver 127.0.0.11\n')
            sources = Sources({42: ['docker', 'start', '-a', ID]})
            processes = {42: MAIN, 51: payload}
            with patch.object(resolver, 'read_process', side_effect=lambda source, pid: processes[pid]), \
                    patch.object(resolver, 'boot_identity', return_value='c'*32), \
                    patch.object(resolver, 'process_root', side_effect=lambda pid: root_snapshot(container if pid == 51 else launcher)), \
                    patch.object(workload, 'runtime_executable', side_effect={42: 'docker'}.get), \
                    patch.object(workload, 'process_ids', side_effect=lambda: (pid for pid in processes)):
                result = resolver.collect(UNIT, sources=sources, runner=Runner())
            self.assertEqual('container workload', result['selected_by'])
            self.assertEqual(payload.pid, result['pid'])
            self.assertEqual(['127.0.0.11'], [row['address'] for row in result['nameservers']])
            self.assertEqual(OTHER[:32], result['invocation'])

    def test_resolver_shows_metadata_evidence_and_discards_a_changed_runtime_pid(self):
        payload = Process(51, 1, 12, '/docker/'+ID)
        service = Result('completed', f'Id={UNIT}\nActiveState=active\nControlGroup={GROUP}\nMainPID=42\n'
                         f'InvocationID={OTHER[:32]}\nInactiveExitTimestampMonotonic=20\nExecMainStartTimestampMonotonic=21\n', 0)

        class Runner:
            def __init__(self, answers):
                self.answers = iter(answers)

            def read_http_service(self, unit):
                return service

            def read_container_metadata(self, runtime, name, owner):
                return next(self.answers)

        with TemporaryDirectory() as directory:
            root = Path(directory)
            sources = Sources({42: ['docker', 'attach', 'api']})
            write(root, resolver.RESOLV_CONF, 'nameserver 127.0.0.11\n')
            processes = {42: MAIN, 51: payload}
            with patch.object(resolver, 'read_process', side_effect=lambda source, pid: processes[pid]), \
                    patch.object(resolver, 'boot_identity', return_value='c'*32), \
                    patch.object(resolver, 'process_root', side_effect=lambda pid: root_snapshot(root)), \
                    patch.object(workload, 'process_ids', side_effect=lambda: (pid for pid in processes)), \
                    patch.object(workload, 'runtime_executable', side_effect={42: 'docker'}.get), \
                    patch.object(workload.metadata, 'launcher_owner', return_value=1000):
                good = resolver.collect(UNIT, sources=sources, runner=Runner([inspected(), inspected()]))
                changed = resolver.collect(UNIT, sources=sources, runner=Runner([inspected(), inspected(pid=59)]))
        self.assertEqual('container workload', good['selected_by'])
        self.assertIn('references api', resolver.detail(good)['What ties the container to the service'][0])
        self.assertEqual('Unknown', changed['state'])
        self.assertIn('changed during the read', changed['reason'])
        self.assertNotIn('nameservers', changed)
