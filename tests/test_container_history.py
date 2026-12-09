"""Container lifecycle sources retain identity and never join by name or time alone."""
import json
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from faultlens.commands import CommandRunner, Result
from faultlens.journal import UNIT_FAILURE_RESULT
from faultlens.system_changes import original_records
from faultlens.workflows import collect
from tests.test_problem_workflows import A, B, START, END, Runner
from tests.test_service_recovery import FAILED, STARTED, lifecycle
from tests.test_system_changes import Logs

IDENTITY = '1' * 64
OTHER = '2' * 64
UNIT = 'worker.service'


class EngineRunner(Runner):
    def __init__(self, rows, *, podman=(), docker=None):
        super().__init__(rows)
        self.podman = podman
        self.docker = docker if docker is not None else Result('missing_socket')
        self.podman_calls = []
        self.docker_calls = []

    def read_podman_events(self, since, until, *, boot_id=None, system=False):
        self.podman_calls.append((since, until, boot_id, system))
        return Result('completed', '\n'.join(json.dumps(row) for row in self.podman
                                             if boot_id is None or row['_BOOT_ID'] == boot_id), 0)

    def read_docker_events(self, since, until):
        self.docker_calls.append((since, until))
        return self.docker


def podman(action, offset, *, unit=UNIT, boot=A, invocation=FAILED, exe='/usr/bin/podman', identity=IDENTITY):
    row = lifecycle('', offset, boot=boot, unit=unit)
    row.update(_COMM='podman', _PID='754', _EXE=exe, _SYSTEMD_UNIT=unit,
               _SYSTEMD_INVOCATION_ID=invocation, PODMAN_TYPE='container', PODMAN_ID=identity,
               PODMAN_NAME='worker', PODMAN_EVENT=action)
    return row


def docker(action, offset, *, identity=IDENTITY):
    return json.dumps({'Type': 'container', 'Action': action, 'ID': identity, 'Name': 'worker',
                       'TimeNano': (START + offset * 1_000_000) * 1000})


def witness(offset=15, *, unit=UNIT, boot=A, invocation=FAILED, identity=IDENTITY):
    row = lifecycle('', offset, boot=boot)
    row.update(_COMM='wrapper', _PID='456', _SYSTEMD_UNIT=unit, _SYSTEMD_INVOCATION_ID=invocation,
               CONTAINER_ID_FULL=identity)
    return row


def assess(runner, **filters):
    return collect(runner, sources=Logs(), mode='period', since_us=START, until_us=END, **filters)


def containers(report):
    return [row for row in report['system_changes']['rows'] if row.get('runtime')]


class ContainerHistoryTests(unittest.TestCase):
    def test_podman_lifecycle_uses_selected_window_boot_and_invocation(self):
        start, restart, stop = podman('start', 10), podman('restart', 16), podman('stop', 30)
        failure = lifecycle(UNIT_FAILURE_RESULT, 20, invocation=FAILED)
        runner = EngineRunner([start, failure], podman=[start, restart, stop, podman('start', 22, boot=B)])
        report = assess(runner, boot_id=A, system_journal=True)
        rows = {row['action']: row for row in containers(report)}
        self.assertEqual({'start', 'restart', 'stop'}, set(rows))
        self.assertEqual('Supported sequence', rows['start']['assessment'])
        self.assertEqual('Supported sequence', rows['restart']['assessment'])
        self.assertEqual('After failure', rows['stop']['assessment'])
        self.assertEqual([(START, END, A, True)], runner.podman_calls)
        self.assertEqual([(START, END)], runner.docker_calls)
        originals = original_records(report, rows['start'])
        self.assertEqual(2, len(originals))
        self.assertEqual(UNIT_FAILURE_RESULT, originals[-1]['metadata']['message_id'])

    def test_podman_other_boot_invocation_runtime_or_untrusted_identity(self):
        failure = lifecycle(UNIT_FAILURE_RESULT, 20, invocation=FAILED)
        events = [podman('start', 10, boot=B), podman('restart', 11, invocation=STARTED),
                  podman('stop', 12, unit='podman.service'), podman('died', 14, exe='/tmp/podman'),
                  podman('start', 15, identity=IDENTITY[:12])]
        report = assess(EngineRunner([failure], podman=events))
        rows = containers(report)
        self.assertEqual(3, len(rows))
        self.assertTrue(all(row['assessment'] == 'Uncertain' for row in rows))
        self.assertIn('unsupported', report['system_changes']['container_coverage']['Podman journal'])

    def test_docker_matches_full_id_unit_invocation_and_boot_anchors(self):
        failure = lifecycle(UNIT_FAILURE_RESULT, 20, invocation=FAILED)
        runner = EngineRunner([lifecycle('', 5), witness(), failure],
                              docker=Result('completed', '\n'.join([docker('start', 10), docker('restart', 12),
                                                                     docker('start', 10)]), 0))
        report = assess(runner)
        rows = containers(report)
        self.assertEqual(2, len(rows))
        for row in rows:
            self.assertEqual('Supported sequence', row['assessment'])
            self.assertIsNone(row['boot_id'])
            self.assertEqual(UNIT, row['service'])
            self.assertEqual(3, len(original_records(report, row)))
        self.assertEqual('Unknown', report['root_cause'])

    def test_docker_same_name_wrong_id_or_ambiguous_boot_does_not_link(self):
        failure = lifecycle(UNIT_FAILURE_RESULT, 20, invocation=FAILED)
        for evidence in ([witness(identity=OTHER)], [witness(invocation=STARTED)], [],
                         [witness(boot=B)], [witness(), witness(16, boot=B)],
                         [witness(unit='docker.service')], [witness(), lifecycle('', 11, boot=B)]):
            with self.subTest(evidence=evidence):
                report = assess(EngineRunner([lifecycle('', 5), failure, *evidence],
                                             docker=Result('completed', docker('stop', 10), 0)))
                row, = containers(report)
                self.assertEqual('Uncertain', row['assessment'])

    def test_docker_rejects_malformed_or_out_of_window_capture(self):
        for text in (docker('start', 121), docker('start', 10, identity=IDENTITY[:12]), '{}'):
            report = assess(EngineRunner([], docker=Result('completed', text, 0)))
            self.assertEqual([], containers(report))
            self.assertIn('Invalid', report['system_changes']['container_coverage']['Docker engine'])

    def test_native_queries_are_bounded_local_and_filtered(self):
        with patch('faultlens.commands.Path.lstat', return_value=SimpleNamespace(
                st_uid=0, st_mode=stat.S_IFSOCK)), patch('faultlens.commands.trusted_tool',
                side_effect=lambda name: '/usr/bin/'+name), patch('faultlens.commands._capture',
                return_value=Result('completed', '', 0)) as capture:
            runner = CommandRunner()
            runner.read_docker_events(START, END)
            args, = capture.call_args.args
            self.assertEqual(['--config=/dev/null', '--host=unix:///run/docker.sock', 'events'], args[1:4])
            self.assertIn('--filter=event=restart', args)
            self.assertTrue(any(arg.startswith('--until=') for arg in args))
            self.assertEqual(1.5, capture.call_args.kwargs['timeout'])
            runner.read_podman_events(START, END, boot_id=A, system=True)
            args, = capture.call_args.args
            self.assertIn('--boot='+A, args)
            self.assertIn('PODMAN_EVENT=restart', args)
            self.assertIn('--system', args)
