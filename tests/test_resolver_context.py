"""Process-root isolation, resolver attribution and explicit Investigate reads."""
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from faultlens.cli import main
from faultlens.commands import Result
from faultlens.http_identity import Process
from faultlens import resolver_context as resolver
from faultlens.tui_model import Settings
from faultlens.workspace import workflow_entries
from tests.test_dns_investigation import DNSRunner, investigate
from tests.test_problem_workflows import START, END


def write(root, name, text):
    target = root / name.lstrip('/')
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    return target


@contextmanager
def root_snapshot(path, net=None):
    if net is None:
        net = resolver.identity(os.stat('/proc/self/ns/net'))
    root = os.open(path, os.O_PATH | os.O_DIRECTORY)
    try:
        yield root, (resolver.identity(os.fstat(root)), (1, 2), net)
    finally:
        os.close(root)


class ResolverContextTests(unittest.TestCase):
    def test_systemd_symlink_is_resolved_within_the_selected_root(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            write(root, '/run/systemd/resolve/stub-resolv.conf', 'nameserver 127.0.0.54\n')
            (root / 'etc').mkdir()
            (root / 'etc/resolv.conf').symlink_to('../run/systemd/resolve/stub-resolv.conf')
            with root_snapshot(root) as (fd, _):
                self.assertEqual(('nameserver 127.0.0.54\n', '/run/systemd/resolve/stub-resolv.conf'),
                                 resolver.configuration(fd, resolver.RESOLV_CONF))

    def test_rejects_nonregular_oversized_and_out_of_root_files(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / 'container'
            elsewhere = write(base, '/external/resolv.conf', 'nameserver 192.0.2.99\n')
            (root / 'etc').mkdir(parents=True)
            config = root / 'etc/resolv.conf'
            with root_snapshot(root) as (fd, _):
                config.symlink_to(elsewhere)
                with self.assertRaisesRegex(ValueError, 'unsupported symlink'):
                    resolver.configuration(fd, resolver.RESOLV_CONF)
                config.unlink()
                config.symlink_to('/run/resolvconf/resolv.conf')
                (root / 'run').symlink_to(base / 'external')
                with self.assertRaises(OSError):
                    resolver.configuration(fd, resolver.RESOLV_CONF)
                config.unlink()
                os.mkfifo(config)
                with self.assertRaisesRegex(ValueError, 'regular file'):
                    resolver.configuration(fd, resolver.RESOLV_CONF)
                config.unlink()
                config.write_text('x' * (resolver.CONFIG_LIMIT + 1))
                with self.assertRaisesRegex(ValueError, 'bounded regular file'):
                    resolver.configuration(fd, resolver.RESOLV_CONF)

    def test_container_uses_its_own_nameservers_and_docker_stub_needs_runtime_evidence(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            container = base / 'container'
            host = base / 'host'
            write(host, resolver.RESOLV_CONF, 'nameserver 192.0.2.9\n')
            write(container, resolver.RESOLV_CONF, 'nameserver 127.0.0.11\nnameserver 2001:db8::42\n')
            write(container, resolver.NSSWITCH, 'hosts: files resolve [!UNAVAIL=return] dns\n')
            with patch.object(resolver, 'process_root', side_effect=lambda pid: root_snapshot(container, (-1, -1))), \
                    patch.object(resolver, 'read_process', return_value=Process(42, 1, 7, '/system.slice/docker-' + 'a'*64 + '.scope')):
                result = resolver.collect('42')
            self.assertEqual(['127.0.0.11', '2001:db8::42'], [item['address'] for item in result['nameservers']])
            self.assertFalse(result['same_network_namespace'])
            self.assertIn('Docker embedded DNS', result['nameservers'][0]['meaning'])
            self.assertIn('Forwarders are unverified', result['nameservers'][0]['meaning'])
            self.assertEqual('files resolve [!UNAVAIL=return] dns', result['hosts_order'])
            self.assertIn('application overrides', result['reason'])
            self.assertNotIn('Docker', resolver.candidate('127.0.0.11', None, False, resolver.RESOLV_CONF))
            self.assertIn('owner in this network namespace is unverified',
                          resolver.candidate('127.0.0.53', 'Podman', False, '/run/systemd/resolve/stub-resolv.conf'))

    def test_service_invocation_and_journal_server_are_kept_separate_from_current_config(self):
        unit = 'web.service'
        group = '/system.slice/'+unit
        invocation = 'e'*32
        boot = 'b'*32
        case = {'unit': unit, 'invocation': invocation, 'server': '192.0.2.11',
                'evidence': [{'reference': {'boot_id': boot}}]}
        report = Result('completed', f'Id={unit}\nActiveState=active\nControlGroup={group}\nMainPID=42\n'
                        f'InvocationID={invocation}\nInactiveExitTimestampMonotonic=20\nExecMainStartTimestampMonotonic=21\n', 0)

        class Runner:
            def read_http_service(self, requested):
                self.unit = requested
                return report

        with TemporaryDirectory() as directory:
            root = Path(directory)
            write(root, resolver.RESOLV_CONF, 'nameserver 192.0.2.18\n')
            with patch.object(resolver, 'process_root', side_effect=lambda pid: root_snapshot(root)), \
                    patch.object(resolver, 'boot_identity', return_value=boot), \
                    patch('faultlens.container_workload.process_ids', side_effect=lambda: (pid for pid in (42,))), \
                    patch('faultlens.container_workload.runtime_executable', return_value=None), \
                    patch.object(resolver, 'read_process', return_value=Process(42, 1, 7, group)):
                value = resolver.with_journal(resolver.collect(unit, runner=Runner()), case)
        self.assertEqual(42, value['pid'])
        self.assertEqual(invocation, value['invocation'])
        self.assertEqual('192.0.2.18', value['nameservers'][0]['address'])
        self.assertEqual('192.0.2.11', value['journal_nameserver'])
        self.assertIn('Earlier configuration', value['historical_relation'])
        self.assertIn('cannot be tied', resolver.with_journal({**value, 'boot_id': 'a'*32}, case)['historical_relation'])

    def test_process_and_namespace_changes_discard_configuration(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            write(root, resolver.RESOLV_CONF, 'nameserver 192.0.2.18\n')
            before = Process(42, 1, 7, '/')
            for after, net in ((Process(42, 1, 9, '/'), (-1, -1)), (before, (-2, -2))):
                with self.subTest(after=after, net=net), \
                        patch.object(resolver, 'read_process', side_effect=(before, after)), \
                        patch.object(resolver, 'process_root', side_effect=(root_snapshot(root, (-1, -1)), root_snapshot(root, net))):
                    report = resolver.collect('42')
                self.assertEqual('Unknown', report['state'])
                self.assertNotIn('nameservers', report)
                self.assertIn('changed during', report['reason'])

    def test_absent_configuration_retains_uncertainty_without_host_fallback(self):
        with TemporaryDirectory() as directory:
            with patch.object(resolver, 'process_root', side_effect=lambda pid: root_snapshot(directory)), \
                    patch.object(resolver, 'read_process', return_value=Process(42, 1, 7, '/')):
                report = resolver.collect('42')
        self.assertEqual('Unknown', report['state'])
        self.assertEqual([], report['nameservers'])
        self.assertEqual('File unavailable.', report['resolv_error'])

    def test_cli_read_is_opt_in_and_separate_from_historical_dns(self):
        options = ['investigate', '--since-us', str(START), '--until-us', str(END), '--json']
        for enabled in (True, False):
            output = io.StringIO()
            with self.subTest(enabled=enabled), patch.object(resolver, 'collect', return_value={'pid': 42}) as read:
                args = options + (['--resolver-context', '42'] if enabled else [])
                self.assertEqual(0, main(args, runner=DNSRunner([]), stdout=output))
                data = json.loads(output.getvalue())
                self.assertEqual(enabled, 'resolver_context' in data)
                self.assertEqual(enabled, read.called)
                self.assertFalse(data['dns_investigation']['cases'])

    def test_standalone_snapshot_for_tui_does_not_read_the_journal(self):
        output = io.StringIO()
        runner = DNSRunner([])
        with patch.object(resolver, 'collect', return_value={'pid': 42}) as read:
            self.assertEqual(0, main(['resolver-context', '--target', '42', '--json'], runner=runner, stdout=output))
        self.assertEqual([], runner.window_calls)
        self.assertEqual('42', read.call_args.args[0])
        self.assertEqual(42, json.loads(output.getvalue())['resolver_context']['pid'])


class ResolverContextUITests(unittest.IsolatedAsyncioTestCase):
    async def test_open_current_configuration_with_empty_dns_journal(self):
        import asyncio
        from textual.widgets import Input, Static
        from faultlens.textual_app import FaultlensApp, ResolverContextDialog

        data = investigate(DNSRunner([]))
        entry = next(row for row in workflow_entries(data, Settings()) if row.kind == 'dns_investigation')
        app = FaultlensApp(initial_collect=False)
        with patch('faultlens.ui_collection.collect_resolver_context', return_value={'state': 'Unknown', 'target': '42',
                          'captured_at': 'Now', 'scope': 'Current', 'reason': 'Fixture configuration'}) as read:
            async with app.run_test(size=(110, 36)) as pilot:
                app.open_entry(entry, data)
                await pilot.pause(.01)
                await pilot.click('#resolver-context')
                self.assertIsInstance(app.screen, ResolverContextDialog)
                self.assertFalse(read.called)
                app.screen.query_one('#resolver-target', Input).value = '42'
                await pilot.click('#read-resolver')
                async with asyncio.timeout(4):
                    while app.screen.read_task is not None:
                        await pilot.pause(.01)
                self.assertIn('Fixture configuration', str(app.screen.query_one('#resolver-result', Static).render()))
                self.assertEqual('42', read.call_args.args[0])
