"""Use exact, scoped journal attribution to break a Compose replica tie."""
import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from faultlens import configured_container as configured, container_workload as workload, resolver_context as resolver
from faultlens.commands import CommandRunner, Result
from faultlens.dns_investigation import detail, replica_selector
from faultlens.http_identity import Process
from faultlens.tui_model import Settings
from faultlens.workspace import workflow_entries
from faultlens.workflows import collect
from tests.test_configured_container import IDENTIFIER, LABELS, OTHER, START, UNIT, Runner, listed, result
from tests.test_dns_investigation import DNSRunner, TIMEOUT, journal
from tests.test_problem_workflows import A
from tests.test_resolver_context import root_snapshot, write


def replica_journal(message, seconds, **fields):
    item = journal(message, seconds, **fields)
    item['__REALTIME_TIMESTAMP'] = str(START + seconds * 1_000000)
    return item


def investigate(runner):
    return collect(runner, mode='period', since_us=START, until_us=START+120_000000)


def docker_report(**overrides):
    fields = {'_COMM': 'dockerd', '_EXE': '/usr/bin/dockerd', '_UID': '0', '_SYSTEMD_UNIT': 'docker.service',
              'CONTAINER_ID_FULL': OTHER, 'CONTAINER_ID': OTHER[:12], 'CONTAINER_NAME': '/stack-web-2'}
    return replica_journal(TIMEOUT, 10, **{**fields, **overrides})


def case_for(row):
    return investigate(DNSRunner([row]))['dns_investigation']['cases'][0]


class ReplicaRunner(Runner):
    def __init__(self):
        super().__init__()
        self.rows.append(listed(OTHER))
        self.argv.extend(['--scale', 'web=2'])
        self.created = '2026-12-10T10:00:01Z'

    def read_container_exec(self, unit):
        if self.fields['MainPID'] == '42':
            return result({'type': 'a(sasbttttuii)', 'data': [
                [self.argv[0], self.argv, False, START, 110, 0, 0, 42, 0, 0]]})
        return super().read_container_exec(unit)

    def read_container_metadata(self, runtime, reference, owner):
        self.calls.append(('inspect', runtime, reference, owner))
        return result({'Id': reference, 'Name': '/stack-web-2' if reference == OTHER else '/stack-web-1',
                       'Created': self.created, 'State': {'Pid': 52 if reference == OTHER else 51,
                       'Running': True, 'StartedAt': self.started}, 'Config': {'Labels': LABELS}})


def resolver_report(runner, reference, boot=A, target=UNIT):
    processes = {pid: Process(pid, 1, 125, '/docker/'+identifier)
                 for pid, identifier in ((51, IDENTIFIER), (52, OTHER))}
    with TemporaryDirectory() as directory:
        base = Path(directory)
        for pid in processes:
            write(base/str(pid), resolver.RESOLV_CONF, f'nameserver 192.0.2.{pid}\n')
        with patch.object(resolver, 'read_process', side_effect=lambda sources, pid: processes[pid]), \
                patch.object(resolver, 'boot_identity', return_value=boot), \
                patch.object(resolver, 'process_root', side_effect=lambda pid: root_snapshot(base/str(pid))), \
                patch.object(workload, 'process_ids', side_effect=lambda: (pid for pid in processes)), \
                patch.object(configured.metadata, 'start_matches', return_value=True):
            return resolver.collect(target, runner=runner, replica=reference)


class DiscoveryRunner(ReplicaRunner):
    selected = 'deployment.service'

    def __init__(self):
        super().__init__()
        self.unit_commands = {self.selected: self.argv[:], 'other.service': ['/usr/bin/dockerd']}
        self.fields.update(Id=self.selected, FragmentPath=f'/etc/systemd/system/{self.selected}')

    def read_active_service_units(self):
        self.calls.append(('list-units',))
        return Result('completed', '\n'.join(f'{name} loaded active exited Service description' for name in self.unit_commands), 0)

    def read_container_unit(self, unit):
        return Result('completed', '\n'.join(f'{key}={value}' for key, value in {**self.fields, 'Id': unit}.items()), 0)

    def read_container_exec(self, unit):
        argv = self.unit_commands[unit]
        if argv is None:
            return Result('unavailable')
        return result({'type': 'a(sasbttttuii)', 'data': [[argv[0], argv, False, START, 110,
                       START+3_000000, 310, 42, 1, 0]]})


class ComposeReplicaDiscoveryTests(unittest.TestCase):
    def reference(self):
        return configured.ReplicaEvidence(*replica_selector(case_for(docker_report())))

    def test_automatic_selection_uses_exact_container_and_loaded_compose_definition(self):
        runner = DiscoveryRunner()
        runner.unit_commands['different.service'] = ['/usr/bin/docker', 'compose', '-p', 'stack', '-f',
                                                   '/another/compose.yml', 'up', '-d', 'web']
        report = resolver_report(runner, self.reference(), target=None)
        self.assertEqual(runner.selected, report['unit'])
        self.assertEqual([runner.selected], report['compose_candidates'])
        self.assertEqual(52, report['pid'])
        self.assertTrue(all(call[2] == OTHER for call in runner.calls if call[0] == 'inspect'))
        self.assertIn('One loaded Compose service', report['compose_discovery'])

    def test_plausible_duplicate_units_are_shown_without_selecting_one(self):
        runner = DiscoveryRunner()
        runner.unit_commands['backup.service'] = runner.argv[:]
        report = resolver_report(runner, self.reference(), target=None)
        self.assertEqual(['backup.service', runner.selected], report['compose_candidates'])
        self.assertIn('Several loaded systemd units', report['reason'])
        self.assertNotIn('nameservers', report)

    def test_earlier_launcher_interval_rules_out_other_unit_with_same_labels(self):
        runner = DiscoveryRunner()
        runner.unit_commands['previous.service'] = runner.argv[:]
        original = runner.read_container_exec

        def commands(unit):
            if unit != 'previous.service':
                return original(unit)
            argv = runner.argv
            return result({'type': 'a(sasbttttuii)', 'data': [
                [argv[0], argv, False, START-3_000000, 105, START, 109, 40, 1, 0]]})

        runner.read_container_exec = commands
        report = resolver_report(runner, self.reference(), target=None)
        self.assertEqual(runner.selected, report['unit'])
        self.assertEqual([runner.selected], report['compose_candidates'])

    def test_changed_inventory_cannot_confirm_unique_selection(self):
        runner = DiscoveryRunner()
        original = runner.read_active_service_units

        def changing():
            answer = original()
            runner.unit_commands['new.service'] = runner.argv[:]
            return answer

        runner.read_active_service_units = changing
        report = resolver_report(runner, self.reference(), target=None)
        self.assertIn('service list changed', report['reason'])
        self.assertNotIn('nameservers', report)

    def test_incomplete_service_list_or_execstart_cannot_confirm_uniqueness(self):
        runner = DiscoveryRunner()
        runner.unit_commands['other.service'] = None
        report = resolver_report(runner, self.reference(), target=None)
        self.assertIn('Could not rule out other service definitions', report['reason'])
        self.assertEqual([runner.selected], report['compose_candidates'])
        self.assertNotIn('nameservers', report)
        runner.read_active_service_units = lambda: Result('unavailable')
        self.assertIn('service list could not be read', resolver_report(runner, self.reference(), target=None)['reason'])

    def test_discovered_unit_is_revalidated_before_current_resolver_read(self):
        runner = DiscoveryRunner()
        original = runner.read_container_unit

        def changing(unit):
            answer = original(unit)
            runner.fields['InvocationID'] = 'f'*32
            return answer

        runner.read_container_unit = changing
        report = resolver_report(runner, self.reference(), target=None)
        self.assertIn('changed before the resolver read', report['reason'])
        self.assertNotIn('nameservers', report)

    def test_inventory_query_uses_system_active_services_without_starting_units(self):
        with patch('faultlens.commands.trusted_tool', return_value='/usr/bin/systemctl'), \
                patch('faultlens.commands._capture', return_value=Result('completed', '', 0)) as capture:
            CommandRunner().read_active_service_units()
        args = capture.call_args.args[0]
        self.assertIn('--system', args)
        self.assertIn('--state=active', args)
        self.assertEqual('list-units', args[-1])


class ComposeReplicaTests(unittest.TestCase):
    def test_docker_journald_id_survives_investigate_and_names_the_reporter(self):
        case = case_for(docker_report())
        self.assertEqual((OTHER, A, START+10_000000), replica_selector(case))
        self.assertEqual(OTHER, detail(case)['Reporting container'])
        self.assertEqual('stack-web-2', detail(case)['Container name in journal'])
        self.assertIn('Docker journald driver', detail(case)['Container attribution'])
        self.assertIn('journal sender', detail(case)['Service'])

    def test_weak_conflicting_or_partial_ids_are_not_replica_selectors(self):
        for fields in ({'CONTAINER_ID_FULL': None}, {'_EXE': '/usr/bin/other'},
                       {'CONTAINER_ID': IDENTIFIER[:12]}, {'CONTAINER_PARTIAL_MESSAGE': 'true'}):
            with self.subTest(fields=fields):
                case = case_for(docker_report(**fields))
                self.assertEqual('Unknown', detail(case)['Reporting container'])
                self.assertIsNone(replica_selector(case))

    def test_trusted_container_cgroup_can_identify_a_scope_log(self):
        group = '/system.slice/docker-'+OTHER+'.scope'
        case = case_for(replica_journal(TIMEOUT, 10, _SYSTEMD_CGROUP=group, _SYSTEMD_UNIT=group.rsplit('/', 1)[-1]))
        self.assertEqual(OTHER, replica_selector(case)[0])
        self.assertIn('journal recorded a Docker process group', detail(case)['Container attribution'])

    def test_podman_container_log_does_not_switch_to_compose_attribution(self):
        group = '/system.slice/libpod-'+OTHER+'.scope'
        case = case_for(replica_journal(TIMEOUT, 12, _COMM='conmon', _SYSTEMD_UNIT='web.service',
                                       _SYSTEMD_CGROUP=group, CONTAINER_ID_FULL=OTHER))
        self.assertNotIn('replica', case['evidence'][0])
        self.assertNotIn('Reporting container', detail(case))

    def test_exact_reporting_replica_is_selected_without_inspecting_siblings(self):
        case = case_for(docker_report())
        reference = configured.ReplicaEvidence(*replica_selector(case))
        runner = ReplicaRunner()
        report = resolver.with_journal(resolver_report(runner, reference), case)
        self.assertEqual(52, report['pid'])
        self.assertEqual(['192.0.2.52'], [row['address'] for row in report['nameservers']])
        self.assertIn('one of 2', report['selection_sources'][0])
        self.assertTrue(any('stack-web-2' in evidence for evidence in report['selection_sources']))
        self.assertIn('matches this running Compose replica', report['historical_relation'])
        self.assertEqual([('inspect', 'Docker', OTHER, 0)]*2, [call for call in runner.calls if call[0] == 'inspect'])
        self.assertIn('Several running Compose', resolver_report(ReplicaRunner(), None)['reason'])
        attached = ReplicaRunner()
        attached.fields['MainPID'] = '42'
        attached.argv.remove('-d')
        self.assertEqual(52, resolver_report(attached, reference)['pid'])

    def test_exited_replica_is_not_replaced_with_remaining_sibling(self):
        runner = ReplicaRunner()
        runner.rows.pop()
        case = case_for(docker_report())
        report = resolver.with_journal(resolver_report(runner, configured.ReplicaEvidence(*replica_selector(case))), case)
        self.assertIn('not among the running replicas', report['reason'])
        self.assertEqual(OTHER, report['journal_container_id'])
        self.assertIn('could not be attributed', report['historical_relation'])
        self.assertFalse(any(call[0] == 'inspect' for call in runner.calls))
        runner.rows.append(listed(OTHER, {**LABELS, 'com.docker.compose.service': 'wrong-service'}))
        self.assertIn('not among the running replicas', resolver_report(runner, configured.ReplicaEvidence(*replica_selector(case)))['reason'])

    def test_current_boot_and_replica_start_must_match_historical_observation(self):
        reference = configured.ReplicaEvidence(*replica_selector(case_for(docker_report())))
        runner = ReplicaRunner()
        self.assertIn('another boot', resolver_report(runner, reference, boot='d'*32)['reason'])
        self.assertEqual([], runner.calls)
        runner.started = '2026-12-10T10:00:11Z'
        self.assertIn('restarted after the DNS report', resolver_report(runner, reference)['reason'])
        runner.started = '2026-12-10T10:00:05Z'
        self.assertEqual(52, resolver_report(runner, reference)['pid'])

    def test_unverified_journal_replica_does_not_inherit_service_invocation_match(self):
        case = case_for(docker_report(CONTAINER_ID_FULL=None))
        report = resolver.with_journal({'boot_id': A, 'unit': case['unit'], 'invocation': case['invocation']}, case)
        self.assertIn('could not be attributed', report['historical_relation'])


class ComposeReplicaUITests(unittest.IsolatedAsyncioTestCase):
    async def test_docker_daemon_is_not_prefilled_and_selected_case_passes_the_proven_id(self):
        from textual.widgets import Input, Static
        from faultlens.textual_app import FaultlensApp, ResolverContextDialog

        data = investigate(DNSRunner([docker_report()]))
        entry = next(row for row in workflow_entries(data, Settings()) if row.kind == 'dns_investigation')
        app = FaultlensApp(initial_collect=False)
        expected = OTHER, A, START+10_000000
        current = {'state': 'Unknown', 'captured_at': 'now', 'target': UNIT, 'scope': 'Current', 'reason': 'Fixture',
                   'verified_replica': list(expected)}
        with patch('faultlens.ui_collection.collect_resolver_context', return_value=current) as collect:
            async with app.run_test(size=(110, 36)) as pilot:
                app.open_entry(entry, data)
                await pilot.press('enter')
                await pilot.click('#resolver-context')
                self.assertIsInstance(app.screen, ResolverContextDialog)
                target = app.screen.query_one('#resolver-target', Input)
                self.assertEqual('', target.value)
                async with asyncio.timeout(4):
                    while app.screen.read_task is not None:
                        await pilot.pause(.01)
                collect.assert_awaited_once_with(None, replica=expected)
                target.value = UNIT
                await pilot.click('#read-resolver')
                async with asyncio.timeout(4):
                    while app.screen.read_task is not None:
                        await pilot.pause(.01)
                self.assertEqual(2, collect.await_count)
                self.assertEqual(((UNIT,), {'replica': expected}), collect.await_args)
                self.assertIn('matches this running Compose replica', str(app.screen.query_one('#resolver-result', Static).render()))
