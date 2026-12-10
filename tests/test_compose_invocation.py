"""Distinguish Compose units with retained same-container systemd invocation evidence."""
import asyncio
import unittest
from unittest.mock import patch

from faultlens import resolver_context as resolver
from faultlens.dns_investigation import detail, invocation_selector, replica_selector
from faultlens.tui_model import Settings
from faultlens.workspace import workflow_entries
from tests.test_compose_replica import DiscoveryRunner, docker_report, investigate, replica_journal, resolver_report
from tests.test_configured_container import INVOCATION, OTHER, START, listed, result
from tests.test_dns_investigation import DNSRunner
from tests.test_problem_workflows import B

UNIT = DiscoveryRunner.selected
COMPETITOR = 'other-deployment.service'
OLD_INVOCATION = 'e'*32


def scoped_log(unit=UNIT, invocation=INVOCATION, identifier=OTHER, seconds=9, **overrides):
    fields = {'_SYSTEMD_UNIT': unit, '_SYSTEMD_INVOCATION_ID': invocation,
              '_SYSTEMD_CGROUP': f'/system.slice/{unit}/docker-{identifier}.scope'}
    return replica_journal('Recorded container activity', seconds, **{**fields, **overrides})


def report_with(*records):
    return investigate(DNSRunner([*records, docker_report()]))


def reference(case):
    return resolver.parse_replica_evidence(':'.join(map(str, replica_selector(case))), invocation_selector(case))


def competing_units():
    runner = DiscoveryRunner()
    runner.unit_commands[COMPETITOR] = runner.argv[:]
    return runner


class ComposeInvocationTests(unittest.TestCase):
    def test_exact_container_scope_and_invocation_break_the_tie(self):
        case = report_with(scoped_log())['dns_investigation']['cases'][0]
        self.assertEqual('docker.service', case['unit'])
        self.assertEqual(f'{UNIT}:{INVOCATION}', invocation_selector(case))
        self.assertIn(INVOCATION, detail(case)['Compose invocation evidence'][0])
        report = resolver.with_journal(resolver_report(competing_units(), reference(case), target=None), case)
        self.assertEqual(UNIT, report['unit'])
        self.assertEqual([UNIT, COMPETITOR], report['compose_candidates'])
        self.assertEqual([UNIT, INVOCATION], report['matched_compose_invocation'])
        self.assertIn('journal and the loaded service agree', report['compose_invocation_note'])
        self.assertEqual(52, report['pid'])

    def test_historical_unit_survives_ambiguous_current_replicas(self):
        case = report_with(scoped_log(invocation=OLD_INVOCATION))['dns_investigation']['cases'][0]
        report = resolver.with_journal(resolver_report(competing_units(), reference(case), target=None), case)
        fields = resolver.detail(report)
        self.assertEqual(UNIT, detail(case)['Historical Compose service'])
        self.assertEqual(UNIT, fields['Historical Compose service'])
        self.assertEqual(OLD_INVOCATION, fields['Historical invocation'])
        self.assertEqual('Unknown', report['state'])
        self.assertEqual(UNIT, report['unit'])
        self.assertIn('Several running Compose containers', report['reason'])
        self.assertIn('could not be matched', report['reporting_replica_gap'])
        self.assertNotIn('nameservers', report)
        self.assertNotIn('Current invocation', fields)

    def test_current_replacement_is_read_separately_from_historical_invocation(self):
        class RestartedUnit(DiscoveryRunner):
            def read_container_exec(self, unit):
                argv = self.unit_commands[unit]
                return result({'type': 'a(sasbttttuii)', 'data': [[argv[0], argv, False, START+20_000000, 410,
                               START+23_000000, 610, 42, 1, 0]]})

        case = report_with(scoped_log(invocation=OLD_INVOCATION))['dns_investigation']['cases'][0]
        for boot in (replica_selector(case)[1], B):
            with self.subTest(boot=boot):
                runner = RestartedUnit()
                runner.unit_commands[COMPETITOR] = runner.argv[:]
                runner.rows = [listed()]
                runner.created = '2026-12-10T10:00:21Z'
                runner.started = '2026-12-10T10:00:22Z'
                report = resolver.with_journal(resolver_report(runner, reference(case), target=None, boot=boot), case)
                fields = resolver.detail(report)
                self.assertEqual(UNIT, fields['Historical Compose service'])
                self.assertEqual(OLD_INVOCATION, fields['Historical invocation'])
                self.assertEqual(replica_selector(case)[1], fields['Historical boot'])
                self.assertEqual(UNIT, fields['Current service'])
                self.assertEqual(INVOCATION, fields['Current invocation'])
                self.assertEqual('Configured candidates', report['state'])
                self.assertEqual(51, report['pid'])
                self.assertEqual('192.0.2.51', report['nameservers'][0]['address'])
                self.assertEqual(OTHER, fields['Reporting container ID'])
                self.assertIn('could not be attributed', fields['Relation to journal report'])
                self.assertNotIn('verified_replica', report)
                self.assertNotIn('matched_compose_invocation', report)

    def test_historical_unit_does_not_use_current_configuration_of_a_competitor(self):
        case = report_with(scoped_log(invocation=OLD_INVOCATION))['dns_investigation']['cases'][0]
        runner = competing_units()
        runner.unit_commands[UNIT] = ['/usr/bin/dockerd']
        runner.rows = [listed()]
        report = resolver.with_journal(resolver_report(runner, reference(case), target=None), case)
        self.assertEqual(UNIT, resolver.detail(report)['Historical Compose service'])
        self.assertEqual('Unknown', report['state'])
        self.assertIn('current Compose configuration could not be verified', report['reason'])
        self.assertNotIn('nameservers', report)

    def test_historical_evidence_does_not_authorize_another_manually_selected_unit(self):
        valid_case = report_with(scoped_log())['dns_investigation']['cases'][0]
        wrong = resolver_report(competing_units(), reference(valid_case), target=COMPETITOR)
        self.assertIn('disagrees', wrong['reason'])

    def test_conflicting_associations_stay_uncertain(self):
        for conflict in (scoped_log(COMPETITOR, seconds=8), scoped_log(invocation=OLD_INVOCATION, seconds=8)):
            with self.subTest(conflict=conflict):
                case = report_with(conflict, scoped_log())['dns_investigation']['cases'][0]
                self.assertEqual('conflicting', invocation_selector(case))
                report = resolver_report(competing_units(), reference(case), target=None)
                self.assertIn('conflicting systemd invocations', report['reason'])
                self.assertNotIn('nameservers', report)
                self.assertNotIn('Historical Compose service', resolver.detail(resolver.with_journal(report, case)))
                self.assertNotIn('reporting_replica_gap', report)

    def test_daemon_invocation_untrusted_field_wrong_container_or_boot_do_not_narrow(self):
        for record in (scoped_log('docker.service'), scoped_log(identifier='1'*64), scoped_log(boot=B),
                       scoped_log(seconds=11), scoped_log(_SYSTEMD_INVOCATION_ID=None, INVOCATION_ID=INVOCATION),
                       scoped_log(_SYSTEMD_CGROUP=f'/system.slice/docker-{OTHER}.scope')):
            with self.subTest(record=record):
                case = report_with(record)['dns_investigation']['cases'][0]
                self.assertIsNone(invocation_selector(case))
                report = resolver_report(competing_units(), reference(case), target=None)
                self.assertIn('No retained invocation resolves them', report['reason'])

    def test_different_container_or_unreadable_unit_does_not_override_exact_journal_tie(self):
        case = report_with(scoped_log(COMPETITOR, identifier='1'*64, seconds=8), scoped_log())['dns_investigation']['cases'][0]
        runner = competing_units()
        runner.unit_commands['unreadable.service'] = None
        report = resolver_report(runner, reference(case), target=None)
        self.assertEqual(UNIT, report['unit'])
        self.assertEqual([UNIT, INVOCATION], report['matched_compose_invocation'])

    def test_earlier_retained_activity_outside_the_evidence_window_does_not_break_tie(self):
        report = docker_report()
        report.update(__REALTIME_TIMESTAMP=str(START+90_000000), __MONOTONIC_TIMESTAMP=str(90_000000))
        case = investigate(DNSRunner([scoped_log(), report]))['dns_investigation']['cases'][0]
        self.assertIsNone(invocation_selector(case))
        self.assertIn('Several loaded systemd units', resolver_report(competing_units(), reference(case), target=None)['reason'])


class ComposeInvocationUITests(unittest.IsolatedAsyncioTestCase):
    async def test_current_resolver_passes_the_retained_invocation_and_explains_the_match(self):
        from textual.widgets import Static
        from faultlens.textual_app import FaultlensApp, ResolverContextDialog

        data = report_with(scoped_log())
        case = data['dns_investigation']['cases'][0]
        expected = replica_selector(case)
        selected = {'state': 'Configured candidates', 'target': UNIT, 'captured_at': 'Now', 'scope': 'Current',
                    'reason': 'Fixture', 'verified_replica': list(expected), 'matched_compose_invocation': [UNIT, INVOCATION]}
        entry = next(row for row in workflow_entries(data, Settings()) if row.kind == 'dns_investigation')
        app = FaultlensApp(initial_collect=False)
        with patch('faultlens.ui_collection.collect_resolver_context', return_value=selected) as collect:
            async with app.run_test(size=(110, 36)) as pilot:
                app.open_entry(entry, data)
                await pilot.press('enter')
                await pilot.click('#resolver-context')
                self.assertIsInstance(app.screen, ResolverContextDialog)
                async with asyncio.timeout(4):
                    while app.screen.read_task is not None:
                        await pilot.pause(.01)
                collect.assert_awaited_once_with(None, replica=expected, invocation=f'{UNIT}:{INVOCATION}')
                result_text = str(app.screen.query_one('#resolver-result', Static).render())
                self.assertIn('journal and the loaded service agree', result_text)
                self.assertIn(INVOCATION, result_text)
