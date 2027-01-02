"""Synthetic cases for the investigation-wide hypothesis overview."""
import io
import json
import unittest

from faultlens.cli import main
from faultlens.commands import Result
from faultlens.journal import SERVICE_LIFECYCLE,UNIT_FAILURE_RESULT,UNIT_OOM_KILL,UNIT_STARTED
from faultlens.root_cause import MAX_CASES,original_records
from faultlens.workflows import collect
from tests.test_network_service_association import pressure
from tests.test_oom_association import INVOCATION,UNIT,records
from tests.test_problem_workflows import A,B,END,START,event,Runner
from tests.test_service_recovery import lifecycle
from tests.test_storage_association import error,task


class OverviewRunner(Runner):
    def read_journal_window(self,start,end,*,boot_id=None,query=None,system=False):
        rows=self.rows
        if query=='systemd_events':
            rows=[row for row in rows if row.get('MESSAGE_ID') in {*SERVICE_LIFECYCLE,UNIT_OOM_KILL}]
        elif query=='kernel_warnings':
            rows=[row for row in rows if row.get('_TRANSPORT')=='kernel']
        return Result('completed','\n'.join(map(json.dumps,rows)),0)


def case_rows(*,network_invocation=INVOCATION,service_boot=A):
    socket=pressure(unit=UNIT,boot=service_boot,invocation=network_invocation,mono=62_500_000)
    failed=lifecycle(UNIT_FAILURE_RESULT,63,unit=UNIT,boot=service_boot,invocation=INVOCATION)
    started=lifecycle(UNIT_STARTED,64,unit=UNIT,boot=service_boot,invocation='a'*32,job='done')
    return [*records(),socket,failed,started,error(),task()]


def assess(rows):
    return collect(OverviewRunner(rows),mode='period',since_us=START,until_us=END)


class RootCauseOverviewTests(unittest.TestCase):
    def test_competing_service_explanations_keep_oom_network_and_recovery_distinct(self):
        report=assess(case_rows())
        self.assertEqual('Unknown',report['root_cause'])
        overview=report['root_cause_overview']
        service,storage=overview['cases']
        self.assertEqual(UNIT,service['component'])
        oom,network,alternative=service['hypotheses']
        self.assertEqual(['Supported relationship','Supported relationship','Open alternative'],
                         [row['assessment'] for row in (oom,network,alternative)])
        self.assertTrue(oom['supports'])
        self.assertTrue(network['supports'])
        self.assertTrue(all(row['missing'] and row['next_step'] for row in service['hypotheses']))
        self.assertEqual([],network['weakens'])
        self.assertEqual('start_observed',service['recovery']['status'])
        self.assertIn('unverified',service['recovery']['reason'])
        self.assertEqual('dm-0',storage['component'])
        self.assertEqual('Supported relationship',storage['hypotheses'][0]['assessment'])
        matched=original_records(report,oom)
        self.assertEqual(1,sum('Killed process' in row['message'] for row in matched))
        self.assertTrue(any('No buffer space' in row['message'] for row in original_records(report,network)))
        self.assertEqual(2,len(original_records(report,service['recovery'])))

    def test_other_invocation_is_weakening_evidence_not_missing_evidence(self):
        service=assess(case_rows(network_invocation='b'*32))['root_cause_overview']['cases'][0]
        network=next(row for row in service['hypotheses'] if row['title'].startswith('Socket'))
        self.assertEqual('Uncertain',network['assessment'])
        self.assertEqual([],network['supports'])
        self.assertIn('different invocation',network['weakens'][0])
        self.assertTrue(network['missing'])

    def test_boot_boundaries_keep_oom_and_service_separate(self):
        overview=assess(case_rows(service_boot=B))['root_cause_overview']
        service=next(case for case in overview['cases'] if case['boot_id']==B)
        oom=next(row for row in service['hypotheses'] if row['title'].startswith('OOM'))
        self.assertEqual('Unknown',oom['assessment'])
        self.assertEqual([],oom['supports'])
        self.assertEqual([],oom['weakens'])
        self.assertTrue(any(case['boot_id']==A for case in overview['cases']))

    def test_healthy_and_unavailable_evidence_do_not_create_hypotheses(self):
        for runner in (OverviewRunner([]),Runner([])):
            if type(runner) is Runner:
                runner.fail={None,'kernel_warnings','systemd_events','resolver_events','raid_events','backup_events'}
            report=collect(runner,mode='period',since_us=START,until_us=END)
            overview=report['root_cause_overview']
            self.assertEqual('insufficient_evidence',overview['state'])
            self.assertEqual([],overview['cases'])
            self.assertEqual('Unknown',overview['cause'])
            self.assertEqual(type(runner) is Runner,bool(overview['source_gaps']))

    def test_dependency_job_has_its_own_support_and_does_not_prove_cause(self):
        from faultlens.journal import UNIT_START_FAILED

        report=assess([lifecycle(UNIT_START_FAILED,10,job='dependency')])
        case,=report['root_cause_overview']['cases']
        dependency=case['hypotheses'][0]
        self.assertIn('dependency',dependency['title'])
        self.assertEqual('Supported relationship',dependency['assessment'])
        self.assertIn('JOB_RESULT=dependency',dependency['supports'][0])
        self.assertEqual('Unknown',report['root_cause'])

    def test_overview_limit_keeps_original_findings(self):
        rows=[lifecycle(UNIT_FAILURE_RESULT,index,unit=f'worker{index}.service')
              for index in range(1,MAX_CASES+3)]
        report=assess(rows)
        self.assertEqual(len(rows),len(report['investigations'][0]['findings']))
        self.assertEqual(MAX_CASES,len(report['root_cause_overview']['cases']))
        self.assertTrue(report['root_cause_overview']['case_limit_reached'])

    def test_cli_renders_support_weakness_and_missing_separately(self):
        output=io.StringIO()
        self.assertEqual(0,main(['investigate','--since-us',str(START),'--until-us',str(END)],
            runner=OverviewRunner(case_rows(network_invocation='b'*32)),stdout=output))
        for text in ('Root cause overview','Supporting evidence','Weakening evidence','Missing evidence','Next check'):
            self.assertIn(text,output.getvalue())


class DecisionFlowTests(unittest.TestCase):
    def test_newest_cross_boot_case_survives_the_case_cap(self):
        rows = [lifecycle(UNIT_FAILURE_RESULT, index + 1, unit=f'older{index}.service', boot=A)
                for index in range(MAX_CASES)]
        rows.append(lifecycle(UNIT_FAILURE_RESULT, 35, unit='latest.service', boot=B))
        result = assess(rows)['root_cause_overview']
        self.assertTrue(result['case_limit_reached'])
        self.assertEqual('latest.service', result['cases'][0]['component'])

    def test_documented_package_and_firewall_changes_reach_the_first_check(self):
        from faultlens.root_cause import first_check
        from faultlens.workflows import story
        from tests.test_package_history import HISTORY, TERMINAL, PackageLogs, apt, terminal, assess as package_report
        from tests.test_firewall_changes import assess as firewall_report, connection, monitor, timeout, CHANGE, PACKET, DROP, SERVICE
        from tests.test_service_recovery import FAILED

        package = package_report([lifecycle(UNIT_FAILURE_RESULT, 20, unit='backend.service', invocation=FAILED)],
            PackageLogs({HISTORY[0]: apt('Upgrade: worker:amd64 (1, 2)'),
                         TERMINAL[0]: terminal('Setting up worker (2) ...\n'
                                               'Job for backend.service failed because the control process exited.') }))
        firewall, _ = firewall_report([lifecycle(UNIT_FAILURE_RESULT, 25, unit=SERVICE, invocation=FAILED)],
            [connection(), monitor(CHANGE, 5), monitor(PACKET, 9), monitor(DROP, 10), timeout()],
            boot_id=A, system_journal=True)
        for report, expected, minimum in ((package, 'upgrade', 1), (firewall, 'nftables', 6)):
            with self.subTest(change=expected):
                case, candidate = first_check(report)
                self.assertIn(expected, candidate['title'])
                self.assertEqual('Supported sequence', candidate['assessment'])
                self.assertIn(candidate, case['hypotheses'])
                self.assertEqual(candidate['next_step'], story(report)['next'])
                self.assertGreaterEqual(len(original_records(report, candidate)), minimum)
                self.assertEqual('Unknown', report['root_cause'])
        self.assertIn('Related log evidence', first_check(package)[1]['change_evidence'])

    def test_similar_change_with_different_failure_cursor_cannot_join_the_case(self):
        from faultlens.root_cause import build

        report = assess([lifecycle(UNIT_FAILURE_RESULT, 20, unit=UNIT)])
        ref = report['investigations'][0]['findings'][0]['evidence'][0]
        wrong = {**ref, 'cursor_sha256': 'f' * 64}
        report['system_changes']['rows'] = [{'assessment': 'Supported sequence', 'category': 'Package action',
                                            'failure': {'reference': wrong}, 'change': 'upgrade',
                                            'component': 'worker', 'reason': 'Unrelated match',
                                            'missing': 'Failure identity', 'boot_id': A}]
        cases = build(report)['cases']
        self.assertFalse(any(row['assessment'] == 'Supported sequence' for row in cases[0]['hypotheses']))
