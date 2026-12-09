"""Systemd recovery associations use only synthetic boot-local manager evidence."""
import io
import unittest
from unittest.mock import patch

from faultlens.cli import main
from faultlens.commands import CommandRunner,Result
from faultlens.evidence_links import resolve
from faultlens.journal import (UNIT_FAILURE_RESULT,UNIT_RESTART_SCHEDULED,UNIT_STARTED,
    UNIT_START_FAILED,UNIT_STARTING,UNIT_STOPPED)
from faultlens.presentation import finding_groups,finding_view
from faultlens.workflows import collect
from tests.test_problem_workflows import A,B,END,START,Runner,event

UNIT='worker.service'
FAILED='c'*32
STARTED='d'*32


def lifecycle(message_id,offset,*,unit=UNIT,boot=A,invocation=None,monotonic=None,job=None,uid='0'):
    row=event(boot,offset,monotonic if monotonic is not None else offset*1000000,'Synthetic lifecycle report')
    row.update(_TRANSPORT='journal',_COMM='systemd',_PID='1',_UID=uid,
               MESSAGE_ID=message_id,UNIT=unit,_SYSTEMD_UNIT='init.scope',_SYSTEMD_INVOCATION_ID='e'*32)
    if invocation is not None:
        row['INVOCATION_ID']=invocation
    if job is not None:
        row['JOB_RESULT']=job
    return row


class LifecycleRunner(Runner):
    def read_journal_window(self,start,end,*,query=None,**options):
        import json
        rows=[row for row in self.rows if (query=='systemd_events' or
             query is None and row['MESSAGE_ID'] in {UNIT_START_FAILED,UNIT_FAILURE_RESULT})
             and (start is None or int(row['__REALTIME_TIMESTAMP'])>=start)
             and (end is None or int(row['__REALTIME_TIMESTAMP'])<=end)]
        return Result('completed','\n'.join(map(json.dumps,rows)),0)


def full_sequence():
    return [lifecycle(UNIT_FAILURE_RESULT,10,invocation=FAILED),
            lifecycle(UNIT_RESTART_SCHEDULED,11,invocation=FAILED),
            lifecycle(UNIT_STARTING,12,invocation=STARTED),
            lifecycle(UNIT_STARTED,13,invocation=STARTED,job='done')]


def assess(rows):
    report=collect(LifecycleRunner(rows),mode='period',since_us=START,until_us=END)
    child=next(item for item in report['investigations'] if item['selected_boot']['boot_id']==A)
    finding=child['findings'][0]
    return report,child,finding


class ServiceRecoveryTests(unittest.TestCase):
    def test_later_start_links_originals_but_leaves_sustained_recovery_unverified(self):
        report,child,finding=assess(full_sequence())
        recovery=finding['service_recovery']
        self.assertEqual('start_observed',recovery['status'])
        self.assertEqual('scheduled',recovery['restart_status'])
        self.assertTrue(recovery['start_attempt_observed'])
        self.assertEqual((FAILED,STARTED),(recovery['failure_invocation_id'],recovery['start_invocation_id']))
        original=resolve(child,finding)['References']
        self.assertEqual(4,len(original))
        self.assertTrue(all(item['Retained source evidence'] for item in original))
        self.assertEqual('Unknown',report['root_cause'])
        self.assertIn('application availability remain unverified',finding_view(finding)['What it means'])

    def test_schedule_without_success_and_unrelated_starts_leave_recovery_unknown(self):
        rows=full_sequence()[:-1]
        rows.extend([lifecycle(UNIT_STARTED,13,unit='other.service'),
                     lifecycle(UNIT_STARTED,14,boot=B),
                     lifecycle(UNIT_STARTED,15,uid='1000')])
        recovery=assess(rows)[2]['service_recovery']
        self.assertEqual('unknown',recovery['status'])
        self.assertEqual('scheduled',recovery['restart_status'])
        self.assertIn('No successful start',recovery['reason'])

    def test_ties_conflicts_and_later_failure_or_stop_do_not_show_recovery(self):
        inconsistent=lifecycle(UNIT_STARTED,13,invocation='a'*32,job='done')
        tied=lifecycle(UNIT_STARTED,13,invocation=STARTED,monotonic=12_000_000)
        bad_result=lifecycle(UNIT_STARTED,13,invocation=STARTED,job='failed')
        same_invocation=lifecycle(UNIT_STARTED,13,invocation=FAILED)
        reasons=(('invocation',full_sequence()[:-1]+[inconsistent]),
                 ('timestamp',full_sequence()[:-1]+[tied]),
                 ('job result',full_sequence()[:-1]+[bad_result]),
                 ('invocation',full_sequence()[:-1]+[same_invocation]),
                 ('another failure',full_sequence()+[lifecycle(UNIT_FAILURE_RESULT,14)]),
                 ('stop',full_sequence()+[lifecycle(UNIT_STOPPED,14)]))
        for word,rows in reasons:
            with self.subTest(word=word):
                recovery=assess(rows)[2]['service_recovery']
                self.assertEqual('uncertain',recovery['status'])
                self.assertIn(word,recovery['reason'])

    def test_new_attempt_owns_its_own_later_success(self):
        failed_retry=lifecycle(UNIT_START_FAILED,12,invocation=STARTED,job='failed')
        rows=full_sequence()[:2]+[failed_retry,lifecycle(UNIT_STARTED,13,invocation='a'*32)]
        _,child,failure=assess(rows)
        self.assertEqual('uncertain',failure['service_recovery']['status'])
        self.assertEqual('start_observed',child['findings'][1]['service_recovery']['status'])
        self.assertEqual('not_observed',child['findings'][1]['service_recovery']['restart_status'])

    def test_missing_unit_does_not_inherit_a_nearby_services_start(self):
        rows=full_sequence()
        del rows[0]['UNIT']
        rows[0]['MESSAGE_ID']=UNIT_START_FAILED
        _,_,failure=assess(rows)
        self.assertNotIn('service_recovery',failure)
        self.assertIn('Service recovery is unknown',finding_view(failure)['What it means'])

    def test_grouped_view_preserves_distinct_failed_services(self):
        rows=[lifecycle(UNIT_START_FAILED,1),lifecycle(UNIT_START_FAILED,2,unit='unrelated.service')]
        _,child,_=assess(rows)
        groups=finding_groups(child)
        self.assertEqual({UNIT,'unrelated.service'},
                         {finding['service_recovery']['unit'] for finding,_,_ in groups})
        self.assertTrue(all(count==1 for _,count,_ in groups))

    def test_native_search_and_readable_cli_expose_lifecycle(self):
        with patch('faultlens.commands.trusted_tool',return_value='/usr/bin/journalctl'),patch(
                'faultlens.commands._capture',return_value=Result('completed','',0)) as capture:
            CommandRunner().read_journal_window(START,END,boot_id=A,query='systemd_events')
        args=capture.call_args.args[0]
        self.assertIn('--boot='+A,args)
        self.assertIn('--lines=501',args)
        for message_id in (UNIT_STARTED,UNIT_RESTART_SCHEDULED,UNIT_FAILURE_RESULT,UNIT_STOPPED):
            self.assertIn('MESSAGE_ID='+message_id,args)
        text=io.StringIO()
        self.assertEqual(0,main(['investigate','--since-us',str(START),'--until-us',str(END)],
            runner=LifecycleRunner(full_sequence()),stdout=text))
        self.assertIn('Restart scheduled',text.getvalue())
        self.assertIn('Sustained recovery',text.getvalue())
