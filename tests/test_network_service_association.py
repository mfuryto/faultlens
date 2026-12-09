"""Synthetic evidence for a network-pressure association, never a cause verdict."""
import errno
import io
import json
import unittest
from unittest.mock import patch

from faultlens.cli import main
from faultlens.evidence_links import resolve
from faultlens.commands import CommandRunner,Result
from faultlens.journal import SERVICE_LIFECYCLE,UNIT_FAILURE_RESULT
from faultlens.network_service_association import attach
from faultlens.presentation import finding_view
from faultlens.workflows import collect
from tests.test_problem_workflows import A,B,END,START,event
from tests.test_service_recovery import FAILED,UNIT,LifecycleRunner,lifecycle


def pressure(*,unit=UNIT,boot=A,invocation=FAILED,mono=8_000_000,
             message='sendmsg: No buffer space available',number=str(errno.ENOBUFS)):
    row=event(boot,8,mono,message)
    row.update(_TRANSPORT='journal',_SYSTEMD_UNIT=unit,_SYSTEMD_INVOCATION_ID=invocation,
               ERRNO=number,MESSAGE_ID='0'*32)
    return row


def failure():
    return lifecycle(UNIT_FAILURE_RESULT,10,invocation=FAILED)


class PressureRunner(LifecycleRunner):
    def read_journal_window(self,start,end,*,query=None,**options):
        if query is None:
            rows=self.rows
        elif query=='systemd_events':
            rows=[row for row in self.rows if row.get('MESSAGE_ID') in SERVICE_LIFECYCLE]
        else:
            rows=[row for row in self.rows if row.get('_TRANSPORT')=='kernel']
        return Result('completed','\n'.join(json.dumps(row) for row in rows),0)


def assess(pressure_records):
    report=collect(PressureRunner([*pressure_records,failure()]),mode='period',since_us=START,until_us=END)
    child=next(item for item in report['investigations'] if item['selected_boot']['boot_id']==A)
    finding=next(item for item in child['findings'] if item['rule_id']=='systemd.service_failed')
    return report,child,finding


class NetworkServiceAssociationTests(unittest.TestCase):
    def test_exact_preceding_invocation_supports_observation_and_keeps_original(self):
        source=pressure()
        report,child,finding=assess([source])
        link=finding['network_service_association']
        self.assertEqual(('supported',UNIT,FAILED),(link['status'],link['unit'],link['invocation_id']))
        self.assertEqual('Unknown',report['root_cause'])
        self.assertEqual('Unknown',finding['cause_confidence'])
        self.assertIn('does not establish why',finding_view(finding)['What it means'])
        reference=resolve(child,finding)['References'][-1]['Retained source evidence'][0]['Original evidence']
        self.assertEqual(source['MESSAGE'],reference['message'])
        self.assertEqual(errno.ENOBUFS,reference['metadata']['reported_errno'])

    def test_other_invocation_and_tied_or_later_errors_are_uncertain(self):
        for row in (pressure(invocation='a'*32),pressure(mono=10_000_000),pressure(mono=11_000_000)):
            with self.subTest(row=row):
                _,_,finding=assess([row])
                self.assertEqual('uncertain',finding['network_service_association']['status'])

    def test_other_boot_other_service_and_misleading_errors_are_not_linked(self):
        for row in (pressure(boot=B),pressure(unit='unrelated.service'),
                    pressure(message='write: No buffer space available'),
                    pressure(number=str(errno.EIO)),pressure(number=[str(errno.ENOBUFS)])):
            with self.subTest(row=row):
                _,_,finding=assess([row])
                link=finding['network_service_association']
                self.assertEqual('unknown',link['status'])
                self.assertEqual([],link['evidence'])

    def test_kernel_queue_report_remains_unattributed(self):
        row=event(A,8,8_000_000,'request_sock_TCP: Possible SYN flooding on port 192.0.2.1:443. Sending cookies.')
        _,_,finding=assess([row])
        link=finding['network_service_association']
        self.assertEqual('uncertain',link['status'])
        self.assertEqual(1,len(link['evidence']))
        self.assertIn('do not identify',link['reason'])

    def test_recorded_overlap_is_context_but_traffic_growth_and_current_snapshot_are_not(self):
        _,child,finding=assess([])
        digest='f'*64
        sample={'sample_index':1,'timestamp_s':START//1000000+11,'interval_s':2,'since_boot':False}
        child['atop']={'samples':[sample],'output_sha256':digest}
        child['current']={'network':{'attack_assessment':'Unknown','state':'available','findings':[{'rule_id':'network.pressure'}]}}
        ref={'sample_index':1,'output_sha256':digest,'series':['protocol','namespace','tcp_retransmitted_segments']}
        child['security_analysis']={'findings':[{'rule_id':'security.historical_traffic_anomaly','evidence':[ref]}]}
        attach(child,())
        link=finding['network_service_association']
        self.assertEqual('uncertain',link['status'])
        self.assertEqual([],link['evidence'])
        self.assertIs(sample,resolve(child,finding)['References'][-1]['Retained source evidence'][0]['Original evidence'])
        ref['series'][-1]='received_bytes'
        attach(child,())
        self.assertEqual('unknown',finding['network_service_association']['status'])

    def test_native_query_keeps_errno_and_old_errors_do_not_match(self):
        with patch('faultlens.commands.trusted_tool',return_value='/usr/bin/journalctl'),patch(
                'faultlens.commands._capture',return_value=Result('completed','',0)) as capture:
            CommandRunner().read_journal_window(START,END)
        fields=next(arg.split('=',1)[1].split(',') for arg in capture.call_args.args[0]
                    if arg.startswith('--output-fields='))
        self.assertIn('ERRNO',fields)
        aged=failure()
        aged['__MONOTONIC_TIMESTAMP']='80000000'
        child,=collect(PressureRunner([pressure(),aged]),mode='period',since_us=START,until_us=END)['investigations']
        finding,=child['findings']
        self.assertEqual('unknown',finding['network_service_association']['status'])

    def test_cli_explains_network_association_separately_from_cause(self):
        output=io.StringIO()
        self.assertEqual(0,main(['investigate','--since-us',str(START),'--until-us',str(END)],
            runner=PressureRunner([pressure(),failure()]),stdout=output))
        self.assertIn('Network pressure association: supported',' '.join(output.getvalue().split()))
        self.assertIn('Underlying cause: Unknown',output.getvalue())
