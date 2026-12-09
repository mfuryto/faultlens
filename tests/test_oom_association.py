"""Synthetic victim identification across retained journal sources."""
import io
import json
import unittest

from faultlens.cli import main
from faultlens.commands import Result
from faultlens.evidence_links import resolve
from faultlens.journal import UNIT_OOM_KILL
from faultlens.presentation import finding_view
from faultlens.workflows import collect
from tests.test_problem_workflows import A, B, END, START, Runner, event

UNIT='worker@one.service'
INVOCATION='c'*32


def records():
    sender=event(offset=59,mono=59_000_000,message='Synthetic earlier worker message')
    sender.update(_TRANSPORT='journal',_PID='42',_SYSTEMD_UNIT=UNIT,_SYSTEMD_INVOCATION_ID=INVOCATION)
    victim=event(offset=60,mono=60_000_000,message=(
        'oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=/,mems_allowed=0,'
        f'oom_memcg=/system.slice/limiting.service,task_memcg=/system.slice/{UNIT},task=worker,pid=42,uid=1000'))
    kill=event(offset=61,mono=61_000_000)
    report=event(offset=62,mono=62_000_000,message='Synthetic manager notification')
    report.update(_TRANSPORT='journal',_PID='1',_COMM='systemd',_UID='0',MESSAGE_ID=UNIT_OOM_KILL,
                  UNIT=UNIT,INVOCATION_ID=INVOCATION,_SYSTEMD_UNIT='init.scope',_SYSTEMD_INVOCATION_ID='d'*32)
    return sender,victim,kill,report


class OomRunner(Runner):
    manager_in_tail=True

    def read_journal_window(self,start,end,*,boot_id=None,query=None,system=False):
        rows=self.rows
        if query=='systemd_events':
            rows=[row for row in rows if row.get('MESSAGE_ID')==UNIT_OOM_KILL]
        elif query=='kernel_warnings':
            rows=[row for row in rows if row.get('_TRANSPORT')=='kernel' and row['MESSAGE'].startswith('Out of memory:')]
        elif not self.manager_in_tail:
            rows=[row for row in rows if row.get('MESSAGE_ID')!=UNIT_OOM_KILL]
        return Result('completed','\n'.join(map(json.dumps,rows)),0)


class OomAssociationTests(unittest.TestCase):
    def findings(self, rows):
        runner=OomRunner(rows)
        runner.manager_in_tail=False
        report=collect(runner,mode='period',since_us=START,until_us=END)
        child=next(child for child in report['investigations'] if child['selected_boot']['boot_id']==A)
        finding=next(item for item in child['findings'] if item['rule_id']=='kernel.oom')
        self.assertEqual('Unknown',report['root_cause'])
        return child,finding,finding['oom_association']

    def test_supported_service_and_invocation_use_victim_not_limiting_cgroup_or_manager(self):
        child,finding,association=self.findings(records())
        self.assertEqual(('supported','supported',UNIT,INVOCATION,42),
            tuple(association[key] for key in ('service_status','invocation_status','unit','invocation_id','victim_pid')))
        self.assertIn('Invocation supported',finding_view(finding)['What it means'])
        references=resolve(child,finding)['References']
        self.assertEqual(4,len(references))
        self.assertTrue(all(link['Retained source evidence'] for link in references))
        self.assertEqual('systemd_events',association['evidence'][-1]['query'])
        duplicate,=child['event_search']['queries'][0]['findings']
        self.assertEqual(association,duplicate['oom_association'])

    def test_temporal_proximity_and_cross_boot_reports_do_not_assign_service(self):
        sender,victim,kill,manager=records()
        victim['_BOOT_ID']=B
        _,_,association=self.findings([sender,victim,kill,manager])
        self.assertEqual(('uncertain','unknown',None),
            tuple(association[key] for key in ('service_status','invocation_status','unit')))

    def test_single_invocation_source_is_possible_and_conflicts_leave_it_unassigned(self):
        sender,victim,kill,manager=records()
        _,_,sample=self.findings([sender,victim,kill])
        self.assertEqual('possible',sample['invocation_status'])
        manager['INVOCATION_ID']='e'*32
        _,_,sample=self.findings([sender,victim,kill,manager])
        self.assertEqual('supported',sample['service_status'])
        self.assertEqual('uncertain',sample['invocation_status'])
        self.assertIsNone(sample['invocation_id'])

    def test_unprivileged_manager_claim_does_not_corroborate_invocation(self):
        sender,victim,kill,manager=records()
        manager['_UID']='1000'
        _,_,sample=self.findings([sender,victim,kill,manager])
        self.assertEqual('supported',sample['service_status'])
        self.assertEqual('possible',sample['invocation_status'])
        self.assertFalse(any(link['query']=='systemd_events' for link in sample['evidence']))

    def test_repeated_victim_pid_does_not_inherit_prior_identity(self):
        sender,victim,kill,manager=records()
        other=event(offset=63,mono=63_000_000)
        _,_,sample=self.findings([sender,victim,kill,manager,other])
        self.assertEqual('uncertain',sample['service_status'])
        self.assertIsNone(sample['unit'])

    def test_association_budget_leaves_extra_oom_findings_available(self):
        from faultlens.oom_association import MAX_ASSOCIATIONS

        rows=[event(offset=i,mono=i*1000000) for i in range(1,MAX_ASSOCIATIONS+3)]
        child,=collect(OomRunner(rows),mode='period',since_us=START,until_us=END)['investigations']
        self.assertTrue(child['oom_associations_truncated'])
        self.assertEqual(len(rows),len(child['findings']))
        self.assertEqual(MAX_ASSOCIATIONS,sum('oom_association' in item for item in child['findings']))

    def test_readable_cli_shows_association(self):
        output=io.StringIO()
        self.assertEqual(0,main(['investigate','--since-us',str(START),'--until-us',str(END)],
                                runner=OomRunner(records()),stdout=output))
        self.assertIn('Service supported ('+UNIT+')',output.getvalue())
