"""Synthetic, boot-local storage device and blocked-task relationships."""
import io
import json
import unittest
from unittest.mock import patch

from faultlens.cli import main
from faultlens.commands import CommandRunner, Result
from faultlens.evidence_links import resolve
from faultlens.journal import entries, evidence_record
from faultlens.presentation import finding_view
from faultlens.workflows import collect
from tests.test_problem_workflows import A, B, END, START, Runner, event


def error(device='dm-0', *, block_id='b253:0', identity=A, mono=65_000_000):
    row=event(identity,65,mono,f'Buffer I/O error on dev {device}, logical block 1')
    if block_id is not None:
        row['_KERNEL_DEVICE']=block_id
    return row


def task(name='worker', *, block_id='b253:0', identity=A, mono=80_000_000, io_wait=True):
    wait=' in I/O wait' if io_wait else ''
    row=event(identity,80,mono,f'INFO: task {name}:42 blocked{wait} for more than 60 seconds.')
    if block_id is not None:
        row['_KERNEL_DEVICE']=block_id
    return row


def assess(rows):
    report=collect(Runner(rows),mode='period',since_us=START,until_us=END)
    child=next(row for row in report['investigations'] if row['selected_boot']['boot_id']==A)
    findings={item['rule_id']:item for item in child['findings']}
    return report,child,findings


class StorageAssociationTests(unittest.TestCase):
    def test_same_boot_block_device_and_preceding_error_support_link(self):
        source=error()
        report,child,findings=assess([source,task()])
        blocked=findings['kernel.hung_task']
        association=blocked['storage_association']
        self.assertEqual('supported',association['status'])
        self.assertTrue(association['kernel_reported_io_wait'])
        self.assertEqual({'name':'dm-0','block_id':'b253:0'},association['device'])
        self.assertEqual(association['device'],findings['kernel.io_error']['storage_device'])
        self.assertIn('dm-0 / b253:0',finding_view(blocked)['What it means'])
        self.assertEqual('Unknown',report['root_cause'])
        self.assertEqual('Unknown',blocked['cause_confidence'])
        self.assertEqual(1,len(association['evidence']))
        original=resolve(child,blocked)['References'][-1]['Retained source evidence'][0]
        self.assertEqual(source['MESSAGE'],original['Original evidence']['message'])
        duplicate=next(item for item in child['event_search']['queries'][0]['findings']
                       if item['rule_id']=='kernel.hung_task')
        self.assertEqual(association,duplicate['storage_association'])

    def test_only_jbd2_name_is_possible_and_conflicting_ids_stay_unresolved(self):
        _,_,findings=assess([error(),task('jbd2/dm-0-8',block_id=None,io_wait=False)])
        association=findings['kernel.hung_task']['storage_association']
        self.assertEqual('possible',association['status'])
        self.assertEqual({'name':'dm-0','block_id':None},association['device'])
        self.assertFalse(association['kernel_reported_io_wait'])

        _,_,findings=assess([error(),task('jbd2/dm-0-8',block_id='b253:2')])
        association=findings['kernel.hung_task']['storage_association']
        self.assertEqual('uncertain',association['status'])
        self.assertTrue(association['device_conflict'])
        self.assertEqual(1,len(association['evidence']))

    def test_nearby_unrelated_error_creates_no_device_link(self):
        _,_,findings=assess([error('nvme0n1',block_id='b259:0'),task('worker',block_id=None)])
        association=findings['kernel.hung_task']['storage_association']
        self.assertEqual('uncertain',association['status'])
        self.assertEqual({'name':None,'block_id':None},association['device'])
        self.assertEqual([],association['evidence'])

    def test_cross_boot_later_and_old_errors_do_not_link(self):
        for item in (error(identity=B),error(mono=81_000_000),error(mono=19_999_999)):
            with self.subTest(record=item):
                _,_,findings=assess([item,task()])
                association=findings['kernel.hung_task']['storage_association']
                self.assertEqual('unknown',association['status'])
                self.assertEqual([],association['evidence'])

    def test_tied_receipt_ticks_do_not_establish_precedence(self):
        _,_,findings=assess([error(mono=80_000_000),task()])
        self.assertEqual('possible',findings['kernel.hung_task']['storage_association']['status'])

    def test_native_field_is_requested_and_non_block_or_forged_metadata_is_ignored(self):
        with patch('faultlens.commands.trusted_tool',return_value='/usr/bin/journalctl'),patch(
                'faultlens.commands._capture',return_value=Result('completed','',0)) as capture:
            CommandRunner().read_journal_window(START,END)
        fields=next(arg.split('=',1)[1].split(',') for arg in capture.call_args.args[0]
                    if arg.startswith('--output-fields='))
        self.assertIn('_KERNEL_DEVICE',fields)
        for value,transport in (('b253:0','journal'),('c253:0','kernel'),('b4096:0','kernel'),
                                ('b253:1048576','kernel'),(['b253:0'],'kernel')):
            row=task(block_id=value)
            row['_TRANSPORT']=transport
            entry,=entries(json.dumps(row),A)[0]
            self.assertNotIn('kernel_device',evidence_record(entry)['metadata'])

    def test_association_cap_preserves_unprocessed_task_findings(self):
        from faultlens.storage_association import MAX_TASKS

        rows=[]
        for offset in range(1,MAX_TASKS+3):
            row=task(mono=offset*1000000)
            row.update(__CURSOR='s=storage-'+str(offset))
            rows.append(row)
        report=collect(Runner(rows),mode='period',since_us=START,until_us=END)
        child,=report['investigations']
        self.assertTrue(child['storage_associations_truncated'])
        self.assertEqual(len(rows),len(child['findings']))
        self.assertEqual(MAX_TASKS,sum('storage_association' in item for item in child['findings']))

    def test_cli_explains_matched_device_without_showing_task_name_from_metadata(self):
        output=io.StringIO()
        self.assertEqual(0,main(['investigate','--since-us',str(START),'--until-us',str(END)],
            runner=Runner([error(),task()]),stdout=output))
        self.assertIn('Reported device: dm-0 / b253:0',output.getvalue())
        self.assertIn('Storage association: supported',output.getvalue())
