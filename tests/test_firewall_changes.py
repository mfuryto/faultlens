"""Regression coverage for retained firewall rules, verdicts and SSH evidence."""
import json
import unittest
from unittest.mock import patch

from faultlens.commands import CommandRunner, Result
from faultlens.configuration_history import AUDIT_PATHS
from faultlens.firewall_changes import MAX_RECORDS
from faultlens.journal import UNIT_FAILURE_RESULT
from faultlens.system_changes import original_records
from faultlens.workflows import collect
from tests.test_configuration_history import HistoryLogs
from tests.test_problem_workflows import A, B, START, END, Runner, event
from tests.test_service_recovery import FAILED, STARTED, lifecycle

SERVICE = 'ssh.service'
RULE = 'ip saddr 192.0.2.5 tcp dport 2222 drop # handle 17'
CHANGE = 'add rule inet filter input '+RULE
PACKET = ('trace id deadbeef inet filter input packet: iif "eth0" ip saddr 192.0.2.5 '
          'ip daddr 198.51.100.7 tcp sport 54321 tcp dport 2222 tcp flags == ack')
DROP = 'trace id deadbeef inet filter input rule '+RULE+' (verdict drop)'
BLOCK = '[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.5 DST=198.51.100.7 PROTO=TCP SPT=54321 DPT=2222'


def monitor(message, offset, *, boot=A, invocation=STARTED, exe='/usr/sbin/nft', mono=None):
    row = event(boot, offset, offset*1_000_000 if mono is None else mono, message)
    row.update(_TRANSPORT='stdout', _COMM='nft', _EXE=exe, _UID='0', _PID='400',
               _SYSTEMD_UNIT='nft-monitor.service', _SYSTEMD_INVOCATION_ID=invocation)
    return row


def ssh(message, offset, *, invocation=FAILED, pid='250'):
    row = event(A, offset, offset*1_000_000, message)
    row.update(_TRANSPORT='syslog', _COMM='sshd', _UID='0', _PID=pid,
               _SYSTEMD_UNIT=SERVICE, _SYSTEMD_INVOCATION_ID=invocation)
    return row


def connection():
    return ssh('Connection from 192.0.2.5 port 54321 on 198.51.100.7 port 2222', 1)


def timeout(**opts):
    return ssh('Timeout, client not responding from user demo 192.0.2.5 port 54321', 20, **opts)


class ChangeRunner(Runner):
    def __init__(self, records, firewall):
        super().__init__(records)
        self.firewall = firewall
        self.history_requests = []

    def read_firewall_history(self, since, until, *, boot_id=None, system=False):
        self.history_requests.append((since, until, boot_id, system))
        return Result('completed', '\n'.join(json.dumps(row) for row in self.firewall
                                             if boot_id is None or row['_BOOT_ID'] == boot_id), 0)


def assess(records=(), firewall=(), logs=None, **options):
    runner = ChangeRunner(records, firewall)
    report = collect(runner, sources=logs or HistoryLogs(), mode='period',
                     since_us=START, until_us=END, **options)
    return report, runner


def changes(report):
    return [row for row in report['system_changes']['rows'] if row['category'].startswith('Firewall')]


class FirewallChangesTests(unittest.TestCase):
    def test_rule_drop_exact_ssh_flow_and_later_same_invocation_failure(self):
        failure = lifecycle(UNIT_FAILURE_RESULT, 25, unit=SERVICE, invocation=FAILED)
        report, runner = assess([failure], [connection(), monitor(CHANGE, 5), monitor(PACKET, 9),
                                            monitor(DROP, 10), timeout()], boot_id=A, system_journal=True)
        row, = changes(report)
        self.assertEqual('Supported sequence', row['assessment'])
        self.assertEqual(('192.0.2.5', 54321, '198.51.100.7', 2222), row['packet'])
        self.assertEqual(SERVICE, row['service'])
        self.assertIn('reported a timeout', row['reason'])
        self.assertIn('caused', row['missing'])
        self.assertEqual(6, len(original_records(report, row)))
        self.assertEqual([(START, END, A, True)], runner.history_requests)
        self.assertEqual('Unknown', report['root_cause'])

    def test_same_time_wrong_rule_boot_monitor_or_intervening_mutation_is_uncertain(self):
        for trace in ([monitor(DROP.replace('handle 17','handle 18'),10)],
                      [monitor(DROP.replace(' tcp dport 2222',' tcp dport 22'),10)],
                      [monitor(DROP,10,boot=B)], [monitor(DROP,10,invocation=FAILED)],
                      [monitor(DROP,10,mono=5_000_000)],
                      [monitor('delete chain inet filter input',8),monitor(DROP,10)],
                      [monitor('flush ruleset',8),monitor(DROP,10)]):
            with self.subTest(trace=trace):
                report, _ = assess(firewall=[monitor(CHANGE,5),*trace])
                row, = changes(report)
                self.assertEqual('Uncertain', row['assessment'])

    def test_drop_without_full_flow_proof_or_invocation_does_not_attach_failure(self):
        for records in ([connection(), timeout(pid='98')], [connection(), timeout(invocation=STARTED)],
                        [ssh('Connection from 192.0.2.5 port 54321 on 198.51.100.8 port 2222',1), timeout()]):
            with self.subTest(records=records):
                report, _ = assess([lifecycle(UNIT_FAILURE_RESULT,25,unit=SERVICE,invocation=STARTED)],
                                   [*records,monitor(CHANGE,5),monitor(PACKET,9),monitor(DROP,10)])
                row, = changes(report)
                self.assertEqual('Supported sequence', row['assessment'])
                self.assertIsNone(row['failure'])
                self.assertNotIn('reported a timeout', row['reason'])

    def test_audit_operation_ufw_label_and_untrusted_nft_are_not_verdicts(self):
        epoch = START // 1_000_000 + 5
        log = f'type=NETFILTER_CFG msg=audit({epoch}.000:52): table=filter:7 family=2 entries=4 op=nft_register_rule pid=12 comm="nft"\n'
        packet = event(A,10,10_000_000,BLOCK)
        packet['_TRANSPORT'] = 'kernel'
        report, _ = assess([packet], [monitor(CHANGE,6,exe='/tmp/nft'),monitor(DROP,9)],
                           HistoryLogs({AUDIT_PATHS[0]:log}))
        rows = {row['change']:row for row in changes(report)}
        self.assertEqual({'UFW block-labelled packet','Netfilter change audited'},set(rows))
        self.assertTrue(all(row['assessment']=='Uncertain' for row in rows.values()))
        self.assertEqual('52', rows['Netfilter change audited']['source']['event_serial'])

    def test_record_cap_keeps_trace_attribution_uncertain(self):
        extra = [dict(monitor(f'trace id deadbeef inet filter input unrelated {index}', 11,
                              mono=11_000_000+index), __CURSOR=f's=extra-{index}')
                 for index in range(MAX_RECORDS-1)]
        report, _ = assess(firewall=[monitor(CHANGE,5),monitor(DROP,10),*extra])
        row, = changes(report)
        self.assertEqual('Uncertain',row['assessment'])
        self.assertIn('record limit',report['system_changes']['firewall_coverage']['Firewall history journal'])

    def test_fixed_journal_query_uses_time_and_boot_without_starting_monitor(self):
        with patch('faultlens.commands.trusted_tool', return_value='/usr/bin/journalctl'), patch(
                'faultlens.commands._capture',return_value=Result('completed','',0)) as capture:
            CommandRunner().read_firewall_history(START,END,boot_id=A,system=True)
            args, = capture.call_args.args
            self.assertEqual('/usr/bin/journalctl',args[0])
            self.assertIn('--boot='+A,args)
            self.assertIn('--system',args)
            self.assertIn(f'--lines={MAX_RECORDS+1}',args)
            self.assertTrue(any(arg.startswith('--since=@') for arg in args))
            self.assertTrue(any(arg.startswith('--until=@') for arg in args))
