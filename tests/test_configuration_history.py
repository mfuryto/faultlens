"""Regression tests for retained configuration history and incident correlation."""
import io
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from faultlens.commands import CommandRunner, Result
from faultlens.configuration_history import AUDIT_PATHS, ETCKEEPER, MAX_COMMITS, etckeeper_rows
from faultlens.journal import INVALID_CONFIGURATION, UNIT_FAILURE_RESULT
from faultlens.system_changes import original_records
from faultlens.workflows import collect, render
from tests.test_problem_workflows import A, B, START, END
from tests.test_service_recovery import FAILED, STARTED, lifecycle
from tests.test_system_changes import Logs
from tests.test_systemd_changes import ChangeRunner

FILE = '/etc/systemd/system/worker.service.d/override.conf'
HASH = 'b' * 40


class HistoryLogs(Logs):
    def read_tail(self, path, limit):
        return self.read(path, limit), False


class HistoryRunner(ChangeRunner):
    def __init__(self, rows, git=None):
        super().__init__(rows)
        self.git = git or Result('unavailable')
        self.history_calls = 0

    def read_etckeeper_history(self):
        self.history_calls += 1
        return self.git


def audit_event(offset, serial, *, path=FILE, access='201', success='yes'):
    epoch = START // 1_000_000 + offset
    base = f'msg=audit({epoch}.000:{serial}): '
    return (f'type=SYSCALL {base}arch=c000003e syscall=257 success={success} exit=4 a2={access} items=1\n'
            f'type=PATH {base}item=0 name="{path}" nametype=NORMAL\n')


def commit(offset, *, path=FILE, parent='a' * 40, oid=HASH, status='M'):
    return (f'\x00\x1e{oid}\x00{START // 1_000_000 + offset}\x00{parent}\x00'
            f'\n{status}\x00{path[5:]}\x00')


def service_evidence(*, include_anchor=True, failure_boot=A, invocation=FAILED):
    diagnostic = lifecycle(INVALID_CONFIGURATION, 20, invocation=FAILED)
    diagnostic.update(CONFIG_FILE=FILE, CONFIG_LINE='4')
    failure = lifecycle(UNIT_FAILURE_RESULT, 25, boot=failure_boot, invocation=invocation)
    return [*([lifecycle('', 5)] if include_anchor else []), diagnostic, failure]


def assess(rows, *, log=None, git=None, **options):
    contents = {AUDIT_PATHS[0]: log} if log is not None else {}
    return collect(HistoryRunner(rows, git), sources=HistoryLogs(contents), mode='period',
                   since_us=START, until_us=END, **options)


def historical(report):
    return [row for row in report['system_changes']['rows'] if row['category'] in
            {'Auditd configuration', 'Etckeeper configuration'}]


class ConfigurationHistoryTests(unittest.TestCase):
    def test_audit_and_etckeeper_paths_link_to_diagnostic_and_same_boot_failure(self):
        report = assess(service_evidence(), log=audit_event(10, 12), git=Result('completed', commit(11), 0))
        rows = historical(report)
        self.assertEqual(2, len(rows))
        for row in rows:
            self.assertEqual('Supported sequence', row['assessment'])
            self.assertIsNone(row['boot_id'])
            self.assertEqual([INVALID_CONFIGURATION, UNIT_FAILURE_RESULT],
                             [item['metadata']['message_id'] for item in original_records(report, row)])
        self.assertEqual(HASH, rows[0]['source']['commit'])
        self.assertEqual('12', rows[1]['source']['event_serial'])
        self.assertEqual('Unknown', report['root_cause'])
        output = io.StringIO()
        render(report, output)
        self.assertIn(HASH, output.getvalue())
        self.assertIn('event 12', output.getvalue())

    def test_failed_read_only_incomplete_and_nonconfiguration_audit_events_are_ignored(self):
        log = (audit_event(9, 1, success='no') + audit_event(10, 2, access='0') +
               audit_event(11, 3).splitlines()[1] + '\n' + audit_event(12, 4, path='/tmp/config') +
               audit_event(13, 5, access='1'))
        report = assess(service_evidence(), log=log)
        row, = historical(report)
        self.assertFalse(row['confirmed_change'])
        self.assertEqual('Uncertain', row['assessment'])
        self.assertEqual(1, len(original_records(report, row)))
        self.assertIn('incomplete', report['system_changes']['configuration_coverage'][AUDIT_PATHS[0]])
        self.assertIn('Unavailable', report['system_changes']['configuration_coverage'][ETCKEEPER])

    def test_unrelated_path_cross_boot_invocation_and_missing_anchor_stay_uncertain(self):
        for rows, path in [(service_evidence(), FILE+'.bak'), (service_evidence(failure_boot=B), FILE),
                           (service_evidence(include_anchor=False), FILE), (service_evidence(invocation=STARTED), FILE),
                           (service_evidence()+[lifecycle('', 15, boot=B)], FILE)]:
            with self.subTest(path=path, rows=rows):
                row, = historical(assess(rows, git=Result('completed', commit(11, path=path), 0)))
                self.assertEqual('Uncertain', row['assessment'])

    def test_post_incident_and_ambiguous_changes_are_not_supported(self):
        rows = historical(assess(service_evidence(),
                                 log=audit_event(10, 1)+audit_event(11, 2)+audit_event(30, 3)))
        outcomes = {row['source']['event_serial']: row['assessment'] for row in rows}
        self.assertEqual({'1': 'Uncertain', '2': 'Uncertain', '3': 'Uncertain'}, outcomes)

    def test_git_root_import_traversal_outside_window_and_limit(self):
        text = commit(12, parent='') + commit(13, path='/etc/../other') + commit(-1)
        self.assertEqual(([], False), etckeeper_rows(text, START, END))
        rows, clipped = etckeeper_rows(commit(12)* (MAX_COMMITS + 1), START, END)
        self.assertTrue(clipped)
        self.assertEqual(MAX_COMMITS, len(rows))

    def test_fixed_git_query_uses_only_bounded_read_only_history(self):
        modes = [stat.S_IFDIR | 0o755]*3 + [stat.S_IFREG | 0o644]
        with patch('faultlens.commands.Path.lstat', side_effect=[
            SimpleNamespace(st_uid=0, st_mode=mode) for mode in modes
        ]), patch('faultlens.commands.trusted_tool', return_value='/usr/bin/git'), patch(
            'faultlens.commands._capture', return_value=Result('completed', '', 0)
        ) as capture:
            CommandRunner().read_etckeeper_history()
        args, = capture.call_args.args
        self.assertIn('--git-dir=/etc/.git', args)
        self.assertIn('--max-count=65', args)
        self.assertIn('--no-ext-diff', args)
        self.assertIn('--no-textconv', args)
        self.assertTrue(capture.call_args.kwargs['git_readonly'])
        with patch('faultlens.commands.Path.lstat', return_value=SimpleNamespace(
                st_uid=0, st_mode=stat.S_IFLNK | 0o777)), patch('faultlens.commands._capture') as capture:
            self.assertEqual('unsupported_repository', CommandRunner().read_etckeeper_history().state)
        capture.assert_not_called()


def account_event(offset, serial, *, kind='ADD_USER', operation='add-user',
                  subject='acct="worker"', outcome='success', login_uid='1000', program='useradd'):
    stamp = START // 1_000_000 + offset
    return (f"type={kind} msg=audit({stamp}.000:{serial}): pid=92 uid=0 auid={login_uid} ses=2 "
            f"msg='op={operation} {subject} exe=\"/usr/sbin/{program}\" hostname=? addr=? terminal=? res={outcome}'\n")


class AccountHistoryTests(unittest.TestCase):
    def test_investigate_reports_account_result_and_audit_identity_without_claiming_causality(self):
        text = (account_event(10, 5) +
                account_event(11, 6, kind='DEL_GROUP', operation='delete-group', subject='id=1024',
                              outcome='failed', login_uid='4294967295'))
        report = assess(service_evidence(), log=text)
        rows = [row for row in report['system_changes']['rows'] if row['category'] == 'Auditd account change']
        self.assertEqual([('Group deletion', 'GID 1024'), ('User creation', 'worker')],
                         [(row['change'], row['component']) for row in rows])
        group, user = rows
        self.assertEqual('Audit reported failure', group['completion'])
        self.assertIsNone(group['audit_login_uid'])
        self.assertEqual('Audit reported success', user['completion'])
        self.assertEqual(1000, user['audit_login_uid'])
        self.assertEqual('Uncertain', user['assessment'])
        self.assertIsNone(user['boot_id'])
        self.assertEqual([], original_records(report, user))
        output = io.StringIO()
        render(report, output)
        self.assertIn('event 5', output.getvalue())
        self.assertIn('Audit login UID', output.getvalue())

    def test_legacy_audit_formats_keep_account_operations_distinct_from_substeps(self):
        from faultlens.configuration_history import account_rows

        log = (account_event(10, 1, operation='adding user') +
               account_event(11, 2, kind='DEL_USER', operation='deleting user entries', program='userdel') +
               account_event(12, 3, kind='ADD_GROUP', operation='', program='groupadd') +
               account_event(13, 4, kind='DEL_GROUP', operation='', program='useradd') +
               account_event(14, 5, operation='adding user to /etc/passwd'))
        rows = list(account_rows(log, AUDIT_PATHS[0], START, END))
        self.assertEqual(['User creation', 'User deletion', 'Group creation'], [row['change'] for row in rows])

    def test_rotation_dedup_and_scope_exclude_malformed_or_unrelated_audit_records(self):
        from faultlens.configuration_history import collect as configuration_history

        valid = account_event(10, 5, kind='ADD_GROUP', operation='add-group',
                              subject='acct=6f7073')
        malformed = (account_event(11, 6, operation='delete-user') +
                     account_event(12, 7, subject='acct="worker" acct="other"') +
                     account_event(13, 8, subject='acct="/etc/passwd"') +
                     account_event(-1, 9) + account_event(14, 10, kind='USER_MGMT'))
        logs = HistoryLogs({AUDIT_PATHS[0]: valid + malformed, AUDIT_PATHS[1]: valid})
        rows, _ = configuration_history(logs, HistoryRunner([]), START, END)
        row, = rows
        self.assertEqual(('Group creation', 'ops'), (row['change'], row['component']))
        self.assertEqual(AUDIT_PATHS[0], row['source']['path'])


class ConfigurationDomainTests(unittest.TestCase):
    def test_group_membership_requires_explicit_group_and_result(self):
        log = (account_event(10, 31, kind='USER_MGMT', operation='add-user-to-group grp="ops"') +
               account_event(11, 32, kind='USER_MGMT', operation='delete-user-from-group grp=6f7073',
                             subject='id=1042', outcome='failed') +
               account_event(12, 33, kind='USER_MGMT', operation='add-user-to-group') +
               account_event(13, 34, kind='USER_MGMT', operation='add-user-to-group grp="ops" grp="other"') +
               account_event(14, 35, kind='USER_MGMT', operation='add-users-to-group grp="ops"'))
        report = assess(service_evidence(), log=log)
        changes = [row for row in report['system_changes']['rows'] if row['category'] == 'Auditd account change']
        self.assertEqual([('Group membership removal', 'UID 1042', 'ops', 'Audit reported failure'),
                          ('Group membership addition', 'worker', 'ops', 'Audit reported success')],
                         [(row['change'], row['component'], row['group'], row['completion']) for row in changes])
        self.assertTrue(all(row['assessment'] == 'Uncertain' for row in changes))
        output = io.StringIO()
        render(report, output)
        self.assertIn('Reported group | ops', output.getvalue())

    def test_path_classification_reuses_audit_and_git_observations_without_claiming_failed_effects(self):
        paths = {
            '/etc/sudoers.d/operations': 'Sudo policy',
            '/etc/pam.d/sshd': 'Authentication configuration',
            '/etc/ssh/sshd_config.d/override.conf': 'Authentication configuration',
            '/etc/systemd/system/rotate.timer.d/override.conf': 'Scheduled jobs',
            '/var/spool/cron/crontabs/worker': 'Scheduled jobs',
            '/etc/netplan/01-ethernet.yaml': 'Network configuration',
            '/etc/fstab': 'Storage and mount configuration',
            '/etc/systemd/system/media.mount': 'Storage and mount configuration',
            '/etc/netplan-other/config.yaml': None,
        }
        log = ''.join(audit_event(10, serial, path=path) for serial, path in enumerate(paths, 1))
        log += (audit_event(11, 20, path='/var/spool/cron/crontabs') +
                audit_event(12, 21, path='/var/spool/cron/crontabs/../worker') +
                audit_event(13, 22, path='/etc/crontab', success='no'))
        rows = historical(assess(service_evidence(), log=log,
                                 git=Result('completed', commit(12, path='/etc/NetworkManager/conf.d/local.conf'), 0)))
        self.assertEqual(paths | {'/etc/NetworkManager/conf.d/local.conf': 'Network configuration'},
                         {row['component']: row['domain'] for row in rows})
        self.assertTrue(all(row['assessment'] == 'Uncertain' for row in rows))

    def test_exact_mount_or_timer_diagnostic_can_support_a_same_boot_failure_sequence(self):
        for unit in ('data.mount', 'data.automount', 'backup.timer'):
            for failure_boot, expected in ((A, 'Supported sequence'), (B, 'Uncertain')):
                with self.subTest(unit=unit, boot=failure_boot):
                    path = f'/etc/systemd/system/{unit}'
                    diagnostic = lifecycle(INVALID_CONFIGURATION, 20, unit=unit)
                    diagnostic.update(CONFIG_FILE=path, CONFIG_LINE='4')
                    failure = lifecycle(UNIT_FAILURE_RESULT, 25, unit=unit, boot=failure_boot)
                    report = assess([lifecycle('', 5), diagnostic, failure], log=audit_event(10, 1, path=path))
                    row, = historical(report)
                    self.assertEqual(expected, row['assessment'])
                    refs = [item['metadata']['message_id'] for item in original_records(report, row)]
                    self.assertEqual([INVALID_CONFIGURATION, UNIT_FAILURE_RESULT] if failure_boot == A
                                     else [INVALID_CONFIGURATION], refs)
