"""Split direct CGR observations by boot-local systemd runtime cycles."""

import io
import json
import unittest

from faultlens import invocation_resources
from faultlens.commands import Result
from faultlens.journal import JOURNAL_DROPPED, UNIT_RESTART_SCHEDULED, UNIT_STARTED, UNIT_STOPPED
from faultlens.workflows import collect, render
from tests.test_atop_extended import extended_sample
from tests.test_problem_workflows import START
from tests.test_service_recovery import lifecycle
from tests.test_service_resources import GROUP, HOST, UNIT, with_cgroups
from tests.test_workload_baselines import CURRENT_DATE, DailyRunner, local_zone

OLD = 'b' * 32
NEW = 'c' * 32
US = 1_000_000


class RestartRunner(DailyRunner):
    def __init__(self, *, old_start=True, successful=True, conflict=False, tie=False,
                 with_senders=False, loss_at=None, two_restarts=False):
        super().__init__(earlier={})
        self.offset = self.anchor - START // US
        self.rows[0]['__MONOTONIC_TIMESTAMP'] = str((self.offset - 15) * US)
        claims = [(-350, UNIT_STARTED, OLD), (20, UNIT_RESTART_SCHEDULED, OLD),
                  (38, UNIT_STOPPED, OLD), (45, UNIT_STARTED, NEW)]
        self.rows.extend(self.manager(second, kind, identity)
                         for second, kind, identity in claims
                         if (second >= 0 or old_start) and (second != 45 or successful))
        if tie:
            row = self.manager(41, UNIT_STOPPED, OLD)
            row['__MONOTONIC_TIMESTAMP'] = str((self.offset + 45) * US)
            # Keep the mapping within Atop's 2 second tolerance.
            row['__REALTIME_TIMESTAMP'] = str((self.anchor + 44) * US)
            self.rows.append(row)
        if loss_at is not None:
            self.rows.append(dict(self.manager(loss_at, JOURNAL_DROPPED, NEW), _TRANSPORT='driver', _PID='0'))
        if two_restarts:
            self.rows.extend((self.manager(160, UNIT_RESTART_SCHEDULED, NEW), self.manager(185, UNIT_STARTED, 'e' * 32)))
        if with_senders:
            for second in (-280, -220, -160, -100, -40, 118, 178, 238):
                row = self.manager(second, '', OLD)
                row.update(_COMM='private-process', _PID='42', _SYSTEMD_UNIT=UNIT, _SYSTEMD_CGROUP=GROUP,
                           _SYSTEMD_INVOCATION_ID=OLD if second < 0 or (conflict and second == 118) else NEW)
                self.rows.append(row)
        elif conflict:
            self.rows.append(self.manager(35, UNIT_RESTART_SCHEDULED, 'd' * 32))
        output = []
        for second in range(-360, 241, 60):
            text = extended_sample(timestamp=self.anchor + second, period=60)
            if not with_senders:
                text = ''.join(line + '\n' for line in text.splitlines() if not line.startswith(('PRC ', 'PRM ')))
            # The interval overlapping the restart is deliberately extreme.
            cpu = 30_000_000 if second <= 0 else 60_000_000 if second == 60 else 3_000_000
            memory = 40_960 if second <= 0 else 81_920 if second == 60 else 8192
            output.append(with_cgroups(text, pids=(42,) if with_senders else (), counters={2: cpu, 3: 0, 6: memory}))
        self.recordings[CURRENT_DATE] = ''.join(output)

    def manager(self, second, kind, identity):
        return dict(lifecycle(kind, self.offset + second, invocation=identity), _HOSTNAME=HOST)

    def read_journal_window(self, start, end, *, query=None, **kwargs):
        if query == 'systemd_events':
            rows = [row for row in self.rows if row.get('_PID') == '1'
                    and start <= int(row['__REALTIME_TIMESTAMP']) <= end]
        elif query == 'kernel_warnings':
            rows = [row for row in self.rows if row.get('_TRANSPORT') == 'kernel']
        else:
            return super().read_journal_window(start, end, query=query, **kwargs)
        return Result('completed', '\n'.join(map(json.dumps, rows)), 0)

    def investigate(self):
        return collect(self, mode='period', since_us=(self.anchor - 420) * US, until_us=(self.anchor + 240) * US,
                       atop_date=CURRENT_DATE, atop_extended=True)


def investigation(**options):
    with local_zone('UTC'):
        return RestartRunner(**options).investigate()


def case_from(report):
    return report['investigations'][0]['service_resources']['invocation_resources']['restart_cases'][0]


class InvocationResourceTests(unittest.TestCase):
    def test_compares_clean_direct_cgroup_intervals_on_both_sides_without_process_rows(self):
        report = investigation()
        case = case_from(report)
        self.assertEqual((UNIT, OLD, NEW), (case['unit'], case['before_invocation'], case['after_invocation']))
        rows = {row['label']: row for row in case['deviations']}
        self.assertEqual((5, 50, 'Limited'),
                         (rows['cgroup CPU']['current'], rows['cgroup CPU']['median'], rows['cgroup CPU']['confidence']))
        self.assertEqual((32, 160), (rows['charged RAM']['current'], rows['charged RAM']['median']))
        before = [read for read in case['invocation_intervals'] if read['status'] == 'Possible' and read['phase'] == 'Before']
        after = [read for read in case['invocation_intervals'] if read['status'] == 'Possible' and read['phase'] == 'After']
        self.assertEqual(({OLD}, {NEW}), ({row['invocation_id'] for row in before}, {row['invocation_id'] for row in after}))
        boundary, = [row for row in case['invocation_intervals'] if row['phase'] == 'Boundary']
        self.assertEqual(('Uncertain', None, {}), (boundary['status'], boundary['invocation_id'], boundary['values']))
        self.assertTrue(boundary['records'])
        out = io.StringIO()
        render(report, out)
        self.assertIn('Before and after restart\n', out.getvalue())
        self.assertIn('cgroup CPU | after vs before | 5 vs 50 % CPU', out.getvalue())
        self.assertIn('Uncertain |', out.getvalue())

    def test_old_start_outside_scope_uses_only_independently_observed_old_sender_intervals(self):
        case = case_from(investigation(old_start=False, with_senders=True))
        self.assertEqual(OLD, case['before_invocation'])
        self.assertEqual('deviations', case['state'])
        before = [row for row in case['invocation_intervals'] if row['phase'] == 'Before' and row['invocation_id']]
        self.assertGreaterEqual(len(before), 2)
        self.assertTrue(all(row['status'] == 'Possible' and row['invocation_id'] == OLD for row in before))
        unobserved = case_from(investigation(old_start=False))
        self.assertEqual('insufficient', unobserved['state'])
        self.assertFalse(any(row['invocation_id'] for row in unobserved['invocation_intervals'] if row['phase'] == 'Before'))

    def test_conflicting_ids_tied_lifecycle_and_restart_intent_never_create_comparisons(self):
        for options in ({'conflict': True}, {'tie': True}, {'successful': False}):
            with self.subTest(options=options):
                case = case_from(investigation(**options))
                self.assertEqual('insufficient', case['state'])
                self.assertTrue(all(row['status'] == 'Uncertain' for row in case['invocation_intervals']))
                self.assertEqual([], case['deviations'])

    def test_conflicting_sender_excludes_only_its_interval(self):
        case = case_from(investigation(with_senders=True, conflict=True))
        uncertain = [row for row in case['invocation_intervals'] if row['phase'] == 'After'
                     and row['status'] == 'Uncertain']
        self.assertEqual(1, len(uncertain))
        self.assertIn('different invocation IDs', uncertain[0]['reason'])
        self.assertTrue(case['deviations'])

    def test_capped_coverage_and_reported_loss_leave_comparisons_unverified(self):
        child = investigation()['investigations'][0]
        child['global_query_coverage']['systemd_events']['record_limit_reached'] = True
        case, = invocation_resources.build(child)['restart_cases']
        self.assertEqual('insufficient', case['state'])
        self.assertIn('capped', case['reason'])
        case = case_from(investigation(loss_at=155))
        self.assertEqual('insufficient', case['state'])
        self.assertTrue(any('Journal loss' in row['reason'] for row in case['invocation_intervals']))

    def test_loss_between_stop_and_next_start_prevents_split(self):
        case = case_from(investigation(loss_at=40))
        self.assertEqual('insufficient', case['state'])
        self.assertIn('Journal loss was reported around the restart', case['reason'])
        self.assertTrue(all(row['status'] == 'Uncertain' for row in case['invocation_intervals']))

    def test_second_restart_cannot_supply_intervals_for_the_first_after_phase(self):
        report = investigation(two_restarts=True)
        cases = report['investigations'][0]['service_resources']['invocation_resources']['restart_cases']
        by_before = {case['before_invocation']: case for case in cases}
        first, second = by_before[OLD], by_before[NEW]
        self.assertEqual((OLD, NEW), (first['before_invocation'], first['after_invocation']))
        self.assertEqual((NEW, 'e' * 32), (second['before_invocation'], second['after_invocation']))
        self.assertEqual(1, sum(row['phase'] == 'After' and row['invocation_id'] == NEW
                                for row in first['invocation_intervals']))
        self.assertEqual('insufficient', first['state'])
        self.assertFalse(any(row['invocation_id'] == 'e' * 32 for row in first['invocation_intervals']))
