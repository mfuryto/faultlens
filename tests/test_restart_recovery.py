"""Recovery needs an independent baseline and clean follow-up from one invocation."""

import io
import unittest

from faultlens.journal import UNIT_FAILURE_RESULT, UNIT_RESTART_SCHEDULED, UNIT_STARTED
from faultlens.workflows import collect, render
from tests.test_atop_extended import extended_sample
from tests.test_invocation_resources import CURRENT_DATE, NEW, OLD, RestartRunner, US, case_from
from tests.test_service_resources import GROUP, UNIT, with_cgroups
from tests.test_workload_baselines import PAST_DATES, center_for, local_zone


class RecoveryRunner(RestartRunner):
    def __init__(self, followup, *, history=True, fail_at=None, loss_at=None, errors=False, new_restart=False, memory_after=8192):
        super().__init__(loss_at=loss_at)
        self.until = self.anchor + 120 + len(followup) * 60
        if history:
            for date in PAST_DATES:
                self.recordings[date] = ''.join(
                    self.cgroup_sample(center_for(date) + sec, 5) for sec in range(-420, self.until - self.anchor + 1, 60))
        if fail_at:
            self.rows.append(self.manager(fail_at, UNIT_FAILURE_RESULT, NEW))
        if new_restart:
            self.rows.extend((self.manager(190, UNIT_RESTART_SCHEDULED, NEW),
                              self.manager(206, UNIT_STARTED, 'a' * 32),
                              self.manager(253, UNIT_FAILURE_RESULT, 'a' * 32)))
        if errors:
            row = self.manager(135, '', NEW)
            row.update(_COMM='worker', _PID='42', _SYSTEMD_UNIT=UNIT,
                       _SYSTEMD_CGROUP=GROUP, _SYSTEMD_INVOCATION_ID=NEW)
            self.rows.append(row)
        output = []
        values = [50] * 7 + [100] + list(followup)
        for index, cpu in enumerate(values):
            sec = -360 + 60 * index
            output.append(self.cgroup_sample(self.anchor + sec, cpu, memory_after if sec >= 120 else 8192))
        self.recordings[CURRENT_DATE] = ''.join(output)

    @staticmethod
    def cgroup_sample(stamp, cpu, memory=8192):
        text = extended_sample(timestamp=stamp, period=60)
        text = ''.join(line + '\n' for line in text.splitlines() if not line.startswith(('PRC ', 'PRM ')))
        counters = {2: cpu * 600_000, 3: 0, 6: memory} if cpu is not None else {2: -1, 3: -1, 6: memory}
        return with_cgroups(text, pids=(), counters=counters)

    def investigate(self):
        return collect(self, mode='period', since_us=(self.anchor - 420) * US, until_us=self.until * US,
                       atop_date=CURRENT_DATE, atop_extended=True)


def investigation(followup=(5, 6, 5), **options):
    with local_zone('UTC'):
        return RecoveryRunner(followup, **options).investigate()


def recovery(followup=(5, 6, 5), **options):
    report = investigation(followup, **options)
    cases = report['investigations'][0]['service_resources']['invocation_resources']['restart_cases']
    return next(case['recovery_assessment'] for case in cases if case['before_invocation'] == OLD)


def cpu_trend(assessment):
    return next(row for row in assessment['resource_trends'] if row['measure'] == 'cgroup CPU')


class RestartRecoveryTests(unittest.TestCase):
    def test_normalization_requires_independent_baseline_and_reports_manager_start_separately(self):
        assessment = recovery()
        cpu = cpu_trend(assessment)
        self.assertEqual(('Resources normalized', 'Start reported'), (assessment['outcome'], assessment['journal']['label']))
        self.assertEqual(('Normalized', 5, 50, PAST_DATES, 'Limited'),
                         (cpu['status'], cpu['typical'], cpu['before_median'], cpu['dates'], cpu['confidence']))
        self.assertIn('unverified', assessment['limit'])
        self.assertIn('workload unverified', cpu['reference'])
        out = io.StringIO()
        render(investigation(), out)
        self.assertIn('Recovery after restart | Resources normalized', out.getvalue())
        self.assertIn('Service journal | Start reported', out.getvalue())

    def test_return_is_detected_beyond_the_first_six_displayed_measurements(self):
        assessment = recovery((5, 5, 5, 6, 5, 5, 48, 5))
        cpu = cpu_trend(assessment)
        self.assertEqual('Resource deviation returned', assessment['outcome'])
        self.assertEqual('Returned', cpu['status'])
        self.assertEqual(8, len(cpu['observations']))
        self.assertEqual('High', cpu['observations'][-2]['status'])
        self.assertEqual(cpu['observations'][-2]['end_us'], cpu['first_return_us'])
        self.assertLess(cpu['first_normal_us'], cpu['first_return_us'])

    def test_persistent_deviation_and_gaps_are_distinct(self):
        persistent = recovery((48, 51, 50))
        self.assertEqual('Resource deviation persisted', persistent['outcome'])
        self.assertEqual('Still deviating', cpu_trend(persistent)['status'])
        gapped = recovery((5, None, 5))
        self.assertEqual('Recovery uncertain', gapped['outcome'])
        self.assertEqual('Uncertain', cpu_trend(gapped)['status'])

    def test_pre_restart_level_cannot_substitute_for_a_normal_reference(self):
        assessment = recovery(history=False)
        self.assertEqual('Recovery uncertain', assessment['outcome'])
        self.assertIn('No independent normal range', cpu_trend(assessment)['reason'])

    def test_later_failure_overrides_normal_resources_and_other_invocation_failure_is_separate(self):
        failed = recovery(fail_at=233)
        self.assertEqual('Service failed again', failed['outcome'])
        self.assertEqual('Normalized', cpu_trend(failed)['status'])
        self.assertEqual(NEW, failed['journal']['records'][1]['unit_metadata']['INVOCATION_ID'])
        later_cycle = recovery(new_restart=True)
        self.assertEqual('Recovery uncertain', later_cycle['outcome'])
        self.assertEqual('Later lifecycle change', later_cycle['journal']['label'])

    def test_error_reports_and_journal_loss_prevent_a_positive_recovery_assessment(self):
        errors = recovery(errors=True)
        self.assertEqual('Recovery uncertain', errors['outcome'])
        self.assertEqual('Service errors retained', errors['journal']['label'])
        loss = recovery(loss_at=170)
        self.assertEqual('Recovery uncertain', loss['outcome'])
        self.assertEqual('Journal coverage incomplete', loss['journal']['label'])

    def test_new_resource_deviation_blocks_normalization_summary(self):
        assessment = recovery(memory_after=40_960)
        self.assertEqual('New resource deviation observed', assessment['outcome'])
        self.assertEqual('Normalized', cpu_trend(assessment)['status'])
        memory = next(row for row in assessment['resource_trends'] if row['measure'] == 'charged RAM')
        self.assertEqual('New deviation', memory['status'])
        self.assertIsNotNone(memory['first_new_us'])
