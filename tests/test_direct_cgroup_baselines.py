"""Direct CGR metrics remain useful when Atop process measurements are incomplete."""

import io
import unittest

from faultlens.atop import samples
from faultlens.journal import UNIT_RESTART_SCHEDULED, entries, evidence_record
from faultlens.service_resources import build, service_groups
from faultlens.workflows import render
from tests.test_atop_extended import extended_sample
from tests.test_problem_workflows import A, START
from tests.test_service_recovery import lifecycle
from tests.test_service_resources import GROUP, HOST, UNIT, with_cgroups
from tests.test_workload_baselines import CURRENT_DATE, PAST_DATES, DailyRunner, center_for, local_zone, recording

PERIOD = 60


def raw_recording(date, *, current=False, no_processes=False,
                  membership_missing=False, changed_workload=False):
    native = recording(date, changed_workload=changed_workload)
    if no_processes:
        native = ''.join(line + '\n' for line in native.splitlines() if not line.startswith(('PRC ', 'PRM ')))
    chunks = native.split('SEP\n')[:-1]
    output = []
    for index, chunk in enumerate(chunks):
        spike = current and index == len(chunks) - 1
        counts = {2: 24_000_000 if spike else 2_400_000, 3: 6_000_000 if spike else 600_000,
                  6: 40_960 if spike else 8192,
                  13: 60 * 1024 * (400 if spike else 10), 14: -1,
                  18: 6_000_000 if spike else 0, 21: -1, 23: 61_000_000}
        output.append(with_cgroups(chunk + 'SEP\n', pids=() if membership_missing else (42, 44),
                                   counters={**counts, **({0: 2} if membership_missing else {})}))
    return ''.join(output)


def direct_investigation(*, no_processes=False, missing_pids=False, changed_workload=False, spike=True):
    with local_zone('UTC'):
        runner = DailyRunner({date: raw_recording(date, no_processes=no_processes, changed_workload=changed_workload)
                              for date in PAST_DATES},
                             incident_payload=raw_recording(CURRENT_DATE, current=spike, no_processes=no_processes,
                                                            membership_missing=missing_pids))
        return runner.investigate()


class DirectCgroupBaselineTests(unittest.TestCase):
    def test_cgroup_units_cover_incomplete_measured_processes(self):
        report = direct_investigation()
        child = report['investigations'][0]
        baseline = child['service_resources']
        rows = {row['label']: row for row in baseline['deviations']}
        self.assertEqual({'cgroup CPU', 'charged RAM', 'cgroup reads', 'cgroup CPU pressure'},
                         {label.split(' / ')[1] for label in rows})
        for label, current, median, unit in (
            ('cgroup CPU', 50, 5, '% CPU'), ('charged RAM', 160, 32, 'MiB'),
            ('cgroup reads', 400, 10, 'KiB/s'), ('cgroup CPU pressure', 10, 0, '%'),
        ):
            row = rows[f'{UNIT} / {label}']
            self.assertEqual((current, median, unit, PAST_DATES, 'Limited'),
                             (row['current'], row['median'], row['unit'], row['dates'], row['confidence']))
            self.assertEqual('Atop cgroup counters (CGR)', row['details']['Measurement source'])
        self.assertEqual('1 of 2 recorded members measured', baseline['associations'][0]['coverage'])
        out = io.StringIO()
        render(report, out)
        self.assertIn('worker.service / cgroup CPU | 50 vs 5 % CPU', out.getvalue())
        self.assertIn('4 of 4 available cgroup metrics compared', out.getvalue())

    def test_time_only_history_when_no_processes_are_measured_keeps_workload_unverified(self):
        child = direct_investigation(no_processes=True, missing_pids=True)['investigations'][0]
        baseline = child['service_resources']
        self.assertEqual('insufficient', child['atop']['multi_day_baseline']['state'])
        self.assertEqual('insufficient', child['atop']['process_baseline']['state'])
        self.assertEqual(['Cgroup reference only'] * 4,
                         [day['state'] for day in child['atop']['multi_day_baseline']['day_coverage']])
        row = next(row for row in baseline['deviations'] if row['label'].endswith('cgroup CPU'))
        self.assertEqual(PAST_DATES, row['dates'])
        self.assertIn('Process workload was unverified', row['details']['Reference match'])
        self.assertEqual('Process membership unavailable', baseline['associations'][0]['coverage'])

    def test_time_only_uncertainty_is_visible_even_without_deviations(self):
        child = direct_investigation(no_processes=True, spike=False)['investigations'][0]
        baseline = child['service_resources']
        self.assertEqual('no_deviations', baseline['state'])
        self.assertTrue(baseline['limited'])
        self.assertIn('workload was unverified', baseline['associations'][0]['details']['Reference match'])

    def test_incomplete_process_pair_preserves_direct_cgroup_sample_without_a_zero_process_reading(self):
        raw = extended_sample()
        partial = ''.join(line + '\n' for line in raw.splitlines() if not line.startswith('PRM '))
        value, = samples(with_cgroups(partial, counters={6: 8192}), extended=True)
        self.assertEqual('partial', value['extended']['processes']['state'])
        self.assertEqual(1, value['extended']['processes']['incomplete_process_rows'])
        self.assertEqual([], value['extended']['process_details'])
        self.assertEqual({'memory': 32}, service_groups(value)[UNIT]['direct'])
        with self.assertRaises(ValueError):
            samples(partial, extended=True)

    def test_known_workload_mismatch_is_not_used_as_time_only_reference(self):
        child = direct_investigation(changed_workload=True)['investigations'][0]
        self.assertEqual('insufficient', child['service_resources']['state'])
        self.assertEqual(['No comparable interval or workload'] * 4,
                         [day['state'] for day in child['atop']['multi_day_baseline']['day_coverage']])

    def test_root_counters_include_descendants_once_and_exclude_rates_without_previous_row(self):
        with local_zone('UTC'):
            stamp = center_for(CURRENT_DATE)
        root = {2: 30_000_000, 3: 0, 6: 8192, 13: 0, 14: -3, 18: 0, 21: -1, 23: 0}
        child = {2: 24_000_000, 3: 0, 6: 4096, 13: 600, 14: 0}
        first, second = samples(''.join(
            with_cgroups(with_cgroups(extended_sample(timestamp=when, period=PERIOD), pids=(), counters=root),
                         GROUP + '/workers', (42,), counters=child)
            for when in (stamp - PERIOD, stamp)), extended=True)
        unanchored = service_groups(second)[UNIT]
        self.assertEqual({'memory': 32}, unanchored['direct'])
        group = service_groups(second, first)[UNIT]
        self.assertEqual({'cpu': 50, 'memory': 32, 'read': 0, 'cpu_pressure': 0, 'io_pressure': 0}, group['direct'])
        self.assertEqual(1, group['members'])

    def test_previous_unavailable_counter_excludes_rate_without_excluding_gauge(self):
        base = extended_sample()
        later = extended_sample(timestamp=1767225660)
        first, second = samples(with_cgroups(base, counters={2: -1, 3: 0, 13: -1})
                                + with_cgroups(later, counters={2: 1000000, 3: 0, 6: 8192, 13: 600}),
                                extended=True)
        self.assertEqual({'memory': 32}, service_groups(second, first)[UNIT]['direct'])

    def test_lifecycle_change_leaves_charged_memory_and_withholds_interval_rates(self):
        import json

        child = direct_investigation()['investigations'][0]
        source = child['atop']
        target = source['samples'][-1]['timestamp_s']
        offset = target - START // 1000000 - 7
        row = dict(lifecycle(UNIT_RESTART_SCHEDULED, offset), _HOSTNAME=HOST)
        child['journal_records'].append(evidence_record(entries(json.dumps(row), A)[0][0]))
        baseline = build(child)
        self.assertEqual([f'{UNIT} / charged RAM'], [row['label'] for row in baseline['deviations']])
        self.assertEqual('Uncertain', baseline['associations'][0]['status'])
        self.assertIn('lifecycle change', baseline['associations'][0]['details']['Cgroup rate limit'])

    def test_reset_unknown_metric_and_process_only_history_do_not_supply_direct_measurements(self):
        child = direct_investigation()['investigations'][0]
        target = child['atop']['samples'][-1]
        reset, = samples(with_cgroups(extended_sample(reset=True), counters={6: 123}), extended=True)
        self.assertEqual({}, service_groups(reset))
        with local_zone('UTC'):
            # Seven prior process-only samples cannot fill a cgroup measurement series.
            history = ''.join(with_cgroups(extended_sample(timestamp=target['timestamp_s'] - step * PERIOD,
                                                           period=PERIOD))
                              for step in range(7, 0, -1))
        child['atop']['samples'] = [*samples(history, extended=True), target]
        child['atop']['correlations'] = [{'sample_index': 7}]
        child['atop']['service_resource_history'] = []
        baseline = build(child)
        self.assertEqual('insufficient', baseline['state'])
        self.assertEqual('0 of 1 available cgroup metrics compared',
                         baseline['associations'][0]['details']['Cgroup comparison coverage'])
