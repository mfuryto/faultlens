"""Service and process baselines preserve scope, provenance and missing readings."""

import io
import unittest

from faultlens.atop import samples
from faultlens.journal import (JOURNAL_DROPPED, UNIT_FAILURE_RESULT, UNIT_RESTART_SCHEDULED,
                               UNIT_STARTED, entries, evidence_record)
from faultlens.process_baselines import evaluate_processes
from faultlens.service_baselines import build
from faultlens.workflows import collect, render
from tests.test_atop_extended import EPOCH, extended_sample
from tests.test_problem_workflows import A, B, START
from tests.test_service_recovery import LifecycleRunner, UNIT, lifecycle
from tests.test_workload_baselines import CURRENT_DATE, DailyRunner, PAST_DATES, local_zone, recording


def service_investigation(extra=(), *, since=0):
    rows = [lifecycle(UNIT_STARTED, 20, job='done'), lifecycle(UNIT_FAILURE_RESULT, 200),
            lifecycle(UNIT_FAILURE_RESULT, 840, boot=B), lifecycle(UNIT_FAILURE_RESULT, 850, uid='1000'),
            lifecycle(UNIT_FAILURE_RESULT, 860, invocation='c' * 32),
            lifecycle(UNIT_RESTART_SCHEDULED, 880), *extra]
    return collect(LifecycleRunner(rows), mode='period', since_us=START + since * 1000000, until_us=START + 900000000)


def service_child(report):
    return next(child for child in report['investigations'] if child['selected_boot']['boot_id'] == A)


def process_investigation():
    with local_zone('UTC'):
        text = recording(CURRENT_DATE, current=True)
        text = text.replace('42 another-worker S 100 200 100', '42 private-process S 100 2400 1200')
        text = text.replace('42 another-worker', '42 private-process')
        return DailyRunner(incident_payload=text).investigate()


class ServiceBaselineTests(unittest.TestCase):
    def test_compares_same_unit_and_boot_and_counts_each_retained_report_once(self):
        data = service_investigation()
        baseline = service_child(data)['service_baseline']
        self.assertEqual('deviations', baseline['state'])
        failure, restart = baseline['deviations']
        self.assertEqual((f'{UNIT} / failure reports', 1, 0, 6, 'Limited'),
                         (failure['label'], failure['current'], failure['median'], failure['intervals'],
                          failure['confidence']))
        self.assertEqual('c' * 32, failure['records'][0]['unit_metadata']['INVOCATION_ID'])
        self.assertEqual([0, 1, 0, 0, 0, 0], failure['reference_windows'])
        self.assertEqual((1, 0), (restart['current'], restart['median']))
        self.assertIn('job result and invocation', baseline['next_check'])
        other = next(child for child in data['investigations'] if child['selected_boot']['boot_id'] == B)
        self.assertEqual('insufficient', other['service_baseline']['state'])
        out = io.StringIO()
        render(data, out)
        self.assertIn('Service baseline\n', out.getvalue())
        self.assertIn(f'{UNIT} / failure reports', out.getvalue())

    def test_short_window_and_capped_systemd_source_do_not_create_zero_baseline(self):
        result = service_child(service_investigation(since=500))['service_baseline']
        self.assertEqual('insufficient', result['state'])
        self.assertIn('Too little observed unit history', result['coverage_notes'][0])
        child = service_child(service_investigation())
        child['global_query_coverage']['systemd_events']['record_limit_reached'] = True
        self.assertEqual('insufficient', build(child)['state'])

    def test_reported_logging_loss_or_shift_in_clock_excludes_reference_windows(self):
        child = service_child(service_investigation())
        import json

        loss = lifecycle(JOURNAL_DROPPED, 300)
        loss['_TRANSPORT'] = 'driver'
        child['journal_records'].append(evidence_record(entries(json.dumps(loss), A)[0][0]))
        baseline = build(child)
        self.assertEqual('insufficient', baseline['state'])
        self.assertIn('Journal loss reported', baseline['coverage_notes'][0])
        child = service_child(service_investigation([lifecycle(UNIT_STARTED, 400, monotonic=380000000)]))
        baseline = child['service_baseline']
        self.assertEqual('insufficient', baseline['state'])
        self.assertIn('clock mapping changed', baseline['coverage_notes'][0])


class ProcessBaselineTests(unittest.TestCase):
    def test_same_name_in_two_recorded_cgroups_does_not_mix_baselines(self):
        source = self.local_source()
        worker = '/system.slice/worker.service'
        other = '/system.slice/other.service'
        for sample in source['samples']:
            extended = sample['extended']
            original = extended['process_details'][0]
            extended['process_details'].append(dict(original, pid=43, tgid=43, user_cpu_ticks=3600))
            extended['cgroups'] = {'state': 'available', 'members': {worker: [42], other: [43]}}
        target = source['samples'][-1]['extended']['process_details'][0]
        target['user_cpu_ticks'] = 3000
        baseline = evaluate_processes(source)
        row, = baseline['deviations']
        self.assertEqual(('private-process (' + worker + ') / CPU', worker, 5),
                         (row['label'], row['details']['Recorded cgroup'], row['median']))
        self.assertEqual('Limited', row['confidence'])
        members = source['samples'][-2]['extended']['cgroups']['members']
        members[other].append(members.pop(worker)[0])
        self.assertFalse(evaluate_processes(source)['deviations'])

    def test_legacy_name_only_comparison_stops_at_conflicting_recorded_groups(self):
        source = self.local_source()
        worker = '/system.slice/worker.service'
        other = '/system.slice/other.service'
        for sample in source['samples'][:-1]:
            sample['extended']['cgroups'] = {'state': 'available', 'members': {worker: [42]}}
        source['samples'][-1]['extended']['process_details'][0]['user_cpu_ticks'] = 3000
        self.assertEqual('deviations', evaluate_processes(source)['state'])
        source['samples'][-2]['extended']['cgroups']['members'] = {other: [42]}
        self.assertEqual('insufficient', evaluate_processes(source)['state'])

    def test_matched_days_compare_process_cpu_independently_of_host_cpu(self):
        report = process_investigation()
        baseline = report['investigations'][0]['atop']['process_baseline']
        row, = baseline['deviations']
        self.assertEqual(('private-process / CPU', 60, 5, '% CPU', PAST_DATES, 'Limited'),
                         (row['label'], row['current'], row['median'], row['unit'], row['dates'], row['confidence']))
        self.assertIn('process workload', row['next_check'])
        self.assertIn('identity remain unverified', row['reason'])
        out = io.StringIO()
        render(report, out)
        self.assertIn('Process baseline\n', out.getvalue())

    def test_local_comparison_ignores_pid_and_flags_memory_and_faults(self):
        source = self.local_source()
        target = source['samples'][-1]['extended']['process_details'][0]
        target.update(pid=600, tgid=600, reported_resident_bytes=92 * 1024 * 1024,
                      reported_major_page_faults=601)
        baseline = evaluate_processes(source)
        self.assertEqual(['private-process / major faults', 'private-process / resident RAM'],
                         [row['label'] for row in baseline['deviations']])
        self.assertEqual([6, 6], [row['intervals'] for row in baseline['deviations']])
        self.assertIn('storage latency', baseline['next_check'])
        self.assertEqual('600', baseline['deviations'][0]['details']['PIDs in the incident sample'])

    def test_missing_rows_changed_counts_threads_and_reset_cannot_become_zero_readings(self):
        for state in ('missing', 'count', 'thread', 'exited', 'reset'):
            with self.subTest(state=state):
                source = self.local_source()
                prior = source['samples'][-2]
                rows = prior['extended']['process_details']
                if state == 'missing':
                    rows.clear()
                elif state == 'count':
                    rows.append(dict(rows[0], pid=200, tgid=200))
                elif state in {'thread', 'exited'}:
                    rows[0]['included_in_aggregate'] = False
                else:
                    prior['since_boot'] = True
                self.assertEqual('insufficient', evaluate_processes(source)['state'])

    @staticmethod
    def local_source():
        text = ''.join(extended_sample(timestamp=EPOCH + 60 * (index + 1), period=60) for index in range(7))
        return {'samples': samples(text, extended=True), 'correlations': [{'sample_index': 6}]}
