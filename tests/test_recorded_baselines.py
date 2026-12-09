"""Historical comparisons use comparable retained intervals and report their limits."""
import io
import unittest

from faultlens.commands import Result
from faultlens.recorded_baselines import evaluate
from faultlens.recording_presentation import baseline_view
from faultlens.workflows import collect, render
from tests.test_atop import sample
from tests.test_problem_workflows import START, Runner, event


def recording(size=13):
    return {'samples': [
        {'timestamp_s': index * 10, 'interval_s': 10, 'since_boot': False,
         'recorded_hostname': 'synthetic.test', 'logical_cpus': 4, 'cpu_execution_percent': 10,
         'cpu_iowait_percent': 0, 'cpu_steal_percent': 0, 'memory_total_bytes': 1000,
         'memory_free_bytes': 600, 'swap_total_bytes': 1000, 'swap_used_bytes': 0,
         'extended': {'state': 'available',
                      'disks': [{'device': 'vda', 'device_sha256': 'disk-label', 'io_milliseconds': 100}],
                      'interfaces': [{'interface': 'eth0', 'interface_sha256': 'interface-label',
                                      'receive_drops': 0, 'transmit_drops': 0,
                                      'received_bytes': 10240, 'transmitted_bytes': 0}]}}
        for index in range(size)], 'correlations': [{'sample_index': size - 1}]}


class RecordedBaselineTests(unittest.TestCase):
    def test_resource_deviations_include_units_and_put_pressure_before_traffic(self):
        source = recording()
        target = source['samples'][-1]
        target.update(cpu_execution_percent=40, cpu_iowait_percent=10, cpu_steal_percent=8,
                      memory_free_bytes=200, swap_used_bytes=200)
        target['extended']['disks'][0]['io_milliseconds'] = 4100
        target['extended']['interfaces'][0].update(receive_drops=100, received_bytes=10240000)
        baseline = evaluate(source)
        self.assertEqual('deviations', baseline['state'])
        rows = {row['label']: row for row in baseline['deviations']}
        self.assertEqual('Receive drops · eth0', next(iter(rows)))
        self.assertIn('Check the same interface', baseline['next_check'])
        self.assertEqual({'CPU I/O wait', 'CPU steal', 'CPU execution', 'Recorded free RAM', 'Swap used',
                          'Disk I/O time · vda', 'Receive drops · eth0', 'Receive traffic · eth0'}, rows.keys())
        self.assertEqual(('Well supported', -40), (rows['Recorded free RAM']['confidence'],
                                                  rows['Recorded free RAM']['delta']))
        disk = rows['Disk I/O time · vda']
        self.assertEqual(('Limited', 'ms/s', 410, 10), (disk['confidence'], disk['unit'], disk['current'], disk['median']))
        self.assertEqual(1000, rows['Receive traffic · eth0']['current'])
        self.assertIn('Workload', baseline['limit'])

    def test_fewer_than_six_and_breaks_in_comparability_do_not_report_deviations(self):
        self.assertEqual('insufficient', evaluate(recording(6))['state'])
        for change in ({'since_boot': True}, {'recorded_hostname': 'different.test'}, {'logical_cpus': 8},
                       {'timestamp_s': 55}, {'interval_s': 5}):
            with self.subTest(change=change):
                source = recording(7)
                source['samples'][5].update(change)
                baseline = evaluate(source)
                self.assertEqual('insufficient', baseline['state'])
                self.assertIn('At least six are required', baseline['reason'])

    def test_missing_fields_changed_capacity_and_new_interface_only_exclude_those_series(self):
        source = recording(8)
        target = source['samples'][-1]
        target.update(cpu_execution_percent=50, memory_free_bytes=20, swap_used_bytes=500)
        target['extended']['interfaces'][0]['receive_drops'] = 500
        source['samples'][4]['memory_total_bytes'] = 1100
        source['samples'][3].pop('swap_used_bytes')
        source['samples'][5]['extended']['interfaces'].clear()
        baseline = evaluate(source)
        row, = baseline['deviations']
        self.assertEqual(('CPU execution', 'Limited', 7), (row['label'], row['confidence'], row['intervals']))
        self.assertIn('6 lacked comparable measurements', baseline['reason'])

    def test_uses_only_bounded_history_before_the_latest_overlapping_interval(self):
        source = recording(30)
        source['samples'][27]['cpu_execution_percent'] = 30
        source['samples'][29]['cpu_execution_percent'] = 99
        source['correlations'] = [{'sample_index': 27}, {'sample_index': 24}]
        for row in source['samples'][:3]:
            row['cpu_execution_percent'] = 99
        baseline = evaluate(source)
        row, = baseline['deviations']
        self.assertEqual(27, baseline['sample_index'])
        self.assertEqual((24, 30, 10), (row['intervals'], row['current'], row['median']))

    def test_variable_history_and_unretained_disk_or_network_are_visible(self):
        source = recording(7)
        for row, execution in zip(source['samples'], (10, 15, 30, 35, 45, 60, 56)):
            row['cpu_execution_percent'] = execution
            row.pop('extended')
        baseline = evaluate(source)
        self.assertEqual('no_deviations', baseline['state'])
        self.assertIn('No disk or interface series were retained', baseline['reason'])
        self.assertEqual(('No clear deviation', 'Limited'), baseline_view(source)[1:])
        source['correlations'].clear()
        self.assertIn('No retained recording interval overlaps', evaluate(source)['reason'])

    def test_investigate_cli_reports_the_deviation_and_first_check(self):
        result = baseline_investigation()
        report = result['investigations'][0]['atop']['baseline']
        self.assertEqual('deviations', report['state'])
        out = io.StringIO()
        render(result, out)
        self.assertIn('Historical baseline\n', out.getvalue())
        self.assertIn('CPU execution | 50 % vs 20 % | Limited', out.getvalue())
        self.assertIn('First check: Compare the recorded processes', out.getvalue())


def baseline_investigation():
    runner = Runner([event(offset=71)])
    start_s = START // 1000000
    payload = ''.join(sample(start_s + offset, period=10) for offset in range(10, 80, 10))
    payload += sample(start_s + 80, period=10).replace('100 1 100 100 0 800', '100 1 300 200 0 500')
    runner.read_atop = lambda *args: Result('completed', payload, 0)
    return collect(runner, mode='period', since_us=START, until_us=START + 120000000, atop_date='20260101')
