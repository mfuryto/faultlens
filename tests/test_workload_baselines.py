"""Cross-day baselines replay only bounded dates and compare observed workloads."""
from contextlib import contextmanager
from datetime import datetime
import io
import os
import time
import unittest
from unittest.mock import patch

from faultlens.commands import Result
from faultlens.workflows import collect, render
from faultlens.workload_baselines import local_timestamp, replay_windows
from tests.test_atop import sample
from tests.test_atop_extended import extended_sample
from tests.test_problem_workflows import START, Runner, event


CURRENT_DATE = '20260108'
PAST_DATES = ['20260107', '20260106', '20260105', '20260102']
INTERVAL = 60


@contextmanager
def local_zone(name):
    try:
        with patch.dict(os.environ, TZ=name):
            time.tzset()
            yield
    finally:
        time.tzset()


def center_for(date):
    return int(datetime.strptime(date + '120000', '%Y%m%d%H%M%S').timestamp())


def recording(date, *, changed_workload=False, changed_host=False, broken_context=False,
              reset=False, current=False, changed_interval=False, no_disk=False, single_process=False,
              context_tcp_opens=None, incident_tcp_opens=None):
    center = center_for(date)
    period = INTERVAL // 2 if changed_interval else INTERVAL
    context = [center - period * index for index in (3, 2, 1)]
    if broken_context:
        context.pop()
    rows = []
    for timestamp in (*context, center):
        text = extended_sample(timestamp=timestamp, period=period, reset=reset and timestamp == context[-1])
        tcp_opens = incident_tcp_opens if timestamp == center else context_tcp_opens
        if tcp_opens is not None:
            counters = list(range(1, 18))
            counters[11] = tcp_opens
            text = text.replace('upper ' + ' '.join(map(str, range(1, 18))), 'upper ' + ' '.join(map(str, counters)))
        if not single_process:
            extra = []
            for line in text.splitlines():
                fields = line.split()
                if fields[0] in {'PRC', 'PRM'}:
                    fields[6:8] = '43', 'background-worker'
                    fields[18 if fields[0] == 'PRC' else 21] = '43'
                    extra.append(' '.join(fields))
            text = text.replace('SEP\n', '\n'.join(extra) + '\nSEP\n')
        if changed_workload or (current and timestamp == center):
            text = text.replace('private-process', 'another-worker')
        if current and timestamp == center:
            text = text.replace('100 1 600 600 0 4800', '100 1 1800 1200 0 3000')
        if changed_host:
            text = text.replace('synthetic.test', 'other.test')
        if no_disk:
            text = '\n'.join(line for line in text.splitlines() if not line.startswith('DSK ')) + '\n'
        rows.append(text)
    return ''.join(rows)


class DailyRunner(Runner):
    def __init__(self, earlier=None, *, incident_payload=None):
        self.anchor = center_for(CURRENT_DATE)
        super().__init__([event(offset=self.anchor - START // 1000000 - 15)])
        self.calls = []
        earlier = {date: recording(date) for date in PAST_DATES} if earlier is None else earlier
        self.recordings = {CURRENT_DATE: incident_payload if incident_payload is not None else
                           recording(CURRENT_DATE, current=True), **earlier}

    def read_atop_extended(self, date, start, end):
        self.calls.append((date, start, end))
        value = self.recordings.get(date)
        return Result('recording_missing') if value is None else Result('completed', value, 0)

    def read_atop(self, date, start, end):
        self.calls.append((date, start, end))
        return Result('completed', sample(self.anchor, period=INTERVAL), 0)

    def investigate(self, *, extended=True):
        start, end = self.anchor - 5 * INTERVAL, self.anchor + INTERVAL
        return collect(self, mode='period', since_us=start * 1000000, until_us=end * 1000000,
                       atop_date=CURRENT_DATE, atop_extended=extended)


class WorkloadBaselineTests(unittest.TestCase):
    def test_rejects_distinct_prior_volume_without_using_the_incident_spike_for_matching(self):
        with local_zone('UTC'):
            runner = DailyRunner({PAST_DATES[0]: recording(PAST_DATES[0], context_tcp_opens=600),
                                  PAST_DATES[1]: recording(PAST_DATES[1], context_tcp_opens=60),
                                  PAST_DATES[2]: recording(PAST_DATES[2], context_tcp_opens=45)},
                                 incident_payload=recording(CURRENT_DATE, current=True, context_tcp_opens=50,
                                                            incident_tcp_opens=1000))
            data = runner.investigate()
        baseline = data['investigations'][0]['atop']['multi_day_baseline']
        different, comparable, smaller, _ = baseline['day_coverage']
        self.assertEqual('Recorded ingress volume differs', different['state'])
        self.assertEqual({'incident': 100, 'reference': 1200, 'comparable': False},
                         different['ingress_comparison']['tcp_passive_opens'])
        self.assertEqual('Matched', comparable['state'])
        self.assertEqual({'incident': 100, 'reference': 120, 'comparable': True},
                         comparable['ingress_comparison']['tcp_passive_opens'])
        self.assertEqual('Matched', smaller['state'])
        out = io.StringIO()
        render(data, out)
        self.assertIn('TCP passive opens 100 vs 1200 before the interval', ' '.join(out.getvalue().split()))

    def test_reads_four_weekdays_and_reports_incident_spike_using_preincident_process_activity(self):
        with local_zone('UTC'):
            runner = DailyRunner()
            data = runner.investigate()
        self.assertEqual([CURRENT_DATE, *PAST_DATES], [call[0] for call in runner.calls])
        for date, start, end in runner.calls[1:]:
            self.assertEqual(240, end - start)
            with local_zone('UTC'):
                self.assertEqual(center_for(date), end - 30)
        source = data['investigations'][0]['atop']
        row, = source['multi_day_baseline']['deviations']
        self.assertEqual(('CPU execution', 50, 20, 'Well supported', PAST_DATES),
                         (row['label'], row['current'], row['median'], row['confidence'], row['dates']))
        self.assertEqual(4, len(source['samples']))
        self.assertEqual(1, len(source['correlations']))
        self.assertEqual([100] * 4, [day['process_match_percent'] for day in
                                   source['multi_day_baseline']['day_coverage']])
        self.assertIn('Compare the recorded processes', source['multi_day_baseline']['next_check'])
        out = io.StringIO()
        render(data, out)
        self.assertIn('Multi-day baseline\n', out.getvalue())
        self.assertIn('20260107 | Matched | 100% process-activity match', out.getvalue())

    def test_two_matched_days_is_limited_and_records_workload_mismatch_and_missing_file(self):
        with local_zone('UTC'):
            runner = DailyRunner({PAST_DATES[0]: recording(PAST_DATES[0], changed_workload=True),
                                  PAST_DATES[2]: recording(PAST_DATES[2], no_disk=True),
                                  PAST_DATES[3]: recording(PAST_DATES[3])})
            baseline = runner.investigate()['investigations'][0]['atop']['multi_day_baseline']
        row, = baseline['deviations']
        self.assertEqual(('Limited', PAST_DATES[2:]), (row['confidence'], row['dates']))
        self.assertIn('1 lacked comparable measurements', baseline['reason'])
        self.assertEqual(['No comparable interval or workload', 'Recording missing', 'Matched', 'Matched'],
                         [day['state'] for day in baseline['day_coverage']])

    def test_four_days_with_only_one_process_name_are_still_limited(self):
        with local_zone('UTC'):
            runner = DailyRunner({date: recording(date, single_process=True) for date in PAST_DATES},
                                 incident_payload=recording(CURRENT_DATE, current=True, single_process=True))
            baseline = runner.investigate()['investigations'][0]['atop']['multi_day_baseline']
        row, = baseline['deviations']
        self.assertEqual(PAST_DATES, row['dates'])
        self.assertEqual('Limited', row['confidence'])

    def test_gaps_reset_and_incompatible_host_or_sample_interval_are_excluded(self):
        with local_zone('UTC'):
            for issue in ('broken_context', 'changed_host', 'reset', 'changed_interval'):
                with self.subTest(issue=issue):
                    runner = DailyRunner({PAST_DATES[0]: recording(PAST_DATES[0], **{issue: True}),
                                          PAST_DATES[1]: recording(PAST_DATES[1])})
                    baseline = runner.investigate()['investigations'][0]['atop']['multi_day_baseline']
                    self.assertEqual('insufficient', baseline['state'])
                    self.assertIn('1 matching prior days. At least two are required.', baseline['reason'])

    def test_basic_replay_and_missing_preincident_workload_do_not_read_other_dates(self):
        with local_zone('UTC'):
            runner = DailyRunner()
            baseline = runner.investigate(extended=False)['investigations'][0]['atop']
            self.assertNotIn('multi_day_baseline', baseline)
            self.assertEqual([CURRENT_DATE], [call[0] for call in runner.calls])
            runner = DailyRunner(incident_payload=extended_sample(timestamp=center_for(CURRENT_DATE), period=60))
            baseline = runner.investigate()['investigations'][0]['atop']['multi_day_baseline']
        self.assertEqual('insufficient', baseline['state'])
        self.assertIn('two intervals before the incident', baseline['reason'])
        self.assertEqual([CURRENT_DATE], [call[0] for call in runner.calls])

    def test_historical_replay_size_limit_preserves_incident_and_earlier_matched_day(self):
        from faultlens.atop import MAX_OUTPUT_BYTES

        with local_zone('UTC'):
            runner = DailyRunner({PAST_DATES[0]: recording(PAST_DATES[0]),
                                  PAST_DATES[1]: 'x' * MAX_OUTPUT_BYTES})
            source = runner.investigate()['investigations'][0]['atop']
        self.assertEqual([CURRENT_DATE, *PAST_DATES[:2]], [date for date, _, _ in runner.calls])
        self.assertEqual('available', source['state'])
        self.assertEqual(4, len(source['samples']))
        baseline = source['multi_day_baseline']
        self.assertEqual('insufficient', baseline['state'])
        self.assertEqual(['Matched', 'Replay size limit reached', 'Replay size limit reached',
                          'Replay size limit reached'], [day['state'] for day in baseline['day_coverage']])

    def test_uses_local_clock_across_dst_and_rejects_ambiguous_or_missing_wall_time(self):
        with local_zone('Europe/Oslo'):
            wall = datetime(2026, 10, 26, 12)
            self.assertIsNone(local_timestamp(datetime(2026, 10, 25, 2, 30)))
            self.assertIsNone(local_timestamp(datetime(2026, 3, 29, 2, 30)))
            windows = list(replay_windows(int(wall.timestamp()), INTERVAL))
            for _, (_, center, _, _) in windows:
                self.assertEqual(wall.time(), datetime.fromtimestamp(center).time())
            self.assertEqual(25 * 3600 + 2 * 86400, int(wall.timestamp()) - windows[0][1][1])

    def test_midnight_context_can_span_two_files_with_a_shared_replay_limit(self):
        from faultlens.atop import samples
        from faultlens.workload_baselines import evaluate_days

        with local_zone('UTC'):
            center = int(datetime(2026, 1, 8, 0, 1).timestamp())
            incident = [extended_sample(timestamp=center - offset * INTERVAL, period=INTERVAL)
                        for offset in (2, 1, 0)]
            source = {'samples': samples(''.join(incident), extended=True),
                      'correlations': [{'sample_index': 2}]}
            calls = []

            def read(date, start, end):
                calls.append(date)
                midnight = int(datetime.strptime(date, '%Y%m%d').timestamp())
                output = ''.join(extended_sample(timestamp=stamp, period=INTERVAL)
                                 for stamp in (midnight, midnight + INTERVAL, midnight + 86340)
                                 if stamp > 0 and start <= stamp <= end)
                return Result('completed', output, 0)

            baseline = evaluate_days(source, read)
        self.assertEqual(['20260106', '20260107', '20260105', '20260106'], calls)
        self.assertEqual(['Matched', 'Matched', 'Replay count limit reached', 'Replay count limit reached'],
                         [day['state'] for day in baseline['day_coverage']])
        self.assertEqual('no_deviations', baseline['state'])
        self.assertTrue(baseline['limited'])
