"""Atop service attribution preserves recorded membership and journal uncertainty."""

import io
import json
import tempfile
import unittest
from unittest.mock import patch

from faultlens.atop import samples
from faultlens.commands import CommandRunner, Result
from faultlens.journal import UNIT_RESTART_SCHEDULED, UNIT_STARTED
from faultlens.service_resources import build, service_groups
from faultlens.recorded_cgroups import system_unit
from faultlens.workflows import render
from tests.test_atop_extended import extended_sample
from tests.test_problem_workflows import START
from tests.test_service_recovery import lifecycle
from tests.test_workload_baselines import CURRENT_DATE, DailyRunner, PAST_DATES, local_zone, recording

HOST = 'synthetic.test'
UNIT = 'worker.service'
GROUP = '/system.slice/worker.service'
INVOCATION = 'b' * 32
OTHER = 'c' * 32


def with_cgroups(text, group=GROUP, pids=(42,), *, duplicates=False, counters=None):
    output = []
    for sample in text.split('SEP\n'):
        if not sample:
            continue
        header = ' '.join(sample.split('CPU ', 1)[1].splitlines()[0].split()[:5])
        values = [len(pids)] + [-1] * 23
        for index, value in (counters or {}).items():
            values[index] = value
        output.extend((sample, f'CGR {header} C {group} ' + ' '.join(map(str, values)) + '\n'))
        if pids:
            output.append(f'CGR {header} P {group} ' + ' '.join(map(str, pids)) + '\n')
        if duplicates:
            output.append(f'CGR {header} P {group} 42\n')
        output.append('SEP\n')
    return ''.join(output)


class ServiceRunner(DailyRunner):
    def __init__(self, *, manager=True, sender=True, transition=False, different_id=False,
                 other_host=False, other_group=False, short_membership=False, legacy=False, both_members=False):
        text = recording(CURRENT_DATE, current=True)
        text = text.replace('42 another-worker S 100 200 100', '42 private-process S 100 2400 1200')
        text = text.replace('42 another-worker', '42 private-process')
        if not legacy:
            pids = (42, 43) if both_members else (42, 44) if short_membership else (42,)
            text = with_cgroups(text, pids=pids)
        super().__init__({date: with_cgroups(recording(date)) for date in PAST_DATES}, incident_payload=text)
        offset = self.anchor - START // 1000000
        self.rows[0]['__MONOTONIC_TIMESTAMP'] = str((offset - 15) * 1000000)
        if manager:
            self.rows.append(dict(lifecycle(UNIT_STARTED, offset - 240, invocation=INVOCATION, job='done'),
                                  _HOSTNAME='other.test' if other_host else HOST))
        if sender:
            message = lifecycle(UNIT_STARTED, offset - 20)
            message.update(_HOSTNAME=HOST, _COMM='private-process', _PID='42', MESSAGE_ID='',
                           _SYSTEMD_UNIT=UNIT, _SYSTEMD_CGROUP=GROUP + ('/other' if other_group else ''),
                           _SYSTEMD_INVOCATION_ID=OTHER if different_id else INVOCATION)
            self.rows.append(message)
        if transition:
            self.rows.append(dict(lifecycle(UNIT_RESTART_SCHEDULED, offset - 10, invocation=INVOCATION),
                                  _HOSTNAME=HOST))

    def read_journal_window(self, start, end, *, query=None, **kwargs):
        result = super().read_journal_window(start, end, query=query, **kwargs)
        if query == 'systemd_events':
            rows = [row for row in self.rows if row.get('_PID') == '1'
                    and start <= int(row['__REALTIME_TIMESTAMP']) <= end]
            return Result('completed', '\n'.join(map(json.dumps, rows)), 0)
        if query == 'kernel_warnings':
            rows = [row for row in self.rows if row.get('_TRANSPORT') == 'kernel']
            return Result('completed', '\n'.join(map(json.dumps, rows)), 0)
        return result


def investigation(**options):
    with local_zone('UTC'):
        return ServiceRunner(**options).investigate()


class ServiceResourceTests(unittest.TestCase):
    def test_cgroup_pid_list_validates_counts_and_retains_other_measurements_on_ambiguity(self):
        raw = extended_sample()
        entry, = samples(with_cgroups(raw), extended=True)
        self.assertEqual('available', entry['extended']['cgroups']['state'])
        self.assertEqual({GROUP: [42]}, entry['extended']['cgroups']['members'])
        broken, = samples(with_cgroups(raw, duplicates=True), extended=True)
        self.assertEqual('ambiguous', broken['extended']['cgroups']['state'])
        self.assertEqual(entry['extended']['process_details'], broken['extended']['process_details'])
        self.assertEqual(UNIT, system_unit('/system.slice/background.slice/worker.service/child'))
        for path in ('/user.slice/worker.service', '/system.slice/worker.service/container.scope',
                     '/system.slice/a.service/worker.service', '/system.slice/../worker.service'):
            self.assertIsNone(system_unit(path))

    def test_service_resources_use_same_recorded_unit_and_expose_invocation_journal(self):
        report = investigation()
        baseline = report['investigations'][0]['service_resources']
        row, = baseline['deviations']
        self.assertEqual((f'{UNIT} / CPU', 60, 5, PAST_DATES, 'Limited'),
                         (row['label'], row['current'], row['median'], row['dates'], row['confidence']))
        self.assertEqual(INVOCATION, row['details']['Invocation'])
        self.assertTrue(row['details']['Invocation link'].startswith('Supported |'))
        self.assertEqual(['1', '42'], [record['metadata']['pid'] for record in row['records']])
        self.assertEqual('42', row['details']['Measured PIDs'])
        out = io.StringIO()
        render(report, out)
        self.assertIn('Service resources\n', out.getvalue())
        self.assertIn('worker.service / CPU | 60 vs 5 % CPU', out.getvalue())
        self.assertIn('worker.service | Supported | ' + INVOCATION, out.getvalue())

    def test_pid_evidence_and_manager_host_cannot_substitute_for_agreement(self):
        for options, expected in (({'manager': False}, 'Possible'), ({'sender': False}, 'Possible'),
                                  ({'other_host': True}, 'Possible'),
                                  ({'other_host': True, 'sender': False}, 'Unverified')):
            with self.subTest(options=options):
                baseline = investigation(**options)['investigations'][0]['service_resources']
                self.assertEqual(expected, baseline['associations'][0]['status'])

    def test_conflict_or_restart_within_interval_never_assigns_a_specific_invocation(self):
        for option in ('transition', 'different_id', 'other_group'):
            with self.subTest(option=option):
                baseline = investigation(**{option: True})['investigations'][0]['service_resources']
                link, = baseline['associations']
                self.assertEqual('Uncertain', link['status'])
                self.assertIsNone(link['invocation_id'])
                self.assertEqual('Unverified', baseline['deviations'][0]['details']['Invocation'])
                self.assertIn('same-boot journal', baseline['next_check'])

    def test_unmeasured_cgroup_members_and_old_atop_do_not_get_zero_service_usage(self):
        baseline = investigation(short_membership=True)['investigations'][0]['service_resources']
        self.assertEqual('insufficient', baseline['state'])
        self.assertEqual('1 of 2 recorded members measured', baseline['associations'][0]['coverage'])
        child = investigation(legacy=True)['investigations'][0]
        self.assertIn('No system service PID membership', child['service_resources']['reason'])
        self.assertEqual('deviations', child['atop']['process_baseline']['state'])

    def test_groups_sum_only_measured_members_and_keep_other_services_separate(self):
        from tests.test_workload_baselines import recording

        with local_zone('UTC'):
            raw = recording(CURRENT_DATE).split('SEP\n')[0] + 'SEP\n'
        grouped, = samples(with_cgroups(with_cgroups(raw), '/system.slice/other.service', (43,)), extended=True)
        groups = service_groups(grouped)
        self.assertEqual({UNIT, 'other.service'}, set(groups))
        self.assertEqual({42}, set(groups[UNIT]['processes']))
        self.assertEqual({43}, set(groups['other.service']['processes']))
        self.assertEqual((5, 5), (groups[UNIT]['cpu'], groups['other.service']['cpu']))

    def test_one_sender_does_not_establish_the_invocation_for_all_measured_processes(self):
        resources = investigation(both_members=True)['investigations'][0]['service_resources']
        link, = resources['associations']
        self.assertEqual(('Possible', INVOCATION, '2 of 2 recorded members measured'),
                         (link['status'], link['invocation_id'], link['coverage']))
        self.assertIn('Only 1 of 2 recorded members', link['reason'])

    def test_same_unit_name_under_different_slice_roots_is_ambiguous(self):
        from tests.test_workload_baselines import recording

        child = investigation()['investigations'][0]
        with local_zone('UTC'):
            raw = recording(CURRENT_DATE).rstrip().split('SEP\n')[-1]
        raw = raw if raw.endswith('SEP') else raw + 'SEP'
        target, = samples(with_cgroups(with_cgroups(raw + '\n'), '/system.slice/other.slice/worker.service',
                                       (43,)), extended=True)
        child['atop']['samples'][-1] = target
        baseline = build(child)
        self.assertEqual('insufficient', baseline['state'])
        link, = baseline['associations']
        self.assertEqual('Uncertain', link['status'])
        self.assertIn('different cgroup roots', link['reason'])

    def test_partial_lifecycle_search_cannot_promote_invocation_to_supported(self):
        child = investigation()['investigations'][0]
        child['global_query_coverage']['systemd_events']['record_limit_reached'] = True
        link, = build(child)['associations']
        self.assertEqual(('Possible', INVOCATION), (link['status'], link['invocation_id']))

    def test_service_can_use_contiguous_same_cgroup_samples_without_matched_days(self):
        report = investigation()
        child = report['investigations'][0]
        source = child['atop']
        target = source['samples'][-1]
        native = ''.join(extended_sample(timestamp=target['timestamp_s'] - steps * 60, period=60)
                         for steps in range(6, 0, -1))
        source['samples'] = [*samples(with_cgroups(native), extended=True), target]
        source['correlations'] = [{'sample_index': 6}]
        source['service_resource_history'] = []
        row, = build(child)['deviations']
        self.assertEqual((60, 5, 6), (row['current'], row['median'], row['intervals']))
        self.assertNotIn('dates', row)

    def test_cgroup_output_limit_preserves_legacy_extended_replay(self):
        with tempfile.TemporaryFile() as file:
            import os

            with patch('faultlens.commands.trusted_tool', return_value='/usr/bin/atop'), patch(
                'faultlens.recordings.open_recording', return_value=os.dup(file.fileno())
            ), patch('faultlens.commands._capture', side_effect=[
                Result('completed', 'Version: 2.12.1', 0), Result('output_limit'),
                Result('completed', extended_sample(), 0),
            ]) as capture:
                result = CommandRunner().read_atop_extended('20260101', 60, 90)
        self.assertEqual('completed', result.state)
        self.assertEqual(['extended-cgroups', 'extended'],
                         [call.args[0][-1] for call in capture.call_args_list[1:]])

    def test_command_runner_only_selects_cgroups_for_supported_atop(self):
        with patch('faultlens.commands._capture', return_value=Result('completed', 'Version: 2.8.1', 0)) as capture:
            self.assertFalse(CommandRunner()._atop_has_cgroups('/usr/bin/atop', '/safe/helper.py'))
            self.assertEqual(['--version', '/usr/bin/atop'], capture.call_args.args[0][-2:])
        with patch('faultlens.commands._capture', return_value=Result('completed', 'Version: 2.11.0', 0)):
            self.assertTrue(CommandRunner()._atop_has_cgroups('/usr/bin/atop', '/safe/helper.py'))
