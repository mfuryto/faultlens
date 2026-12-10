"""Capture short-lived Docker assignments on a simulated live event stream."""
from contextlib import contextmanager
import io
import json
import os
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from faultlens import docker_network_archive as archive, docker_network_watch as watcher
from faultlens.commands import CommandRunner, Result
from faultlens.docker_recording_status import WATCH, event_coverage
from faultlens.tui_model import Settings
from faultlens.workflows import render
from faultlens.workspace import workflow_entries
from tests.test_configured_container import IDENTIFIER, OTHER, START
from tests.test_docker_dns import answers, endpoints, investigate, report, upstream
from tests.test_docker_network_history import NetworkRunner, event, owner
from tests.test_docker_recording_status import manager
from tests.test_problem_workflows import A, B


def lifecycle(seconds, action):
    return {**event(seconds), 'Type': 'container', 'Action': action, 'ID': OTHER, 'Container': ''}


class LiveRunner(NetworkRunner):
    def __init__(self, steps, clock):
        super().__init__([report(address='127.0.0.1')], [], [], daemon=[upstream(8)])
        self.steps = steps
        self.clock = clock

    @contextmanager
    def stream_docker_network_events(self, *, since_us=None):
        self.live_since = since_us
        def lines():
            for stamp, frame, self.inventory, self.events in self.steps:
                self.clock.return_value = (START+stamp*1_000_000, stamp*1_000_000)
                yield frame if isinstance(frame, str) else json.dumps(frame)
        yield lines()

    def read_docker_recorder_state(self):
        response = manager(active='inactive', setting='disabled')
        return Result('completed', response.stdout +
                      f'\nId={WATCH}\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n', 0)


class DockerNetworkWatchTests(unittest.TestCase):
    def setUp(self):
        base = self.enterContext(tempfile.TemporaryDirectory())
        self.store = archive.DockerArchive(base)
        self.enterContext(patch.object(archive, 'DockerArchive', return_value=self.store))
        self.clock = self.enterContext(patch('faultlens.docker_network_history.capture_clock',
                                             return_value=(START+2_500_000, 2_500_000)))
        self.boot = self.enterContext(patch('faultlens.docker_network_history.boot_identity', return_value=A))
        self.enterContext(patch.object(watcher, 'boot_identity', return_value=A))

    def watch(self, steps):
        runner = LiveRunner(steps, self.clock)
        self.assertEqual(1, watcher.run(io.StringIO(), runner=runner))
        return runner

    def reconnect(self, seconds, inventory, events, *, steps=(), uptime=None):
        self.clock.return_value = (START+seconds*1_000_000, (seconds if uptime is None else uptime)*1_000_000)
        runner = LiveRunner(steps, self.clock)
        runner.inventory, runner.events = inventory, events
        self.assertEqual(1, watcher.run(io.StringIO(), runner=runner))
        self.assertEqual(START+seconds*1_000_000, runner.live_since)
        return runner

    def test_short_lived_replica_is_attributed_from_connect_and_exit_captures(self):
        connect, die = event(3), lifecycle(9, 'die')
        runner = self.watch([(4, connect, [owner()], [connect]), (10, die, [], [connect, die])])
        self.boot.return_value = B
        investigation = investigate(runner)
        match = answers(investigation)[OTHER]
        self.assertEqual('Archived Docker IP matched', match['state'])
        self.assertEqual(['192.0.2.9'], endpoints(match))
        self.assertEqual(START+9_000_000, match['attempts'][0]['network_assignment']['release_realtime_us'])
        self.assertEqual(2, len(self.store.load()))

    def test_start_retries_connect_capture_when_container_was_not_visible(self):
        connect, start, die = event(3), lifecycle(5, 'start'), lifecycle(9, 'die')
        runner = self.watch([(4, connect, [], [connect]), (6, start, [owner()], [connect, start]),
                             (10, die, [], [connect, start, die])])
        self.boot.return_value = B
        investigation = investigate(runner)
        self.assertEqual('Archived Docker IP matched', answers(investigation)[OTHER]['state'])
        row = next(entry for entry in workflow_entries(investigation, Settings()) if entry.cells[0] == 'Docker IP recording')
        self.assertEqual('Event watcher active', row.cells[1])
        self.assertIn('event gaps', row.cells[2])
        self.assertTrue(any('endpoint IP could not be confirmed' in line for line in row.detail['Event recording gaps']))
        output = io.StringIO()
        render(investigation, output)
        self.assertIn('Docker event stream was interrupted', output.getvalue())

    def test_reconnect_with_same_id_cannot_supply_a_snapshot_for_earlier_connect(self):
        original = event(3)
        self.watch([(7, original, [owner()], [original, event(4, 'disconnect'), event(5)])])
        notes, _ = watcher.load_notes()
        self.assertIn('missing_ip', [row['status'] for row in notes])
        with self.assertRaises(FileNotFoundError):
            self.store.load()

    def test_malformed_stream_is_preserved_as_an_interruption_and_duplicate_events_are_ignored(self):
        connect = event(3)
        self.watch([(4, connect, [owner()], [connect]), (5, connect, [], [connect]), (6, '{truncated', [], [])])
        notes, _ = watcher.load_notes()
        self.assertEqual(['opened', 'captured', 'interrupted'], [row['status'] for row in notes])
        self.assertEqual(1, len(self.store.load()))

    def test_timer_lock_contention_retries_saving_the_same_inventory(self):
        connect = event(3)
        original_append = self.store.append
        with patch.object(self.store, 'append', side_effect=[BlockingIOError(), 'success']) as append, \
                patch('faultlens.docker_network_watch.time.sleep'):
            self.watch([(4, connect, [owner()], [connect])])
        first, second = (call.args[0] for call in append.call_args_list)
        self.assertIs(first, second)
        original_append(second)
        self.assertEqual(OTHER, self.store.load()[0].owners['172.18.0.4'][0][0])

    def test_stream_uses_fixed_local_socket_and_bounds_each_frame(self):
        process = SimpleNamespace(stdout=io.BytesIO(b'x'*4097+b'\n'), pid=17, wait=lambda **_: 0)
        with patch('faultlens.commands.trusted_tool', return_value='/usr/bin/docker'), \
                patch('faultlens.commands.Path.lstat', return_value=SimpleNamespace(st_uid=0, st_mode=stat.S_IFSOCK)), \
                patch('faultlens.commands.subprocess.Popen', return_value=process) as spawn, \
                patch.object(os, 'killpg') as kill:
            with CommandRunner().stream_docker_network_events(since_us=1_500_000) as stream, self.assertRaises(ValueError):
                next(stream)
        self.assertIn('--host=unix:///run/docker.sock', spawn.call_args.args[0])
        self.assertIn('--since=1.500000', spawn.call_args.args[0])
        self.assertNotIn('--filter=event=exec_start', spawn.call_args.args[0])
        self.assertFalse(spawn.call_args.kwargs['shell'])
        self.assertTrue(process.stdout.closed)
        self.assertEqual(17, kill.call_args.args[0])

    def test_interruption_is_clipped_to_selected_window_and_other_boot_is_excluded(self):
        def note(second, status, boot=A):
            return {'boot_id': boot, 'realtime_us': START+second*1_000_000, 'status': status, 'container_id': None}

        notes = [note(9, 'interrupted'), note(13, 'missing_ip', B), note(18, 'opened')]
        coverage = event_coverage(notes, A, START+12_000_000, START+15_000_000, START+20_000_000)
        gap, = coverage['issues']
        self.assertEqual('interrupted', gap['status'])
        self.assertEqual((START+12_000_000, START+15_000_000), (gap['realtime_us'], gap['until_realtime_us']))

    def test_reconnect_recovers_a_proven_attachment_and_deduplicates_repeat_replay(self):
        anchor, joined = event(3, container=IDENTIFIER), event(7)
        self.watch([(4, anchor, [owner(IDENTIFIER, ip='172.18.0.5')], [anchor])])
        self.reconnect(12, [owner()], [anchor, joined], steps=[(13, joined, [owner()], [anchor, joined])])
        runner = self.reconnect(16, [owner()], [anchor, joined])
        self.boot.return_value = B
        self.assertEqual('Archived Docker IP matched', answers(investigate(runner))[OTHER]['state'])
        notes, _ = watcher.load_notes()
        recovered, = (row for row in notes if row['status'] == 'recovered')
        self.assertEqual(OTHER, recovered['container_id'])
        self.assertEqual(START+7_000_000, recovered['realtime_us'])
        coverage = event_coverage(notes, A, START+4_000_000, START+11_000_000, START+16_000_000)
        self.assertEqual(1, coverage['recovered_in_window'])
        self.assertEqual([], coverage['issues'])
        self.assertEqual(2, len(self.store.load()))

    def test_recovered_exit_closes_an_earlier_ip_even_after_replica_is_removed(self):
        joined, die = event(3), lifecycle(9, 'die')
        die['TimeNano'] += 599  # Docker records nanoseconds, the investigation uses microseconds.
        self.watch([(4, joined, [owner()], [joined])])
        runner = self.reconnect(12, [], [joined, die])
        self.boot.return_value = B
        result = answers(investigate(runner))[OTHER]
        self.assertEqual('Archived Docker IP matched', result['state'])
        self.assertEqual(START+9_000_000, result['attempts'][0]['network_assignment']['release_realtime_us'])
        notes, _ = watcher.load_notes()
        self.assertTrue(any(row['status'] == 'recovered' and row['event'][2] == 'die' for row in notes))

    def test_rotated_event_buffer_preserves_a_gap_despite_confirmed_recovery(self):
        anchor, joined = event(3, container=IDENTIFIER), event(7)
        self.watch([(4, anchor, [owner(IDENTIFIER, ip='172.18.0.5')], [anchor])])
        self.reconnect(12, [owner()], [joined])
        notes, _ = watcher.load_notes()
        coverage = event_coverage(notes, A, START+5_000_000, START+11_000_000, START+12_000_000)
        self.assertEqual(1, coverage['recovered_in_window'])
        self.assertEqual(['replay_gap'], [issue['status'] for issue in coverage['issues']])

    def test_replayed_disappeared_replica_is_uncertain_without_an_ip_observation(self):
        anchor, joined, die = event(3, container=IDENTIFIER), event(7), lifecycle(9, 'die')
        self.watch([(4, anchor, [owner(IDENTIFIER, ip='172.18.0.5')], [anchor])])
        runner = self.reconnect(12, [], [anchor, joined, die])
        self.boot.return_value = B
        data = investigate(runner)
        self.assertEqual('Unknown', answers(data)[OTHER]['state'])
        self.assertEqual(1, len(self.store.load()))
        remaining = [row for row in data['docker_network_recording']['watcher']['issues'] if row['status'] == 'replay_missing_ip']
        self.assertEqual([START+7_000_000, START+9_000_000], [row['realtime_us'] for row in remaining])

    def test_timer_snapshot_during_outage_confirms_a_replayed_connect_after_removal(self):
        anchor, joined, die = event(3, container=IDENTIFIER), event(7), lifecycle(9, 'die')
        self.watch([(4, anchor, [owner(IDENTIFIER, ip='172.18.0.5')], [anchor])])
        self.clock.return_value = (START+8_000_000, 8_000_000)
        timer = LiveRunner((), self.clock)
        timer.inventory, timer.events = [owner()], [anchor, joined]
        self.assertEqual('Recorded', archive.record(timer)['state'])
        runner = self.reconnect(12, [], [anchor, joined, die])
        self.boot.return_value = B
        data = investigate(runner)
        self.assertEqual('Archived Docker IP matched', answers(data)[OTHER]['state'])
        recovered = data['docker_network_recording']['watcher']['recovered_in_window']
        self.assertEqual(2, recovered)
        self.assertFalse(any(row['status'] == 'replay_missing_ip'
                             for row in data['docker_network_recording']['watcher']['issues']))

    def test_replay_does_not_assign_old_attachment_the_ip_from_a_later_reconnect(self):
        anchor = event(3, container=IDENTIFIER)
        self.watch([(4, anchor, [owner(IDENTIFIER, ip='172.18.0.5')], [anchor])])
        old, leave, current = event(6), event(9, 'disconnect'), event(11)
        runner = self.reconnect(14, [owner()], [anchor, old, leave, current])
        self.boot.return_value = B
        self.assertEqual('Unknown', answers(investigate(runner))[OTHER]['state'])
        notes, _ = watcher.load_notes()
        self.assertIn(('replay_missing_ip', START+6_000_000), [(row['status'], row['realtime_us']) for row in notes])

    def test_new_boot_cannot_replay_the_prior_boots_checkpoint(self):
        anchor = event(3)
        self.watch([(4, anchor, [owner()], [anchor])])
        with patch.object(watcher, 'boot_identity', return_value=B):
            self.boot.return_value = B
            runner = self.reconnect(12, [owner()], [anchor])
        self.assertEqual([], runner.network_calls)
        notes, _ = watcher.load_notes()
        self.assertTrue(any(row['status'] == 'replay_gap' and row['boot_id'] == B for row in notes))
        self.assertFalse(any(row['status'] == 'recovered' for row in notes))

    def test_clock_change_prevents_using_the_prior_checkpoint(self):
        anchor, joined = event(3, container=IDENTIFIER), event(7)
        self.watch([(4, anchor, [owner(IDENTIFIER, ip='172.18.0.5')], [anchor])])
        self.reconnect(12, [owner()], [anchor, joined], uptime=8)
        notes, _ = watcher.load_notes()
        self.assertTrue(any(row['status'] == 'replay_gap' for row in notes))
        self.assertFalse(any(row['status'] == 'recovered' for row in notes))

    def save_timer_slice(self, second, inventory, events, *, boot=A, uptime=None):
        self.clock.return_value = (START+second*1_000_000, (second if uptime is None else uptime)*1_000_000)
        self.boot.return_value = boot
        timer = LiveRunner((), self.clock)
        timer.inventory, timer.events = inventory, events
        self.assertEqual('Recorded', archive.record(timer)['state'])

    def test_durable_overlaps_recover_a_release_after_its_original_buffer_rotates(self):
        joined, link, die, tail = event(3), event(5, container=IDENTIFIER), lifecycle(9, 'die'), event(11, container=IDENTIFIER)
        self.watch([(4, joined, [owner()], [joined])])
        self.save_timer_slice(6, [owner()], [joined, link])
        self.save_timer_slice(12, [], [link, die, tail])
        runner = self.reconnect(20, [], [tail, event(17, container=IDENTIFIER)])
        self.boot.return_value = B
        data = investigate(runner)
        matched = answers(data)[OTHER]
        self.assertEqual('Archived Docker IP matched', matched['state'])
        proof = matched['attempts'][0]['network_assignment']
        self.assertTrue(proof['durable_events'])
        self.assertEqual(START+9_000_000, proof['release_realtime_us'])
        notes, _ = watcher.load_notes()
        self.assertEqual(1, sum(row['status'] == 'recovered' and row['event'][2] == 'die' for row in notes))
        coverage = event_coverage(notes, A, START+5_000_000, START+19_000_000, START+20_000_000)
        self.assertFalse(any(row['status'] == 'replay_gap' for row in coverage['issues']))
        output = io.StringIO()
        render(data, output)
        self.assertIn('Archived event overlap verified', output.getvalue())

    def test_disjoint_durable_slices_leave_the_exact_unproven_interval(self):
        joined, die, tail = event(3), lifecycle(9, 'die'), event(11, container=IDENTIFIER)
        self.watch([(4, joined, [owner()], [joined])])
        self.save_timer_slice(6, [owner()], [joined])
        self.save_timer_slice(12, [], [die, tail])
        runner = self.reconnect(20, [], [tail])
        self.boot.return_value = B
        self.assertEqual('Unknown', answers(investigate(runner))[OTHER]['state'])
        notes, _ = watcher.load_notes()
        coverage = event_coverage(notes, A, START+5_000_000, START+19_000_000, START+20_000_000)
        gap, = (row for row in coverage['issues'] if row['status'] == 'replay_gap')
        self.assertEqual((START+6_000_000, START+9_000_000), (gap['realtime_us'], gap['until_realtime_us']))
        self.assertFalse(any(row['status'] == 'recovered' and row['event'][2] == 'die' for row in notes))

    def test_archived_events_can_be_recovered_without_a_fresh_inventory(self):
        joined, die = event(3), lifecycle(9, 'die')
        self.watch([(4, joined, [owner()], [joined])])
        self.save_timer_slice(12, [], [joined, die])
        with patch('faultlens.docker_network_history.collect', return_value=(None, {})):
            self.reconnect(20, [], [])
        notes, _ = watcher.load_notes()
        coverage = event_coverage(notes, A, START+5_000_000, START+19_000_000, START+20_000_000)
        self.assertTrue(any(row['status'] == 'recovered' and row['event'][2] == 'die' for row in notes))
        gap, = (row for row in coverage['issues'] if row['status'] == 'replay_gap')
        self.assertEqual(START+12_000_000, gap['realtime_us'])

    def test_copied_event_in_another_boot_or_clock_scope_does_not_bridge(self):
        joined, link, die = event(3), event(5, container=IDENTIFIER), lifecycle(9, 'die')
        self.watch([(4, joined, [owner()], [joined])])
        self.save_timer_slice(6, [owner()], [joined, link], boot=B)
        self.save_timer_slice(7, [owner()], [joined, link], uptime=2)
        runner = self.reconnect(20, [], [link, die])
        self.boot.return_value = B
        self.assertEqual('Unknown', answers(investigate(runner))[OTHER]['state'])
        notes, _ = watcher.load_notes()
        self.assertTrue(any(row['status'] == 'replay_gap' for row in notes))
        self.assertFalse(any(row['status'] == 'recovered' and row['event'][2] == 'die' for row in notes))

    def test_stitched_history_can_exceed_one_engine_buffers_event_limit(self):
        early = [event(3, container=IDENTIFIER) for _ in range(255)]
        late = [event(5, container=IDENTIFIER) for _ in range(255)]
        for index, row in enumerate(early + late):
            row['TimeNano'] += index
        overlap = event(4)
        self.save_timer_slice(5, [owner()], [*early, overlap])
        self.save_timer_slice(7, [owner()], [overlap, *late])
        first, second = self.store.load()
        span, = archive.event_spans([first, second], second.reference)
        self.assertEqual(511, len(span.events))
        self.assertEqual(256, len(span.at(first).events))
        self.assertEqual([256, 256], [len(sample.events) for sample in self.store.load()])
