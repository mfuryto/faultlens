"""Only the observed server-side TCP connection can identify the live responder."""

import json
import unittest
from unittest.mock import Mock, patch

from faultlens.commands import CommandRunner, Result
from faultlens.http_identity import ResponseProbe, birth_bounds, compare, socket_owners, trace
from faultlens.http_kernel_trace import KernelEvidence, KernelWriter
from faultlens.local_http import detail

SERVER = ('127.0.0.1', 8080)
CLIENT = ('127.0.0.1', 49200)
UNIT = 'worker.service'
GROUP = '/system.slice/' + UNIT
BOOT = 'a' * 32
INVOCATION = 'b' * 32
OTHER_INVOCATION = 'c' * 32
TARGET = {'unit': UNIT, 'boot_id': BOOT, 'invocation_id': INVOCATION}
OWNER = 'users:(("worker",pid=42,fd=7))'
SHARED = 'users:(("worker",pid=42,fd=7),("other",pid=56,fd=8))'
PROBE = ResponseProbe('d' * 32, 204, 800_000, 850_000)
CLIENT_ROW = 'tcp ESTAB 0 0 127.0.0.1:49200 127.0.0.1:8080 users:(("client",pid=99,fd=8))\n'


def connection(owner=OWNER, client_port=49200):
    return f'tcp ESTAB 0 0 127.0.0.1:8080 127.0.0.1:{client_port} {owner}\n'


def success(stdout):
    return Result('completed', stdout, 0)


def manager(main_pid=42, invocation=INVOCATION, cgroup=GROUP, activated=500_000, main_started=600_000, unit=UNIT):
    return success(f'Id={unit}\nActiveState=active\nControlGroup={cgroup}\n'
                   f'MainPID={main_pid}\nInvocationID={invocation}\n'
                   f'InactiveExitTimestampMonotonic={activated}\nExecMainStartTimestampMonotonic={main_started}\n')


def stat(pid, parent=1, ticks=42):
    fields = ['0'] * 22
    fields[0], fields[1], fields[19] = 'S', str(parent), str(ticks)
    return f'{pid} (http server) ' + ' '.join(fields)


def worker_log(invocation=INVOCATION, stamp=900_000, **fields):
    row = {'_PID': '42', '_BOOT_ID': BOOT, '_SYSTEMD_UNIT': UNIT, '_SYSTEMD_CGROUP': GROUP,
           '_SYSTEMD_INVOCATION_ID': invocation, '_TRANSPORT': 'journal', '__MONOTONIC_TIMESTAMP': str(stamp)}
    return json.dumps({**row, **fields})


def response_write(pid=42, invocation=INVOCATION, stamp=840_000, **fields):
    metadata = {'_PID': str(pid), 'FAULTLENS_HTTP_PROBE_ID': PROBE.token,
                'FAULTLENS_HTTP_RESPONSE_WRITTEN': '1', 'FAULTLENS_HTTP_SOCKET_INODE': '81923',
                'HTTP_RESPONSE_STATUS_CODE': str(PROBE.status)}
    return worker_log(invocation, stamp, **{**metadata, **fields})


class HttpIdentityTests(unittest.TestCase):
    def setUp(self):
        self.runner = Mock(spec=CommandRunner)
        self.runner.read_http_peer.return_value = success(CLIENT_ROW + connection())
        self.runner.read_http_service.return_value = manager()
        self.runner.read_http_worker_identity.return_value = success('')
        self.runner.read_http_response_writer.return_value = success('')
        self.sources = Mock()
        self.files = {'/proc/42/stat': stat(42),
                      '/proc/42/cgroup': f'0::{GROUP}\n',
                      '/proc/sys/kernel/random/boot_id': BOOT}
        self.sources.read.side_effect = self.read
        readlink = patch('faultlens.http_identity.os.readlink', return_value='socket:[81923]')
        self.readlink = readlink.start()
        self.addCleanup(readlink.stop)

    def read(self, path, limit):
        try:
            return self.files[path]
        except KeyError:
            raise FileNotFoundError(path) from None

    def observe(self, probe=None, kernel=None):
        return trace(SERVER, CLIENT, runner=self.runner, sources=self.sources, probe=probe, kernel=kernel)

    def worker(self, parent=1, bounds=(720_000, 730_000)):
        self.runner.read_http_service.return_value = manager(main_pid=73)
        self.files.update({'/proc/42/stat': stat(42, parent, ticks=72), '/proc/73/stat': stat(73, ticks=61),
                           '/proc/73/cgroup': f'0::{GROUP}\n'})
        clock = patch('faultlens.http_identity.time.monotonic_ns', return_value=2_000_000_000)
        clock.start()
        self.addCleanup(clock.stop)
        bounded_clock = patch('faultlens.http_identity.birth_bounds', return_value=bounds)
        bounded_clock.start()
        self.addCleanup(bounded_clock.stop)

    def shared(self, parent=73):
        self.worker(parent=parent)
        self.runner.read_http_peer.return_value = success(connection(SHARED))
        self.files.update({'/proc/56/stat': stat(56, parent, ticks=79), '/proc/56/cgroup': f'0::{GROUP}\n'})

    def test_exact_server_side_and_stable_main_pid_match_selected_invocation(self):
        self.runner.read_http_peer.return_value = success(CLIENT_ROW + connection() + connection(client_port=49201))
        observed = self.observe()
        self.assertEqual((UNIT, 42, INVOCATION, BOOT),
                         (observed['unit'], observed['pid'], observed['invocation_id'], observed['boot_id']))
        self.assertEqual(2, self.runner.read_http_peer.call_count)
        self.assertEqual(2, self.runner.read_http_service.call_count)
        self.assertIn('Same invocation', compare(observed, TARGET))

    def test_listener_client_socket_and_other_connections_cannot_identify_responder(self):
        listener = 'tcp LISTEN 0 0 127.0.0.1:8080 0.0.0.0:* ' + OWNER + '\n'
        self.runner.read_http_peer.return_value = success(listener + CLIENT_ROW + connection(client_port=49201))
        observed = self.observe()
        self.assertIsNone(observed['unit'])
        self.assertIn('Uncertain', compare(observed, TARGET))
        self.runner.read_http_service.assert_not_called()

    def test_hidden_owner_cannot_be_attributed(self):
        self.runner.read_http_peer.return_value = success(connection(''))
        self.assertIsNone(self.observe()['invocation_id'])
        self.runner.read_http_service.assert_not_called()

    def test_unreadable_shared_owner_prevents_attribution_to_the_visible_owner(self):
        self.runner.read_http_peer.return_value = success(connection(SHARED))
        observed = self.observe()
        self.assertEqual((42, 56), observed['pids'])
        self.assertIsNone(observed['unit'])
        self.assertIsNone(observed['invocation_id'])
        self.assertIn('unavailable', observed['reason'])
        self.runner.read_http_service.assert_not_called()

    def test_shared_workers_with_stable_ancestry_match_one_invocation(self):
        self.shared()
        observed = self.observe()
        self.assertEqual((UNIT, (42, 56), INVOCATION), (observed['unit'], observed['pids'], observed['invocation_id']))
        self.assertIsNone(observed['pid'])
        self.assertIn('All reported socket owners', compare(observed, TARGET))
        self.assertEqual(2, self.runner.read_http_service.call_count)
        self.assertEqual({(UNIT, 42, BOOT), (UNIT, 56, BOOT)},
                         {call.args for call in self.runner.read_http_worker_identity.call_args_list})
        view = detail({'endpoint': 'http://localhost:8080/health', 'status': 204, 'identity': observed,
                       'checked_at_us': 1_760_000_000_000_000}, TARGET)
        self.assertEqual('42, 56', view['Reported socket owner PIDs'])
        self.assertNotIn('Socket owner PID', view)
        self.assertEqual(INVOCATION, view['Socket owner invocation'])

    def test_shared_main_process_and_proven_worker_match_one_invocation(self):
        self.shared()
        holders = 'users:(("worker",pid=42,fd=7),("main",pid=73,fd=8))'
        self.runner.read_http_peer.return_value = success(connection(holders))
        observed = self.observe()
        self.assertEqual((42, 73), observed['pids'])
        self.assertEqual(INVOCATION, observed['invocation_id'])
        self.runner.read_http_worker_identity.assert_called_once_with(UNIT, 42, BOOT)

    def test_shared_socket_can_match_an_earlier_invocation(self):
        self.shared(parent=1)
        self.runner.read_http_worker_identity.side_effect = lambda unit, pid, boot: success(
            worker_log(OTHER_INVOCATION, stamp=350_000, _PID=str(pid)))
        with patch('faultlens.http_identity.birth_bounds', return_value=(100_000, 110_000)):
            observed = self.observe()
        self.assertEqual(OTHER_INVOCATION, observed['invocation_id'])
        self.assertIn('Different invocation', compare(observed, TARGET))

    def test_shared_socket_between_invocations_has_no_attributed_invocation(self):
        self.shared()
        self.runner.read_http_worker_identity.side_effect = lambda unit, pid, boot: success(
            worker_log(OTHER_INVOCATION, stamp=350_000, _PID='56') if pid == 56 else '')
        with patch('faultlens.http_identity.birth_bounds', side_effect=[(720_000, 730_000), (100_000, 110_000)]):
            observed = self.observe()
        self.assertIsNone(observed['invocation_id'])
        self.assertEqual(UNIT, observed['unit'])
        self.assertIn('different invocations', observed['reason'])
        view = detail({'endpoint': 'http://localhost:8080/health', 'status': 204, 'identity': observed,
                       'checked_at_us': 1_760_000_000_000_000}, TARGET)
        self.assertIn('HTTP 204', view['HTTP result'])
        self.assertEqual([f'PID 42 | {UNIT} | {INVOCATION}', f'PID 56 | {UNIT} | {OTHER_INVOCATION}'],
                         view['Reported owner evidence'])
        self.assertIn('unverified', view['Link to selected service'])
        self.assertEqual(['HTTP result', 'Link to selected service', 'Identity evidence'], list(view)[:3])

    def test_shared_socket_with_unproven_worker_does_not_choose_known_invocation(self):
        self.shared()
        self.files['/proc/56/stat'] = stat(56, parent=1, ticks=79)
        observed = self.observe()
        self.assertIsNone(observed['invocation_id'])
        self.assertTrue(observed['manager_confirmed'])
        self.assertIn('At least one reported socket owner', observed['reason'])
        self.assertEqual([INVOCATION, None], [owner['invocation_id'] for owner in observed['owner_evidence']])

    def test_shared_socket_across_services_leaves_service_uncertain(self):
        self.shared()
        self.files['/proc/56/cgroup'] = '0::/system.slice/backend.service\n'
        observed = self.observe()
        self.assertIsNone(observed['unit'])
        self.assertIn('different system service cgroups', observed['reason'])
        self.assertIn('Uncertain', compare(observed, TARGET))
        self.runner.read_http_service.assert_not_called()

    def test_changed_owner_set_or_descriptor_inode_prevents_shared_attribution(self):
        self.shared()
        self.runner.read_http_peer.side_effect = [success(connection(SHARED)), success(connection())]
        self.assertIn('could not be rechecked', self.observe()['reason'])
        self.runner.read_http_peer.side_effect = None
        self.readlink.side_effect = lambda path: 'socket:[81923]' if '/42/' in path else 'socket:[81924]'
        self.assertIn('same accepted socket', self.observe()['reason'])

    def test_shared_identity_budget_never_uses_only_the_first_owner(self):
        self.shared()
        with patch('faultlens.http_identity.time.monotonic', side_effect=[0, 0, 4]):
            observed = self.observe()
        self.assertIsNone(observed['invocation_id'])
        self.assertIn('timed out before all socket owners', observed['reason'])
        self.runner.read_http_worker_identity.assert_called_once_with(UNIT, 42, BOOT)

    def test_response_writer_disambiguates_current_invocation_when_owners_disagree(self):
        self.shared()
        self.runner.read_http_worker_identity.side_effect = lambda unit, pid, boot: success(
            worker_log(OTHER_INVOCATION, stamp=350_000, _PID='56') if pid == 56 else '')
        self.runner.read_http_response_writer.return_value = success(response_write())

        with patch('faultlens.http_identity.birth_bounds', side_effect=lambda sources, ticks: (
            (100_000, 110_000) if ticks == 79 else (720_000, 730_000)
        )):
            self.assertIsNone(self.observe()['invocation_id'])
            observed = self.observe(PROBE)
        self.assertEqual((42, INVOCATION), (observed['sender_pid'], observed['invocation_id']))
        self.assertIn('response writer matches', compare(observed, TARGET))
        view = detail({'endpoint': 'http://localhost:8080/health', 'status': 204, 'identity': observed,
                       'checked_at_us': 1_760_000_000_000_000}, TARGET)
        self.assertEqual(42, view['Response sender PID'])
        self.assertEqual(INVOCATION, view['Response sender invocation'])
        self.assertEqual('42, 56', view['Reported socket owner PIDs'])
        self.assertNotIn(PROBE.token, str(view))
        self.runner.read_http_response_writer.assert_called_once_with(PROBE.token, BOOT)

    def test_response_writer_disambiguates_different_services(self):
        self.shared(parent=1)
        other_unit = 'proxy.service'
        other_group = '/system.slice/' + other_unit
        self.files['/proc/56/cgroup'] = f'0::{other_group}\n'
        self.runner.read_http_service.return_value = manager(main_pid=56, cgroup=other_group, unit=other_unit)
        direct = response_write(pid=56, _SYSTEMD_UNIT=other_unit, _SYSTEMD_CGROUP=other_group)
        unrelated_socket = response_write(FAULTLENS_HTTP_SOCKET_INODE='42920')
        self.runner.read_http_response_writer.return_value = success(direct + '\n' + unrelated_socket)
        observed = self.observe(PROBE)
        self.assertEqual((56, other_unit, INVOCATION), (observed['sender_pid'], observed['unit'], observed['invocation_id']))
        self.assertIn('Different service | The response writer', compare(observed, TARGET))

    def test_response_writer_can_be_proven_when_its_invocation_is_uncertain(self):
        self.shared()
        self.runner.read_http_response_writer.return_value = success(response_write(invocation=OTHER_INVOCATION))
        observed = self.observe(PROBE)
        self.assertEqual(42, observed['sender_pid'])
        self.assertIsNone(observed['invocation_id'])
        self.assertIn('conflict', observed['reason'])

    def test_response_writer_pid_does_not_require_a_supported_system_service(self):
        self.shared()
        group = '/user.slice/session.scope'
        self.files['/proc/42/cgroup'] = f'0::{group}\n'
        self.runner.read_http_response_writer.return_value = success(response_write(_SYSTEMD_CGROUP=group))
        observed = self.observe(PROBE)
        self.assertEqual(42, observed['sender_pid'])
        self.assertIsNone(observed['unit'])
        self.assertIsNone(observed['invocation_id'])

    def test_response_writer_old_invocation_needs_earlier_worker_evidence(self):
        self.shared(parent=1)
        self.runner.read_http_response_writer.return_value = success(response_write(invocation=OTHER_INVOCATION))
        with patch('faultlens.http_identity.birth_bounds', return_value=(100_000, 110_000)):
            self.assertIsNone(self.observe(PROBE)['invocation_id'])
            self.runner.read_http_worker_identity.return_value = success(worker_log(OTHER_INVOCATION, stamp=350_000))
            observed = self.observe(PROBE)
        self.assertEqual((42, OTHER_INVOCATION), (observed['sender_pid'], observed['invocation_id']))

    def test_conflicting_writers_keep_consensus_without_choosing_a_sender(self):
        self.shared()
        self.runner.read_http_response_writer.return_value = success(response_write() + '\n' + response_write(pid=56))
        observed = self.observe(PROBE)
        self.assertIsNone(observed['sender_pid'])
        self.assertEqual(INVOCATION, observed['invocation_id'])
        self.assertIn('Several processes', observed['sender_evidence'])

    def test_write_record_from_outside_owner_scope_prevents_consensus_attribution(self):
        self.shared()
        self.runner.read_http_response_writer.return_value = success(response_write(pid=99))
        observed = self.observe(PROBE)
        self.assertEqual([INVOCATION, INVOCATION], [row['invocation_id'] for row in observed['owner_evidence']])
        self.assertIsNone(observed['sender_pid'])
        self.assertIsNone(observed['invocation_id'])
        self.assertIn('Uncertain', compare(observed, TARGET))

    def test_kernel_writer_disambiguates_shared_socket_without_a_write_record(self):
        self.shared()
        self.files['/proc/56/stat'] = stat(56, parent=1, ticks=79)
        self.runner.read_http_worker_identity.side_effect = lambda unit, pid, boot: success(
            worker_log(OTHER_INVOCATION, stamp=350_000, _PID='56') if pid == 56 else '')
        kernel = KernelEvidence('Verified header coverage', KernelWriter(42, 81923, 720_000_000))
        with patch('faultlens.http_identity.os.sysconf', return_value=100), patch(
            'faultlens.http_identity.birth_bounds', side_effect=lambda sources, ticks: (
                (100_000, 110_000) if ticks == 79 else (720_000, 730_000)
            )
        ):
            self.assertIsNone(self.observe(PROBE)['invocation_id'])
            observed = self.observe(PROBE, kernel)
        self.assertEqual((42, INVOCATION), (observed['sender_pid'], observed['invocation_id']))
        self.assertIn('TCP byte range', observed['sender_evidence'])

    def test_kernel_writer_must_match_the_inode_and_live_process_lifetime(self):
        self.shared()
        for writer in (KernelWriter(42, 99999, 720_000_000), KernelWriter(42, 81923, 820_000_000),
                       KernelWriter(99, 81923, 720_000_000)):
            with self.subTest(writer=writer), patch('faultlens.http_identity.os.sysconf', return_value=100):
                observed = self.observe(PROBE, KernelEvidence('Trace result', writer))
                self.assertIsNone(observed['sender_pid'])
                self.assertIsNone(observed['invocation_id'])

    def test_kernel_and_journal_disagreement_keeps_the_response_unattributed(self):
        self.shared()
        self.runner.read_http_response_writer.return_value = success(response_write(pid=56))
        with patch('faultlens.http_identity.os.sysconf', return_value=100):
            observed = self.observe(PROBE, KernelEvidence('Trace result', KernelWriter(42, 81923, 720_000_000)))
        self.assertIsNone(observed['sender_pid'])
        self.assertIsNone(observed['invocation_id'])
        self.assertIn('disagree', observed['sender_evidence'])

    def test_response_writer_requires_exact_request_socket_and_trusted_live_process(self):
        self.shared()
        for changes in ({'FAULTLENS_HTTP_PROBE_ID': 'a' * 32},
                        {'FAULTLENS_HTTP_RESPONSE_WRITTEN': '0'},
                        {'FAULTLENS_HTTP_SOCKET_INODE': '81924'},
                        {'HTTP_RESPONSE_STATUS_CODE': '503'}, {'_PID': '99'},
                        {'_SYSTEMD_CGROUP': GROUP + '/other'}, {'_SYSTEMD_UNIT': 'other.service'},
                        {'_BOOT_ID': 'f' * 32}, {'_TRANSPORT': 'stdout'},
                        {'__MONOTONIC_TIMESTAMP': '799999'}, {'__MONOTONIC_TIMESTAMP': '1950000'}):
            with self.subTest(changes=changes):
                self.runner.read_http_response_writer.return_value = success(response_write(**changes))
                self.assertIsNone(self.observe(PROBE)['sender_pid'])

    def test_response_writer_rejects_reused_pid_and_changing_sockets(self):
        self.shared()
        self.runner.read_http_response_writer.return_value = success(response_write())
        with patch('faultlens.http_identity.birth_bounds', return_value=(841_000, 849_000)):
            observed = self.observe(PROBE)
        self.assertIsNone(observed['sender_pid'])
        self.assertIn('lifetime', observed['sender_evidence'])
        self.runner.read_http_peer.side_effect = [success(connection(SHARED)), success(connection())]
        observed = self.observe(PROBE)
        self.assertIsNone(observed['sender_pid'])
        self.assertIsNone(observed['invocation_id'])

    def test_duplicate_descriptor_does_not_count_as_an_additional_process(self):
        duplicate = 'users:(("worker",pid=42,fd=7),("worker",pid=42,fd=12))'
        self.runner.read_http_peer.side_effect = [success(connection(duplicate)), success(connection())]
        observed = self.observe()
        self.assertEqual((42,), observed['pids'])
        self.assertEqual(42, observed['pid'])
        self.assertEqual(INVOCATION, observed['invocation_id'])
        self.assertEqual(3, self.readlink.call_count)

    def test_worker_can_be_linked_to_service_but_invocation_remains_uncertain(self):
        self.runner.read_http_service.return_value = manager(main_pid=73)
        observed = self.observe()
        self.assertEqual(UNIT, observed['unit'])
        self.assertTrue(observed['manager_confirmed'])
        self.assertIsNone(observed['invocation_id'])
        self.assertIn('unverified', compare(observed, TARGET))

    def test_new_worker_under_stable_main_pid_matches_without_journal_logs(self):
        self.worker(parent=51)
        self.files.update({'/proc/51/stat': stat(51, parent=73, ticks=68),
                           '/proc/51/cgroup': f'0::{GROUP}/workers\n'})
        observed = self.observe()
        self.assertEqual(INVOCATION, observed['invocation_id'])
        self.assertIn('ancestry', observed['reason'])
        self.assertIn('Same invocation', compare(observed, TARGET))
        self.runner.read_http_worker_identity.assert_called_once_with(UNIT, 42, BOOT)

    def test_trusted_worker_journal_can_link_a_reparented_worker(self):
        self.worker()
        self.runner.read_http_worker_identity.return_value = success(worker_log(_TRANSPORT='syslog'))
        observed = self.observe()
        self.assertEqual(INVOCATION, observed['invocation_id'])
        self.assertIn('Trusted journal metadata', observed['reason'])

    def test_surviving_worker_can_match_the_earlier_invocation(self):
        self.worker(parent=73, bounds=(100_000, 110_000))
        self.files['/proc/42/stat'] = stat(42, 73, ticks=10)
        self.runner.read_http_worker_identity.return_value = success(worker_log(OTHER_INVOCATION, stamp=350_000))
        observed = self.observe()
        self.assertEqual(OTHER_INVOCATION, observed['invocation_id'])
        self.assertIn('Different invocation', compare(observed, TARGET))
        self.assertIn('Same invocation', compare(observed, {**TARGET, 'invocation_id': OTHER_INVOCATION}))

    def test_surviving_worker_does_not_inherit_current_invocation_from_reused_cgroup(self):
        self.worker(parent=73, bounds=(100_000, 110_000))
        self.runner.read_http_worker_identity.return_value = success(worker_log())
        observed = self.observe()
        self.assertIsNone(observed['invocation_id'])
        self.assertIn('previous use', observed['reason'])

    def test_new_main_start_guards_against_a_stale_activation_timestamp(self):
        self.worker()
        self.runner.read_http_service.return_value = manager(main_pid=73, main_started=800_000)
        self.runner.read_http_worker_identity.return_value = success(worker_log())
        self.assertIsNone(self.observe()['invocation_id'])

    def test_conflicting_worker_journal_and_ancestry_keep_invocation_uncertain(self):
        self.worker(parent=73)
        for logs in ([worker_log(OTHER_INVOCATION)], [worker_log(OTHER_INVOCATION), worker_log()]):
            with self.subTest(logs=logs):
                self.runner.read_http_worker_identity.return_value = success('\n'.join(logs))
                observed = self.observe()
                self.assertIsNone(observed['invocation_id'])
                self.assertIn('conflicting', observed['reason'])

    def test_untrusted_mismatched_and_prebirth_journal_metadata_are_ignored(self):
        self.worker()
        rows = [worker_log(stamp=725_000), worker_log(stamp=4_000_000), worker_log(_TRANSPORT='stdout'),
                worker_log(_PID='73'), worker_log(_BOOT_ID='f' * 32), worker_log(_SYSTEMD_UNIT='elsewhere.service'),
                worker_log(_SYSTEMD_CGROUP=GROUP + '/other'), worker_log(OBJECT_SYSTEMD_INVOCATION_ID=INVOCATION,
                                                                    _SYSTEMD_INVOCATION_ID=None)]
        self.runner.read_http_worker_identity.return_value = success('\n'.join(rows))
        self.assertIsNone(self.observe()['invocation_id'])

    def test_ancestor_outside_service_or_changed_during_probe_is_insufficient(self):
        self.worker(parent=73)
        path = '/proc/73/cgroup'
        self.files[path] = '0::/system.slice/different.service\n'
        self.assertIsNone(self.observe()['invocation_id'])
        self.files[path] = f'0::{GROUP}\n'
        ancestry = iter((stat(73, ticks=61), stat(73, ticks=65)))
        self.sources.read.side_effect = lambda path, limit: (
            next(ancestry) if path == '/proc/73/stat' else self.read(path, limit))
        self.assertIsNone(self.observe()['invocation_id'])

    def test_birth_bound_is_conservative_across_suspend_and_rejects_shifted_clock(self):
        offsets = '/proc/self/timens_offsets'
        self.files[offsets] = 'monotonic 0 0\nboottime 0 0\n'
        with patch('faultlens.http_identity.os.sysconf', return_value=100), patch(
            'faultlens.http_identity.time.clock_gettime_ns', return_value=10_000_000_000
        ), patch('faultlens.http_identity.time.monotonic_ns', side_effect=[7_999_000_000, 8_001_000_000]):
            self.assertEqual((2_999_000, 5_010_000), birth_bounds(self.sources, 500))
            self.files[offsets] = 'monotonic 10 0\nboottime 10 0\n'
            self.assertIsNone(birth_bounds(self.sources, 500))

    def test_socket_or_process_identity_changes_during_read(self):
        self.runner.read_http_peer.side_effect = [success(connection()), success('')]
        observed = self.observe()
        self.assertIsNone(observed['unit'])
        self.runner.read_http_peer.side_effect = None
        self.readlink.side_effect = ['socket:[81923]', 'socket:[81924]']
        observed = self.observe()
        self.assertIsNone(observed['unit'])
        self.assertIsNone(observed['invocation_id'])

    def test_manager_mismatch_and_invocation_change_are_uncertain(self):
        self.runner.read_http_service.return_value = manager(cgroup=GROUP + '.extra')
        observed = self.observe()
        self.assertEqual(UNIT, observed['unit'])
        self.assertFalse(observed['manager_confirmed'])
        self.assertIn('Uncertain', compare(observed, TARGET))
        self.runner.read_http_service.side_effect = [manager(), manager(invocation=OTHER_INVOCATION)]
        observed = self.observe()
        self.assertIsNone(observed['invocation_id'])
        self.assertIn('stable invocation', observed['reason'])

    def test_different_service_invocation_and_boot_remain_distinct_from_http_outcome(self):
        observed = self.observe()
        for target, label in (({**TARGET, 'unit': 'backend.service'}, 'Different service'),
                              ({**TARGET, 'invocation_id': OTHER_INVOCATION}, 'Different invocation'),
                              ({**TARGET, 'boot_id': 'd' * 32}, 'Different boot')):
            with self.subTest(label=label):
                view = detail({'endpoint': 'http://localhost:8080/health', 'status': 204,
                               'identity': observed, 'checked_at_us': 1_760_000_000_000_000}, target)
                self.assertIn(label, view['Link to selected service'])
                self.assertIn('HTTP 204', view['HTTP result'])
                self.assertEqual(UNIT, view['Socket owner service'])

    def test_ipv6_uses_exact_connection_and_canonical_address(self):
        self.runner.read_http_peer.return_value = success(
            'tcp ESTAB 0 0 [0:0:0:0:0:0:0:1]:8080 [::1]:49200 ' + OWNER + '\n')
        self.assertEqual(({42: {7}}, None), socket_owners(self.runner, ('::1', 8080), ('::1', 49200)))
        self.runner.read_http_peer.return_value = success(
            'tcp ESTAB 0 0 [::ffff:127.0.0.1]:8080 [::ffff:127.0.0.1]:49200 ' + OWNER + '\n')
        self.assertEqual(({42: {7}}, None), socket_owners(self.runner, SERVER, CLIENT))

    @patch('faultlens.commands._capture')
    @patch('faultlens.commands.trusted_tool', return_value='/usr/bin/ss')
    def test_owner_command_is_bounded_and_only_accepts_numeric_loopback(self, trusted, capture):
        CommandRunner().read_http_peer(SERVER, CLIENT)
        capture.assert_called_once_with(
            ['/usr/bin/ss', '-H', '-n', '-O', '-a', '-t', '-u', '-p',
             'src', '127.0.0.1:8080', 'and', 'dst', '127.0.0.1:49200'], timeout=0.5, limit=16384)
        capture.reset_mock()
        for server in (('example.test', 8080), ('192.0.2.1', 8080), ('127.0.0.1', '-x')):
            with self.subTest(server=server), self.assertRaises(ValueError):
                CommandRunner().read_http_peer(server, CLIENT)
        capture.assert_not_called()

    @patch('faultlens.commands._capture')
    @patch('faultlens.commands.trusted_tool', return_value='/usr/bin/journalctl')
    def test_worker_journal_read_is_scoped_and_only_requests_identity_fields(self, trusted, capture):
        CommandRunner().read_http_worker_identity(UNIT, 42, BOOT)
        argv = capture.call_args.args[0]
        self.assertIn('--boot=' + BOOT, argv)
        self.assertIn('--system', argv)
        self.assertIn('_PID=42', argv)
        self.assertIn('_SYSTEMD_UNIT=' + UNIT, argv)
        self.assertIn('--lines=32', argv)
        self.assertNotIn('MESSAGE', ' '.join(argv))
        self.assertEqual(dict(timeout=0.5, limit=65536), capture.call_args.kwargs)
        with self.assertRaises(ValueError):
            CommandRunner().read_http_worker_identity(UNIT, 1, BOOT)

    @patch('faultlens.commands._capture')
    @patch('faultlens.commands.trusted_tool', return_value='/usr/bin/journalctl')
    def test_response_write_lookup_is_scoped_to_nonce_and_boot(self, trusted, capture):
        CommandRunner().read_http_response_writer(PROBE.token, BOOT)
        argv = capture.call_args.args[0]
        self.assertIn('--boot=' + BOOT, argv)
        self.assertIn('FAULTLENS_HTTP_PROBE_ID=' + PROBE.token, argv)
        self.assertIn('--lines=9', argv)
        self.assertNotIn('MESSAGE', ' '.join(argv))
        self.assertEqual(dict(timeout=0.5, limit=32768), capture.call_args.kwargs)
        with self.assertRaises(ValueError):
            CommandRunner().read_http_response_writer('--all', BOOT)
