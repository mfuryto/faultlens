"""Record Docker IP evidence explicitly and replay it after the endpoint is gone."""
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from faultlens import docker_network_archive as archive
from faultlens.cli import main
from faultlens.commands import Result
from faultlens.dns_investigation import detail
from tests.test_configured_container import IDENTIFIER, OTHER, START
from tests.test_docker_dns import answers, endpoints, investigate, report, upstream
from tests.test_docker_network_history import NetworkRunner, event, owner
from tests.test_problem_workflows import A, B


class DockerNetworkArchiveTests(unittest.TestCase):
    def setUp(self):
        path = self.enterContext(tempfile.TemporaryDirectory())
        self.store = archive.DockerArchive(path)
        self.enterContext(patch.object(archive, 'DockerArchive', return_value=self.store))
        self.clock = self.enterContext(patch('faultlens.docker_network_history.capture_clock'))
        self.boot = self.enterContext(patch('faultlens.docker_network_history.boot_identity', return_value=A))

    def at(self, seconds, boot=A):
        self.clock.return_value = (START+seconds*1_000_000, seconds*1_000_000)
        self.boot.return_value = boot

    def capture(self, seconds, inventory, events, *, boot=A):
        self.at(seconds, boot)
        value = archive.record(NetworkRunner([], inventory, events))
        self.assertEqual('Recorded', value['state'])
        return value

    def test_record_command_persists_an_observation_and_only_reports_counts(self):
        self.at(6)
        output = io.StringIO()
        self.assertEqual(0, main(['record-docker-network', '--json'], runner=NetworkRunner([], [owner()], [event(3)]),
                                 stdout=output))
        self.assertEqual(1, json.loads(output.getvalue())['addresses'])
        self.assertNotIn(OTHER, output.getvalue())
        stored, = self.store.load()
        self.assertEqual(OTHER, stored.owners['172.18.0.4'][0][0])
        path = self.store.base/'faultlens'/archive.ARCHIVE
        self.assertEqual(0o600, path.stat().st_mode & 0o777)
        self.assertEqual(0o700, path.parent.stat().st_mode & 0o777)

    def test_archived_observation_before_removal_recovers_a_failure_in_an_earlier_boot(self):
        topology = [event(3), event(12, 'disconnect')]
        self.capture(6, [owner()], topology[:1])
        self.capture(14, [], topology)
        self.at(35, B)
        runner = NetworkRunner([report(address='127.0.0.1')], [], [])
        data = investigate(runner)
        result = answers(data)[OTHER]
        self.assertEqual('Archived Docker IP matched', result['state'])
        self.assertEqual(['192.0.2.9'], endpoints(result))
        assignment = result['attempts'][0]['network_assignment']
        self.assertEqual(START+6_000_000, assignment['inventory_realtime_us'])
        self.assertEqual(START+12_000_000, assignment['release_realtime_us'])
        self.assertLess(assignment['verified_through_realtime_us'], assignment['release_realtime_us'])
        view = detail(data['dns_investigation']['cases'][0])
        self.assertIn('Docker release at', view['Docker upstream attempts'][0])
        self.assertEqual([], runner.network_calls)

    def test_one_archived_observation_after_failure_is_enough_when_ip_was_still_assigned(self):
        self.capture(9, [owner()], [event(3)])
        self.at(35, B)
        case = answers(investigate(NetworkRunner([report(address='127.0.0.1')], [], [])))[OTHER]
        self.assertEqual('Archived Docker IP matched', case['state'])

    def test_live_event_buffer_can_close_a_saved_assignment_without_another_recording(self):
        self.capture(6, [owner()], [event(3)])
        self.at(15)
        case = answers(investigate(NetworkRunner([report(address='127.0.0.1')], [], [event(3), event(12, 'disconnect')])))[OTHER]
        self.assertEqual('Archived Docker IP matched', case['state'])
        self.assertEqual(1, len(self.store.load()))

    def test_reused_ip_is_attributed_to_the_owner_at_each_attempt(self):
        topology = [event(3), event(12, 'disconnect'), event(13, container=IDENTIFIER)]
        self.capture(6, [owner()], topology[:1])
        self.capture(18, [owner(IDENTIFIER)], topology)
        self.at(35, B)
        runner = NetworkRunner([report(address='127.0.0.1'), report(IDENTIFIER, address='127.0.0.1', seconds=17)],
                               [], [], daemon=[upstream(8), upstream(16, server='udp:192.0.2.22:53')])
        result = answers(investigate(runner))
        self.assertEqual(['192.0.2.9'], endpoints(result[OTHER]))
        self.assertEqual(['192.0.2.22'], endpoints(result[IDENTIFIER]))

    def test_gap_or_release_before_attempt_never_extends_an_archived_assignment(self):
        for topology in ([event(7, 'disconnect')], [event(3), event(7, 'disconnect')]):
            with self.subTest(topology=topology):
                self.capture(6, [owner()], [event(3)])
                self.capture(14, [], topology)
                self.at(35, B)
                case = answers(investigate(NetworkRunner([report(address='127.0.0.1')], [], [])))[OTHER]
                self.assertEqual('Unknown', case['state'])
                self.assertIn('Docker', case['attempts'][0]['network_assignment']['reason'])
        self.at(35, B)
        no_bound = answers(investigate(NetworkRunner([report(address='127.0.0.1', seconds=21)], [], [],
                                                     daemon=[upstream(20)])))[OTHER]
        self.assertEqual('Unknown', no_bound['state'])
        self.assertIn('No later observation', no_bound['attempts'][0]['network_assignment']['reason'])

    def test_failed_capture_and_unsafe_archive_do_not_replace_existing_files(self):
        self.capture(6, [owner()], [event(3)])
        self.at(14)
        runner = NetworkRunner([], [], [])
        with patch.object(runner, 'read_docker_network_events', return_value=Result('unavailable')):
            self.assertEqual('Unknown', archive.record(runner)['state'])
        self.assertEqual(1, len(self.store.load()))
        path = self.store.base/'faultlens'/archive.ARCHIVE
        target = Path(self.store.base)/'target'
        target.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(target)
        original = target.read_bytes()
        self.assertEqual('Unknown', archive.record(runner)['state'])
        self.assertEqual(original, target.read_bytes())
        self.assertTrue(path.is_symlink())

    def test_shared_archived_address_does_not_become_unique_from_a_live_inventory(self):
        topology = [event(3), event(4, container=IDENTIFIER, network='f'*64)]
        self.capture(6, [owner(), owner(IDENTIFIER, network='f'*64)], topology)
        self.at(15)
        runner = NetworkRunner([report()], [owner()], topology)
        observed = answers(investigate(runner))[OTHER]
        self.assertEqual('Unknown', observed['state'])
        self.assertIn('archived source IP or network namespace was shared', observed['reason'])

    def test_retention_keeps_the_newest_observations(self):
        with patch.object(archive, 'MAX_SAMPLES', 2):
            for seconds in (6, 7, 8):
                self.capture(seconds, [owner()], [event(3)])
            self.assertEqual([START+7_000_000, START+8_000_000], [sample.observed_us for sample in self.store.load()])
