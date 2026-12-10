"""Place a Docker DNS source IP in the replica's retained network history."""
import json
import unittest
from unittest.mock import patch

from faultlens.commands import Result
from faultlens.dns_investigation import detail
from tests.test_configured_container import IDENTIFIER, OTHER, START, result
from tests.test_docker_dns import DockerDNSRunner, answers, endpoints, investigate, report, upstream
from tests.test_problem_workflows import A, B

NETWORK = 'd' * 64
ENDPOINT = 'e' * 64


def owner(container=OTHER, ip='172.18.0.4', network=NETWORK, **overrides):
    return {'Id': container, 'HostConfig': {'NetworkMode': 'stack_default'}, 'Names': ['/replica-'+container[:12]],
            'NetworkSettings': {'Networks': {'stack_default': {
                'NetworkID': network, 'EndpointID': ENDPOINT, 'IPAddress': ip, 'GlobalIPv6Address': ''}}}, **overrides}


def event(seconds, action='connect', container=OTHER, network=NETWORK):
    return {'Type': 'network', 'Action': action, 'ID': network, 'Container': container,
            'TimeNano': (START+seconds*1_000_000)*1000}


class NetworkRunner(DockerDNSRunner):
    def __init__(self, reports, inventory, events, daemon=None):
        super().__init__(reports, daemon if daemon is not None else [upstream(8)])
        self.inventory = inventory
        self.events = events
        self.network_calls = []

    def read_docker_network_assignments(self):
        self.network_calls.append('assignments')
        return result(self.inventory)

    def read_docker_network_events(self, since, until):
        self.network_calls.append((since, until))
        return Result('completed', '\n'.join(map(json.dumps, self.events)), 0)


def collect(runner, boot=A, **options):
    with patch('faultlens.docker_network_history.boot_identity', return_value=boot), \
            patch('faultlens.docker_network_history.capture_clock', return_value=(START+30_000_000, 30_000_000)):
        return investigate(runner, **options)


class DockerNetworkHistoryTests(unittest.TestCase):
    def test_connection_and_ip_inventory_identify_replica_even_with_loopback_app_socket(self):
        runner = NetworkRunner([report(address='127.0.0.1'), report(IDENTIFIER, address='127.0.0.1')],
                               [owner(), owner(IDENTIFIER, ip='172.18.0.5')], [event(3)])
        data = collect(runner)
        matched, other = answers(data)[OTHER], answers(data)[IDENTIFIER]
        self.assertEqual('Docker IP assignment matched', matched['state'])
        assignment = matched['attempts'][0]['network_assignment']
        self.assertEqual((NETWORK, ENDPOINT, START+3_000_000),
                         (assignment['network_id'], assignment['endpoint_id'], assignment['connect_realtime_us']))
        self.assertEqual('Unknown', other['state'])
        self.assertEqual([], endpoints(other))
        self.assertEqual('assignments', runner.network_calls[0])
        self.assertEqual(START+30_000_000, runner.network_calls[1][1])
        case = next(case for case in data['dns_investigation']['cases']
                    if case['evidence'][0]['replica']['identifier'] == OTHER)
        self.assertIn('Source 172.18.0.4', detail(case)['Docker upstream attempts'][0])

    def test_disconnect_and_reconnect_after_attempt_prevent_retroactive_ip_attribution(self):
        died = {**event(12), 'Type': 'container', 'Action': 'die', 'ID': OTHER, 'Container': ''}
        for changes in ([event(3), event(12, 'disconnect'), event(13)], [event(12)], [event(3), died]):
            with self.subTest(changes=changes):
                runner = NetworkRunner([report()], [owner()], changes)
                result = answers(collect(runner))[OTHER]
                self.assertEqual('Unknown', result['state'])
                self.assertTrue(result['attempts'][0]['network_assignment']['blocks_address_match'])
                self.assertEqual(['192.0.2.9'], endpoints(result))

    def test_reused_address_is_attributed_to_replica_connected_when_attempt_occurred(self):
        old = report(OTHER)
        new = report(IDENTIFIER)
        runner = NetworkRunner([old, new], [owner(IDENTIFIER)],
                               [event(3), event(4, 'disconnect'), event(5, container=IDENTIFIER)])
        result = answers(collect(runner))
        self.assertEqual('Docker IP assignment matched', result[IDENTIFIER]['state'])
        self.assertEqual([], endpoints(result[OTHER]))

    def test_shared_namespace_or_duplicate_ip_across_networks_is_ambiguous(self):
        for other in (owner(IDENTIFIER, network='f'*64),
                      owner(IDENTIFIER, HostConfig={'NetworkMode': 'container:'+OTHER})):
            with self.subTest(other=other):
                runner = NetworkRunner([report()], [owner(), other], [event(3)])
                result = answers(collect(runner))[OTHER]
                self.assertEqual('Unknown', result['state'])
                self.assertIn('shared', result['reason'])

    def test_ip_now_without_connect_event_does_not_establish_historical_assignment(self):
        runner = NetworkRunner([report(address='127.0.0.1')], [owner()], [])
        result = answers(collect(runner))[OTHER]
        self.assertEqual('Unknown', result['state'])
        self.assertIn('No retained Docker connect event', result['attempts'][0]['network_assignment']['reason'])

    def test_other_boot_or_clock_discontinuity_cannot_anchor_docker_events(self):
        runner = NetworkRunner([report(address='127.0.0.1')], [owner()], [event(3)])
        result = answers(collect(runner, boot=B))[OTHER]
        self.assertEqual('Unknown', result['state'])
        self.assertEqual([], runner.network_calls)
        record = upstream(8)
        record['__MONOTONIC_TIMESTAMP'] = '16000000'
        app = report(address='127.0.0.1')
        app['__MONOTONIC_TIMESTAMP'] = '18000000'
        runner = NetworkRunner([app], [owner()], [event(3)], daemon=[record])
        result = answers(collect(runner))[OTHER]
        self.assertIn('stable time alignment', result['attempts'][0]['network_assignment']['reason'])

    def test_ipv6_operational_address_used_instead_of_requested_ipam_address(self):
        container = owner(ip='')
        endpoint = container['NetworkSettings']['Networks']['stack_default']
        endpoint.update(GlobalIPv6Address='2001:db8::4', IPAMConfig={'IPv6Address': '2001:db8::3'})
        runner = NetworkRunner([report(address='127.0.0.1')], [container], [event(3)],
                               daemon=[upstream(7, source='udp:[2001:db8::4]:50100'),
                                       upstream(8, source='udp:[2001:db8::3]:50100', server='udp:192.0.2.22:53')])
        result = answers(collect(runner))[OTHER]
        self.assertEqual(['192.0.2.9'], endpoints(result))
        self.assertEqual('2001:db8::4', result['attempts'][0]['network_assignment']['address'])
