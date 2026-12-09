"""Loopback SNAT and reply hook order for combined source and destination NAT."""
import unittest

from faultlens.firewall_simulation import flow_detail
from tests.test_firewall_forwarding_simulation import chain, rule
from tests.test_firewall_local_output import LOCAL, PEER, PORT, action, outbound, snapshot
from tests.test_firewall_local_redirect import BACKEND, LOOPBACK, SERVICE_PORT, local_snapshot
from tests.test_firewall_mark_routing import PACKET_MARK, assign
from tests.test_firewall_output_dnat import field
from tests.test_firewall_policy_routing import policies
from tests.test_firewall_return_simulation import ESTABLISHED
from tests.test_firewall_routing_simulation import route_snapshot

SNAT_PORT = 45678


def redirect(port=22, protocol='tcp', target=SERVICE_PORT):
    return action('output_nat', 'redirect', port, protocol=protocol, to={'port': target})


def snat(address=BACKEND, port=SNAT_PORT, protocol='tcp', service_port=SERVICE_PORT):
    target = {} if address is None else {'address': address}
    if port is not None:
        target['port'] = port
    return action('postrouting', 'snat', service_port, protocol=protocol,
                  egress_interface='lo', to=target)


def accept_reply():
    return rule('input', 30, [ESTABLISHED, {'accept': None}])


class LoopbackSnatTests(unittest.TestCase):
    def test_redirect_and_snat_restore_opposite_ends_in_output_then_postrouting(self):
        data = local_snapshot(
            chain('early_reply', 'output', 'filter', priority=-160, policy='drop'),
            chain('late_reply', 'output', 'filter', priority=0, policy='drop'),
            rule('early_reply', 31, [field('tcp', 'dport', 22), {'accept': None}]),
            rule('early_reply', 32, [ESTABLISHED, field('ip', 'daddr', BACKEND),
                                     field('tcp', 'dport', SNAT_PORT), {'accept': None}]),
            rule('late_reply', 33, [field('tcp', 'dport', SERVICE_PORT), {'accept': None}]),
            rule('late_reply', 34, [ESTABLISHED, field('ip', 'daddr', LOCAL),
                                    field('tcp', 'dport', PORT), {'accept': None}]),
            rule('input', 35, [field('ip', 'saddr', BACKEND), field('tcp', 'sport', SNAT_PORT),
                               field('tcp', 'dport', SERVICE_PORT), {'accept': None}]),
            rule('input', 36, [ESTABLISHED, field('ip', 'saddr', PEER),
                               field('tcp', 'sport', 22), field('tcp', 'dport', PORT), {'accept': None}]))
        _, row = outbound(data, redirect(), snat())
        after = row['after']
        request = after['local_delivery']['input_tuple']
        self.assertEqual((BACKEND, SNAT_PORT, LOOPBACK, SERVICE_PORT), tuple(request.values()))
        self.assertEqual('Allowed', after['verdict'])
        self.assertNotIn('wire_departure', after)
        reply = after['return']
        self.assertEqual('Allowed', reply['verdict'])
        self.assertEqual((LOOPBACK, SERVICE_PORT, BACKEND, SNAT_PORT), tuple(reply['service_reply'].values()))
        self.assertEqual((LOOPBACK, SERVICE_PORT, LOCAL, PORT), tuple(reply['after_reverse_snat'].values()))
        self.assertEqual((PEER, 22, LOCAL, PORT), tuple(reply['after_reverse_dnat'].values()))
        self.assertEqual(reply['after_reverse_dnat'], reply['input_tuple'])
        self.assertEqual((BACKEND, LOCAL), (reply['initial_route']['destination'], reply['route']['destination']))
        self.assertEqual('reverse SNAT', reply['reroutes'][0]['cause'])
        self.assertNotIn('wire_departure', reply)
        self.assertIn(LOCAL, flow_detail(row)['Proposed reply after reverse SNAT in OUTPUT'])

    def test_local_dnat_and_port_only_snat_do_not_force_reply_route_lookup(self):
        data = local_snapshot(accept_reply())
        _, row = outbound(data, action('output_nat', 'dnat', 22, to={'address': BACKEND, 'port': SERVICE_PORT}),
                          snat(address=None), action('input', 'accept', SERVICE_PORT))
        after = row['after']
        self.assertEqual(BACKEND, after['local_delivery']['input_tuple']['destination'])
        self.assertEqual((LOCAL, SNAT_PORT), (after['local_delivery']['input_tuple']['source'],
                                             after['local_delivery']['input_tuple']['source_port']))
        reply = after['return']
        self.assertEqual('Allowed', reply['verdict'])
        self.assertEqual(PORT, reply['after_reverse_snat']['port'])
        self.assertNotIn('reroutes', reply)

    def test_snat_without_destination_translation_restores_only_client(self):
        _, row = outbound(local_snapshot(accept_reply()),
                          snat(service_port=22), action('input', 'accept', 22), destination=LOOPBACK)
        reply = row['after']['return']
        self.assertEqual('Allowed', reply['verdict'])
        self.assertEqual((LOOPBACK, 22, LOCAL, PORT), tuple(reply['input_tuple'].values()))
        self.assertNotIn('after_reverse_dnat', reply)

    def test_masquerade_without_a_usable_loopback_address_is_uncertain(self):
        _, row = outbound(local_snapshot(), redirect(),
                          action('postrouting', 'masquerade', SERVICE_PORT, egress_interface='lo'))
        self.assertEqual('Unknown', row['after']['postrouting']['state'])
        self.assertIn('usable egress address', row['after']['reason'])
        self.assertEqual('Not evaluated', row['after']['return']['verdict'])

    def test_reply_mark_can_block_the_reverse_snat_route(self):
        data = local_snapshot(accept_reply(), chain('mark_reply', 'output', 'filter', priority=-160),
                              rule('mark_reply', 31, [ESTABLISHED, assign(PACKET_MARK, 7)]))
        policies(data, {'priority': 10, 'dst': LOCAL, 'fwmark': 7, 'action': 'prohibit'},
                 {'priority': 20, 'table': 'local'})
        _, row = outbound(data, redirect(), snat(), action('input', 'accept', SERVICE_PORT))
        reply = row['after']['return']
        self.assertEqual('Blocked', reply['verdict'])
        self.assertEqual(LOCAL, reply['route']['destination'])
        self.assertEqual(7, reply['route']['packet_mark'])
        self.assertNotIn('after_reverse_dnat', reply)
        self.assertNotIn('input_tuple', reply)

    def test_unknown_allocated_port_can_leave_initial_reply_route_uncertain(self):
        data = local_snapshot(accept_reply())
        policies(data, {'priority': 10, 'src': LOOPBACK, 'dst': BACKEND, 'dport': SNAT_PORT,
                        'action': 'prohibit'}, {'priority': 20, 'table': 'local'})
        _, row = outbound(data, redirect(), snat(port=None), action('input', 'accept', SERVICE_PORT))
        self.assertEqual('Allowed', row['after']['verdict'])
        self.assertIsNone(row['after']['local_delivery']['input_tuple']['source_port'])
        reply = row['after']['return']
        self.assertEqual('Unknown', reply['verdict'])
        self.assertIn('destination port', reply['initial_route']['reason'])
        self.assertNotIn('input_tuple', reply)

    def test_source_pool_and_equal_reply_nat_priority_leave_different_gaps(self):
        pool = rule('postrouting', 40, [{'snat': {'addr': {'range': [LOCAL, BACKEND]}}}])
        _, row = outbound(local_snapshot(pool), redirect())
        self.assertEqual('Unknown', row['after']['postrouting']['state'])
        self.assertNotIn('local_delivery', row['after'])

        data = route_snapshot(snapshot(chain('tied_output', 'output', 'filter', priority=-100), accept_reply()),
                              *local_snapshot()['sources']['routes4']['data']['rows'])
        _, row = outbound(data, snat(port=SNAT_PORT, service_port=22),
                          action('input', 'accept', 22), destination=LOOPBACK)
        self.assertEqual('Allowed', row['after']['verdict'])
        self.assertEqual('Unknown', row['after']['return']['verdict'])
        self.assertIn('ordering', row['after']['return']['reason'])

    def test_ipv6_udp_loopback_reverse_source_and_destination(self):
        client, peer, translated_client = '2001:db8::1', '2001:db8::8', '2001:db8::9'
        data = route_snapshot(
            local_snapshot(accept_reply()), {'dst': 'default', 'dev': 'wan6'},
            *({'dst': address, 'type': 'local', 'dev': 'lo', 'table': 'local'}
              for address in (client, translated_client, '::1')), family=6)
        policies(data, {'priority': 0, 'table': 'local'}, family=6)
        _, row = outbound(data, redirect(53, 'udp', 5353),
                          snat(translated_client, SNAT_PORT, 'udp', 5353),
                          action('input', 'accept', 5353, protocol='udp'),
                          source=client, destination=peer, port=53, protocol='udp')
        reply = row['after']['return']
        self.assertEqual('Allowed', reply['verdict'])
        self.assertEqual((peer, 53, client, PORT), tuple(reply['input_tuple'].values()))
