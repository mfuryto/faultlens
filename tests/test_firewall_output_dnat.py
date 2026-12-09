"""Linux OUTPUT DNAT routing and INPUT reverse translation regressions."""
import unittest

from faultlens.firewall_simulation import flow_detail, match
from tests.test_firewall_forwarding_simulation import chain, rule
from tests.test_firewall_local_output import LOCAL, PEER, PORT, PUBLIC, action, outbound, snapshot
from tests.test_firewall_mark_routing import PACKET_MARK, assign
from tests.test_firewall_policy_routing import policies
from tests.test_firewall_return_simulation import ESTABLISHED
from tests.test_firewall_routing_simulation import route_snapshot

BACKEND = '203.0.113.9'


def output_nat(*objects):
    return snapshot(chain('output_nat', 'output', 'nat', priority=-100), *objects)


def dnat(**target):
    return action('output_nat', 'dnat', 22, to=target)


def field(protocol, name, value):
    return match({'payload': {'protocol': protocol, 'field': name}}, value)


class OutputDnatTests(unittest.TestCase):
    def test_dnat_reroutes_and_input_reverses_after_ordinary_filtering(self):
        data = output_nat(
            chain('early', 'output', 'filter', priority=-180),
            chain('later_input', 'input', 'filter', priority=110, policy='drop'),
            rule('early', 21, [field('ip', 'daddr', PEER), assign(PACKET_MARK, 0x20)]),
            rule('input', 22, [ESTABLISHED, field('ip', 'saddr', BACKEND),
                               field('tcp', 'sport', 2222), {'accept': None}]),
            rule('later_input', 23, [ESTABLISHED, field('ip', 'saddr', PEER),
                                     field('tcp', 'sport', 22), {'accept': None}]))
        policies(data, {'priority': 0, 'table': 'local'},
                 {'priority': 10, 'fwmark': 0x20, 'dst': BACKEND, 'table': 100})
        _, row = outbound(data, dnat(address=BACKEND, port=2222),
                          action('postrouting', 'snat', 2222, egress_interface='wan1',
                                 to={'address': PUBLIC, 'port': 46000}))
        after = row['after']
        self.assertEqual((PEER, 'wan0'), (after['initial_route']['destination'], after['initial_route']['interface']))
        self.assertEqual((BACKEND, 'wan1', 0x20), tuple(after['route'][key] for key in
                         ('destination', 'interface', 'packet_mark')))
        self.assertEqual('DNAT', after['reroutes'][0]['cause'])
        self.assertEqual((BACKEND, 2222), (after['wire_departure']['destination'], after['wire_departure']['port']))
        response = after['return']
        self.assertEqual('Allowed', response['verdict'])
        self.assertEqual((BACKEND, 2222, PUBLIC, 46000), tuple(response['wire_arrival'].values()))
        self.assertEqual((BACKEND, 2222, LOCAL, PORT), tuple(response['input_tuple'].values()))
        self.assertEqual((PEER, 22, LOCAL, PORT), tuple(response['after_reverse_dnat'].values()))
        detail = flow_detail(row)
        self.assertIn(BACKEND, detail['Proposed OUTPUT DNAT'])
        self.assertIn(PEER, detail['Proposed reply after reverse DNAT in INPUT'])

    def test_input_before_reverse_dnat_cannot_match_original_peer(self):
        data = output_nat(rule('input', 22, [ESTABLISHED, field('ip', 'saddr', PEER), {'accept': None}]))
        _, row = outbound(data, dnat(address=BACKEND))
        reply = row['after']['return']
        self.assertEqual('Blocked', reply['verdict'])
        self.assertEqual(BACKEND, reply['input_tuple']['source'])
        self.assertNotIn('after_reverse_dnat', reply)

    def test_port_only_dnat_retains_route_until_a_later_route_chain_changes_mark(self):
        data = output_nat(rule('input', 22, [ESTABLISHED, {'accept': None}]))
        policies(data, {'priority': 0, 'table': 'local'}, {'priority': 10, 'dport': 2222, 'table': 100})
        _, row = outbound(data, dnat(port=2222))
        after = row['after']
        self.assertEqual('wan0', after['route']['interface'])
        self.assertEqual(2222, after['wire_departure']['port'])
        self.assertFalse(after['translation']['route_lookup'])
        self.assertEqual(22, after['return']['after_reverse_dnat']['source_port'])

        data = output_nat(chain('late_route', 'output', 'route', priority=0),
                          rule('late_route', 23, [field('tcp', 'dport', 2222), assign(PACKET_MARK, 1)]))
        policies(data, {'priority': 0, 'table': 'local'}, {'priority': 10, 'dport': 2222, 'table': 100})
        _, row = outbound(data, dnat(port=2222))
        self.assertEqual('wan1', row['after']['route']['interface'])
        self.assertEqual('late_route', row['after']['reroutes'][0]['chain'])

    def test_reply_route_checks_backend_before_restoring_original_peer(self):
        data = output_nat(rule('input', 22, [ESTABLISHED, {'accept': None}]))
        policies(data, {'priority': 10, 'src': BACKEND, 'dst': LOCAL, 'action': 'prohibit'},
                 {'priority': 20, 'table': 'local'})
        _, row = outbound(data, dnat(address=BACKEND))
        reply = row['after']['return']
        self.assertEqual('Blocked', reply['verdict'])
        self.assertEqual(10, reply['route']['rule_priority'])
        self.assertNotIn('input_tuple', reply)

    def test_dynamic_or_order_dependent_dnat_leaves_output_uncertain(self):
        dynamic = rule('output_nat', 22, [{'dnat': {'addr': {'map': {'key': 'selector', 'data': '@targets'}}}}])
        _, row = outbound(output_nat(dynamic), action('input', 'accept', PORT))
        self.assertEqual('Unknown', row['after']['translation']['state'])
        self.assertIn('dynamic', row['after']['translation']['reason'])
        self.assertNotIn('wire_departure', row['after'])
        for extra in (chain('tied_filter', 'output', 'filter', priority=-100),
                      chain('extra_nat', 'output', 'nat', priority=-90)):
            with self.subTest(extra=extra):
                _, row = outbound(output_nat(extra), dnat(address=BACKEND))
                self.assertEqual('Unknown', row['after']['verdict'])
                self.assertIn('ordering', row['after']['reason'])

    def test_input_filter_at_reverse_dnat_priority_is_uncertain(self):
        data = output_nat(chain('tied_input', 'input', 'filter', priority=100),
                          rule('input', 22, [ESTABLISHED, {'accept': None}]))
        _, row = outbound(data, dnat(address=BACKEND))
        reply = row['after']['return']
        self.assertEqual('Unknown', reply['verdict'])
        self.assertIn('ordering', reply['reason'])
        self.assertNotIn('after_reverse_dnat', reply)

    def test_rejected_translated_route_prevents_departure(self):
        data = output_nat()
        policies(data, {'priority': 10, 'dst': BACKEND, 'action': 'prohibit'})
        _, row = outbound(data, dnat(address=BACKEND))
        after = row['after']
        self.assertEqual('Candidate', after['initial_route']['state'])
        self.assertEqual('Blocked', after['route']['state'])
        self.assertEqual(BACKEND, after['route']['destination'])
        self.assertEqual('Blocked', after['verdict'])
        self.assertNotIn('wire_departure', after)

    def test_ipv6_udp_address_and_port_translation(self):
        local6, peer6, backend6 = '2001:db8::1', '2001:db8::8', '2001:db8:1::53'
        data = route_snapshot(output_nat(rule('input', 22, [ESTABLISHED, {'accept': None}])),
                              {'dst': 'default', 'dev': 'wan6'},
                              {'dst': '2001:db8:1::/64', 'dev': 'other6'},
                              {'dst': local6, 'type': 'local', 'dev': 'lo', 'table': 255}, family=6)
        policies(data, {'priority': 0, 'table': 'local'}, family=6)
        edit = action('output_nat', 'dnat', 53, protocol='udp', to={'address': backend6, 'port': 5353})
        _, row = outbound(data, edit, source=local6, destination=peer6, port=53, protocol='udp')
        after = row['after']
        self.assertEqual('other6', after['route']['interface'])
        self.assertEqual('Allowed', after['return']['verdict'])
        result = after['return']['after_reverse_dnat']
        self.assertEqual((peer6, 53), (result['source'], result['source_port']))
