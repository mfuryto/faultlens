"""Local delivery, redirect address evidence and reverse NAT regressions."""
import unittest

from faultlens.firewall_simulation import flow_detail, simulate
from tests.test_firewall_forwarding_simulation import chain, forwarded, rule, translate
from tests.test_firewall_local_output import LOCAL, PEER, PORT, action, outbound
from tests.test_firewall_output_dnat import BACKEND, output_nat
from tests.test_firewall_policy_routing import policies
from tests.test_firewall_return_simulation import ESTABLISHED
from tests.test_firewall_routing_simulation import route_snapshot

LOOPBACK = '127.0.0.1'
SERVICE_PORT = 8080


def local_snapshot(*objects):
    data = output_nat(*objects)
    routes = data['sources']['routes4']['data']['rows']
    routes.extend({'dst': endpoint, 'type': 'local', 'dev': 'lo', 'table': 'local'}
                  for endpoint in (LOOPBACK, BACKEND))
    return data


def inbound(data, *edits, **options):
    case = {'destination': PEER, 'port': 2222, 'interface': 'wan1',
            'source_port': PORT, 'mark': 0, 'reply_mark': 0, 'return_path': 'same-router', **options}
    return simulate(data, {'flows': [forwarded(**case)], 'edits': list(edits)})['results'][0]


def redirected_input(*objects, addresses=(LOCAL,)):
    data = local_snapshot(*objects)
    data['sources']['addresses']['data']['rows'].append(
        {'ifname': 'wan1', 'addr_info': [{'local': address, 'scope': 'global'} for address in addresses]})
    return data


class LocalRedirectTests(unittest.TestCase):
    def test_output_redirect_delivers_to_loopback_and_restores_peer_before_client_input(self):
        data = local_snapshot(rule('input', 30, [ESTABLISHED, {'accept': None}]))
        redirect = action('output_nat', 'redirect', 22, to={'port': SERVICE_PORT})
        _, row = outbound(data, redirect, action('input', 'accept', SERVICE_PORT))
        after = row['after']
        self.assertEqual('REDIRECT', after['translation']['state'])
        self.assertEqual('local', after['route']['route_type'])
        self.assertEqual((LOOPBACK, SERVICE_PORT), (after['local_delivery']['input_tuple']['destination'],
                                                   after['local_delivery']['input_tuple']['port']))
        self.assertNotIn('wire_departure', after)
        reply = after['return']
        self.assertEqual('Allowed', reply['verdict'])
        self.assertEqual(LOOPBACK, reply['service_reply']['source'])
        self.assertEqual((PEER, 22), (reply['input_tuple']['source'], reply['input_tuple']['source_port']))
        self.assertNotIn('wire_departure', reply)
        detail = flow_detail(row)
        self.assertIn(LOOPBACK, detail['Proposed request at local INPUT'])
        self.assertIn(PEER, detail['Proposed reply after reverse DNAT in POSTROUTING'])

    def test_prerouting_redirect_uses_ingress_address_and_reply_uses_original_peer_address(self):
        data = redirected_input()
        row = inbound(data, action('prerouting', 'redirect', 2222, to={'port': SERVICE_PORT}),
                      action('input', 'accept', SERVICE_PORT))
        after = row['after']
        self.assertEqual('REDIRECT', after['translation']['state'])
        self.assertEqual(LOCAL, after['local_delivery']['input_tuple']['destination'])
        self.assertNotIn('forward_verdict', after)
        self.assertNotIn('postrouting', after)
        reply = after['return']
        self.assertEqual(LOCAL, reply['service_reply']['source'])
        self.assertEqual((PEER, 2222), (reply['wire_departure']['source'], reply['wire_departure']['source_port']))

    def test_prerouting_redirect_without_unique_ingress_address_is_uncertain(self):
        for addresses in ((), (LOCAL, BACKEND)):
            with self.subTest(addresses=addresses):
                row = inbound(redirected_input(addresses=addresses),
                              action('prerouting', 'redirect', 2222, to={'port': SERVICE_PORT}))
                self.assertEqual('Unknown', row['after']['verdict'])
                self.assertIn('uniquely determined', row['after']['translation']['reason'])
                self.assertNotIn('local_delivery', row['after'])

    def test_ipv6_global_ingress_can_have_multiple_usable_scopes(self):
        data = redirected_input(addresses=('2001:db8::1', 'fe80::1'))
        row = inbound(data, action('prerouting', 'redirect', 2222, to={'port': SERVICE_PORT}),
                      source='2001:db8::8', destination='2001:db8::20')
        self.assertEqual('Unknown', row['after']['verdict'])
        self.assertIn('uniquely determined', row['after']['translation']['reason'])

    def test_inbound_dnat_to_local_address_passes_input_without_forward(self):
        row = inbound(local_snapshot(), translate(address=BACKEND, target_port=SERVICE_PORT),
                      action('input', 'accept', SERVICE_PORT))
        self.assertEqual('Allowed', row['after']['verdict'])
        self.assertEqual(BACKEND, row['after']['local_delivery']['input_tuple']['destination'])
        self.assertEqual(PEER, row['after']['return']['wire_departure']['source'])
        self.assertNotIn('forward_verdict', row['after'])

    def test_output_dnat_to_local_unicast_remains_local_and_restores_reply(self):
        data = local_snapshot(rule('input', 30, [ESTABLISHED, {'accept': None}]))
        _, row = outbound(data, action('output_nat', 'dnat', 22, to={'address': BACKEND, 'port': SERVICE_PORT}),
                          action('input', 'accept', SERVICE_PORT))
        self.assertEqual(BACKEND, row['after']['local_delivery']['input_tuple']['destination'])
        self.assertEqual(PEER, row['after']['return']['input_tuple']['source'])
        self.assertNotIn('wire_departure', row['after'])

    def test_input_drop_stops_local_dnat_before_reply(self):
        _, row = outbound(local_snapshot(), action('output_nat', 'redirect', 22, to={'port': SERVICE_PORT}))
        self.assertEqual('Blocked', row['after']['local_delivery']['verdict'])
        self.assertEqual('Not evaluated', row['after']['return']['verdict'])

    def test_ingress_loopback_target_leaves_outcome_uncertain(self):
        row = inbound(local_snapshot(), translate(address=LOOPBACK, target_port=SERVICE_PORT))
        self.assertEqual('Unknown', row['after']['verdict'])
        self.assertIn('ingress settings', row['after']['reason'])

    def test_ipv6_redirect_targets_loopback_and_tracks_udp_reply(self):
        local6, peer6 = '2001:db8::1', '2001:db8::8'
        data = route_snapshot(
            local_snapshot(rule('input', 30, [ESTABLISHED, {'accept': None}])),
            {'dst': 'default', 'dev': 'wan6'},
            {'dst': local6, 'type': 'local', 'dev': 'lo', 'table': 255},
            {'dst': '::1', 'type': 'local', 'dev': 'lo', 'table': 255}, family=6)
        policies(data, {'priority': 0, 'table': 'local'}, family=6)
        _, row = outbound(data, action('output_nat', 'redirect', 53, protocol='udp', to={'port': 5353}),
                          action('input', 'accept', 5353, protocol='udp'),
                          source=local6, destination=peer6, port=53, protocol='udp')
        self.assertEqual('::1', row['after']['translation']['destination'])
        self.assertEqual('Allowed', row['after']['return']['verdict'])
        self.assertEqual((peer6, 53), (row['after']['return']['input_tuple']['source'],
                                       row['after']['return']['input_tuple']['source_port']))
