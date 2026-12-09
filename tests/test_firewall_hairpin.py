"""Hairpin DNAT topology, source translation and conditional reply coverage."""
from copy import deepcopy
import unittest

from faultlens.firewall_simulation import flow_detail, simulate, table
from tests.test_firewall_forwarding_simulation import GATEWAY, SERVER, forwarded, permit, rule, translate
from tests.test_firewall_return_simulation import EXIT_IP, context, source_nat
from tests.test_firewall_routing_simulation import route_snapshot
from tests.test_firewall_simulation import edit, verdict

CLIENT = '10.42.0.8'
CLIENT_PORT = 50000
SNAT_PORT = 45000


def lan(data, interface, address, prefixlen):
    rows = data['sources']['addresses']['data']['rows']
    item = {'local': address, 'scope': 'global', 'prefixlen': prefixlen}
    for row in rows:
        if row['ifname'] == interface:
            row['addr_info'] = [entry for entry in row['addr_info'] if entry['local'] != address] + [item]
            return
    rows.append({'ifname': interface, 'addr_info': [item]})


def snapshot(*rules):
    data = route_snapshot(context(*rules), {'dst': '10.42.0.0/24', 'dev': 'lan0'},
                          {'dst': 'default', 'dev': 'wan0', 'gateway': '192.0.2.254'})
    lan(data, 'lan0', EXIT_IP, 24)
    return data


def simulate_hairpin(data, *extra, **options):
    spec = {'source': CLIENT, 'source_port': CLIENT_PORT, 'interface': 'lan0', 'return_path': 'same-router'}
    spec.update(options)
    spec = {key: value for key, value in spec.items() if value is not None}
    result = simulate(data, {'flows': [forwarded(**spec)], 'edits': [translate(), permit(), *extra]})
    return result['results'][0]


class HairpinSimulationTests(unittest.TestCase):
    def test_same_prefix_without_snat_shows_direct_reply_even_with_assumed_reverse_nat(self):
        row = simulate_hairpin(snapshot())
        after = row['after']
        self.assertEqual('Allowed', after['verdict'])
        self.assertEqual('10.42.0.0/24', after['hairpin']['shared_prefix'])
        response = after['hairpin']['reply']
        self.assertEqual('Possible direct reply', response['state'])
        self.assertEqual({'source': SERVER, 'source_port': 22, 'destination': CLIENT, 'port': CLIENT_PORT},
                         response['bypass_tuple'])
        self.assertIn('needed if', after['hairpin']['snat_requirement'])
        self.assertTrue(after['return']['conditional'])
        self.assertEqual(GATEWAY, after['return']['wire_departure']['source'])
        self.assertIn(SERVER, flow_detail(row)['Proposed possible direct reply'])
        self.assertIn('Direct reply possible', table({'results': [row], 'scope': '', 'limitations': []})[2][0].cells[-1])

    def test_snat_to_router_address_changes_return_and_restores_public_endpoint(self):
        data = snapshot(rule('prerouting', 9, [{'dnat': {'family': 'ip', 'addr': SERVER, 'port': 22}}]),
                        rule('forward', 10, [{'accept': None}]))
        original = deepcopy(data)
        scenario = forwarded(source=CLIENT, source_port=CLIENT_PORT, interface='lan0', return_path='same-router')
        row = simulate(data, {'flows': [scenario], 'edits': [
            source_nat(to={'address': EXIT_IP, 'port': SNAT_PORT}, egress_interface='lan0'),
        ]})['results'][0]
        self.assertEqual('Hairpin return path changed', row['impact'])
        self.assertEqual('Possible direct reply', row['before']['hairpin']['reply']['state'])
        after = row['after']
        self.assertEqual('Router address on backend link', after['hairpin']['reply']['state'])
        self.assertNotIn('bypass_tuple', after['hairpin']['reply'])
        reply = after['return']
        self.assertEqual((EXIT_IP, SNAT_PORT), (reply['wire_arrival']['destination'], reply['wire_arrival']['port']))
        self.assertEqual((CLIENT, CLIENT_PORT), (reply['forward_tuple']['destination'], reply['forward_tuple']['port']))
        self.assertEqual((GATEWAY, 2222), (reply['wire_departure']['source'], reply['wire_departure']['source_port']))
        self.assertEqual(original, data)

    def test_masquerade_identifies_router_address_without_assuming_a_reply(self):
        row = simulate_hairpin(snapshot(), source_nat('masquerade'), return_path='unknown')
        after = row['after']
        self.assertEqual('Router address on backend link', after['hairpin']['reply']['state'])
        self.assertEqual('Unknown', after['return']['verdict'])
        self.assertIsNone(after['return']['wire_arrival']['port'])
        self.assertEqual(EXIT_IP, after['return']['wire_arrival']['destination'])

    def test_snat_port_only_cannot_draw_the_reply_to_the_router(self):
        after = simulate_hairpin(snapshot(), source_nat(to={'port': SNAT_PORT}))['after']
        response = after['hairpin']['reply']
        self.assertEqual('Possible direct reply', response['state'])
        self.assertEqual(CLIENT, response['bypass_tuple']['destination'])
        self.assertEqual(SNAT_PORT, response['bypass_tuple']['port'])

    def test_unowned_and_other_interface_snat_addresses_leave_return_unproven(self):
        data = snapshot()
        for address in ('10.42.0.99', GATEWAY):
            with self.subTest(address=address):
                after = simulate_hairpin(data, source_nat(to={'address': address}))['after']
                self.assertEqual('Uncertain', after['hairpin']['reply']['state'])
                self.assertIn(address, after['hairpin']['reply']['reason'])

    def test_routed_internal_networks_can_return_without_snat(self):
        client = '10.43.0.8'
        data = snapshot()
        lan(data, 'lan1', '10.43.0.1', 24)
        data['sources']['routes4']['data']['rows'].append({'dst': '10.43.0.0/24', 'dev': 'lan1'})
        row = simulate_hairpin(data, source=client, interface='lan1')
        after = row['after']
        self.assertEqual('Separately routed prefixes', after['hairpin']['topology'])
        self.assertIn('DNAT alone can work if', after['hairpin']['snat_requirement'])
        self.assertEqual('Uncertain', after['hairpin']['reply']['state'])
        self.assertEqual('Allowed', after['return']['verdict'])
        self.assertEqual('lan1', after['return_route']['interface'])

    def test_same_interface_behind_gateway_does_not_prove_shared_prefix(self):
        data = snapshot()
        data['sources']['routes4']['data']['rows'].insert(0, {'dst': SERVER, 'dev': 'lan0', 'gateway': '10.42.0.2'})
        after = simulate_hairpin(data, source_nat(to={'address': EXIT_IP}))['after']
        self.assertEqual('Same interface, subnet uncertain', after['hairpin']['topology'])
        self.assertEqual('Uncertain', after['hairpin']['reply']['state'])

    def test_unknown_ingress_can_show_possible_bypass_without_claiming_hairpin_interface(self):
        after = simulate_hairpin(snapshot(), interface=None)['after']
        self.assertEqual('Shared prefix, ingress uncertain', after['hairpin']['topology'])
        self.assertEqual('Possible direct reply', after['hairpin']['reply']['state'])

    def test_ambiguous_masquerade_address_and_external_ingress(self):
        data = snapshot()
        lan(data, 'lan0', '10.42.0.2', 24)
        after = simulate_hairpin(data, source_nat('masquerade'))['after']
        self.assertEqual('Unknown', after['postrouting']['state'])
        self.assertEqual('Uncertain', after['hairpin']['reply']['state'])
        self.assertEqual('Not evaluated', after['return']['verdict'])
        external = simulate_hairpin(data, source='198.51.100.20', interface='wan0')['after']
        self.assertNotIn('hairpin', external)

    def test_ipv6_hairpin_redirects_the_reply_to_the_router_via_snat(self):
        client, backend, router, public = ('2001:db8:1::8', '2001:db8:1::20',
                                           '2001:db8:1::1', '2001:db8:2::1')
        data = route_snapshot(snapshot(), {'dst': '2001:db8:1::/64', 'dev': 'lan6'}, family=6)
        lan(data, 'lan6', router, 64)
        scenario = forwarded(source=client, destination=public, source_port=CLIENT_PORT,
                             interface='lan6', return_path='same-router')
        dnat = {**edit(rule=verdict('dnat', 2222, to={'address': backend, 'port': 22})), 'chain': 'prerouting'}
        snat = source_nat(to={'address': router, 'port': SNAT_PORT})
        row = simulate(data, {'flows': [scenario], 'edits': [dnat, permit(), snat]})['results'][0]
        self.assertEqual('2001:db8:1::/64', row['after']['hairpin']['shared_prefix'])
        self.assertEqual('Router address on backend link', row['after']['hairpin']['reply']['state'])
        self.assertEqual(public, row['after']['return']['wire_departure']['source'])
