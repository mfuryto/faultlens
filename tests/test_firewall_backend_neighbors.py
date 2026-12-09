"""ARP and NDP evidence for the backend hop in a hairpin NAT reply."""
import unittest

from faultlens.firewall_simulation import flow_detail, simulate
from tests.test_firewall_backend_routing import DIRECT, backend
from tests.test_firewall_forwarding_simulation import SERVER, forwarded, permit, translate
from tests.test_firewall_hairpin import CLIENT, CLIENT_PORT, lan, simulate_hairpin, snapshot
from tests.test_firewall_return_simulation import EXIT_IP, source_nat

ROUTER_MAC = '02:00:00:00:00:01'
CLIENT_MAC = '02:00:00:00:00:08'
OTHER_MAC = '02:00:00:00:00:09'


def router_link(data, interface='lan0', mac=ROUTER_MAC):
    for row in data['sources']['addresses']['data']['rows']:
        if row['ifname'] == interface:
            row.update(address=mac, link_type='ether')
            break


def neighbor(address=CLIENT, mac=CLIENT_MAC, interface='eth0', state='REACHABLE', **options):
    return {'dst': address, 'dev': interface, 'lladdr': mac, 'state': [state], **options}


class BackendNeighborTests(unittest.TestCase):
    def test_router_mac_for_client_ip_changes_direct_route_to_proxy_return(self):
        data = snapshot()
        router_link(data)
        routing = backend(DIRECT, neighbors=[neighbor(mac=ROUTER_MAC)], client_mac=CLIENT_MAC)
        row = simulate_hairpin(data, backend_routing=routing)
        after = row['after']
        reply = after['hairpin']['reply']
        self.assertEqual('Direct to client', reply['backend_ip_path']['state'])
        self.assertEqual('Via router', reply['state'])
        self.assertIn('proxy ARP', reply['reason'])
        self.assertNotIn('bypass_tuple', reply)
        self.assertEqual('Allowed', after['return']['verdict'])
        self.assertTrue(after['return']['conditional'])
        self.assertIn(ROUTER_MAC, flow_detail(row)['Proposed backend ARP'])

    def test_client_mac_confirms_direct_path_even_with_same_router_assumption(self):
        data = snapshot()
        router_link(data)
        routing = backend(DIRECT, neighbors=[neighbor(state='PERMANENT')], client_mac=CLIENT_MAC)
        after = simulate_hairpin(data, backend_routing=routing)['after']
        reply = after['hairpin']['reply']
        self.assertEqual('Direct to client', reply['state'])
        self.assertEqual(CLIENT, reply['bypass_tuple']['destination'])
        self.assertEqual('Not evaluated', after['return']['verdict'])

    def test_lookup_uses_translated_next_hop_and_selected_backend_device(self):
        data = snapshot()
        router_link(data)
        routing = backend(DIRECT, neighbors=[
            neighbor(EXIT_IP, OTHER_MAC, 'eth1'),
            neighbor(),
            neighbor(EXIT_IP, ROUTER_MAC),
        ], client_mac=CLIENT_MAC)
        after = simulate_hairpin(data, source_nat(to={'address': EXIT_IP, 'port': 45000}),
                                 backend_routing=routing)['after']
        reply = after['hairpin']['reply']
        self.assertEqual('Via router', reply['state'])
        self.assertEqual(EXIT_IP, reply['backend_neighbor']['address'])
        self.assertEqual('eth0', reply['backend_neighbor']['interface'])
        self.assertEqual(45000, after['return']['wire_arrival']['port'])

    def test_ndp_link_local_gateway_matches_router_mac_on_backend_link(self):
        public, address, client = '2001:db8:2::1', '2001:db8:1::20', '2001:db8:1::8'
        data = snapshot()
        data['sources']['routes6'] = {'state': 'available', 'data': {
            'rows': [{'dst': '2001:db8:1::/64', 'dev': 'lan6'}],
        }}
        lan(data, 'lan6', '2001:db8:1::1', 64)
        lan(data, 'lan6', 'fe80::1', 64)
        router_link(data, 'lan6')
        routing = backend({'dst': client, 'dev': 'eth0', 'gateway': 'fe80::1'}, address=address,
                          neighbors=[neighbor('fe80:0:0::1', ROUTER_MAC)])
        case = forwarded(destination=public, source=client, source_port=CLIENT_PORT,
                         interface='lan6', return_path='same-router', backend_routing=routing)
        row = simulate(data, {'flows': [case], 'edits': [translate(address=address), permit()]})['results'][0]
        reply = row['after']['hairpin']['reply']
        self.assertEqual('Via router', reply['state'])
        self.assertEqual('NDP', reply['backend_neighbor']['protocol'])
        self.assertIn('fe80::1', flow_detail(row)['Proposed backend NDP'])

    def test_stale_failed_incomplete_and_noarp_entries_leave_l2_uncertain(self):
        data = snapshot()
        router_link(data)
        for state in ('STALE', 'DELAY', 'PROBE', 'FAILED', 'INCOMPLETE', 'NOARP'):
            with self.subTest(state=state):
                routing = backend(DIRECT, neighbors=[neighbor(mac=ROUTER_MAC, state=state)])
                reply = simulate_hairpin(data, backend_routing=routing)['after']['hairpin']['reply']
                self.assertEqual('Uncertain', reply['state'])
                self.assertEqual([state], reply['backend_neighbor']['states'])
                self.assertNotIn('bypass_tuple', reply)

    def test_no_entry_wrong_device_and_duplicate_entries_remain_uncertain(self):
        data = snapshot()
        router_link(data)
        for records in ([], [neighbor(interface='eth1')],
                        [neighbor(), neighbor(mac=ROUTER_MAC)]):
            with self.subTest(records=records):
                routing = backend(DIRECT, neighbors=records, client_mac=CLIENT_MAC)
                reply = simulate_hairpin(data, backend_routing=routing)['after']['hairpin']['reply']
                self.assertEqual('Uncertain', reply['state'])
                self.assertEqual('Direct to client', reply['backend_ip_path']['state'])

    def test_route_only_reports_missing_neighbor_evidence(self):
        row = simulate_hairpin(snapshot(), backend_routing=backend(DIRECT))
        reply = row['after']['hairpin']['reply']
        self.assertEqual('Direct to client', reply['state'])
        self.assertEqual('Unavailable', reply['backend_neighbor']['state'])
        self.assertIn('unavailable', flow_detail(row)['Proposed backend ARP'])

    def test_neighbor_records_cannot_resolve_an_ambiguous_route(self):
        data = snapshot()
        router_link(data)
        routing = backend({'dst': CLIENT, 'nexthops': [{'dev': 'eth0'}, {'dev': 'eth1'}]},
                          neighbors=[neighbor(mac=ROUTER_MAC)])
        reply = simulate_hairpin(data, backend_routing=routing)['after']['hairpin']['reply']
        self.assertEqual('Uncertain', reply['state'])
        self.assertNotIn('backend_neighbor', reply)

    def test_backend_proxy_flag_and_unknown_mac_do_not_identify_router_or_client(self):
        data = snapshot()
        router_link(data)
        for record in (neighbor(mac=ROUTER_MAC, proxy=None),
                       neighbor(mac=OTHER_MAC, router=None),
                       neighbor(mac='00:00:00:00:00:00')):
            with self.subTest(record=record):
                routing = backend(DIRECT, neighbors=[record], client_mac=CLIENT_MAC)
                reply = simulate_hairpin(data, backend_routing=routing)['after']['hairpin']['reply']
                self.assertEqual('Uncertain', reply['state'])

    def test_shared_identity_and_gateway_mapping_to_client_mac_are_uncertain(self):
        data = snapshot()
        router_link(data)
        for routing in (backend(DIRECT, neighbors=[neighbor(mac=ROUTER_MAC)], client_mac=ROUTER_MAC),
                        backend({'dst': CLIENT, 'dev': 'eth0', 'gateway': EXIT_IP},
                                neighbors=[neighbor(EXIT_IP)], client_mac=CLIENT_MAC)):
            with self.subTest(routing=routing):
                reply = simulate_hairpin(data, backend_routing=routing)['after']['hairpin']['reply']
                self.assertEqual('Uncertain', reply['state'])

    def test_invalid_neighbor_json_and_client_mac_are_rejected(self):
        for routing in (backend(DIRECT, neighbors=[neighbor('2001:db8::1')]),
                        backend(DIRECT, neighbors=[dict(neighbor(), state={'invalid': True})])):
            with self.subTest(routing=routing), self.assertRaisesRegex(ValueError, 'Backend neighbors'):
                simulate_hairpin(snapshot(), backend_routing=routing)
        with self.assertRaisesRegex(ValueError, 'Client MAC'):
            simulate_hairpin(snapshot(), backend_routing=backend(DIRECT, neighbors=[], client_mac='ff:ff:ff:ff:ff:ff'))
