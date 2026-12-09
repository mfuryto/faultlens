"""Backend route evidence for tracked hairpin NAT replies."""
import unittest

from faultlens.firewall_simulation import flow_detail, simulate, table
from tests.test_firewall_forwarding_simulation import GATEWAY, SERVER, forwarded, permit, translate
from tests.test_firewall_hairpin import CLIENT, CLIENT_PORT, SNAT_PORT, lan, simulate_hairpin, snapshot
from tests.test_firewall_return_simulation import EXIT_IP, source_nat

DEFAULT_RULES = [{'priority': 0, 'table': 'local'}, {'priority': 32766, 'table': 'main'}]
DIRECT = {'dst': '10.42.0.0/24', 'dev': 'eth0'}


def backend(*routes, address=SERVER, rules=DEFAULT_RULES, **options):
    result = {'address': address, 'routes': list(routes), **options}
    if rules is not None:
        result['rules'] = rules
    return result


class BackendRoutingTests(unittest.TestCase):
    def test_backend_direct_route_uses_reply_tuple_and_supersedes_router_assumption(self):
        row = simulate_hairpin(snapshot(), backend_routing=backend(DIRECT))
        after = row['after']
        path = after['hairpin']['reply']
        self.assertEqual('Direct to client', path['state'])
        self.assertEqual({'source': SERVER, 'source_port': 22, 'destination': CLIENT, 'port': CLIENT_PORT},
                         path['backend_tuple'])
        self.assertEqual(path['backend_tuple'], path['bypass_tuple'])
        self.assertFalse(path['standard_rules_assumed'])
        self.assertEqual('Not evaluated', after['return']['verdict'])
        self.assertNotIn('return_route', after)
        self.assertNotIn('wire_departure', after['return'])
        self.assertIn('dev eth0', flow_detail(row)['Proposed backend return route'])
        self.assertIn('Direct to client', table({'results': [row], 'scope': '', 'limitations': []})[2][0].cells[-1])

    def test_host_route_via_router_overrides_direct_prefix_without_snat(self):
        evidence = backend(DIRECT, {'dst': CLIENT, 'dev': 'eth0', 'gateway': EXIT_IP})
        row = simulate_hairpin(snapshot(), backend_routing=evidence)
        after = row['after']
        self.assertEqual('Via router', after['hairpin']['reply']['state'])
        self.assertEqual(f'{CLIENT}/32', after['hairpin']['reply']['backend_route']['prefix'])
        self.assertIn('client IP preserved', after['hairpin']['snat_requirement'])
        self.assertEqual('Allowed', after['return']['verdict'])
        self.assertTrue(after['return']['conditional'])
        self.assertEqual(GATEWAY, after['return']['wire_departure']['source'])

    def test_snat_looks_up_translated_destination_and_port_on_backend(self):
        evidence = backend(DIRECT, rules=[
            {'priority': 10, 'dport': SNAT_PORT, 'dst': EXIT_IP, 'table': 120},
            *DEFAULT_RULES,
        ])
        evidence['routes'].append({'dst': EXIT_IP, 'dev': 'eth1', 'table': 120})
        row = simulate_hairpin(snapshot(), source_nat(to={'address': EXIT_IP, 'port': SNAT_PORT}),
                               backend_routing=evidence)
        path = row['after']['hairpin']['reply']
        self.assertEqual('Via router', path['state'])
        self.assertEqual((EXIT_IP, SNAT_PORT), (path['backend_tuple']['destination'], path['backend_tuple']['port']))
        self.assertEqual(('120', 10, 'eth1'), tuple(path['backend_route'][key]
                         for key in ('table', 'rule_priority', 'interface')))
        self.assertEqual(CLIENT_PORT, row['after']['return']['forward_tuple']['port'])

    def test_policy_uses_backend_mark_and_does_not_reuse_router_reply_mark(self):
        routes = [DIRECT, {'dst': 'default', 'dev': 'eth0', 'gateway': EXIT_IP, 'table': 120}]
        rules = [{'priority': 10, 'fwmark': '0x1', 'table': 120}, *DEFAULT_RULES]
        row = simulate_hairpin(snapshot(), reply_mark=1, backend_routing=backend(*routes, rules=rules))
        path = row['after']['hairpin']['reply']
        self.assertEqual('Uncertain', path['state'])
        self.assertIn('fwmark', path['backend_route']['reason'])
        row = simulate_hairpin(snapshot(), reply_mark=0, backend_routing=backend(*routes, rules=rules, mark=1))
        self.assertEqual('Via router', row['after']['hairpin']['reply']['state'])

    def test_another_gateway_does_not_establish_return_via_this_router(self):
        row = simulate_hairpin(snapshot(), backend_routing=backend(
            {'dst': CLIENT, 'dev': 'eth0', 'gateway': '10.42.0.99'}))
        path = row['after']['hairpin']['reply']
        self.assertEqual('Uncertain', path['state'])
        self.assertIn('10.42.0.99', path['reason'])
        self.assertTrue(row['after']['return']['conditional'])

    def test_dynamic_port_or_multipath_can_leave_backend_lookup_uncertain(self):
        evidence = backend(DIRECT, rules=[{'priority': 10, 'dport': SNAT_PORT, 'table': 120}, *DEFAULT_RULES])
        row = simulate_hairpin(snapshot(), source_nat(to={'address': EXIT_IP}), backend_routing=evidence)
        path = row['after']['hairpin']['reply']
        self.assertIsNone(path['backend_tuple']['port'])
        self.assertIn('destination port', path['backend_route']['reason'])
        row = simulate_hairpin(snapshot(), backend_routing=backend(
            {'dst': CLIENT, 'nexthops': [{'dev': 'eth0'}, {'dev': 'eth1'}]}))
        self.assertEqual('Uncertain', row['after']['hairpin']['reply']['state'])

    def test_backend_scope_is_checked_after_dnat(self):
        evidence = backend(DIRECT, address='10.42.0.99')
        row = simulate_hairpin(snapshot(), backend_routing=evidence)
        path = row['after']['hairpin']['reply']
        self.assertEqual('Uncertain', path['state'])
        self.assertIn('10.42.0.99', path['reason'])
        self.assertIn(SERVER, path['reason'])
        self.assertNotIn('backend_route', path)

    def test_backend_route_without_rule_dump_discloses_policy_assumption(self):
        row = simulate_hairpin(snapshot(), backend_routing=backend(DIRECT, rules=None))
        path = row['after']['hairpin']['reply']
        self.assertEqual('Direct to client', path['state'])
        self.assertTrue(path['standard_rules_assumed'])
        self.assertTrue(row['after']['return']['conditional'])
        self.assertIn('assumed', flow_detail(row)['Proposed backend return route'])

    def test_invalid_route_snapshot_fails_proposal_validation(self):
        for evidence in (backend({'dst': '2001:db8::/64', 'dev': 'eth0'}),
                         backend({'dst': CLIENT, 'nexthops': ['malformed']}),
                         backend(DIRECT, rules=[{'table': 'main'}])):
            with self.subTest(evidence=evidence), self.assertRaisesRegex(ValueError, 'Backend routes and rules'):
                simulate_hairpin(snapshot(), backend_routing=evidence)

    def test_backend_rejection_stops_modeled_router_reply(self):
        row = simulate_hairpin(snapshot(), backend_routing=backend({'dst': CLIENT, 'type': 'prohibit'}))
        self.assertEqual('Blocked at backend', row['after']['hairpin']['reply']['state'])
        self.assertEqual('Blocked', row['after']['return']['verdict'])

    def test_ipv6_backend_route_can_be_used_without_router_prefix_classification(self):
        public, target, client = '2001:db8:2::1', '2001:db8:1::20', '2001:db8:1::8'
        data = snapshot()
        data['sources']['routes6'] = {'state': 'available', 'data': {'rows': [{'dst': 'default', 'dev': 'lan6'}]}}
        case = forwarded(destination=public, source=client, source_port=CLIENT_PORT,
                         return_path='same-router',
                         backend_routing=backend({'dst': '2001:db8:1::/64', 'dev': 'eth0'}, address=target))
        result = simulate(data, {'flows': [case], 'edits': [translate(address=target), permit()]})
        path = result['results'][0]['after']['hairpin']
        self.assertEqual('Router topology uncertain', path['topology'])
        self.assertEqual('Direct to client', path['reply']['state'])

    def test_ipv6_link_local_gateway_on_captured_backend_link_identifies_router(self):
        public, target, client = '2001:db8:2::1', '2001:db8:1::20', '2001:db8:1::8'
        data = snapshot()
        data['sources']['routes6'] = {'state': 'available', 'data': {
            'rows': [{'dst': '2001:db8:1::/64', 'dev': 'lan6'}],
        }}
        lan(data, 'lan6', '2001:db8:1::1', 64)
        lan(data, 'lan6', 'fe80::1', 64)
        case = forwarded(destination=public, source=client, source_port=CLIENT_PORT, interface='lan6',
                         return_path='same-router', backend_routing=backend(
                             {'dst': client, 'dev': 'eth0', 'gateway': 'fe80::1'}, address=target))
        result = simulate(data, {'flows': [case], 'edits': [translate(address=target), permit()]})
        reply = result['results'][0]['after']['hairpin']['reply']
        self.assertEqual('Via router', reply['state'])
        self.assertEqual('fe80::1', reply['backend_route']['gateway'])
