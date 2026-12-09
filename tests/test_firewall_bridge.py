"""Bridge topology evidence for direct hairpin NAT replies."""
import json
import unittest

from faultlens.commands import CATALOG, Command, Result
from faultlens.firewall_simulation import flow_detail, normalize_flow, simulate
from faultlens.ports import collect
from tests.port_fixtures import Runner
from tests.test_firewall_backend_neighbors import CLIENT_MAC
from tests.test_firewall_backend_routing import DIRECT, backend
from tests.test_firewall_forwarding_simulation import SERVER, forwarded, permit, translate
from tests.test_firewall_hairpin import CLIENT, lan, simulate_hairpin, snapshot
from tests.test_firewall_return_simulation import EXIT_IP, source_nat

BACKEND_MAC = '02:00:00:00:00:20'
ENDPOINTS = {'client_mac': CLIENT_MAC, 'backend_mac': BACKEND_MAC}


def bridge_snapshot(*, filtered=True, client_vlan=10, backend_vlan=10, client_port='edge0', backend_port='edge1'):
    data = snapshot()
    settings = {'vlan_filtering': int(filtered), 'vlan_protocol': '802.1Q'}
    links = [{'ifname': 'lan0', 'ifindex': 10, 'linkinfo': {'info_kind': 'bridge', 'info_data': settings}}]
    ports = [{'ifname': port, 'master': 'lan0', 'state': 'forwarding', 'isolated': False}
             for port in dict.fromkeys((client_port, backend_port))]
    vlans = [{'ifname': port, 'vlans': [{'vlan': vlan, 'flags': ['PVID', 'Egress Untagged']}]}
             for port, vlan in ((client_port, client_vlan), (backend_port, backend_vlan))]
    if client_port == backend_port:
        vlans.pop()
    vlans.append({'ifname': 'lan0', 'vlans': [{'vlan': 10, 'flags': ['PVID', 'Egress Untagged']}]})
    fdb = [{'mac': mac, 'ifname': port, 'master': 'lan0', **({'vlan': vlan} if filtered else {})}
           for mac, port, vlan in ((CLIENT_MAC, client_port, client_vlan), (BACKEND_MAC, backend_port, backend_vlan))]
    for key, rows in zip(('link_details', 'bridge_ports', 'bridge_vlans', 'bridge_fdb'), (links, ports, vlans, fdb)):
        data['sources'][key] = {'state': 'available', 'data': {'rows': rows}}
    return data


def captured(data, key):
    return data['sources'][key]['data']['rows']


def router_neighbors(data, family=4, client=CLIENT, target=SERVER, dev='lan0'):
    entries = [
        {'dst': client, 'dev': dev, 'lladdr': CLIENT_MAC, 'state': ['REACHABLE']},
        {'dst': target, 'dev': dev, 'lladdr': BACKEND_MAC, 'state': ['PERMANENT']},
    ]
    data['sources'][f'neighbors{family}'] = {'state': 'available', 'data': {'rows': entries}}
    return entries


class HairpinBridgeTests(unittest.TestCase):
    def test_shared_vlan_with_one_isolated_port_permits_switching_but_return_is_conditional(self):
        data = bridge_snapshot()
        captured(data, 'bridge_ports')[0]['isolated'] = 'on'
        row = simulate_hairpin(data, layer2=ENDPOINTS)
        path = row['after']['hairpin']
        self.assertEqual('Permitted on bridge', path['bridge_path']['state'])
        self.assertEqual('Possible direct reply', path['reply']['state'])
        self.assertIn('client edge0 VLAN 10', flow_detail(row)['Proposed direct bridge path'])

    def test_two_isolated_ports_override_inference_of_a_direct_reply(self):
        data = bridge_snapshot(filtered=False)
        for port in captured(data, 'bridge_ports'):
            port['isolated'] = True
        routing = backend(DIRECT, client_mac=CLIENT_MAC)
        path = simulate_hairpin(data, backend_routing=routing,
                               layer2={'backend_mac': BACKEND_MAC})['after']['hairpin']
        self.assertEqual('Blocked on bridge', path['bridge_path']['state'])
        self.assertIn('isolated', path['bridge_path']['reason'])
        self.assertEqual('Uncertain', path['reply']['state'])
        self.assertEqual('Direct to client', path['reply']['backend_ip_path']['state'])
        self.assertNotIn('bypass_tuple', path['reply'])
        self.assertIn('unverified', path['snat_requirement'])

    def test_source_nat_still_targets_router_when_direct_switching_is_blocked(self):
        data = bridge_snapshot()
        for port in captured(data, 'bridge_ports'):
            port['isolated'] = True
        path = simulate_hairpin(data, source_nat(to={'address': EXIT_IP}), layer2=ENDPOINTS)['after']['hairpin']
        self.assertEqual('Blocked on bridge', path['bridge_path']['state'])
        self.assertEqual('Router address on backend link', path['reply']['state'])

    def test_vlan_uppers_scope_client_and_backend_to_distinct_vlans(self):
        data = bridge_snapshot(backend_vlan=20)
        captured(data, 'link_details').extend([
            {'ifname': 'vlan10', 'link_index': 10, 'linkinfo': {'info_kind': 'vlan', 'info_data': {'id': 10}}},
            {'ifname': 'vlan20', 'link': 'lan0', 'linkinfo': {'info_kind': 'vlan', 'info_data': {'id': 20}}},
        ])
        data['sources']['routes4']['data']['rows'][0]['dev'] = 'vlan20'
        lan(data, 'vlan20', EXIT_IP, 24)
        path = simulate_hairpin(data, interface='vlan10', layer2=ENDPOINTS,
                               backend_routing=backend(DIRECT))['after']['hairpin']
        bridge = path['bridge_path']
        self.assertEqual((10, 20), (bridge['client_vlan'], bridge['backend_vlan']))
        self.assertEqual('Blocked on bridge', bridge['state'])
        self.assertEqual('Uncertain', path['reply']['state'])

    def test_same_port_missing_vlan_membership_and_unreliable_fdb_are_uncertain(self):
        same = bridge_snapshot(backend_port='edge0')
        missing_vlan = bridge_snapshot()
        captured(missing_vlan, 'bridge_vlans').pop(1)
        conflict = bridge_snapshot()
        captured(conflict, 'bridge_fdb').append({'mac': BACKEND_MAC, 'ifname': 'edge0', 'vlan': 10})
        own = bridge_snapshot()
        captured(own, 'bridge_fdb')[1]['flags'] = ['self']
        stale = bridge_snapshot()
        captured(stale, 'bridge_fdb')[1]['state'] = 'stale'
        for data in (same, missing_vlan, conflict, own, stale):
            with self.subTest(data=data):
                path = simulate_hairpin(data, layer2=ENDPOINTS)['after']['hairpin']
                self.assertEqual('Uncertain', path['bridge_path']['state'])

    def test_stp_and_missing_isolation_report_different_outcomes(self):
        for mst, port_state, isolated, expected in (
            (0, 'blocking', False, 'Blocked on bridge'),
            (1, 'blocking', False, 'Uncertain'),
            (0, 'forwarding', None, 'Uncertain'),
        ):
            with self.subTest(mst=mst, port_state=port_state, isolated=isolated):
                data = bridge_snapshot()
                captured(data, 'link_details')[0]['linkinfo']['info_data']['mst_enabled'] = mst
                for port in captured(data, 'bridge_ports'):
                    port.update(state=port_state, isolated=isolated)
                path = simulate_hairpin(data, layer2=ENDPOINTS)['after']['hairpin']
                self.assertEqual(expected, path['bridge_path']['state'])

    def test_missing_or_conflicting_endpoint_references_leave_bridge_uncertain(self):
        path = simulate_hairpin(bridge_snapshot())['after']['hairpin']
        self.assertIn('MAC addresses', path['bridge_path']['reason'])
        routing = backend(DIRECT, client_mac='02:00:00:00:00:23')
        path = simulate_hairpin(bridge_snapshot(), layer2=ENDPOINTS, backend_routing=routing)['after']['hairpin']
        self.assertIn('conflict', path['bridge_path']['reason'])
        with self.assertRaisesRegex(ValueError, 'unicast MAC'):
            normalize_flow(forwarded(source='10.42.0.8', layer2={'backend_mac': 'ff:ff:ff:ff:ff:ff'}))

    def test_arp_resolves_both_ports_without_explicit_macs_and_detects_isolation(self):
        data = bridge_snapshot()
        entries = router_neighbors(data)
        entries.append({**entries[0], 'dev': 'other0', 'lladdr': BACKEND_MAC})
        for port in captured(data, 'bridge_ports'):
            port['isolated'] = True
        row = simulate_hairpin(data)
        path = row['after']['hairpin']
        bridge = path['bridge_path']
        self.assertEqual('Blocked on bridge', bridge['state'])
        self.assertEqual('Uncertain', path['reply']['state'])
        self.assertEqual(('edge0', 'edge1'), (bridge['client_port'], bridge['backend_port']))
        self.assertEqual(SERVER, bridge['backend_identity']['ip'])
        self.assertIn(f'{CLIENT_MAC} · Router neighbor', flow_detail(row)['Proposed bridge client ARP'])

    def test_unknown_arp_identity_does_not_prove_bridge_isolation(self):
        for fields, reason in (
            ({'state': ['STALE']}, 'STALE'),
            ({'state': ['INCOMPLETE']}, 'INCOMPLETE'),
            ({'proxy': None}, 'proxy'),
            ({'dev': 'other0'}, 'No neighbor entry'),
            ({'lladdr': 'ff:ff:ff:ff:ff:ff'}, 'unicast MAC'),
            ({'lladdr': '02:00:00:00:00:99'}, 'router MAC'),
        ):
            with self.subTest(fields=fields):
                data = bridge_snapshot()
                entries = router_neighbors(data)
                entries[0].update(fields)
                captured(data, 'link_details')[0]['address'] = '02:00:00:00:00:99'
                path = simulate_hairpin(data)['after']['hairpin']
                self.assertEqual('Uncertain', path['bridge_path']['state'])
                self.assertIn(reason, path['bridge_path']['client_identity']['reason'])

    def test_multiple_or_shared_neighbor_macs_are_uncertain(self):
        for duplicate in (True, False):
            with self.subTest(duplicate=duplicate):
                data = bridge_snapshot()
                entries = router_neighbors(data)
                if duplicate:
                    entries.append({**entries[0], 'lladdr': BACKEND_MAC})
                else:
                    entries[0]['lladdr'] = BACKEND_MAC
                bridge = simulate_hairpin(data)['after']['hairpin']['bridge_path']
                self.assertEqual('Uncertain', bridge['state'])
                if duplicate:
                    self.assertIn('Multiple neighbor entries', bridge['client_identity']['reason'])
                else:
                    self.assertIn('same MAC address', bridge['reason'])

    def test_supplied_mac_fills_a_gap_but_conflicting_current_arp_is_uncertain(self):
        data = bridge_snapshot()
        entries = router_neighbors(data)
        entries[0]['state'] = ['STALE']
        for fallback in ({'backend_routing': backend(DIRECT, client_mac=CLIENT_MAC)},
                         {'layer2': {'client_mac': CLIENT_MAC}}):
            with self.subTest(fallback=fallback):
                bridge = simulate_hairpin(data, **fallback)['after']['hairpin']['bridge_path']
                self.assertEqual('Permitted on bridge', bridge['state'])
                self.assertEqual('Supplied MAC', bridge['client_identity']['source'])
        entries[0].update(state=['REACHABLE'], lladdr='02:00:00:00:00:98')
        bridge = simulate_hairpin(data, layer2=ENDPOINTS)['after']['hairpin']['bridge_path']
        self.assertEqual('Uncertain', bridge['state'])
        self.assertIn('conflicts', bridge['client_identity']['reason'])

    def test_ipv6_uses_the_same_bridge_evidence_with_dnat(self):
        data = bridge_snapshot()
        data['sources']['routes6'] = {'state': 'available', 'data': {
            'rows': [{'dst': '2001:db8:1::/64', 'dev': 'lan0'}],
        }}
        lan(data, 'lan0', '2001:db8:1::1', 64)
        router_neighbors(data, 6, '2001:db8:1::8', '2001:db8:1::20')
        flow = forwarded(destination='2001:db8:2::1', source='2001:db8:1::8', interface='lan0')
        proposal = {'flows': [flow], 'edits': [translate(address='2001:db8:1::20'), permit()]}
        path = simulate(data, proposal)['results'][0]['after']['hairpin']
        self.assertEqual('Permitted on bridge', path['bridge_path']['state'])
        self.assertEqual('Possible direct reply', path['reply']['state'])
        self.assertEqual('NDP', path['bridge_path']['neighbor_protocol'])
        self.assertEqual('Router neighbor', path['bridge_path']['backend_identity']['source'])

    def test_collection_uses_read_only_commands_and_keeps_bridge_coverage_optional(self):
        data = bridge_snapshot()
        runner = Runner()
        cases = (
            ('link_details', Command.NETWORK_LINK_DETAILS, 'ip', ('-j', '-d', 'link', 'show')),
            ('bridge_ports', Command.BRIDGE_PORTS, 'bridge', ('-j', '-d', 'link', 'show')),
            ('bridge_vlans', Command.BRIDGE_VLANS, 'bridge', ('-j', 'vlan', 'show')),
            ('bridge_fdb', Command.BRIDGE_FDB, 'bridge', ('-j', '-d', 'fdb', 'show')),
        )
        for key, command, tool, args in cases:
            self.assertEqual((tool, args), CATALOG[command])
            runner.results[command] = Result('completed', json.dumps(captured(data, key)), 0)
        report = collect(runner)
        for key, _, _, _ in cases:
            self.assertEqual(captured(data, key), captured(report, key))
        runner.results[Command.BRIDGE_FDB] = Result('completed', '[{"mac": 1, "mac": 2}]', 0)
        report = collect(runner)
        self.assertEqual('available', report['state'])
        self.assertEqual('unavailable', report['sources']['bridge_fdb']['state'])

    def test_access_port_and_tagged_trunk_switch_both_directions(self):
        data = bridge_snapshot()
        router_neighbors(data)
        captured(data, 'bridge_vlans')[1]['vlans'] = [
            {'vlan': 10, 'vlanEnd': 20},
            {'vlan': 30, 'flags': ['PVID', 'Egress Untagged']},
        ]
        row = simulate_hairpin(data, layer2={'backend_tag': 10})
        bridge = row['after']['hairpin']['bridge_path']
        self.assertEqual('Permitted on bridge', bridge['state'])
        self.assertEqual(('untagged', 'untagged'), tuple(bridge['framing']['client'][key]
                                                        for key in ('ingress', 'egress')))
        self.assertEqual((30, 10, 10), tuple(bridge['framing']['backend'][key]
                                            for key in ('pvid', 'ingress', 'egress')))
        self.assertIn('egress tagged VLAN 10', flow_detail(row)['Proposed bridge backend VLAN framing'])
        self.assertEqual('Possible direct reply', row['after']['hairpin']['reply']['state'])

    def test_trunk_with_unverified_fdb_provenance_leaves_backend_route_uncertain(self):
        data = bridge_snapshot()
        router_neighbors(data)
        captured(data, 'bridge_vlans')[1]['vlans'] = [{'vlan': 10}]
        path = simulate_hairpin(data, backend_routing=backend(DIRECT))['after']['hairpin']
        self.assertEqual('Uncertain', path['bridge_path']['state'])
        self.assertEqual(10, path['bridge_path']['framing']['backend']['egress'])
        self.assertIsNone(path['bridge_path']['framing']['backend']['ingress'])
        self.assertEqual('Uncertain', path['reply']['state'])
        self.assertEqual('Direct to client', path['reply']['backend_ip_path']['state'])

    def test_untagged_ingress_requires_the_correct_pvid(self):
        for pvid, reason in ((None, 'no PVID'), (20, 'PVID 20')):
            with self.subTest(pvid=pvid):
                data = bridge_snapshot()
                router_neighbors(data)
                vlans = captured(data, 'bridge_vlans')[1]['vlans']
                vlans[:] = [{'vlan': 10}]
                if pvid:
                    vlans.append({'vlan': pvid, 'flags': ['PVID', 'Egress Untagged']})
                path = simulate_hairpin(data, layer2={'backend_tag': 'untagged'})['after']['hairpin']
                self.assertEqual('Blocked on bridge', path['bridge_path']['state'])
                self.assertIn(reason, path['bridge_path']['reason'])

    def test_native_vlan_and_incompatible_egress_framing(self):
        data = bridge_snapshot()
        router_neighbors(data)
        captured(data, 'bridge_vlans')[1]['vlans'].append({'vlan': 20})
        for tag, expected in (('untagged', 'Permitted on bridge'), (10, 'Blocked on bridge'),
                              (20, 'Blocked on bridge')):
            with self.subTest(tag=tag):
                path = simulate_hairpin(data, layer2={'backend_tag': tag})['after']['hairpin']
                self.assertEqual(expected, path['bridge_path']['state'])
                if tag == 10:
                    self.assertIn('leave the port untagged', path['bridge_path']['reason'])
                if tag == 20:
                    self.assertIn('outside the modeled VLAN', path['bridge_path']['reason'])

    def test_ambiguous_membership_is_uncertain_and_rejects_invalid_flow_tags(self):
        data = bridge_snapshot()
        router_neighbors(data)
        captured(data, 'bridge_vlans')[1]['vlans'].append({'vlan': 9, 'vlanEnd': 12})
        path = simulate_hairpin(data, layer2={'backend_tag': 10})['after']['hairpin']
        self.assertEqual('Uncertain', path['bridge_path']['state'])
        for invalid in (True, 0, 4095, '10', 'tagged', None):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, 'VLAN framing'):
                normalize_flow(forwarded(source=CLIENT, layer2={'client_tag': invalid}))

    def test_dynamic_fdb_resolves_trunk_tags_without_layer2_for_both_endpoints(self):
        data = bridge_snapshot()
        router_neighbors(data)
        entries = captured(data, 'bridge_vlans')
        entries[0]['vlans'] = [{'vlan': 10, 'vlanEnd': 20}]
        entries[1]['vlans'] = [{'vlan': 10}, {'vlan': 20, 'flags': ['PVID', 'Egress Untagged']}]
        for entry in captured(data, 'bridge_fdb'):
            entry.update(state='', flags=['master'])
        row = simulate_hairpin(data)
        path = row['after']['hairpin']
        bridge = path['bridge_path']
        self.assertEqual('Permitted on bridge', bridge['state'])
        self.assertEqual('Possible direct reply', path['reply']['state'])
        for side, pvid in (('client', None), ('backend', 20)):
            framing = bridge['framing'][side]
            self.assertEqual((pvid, 10, 10), (framing['pvid'], framing['ingress'], framing['egress']))
            self.assertIn('Dynamically learned FDB', flow_detail(row)[f'Proposed bridge {side} VLAN framing'])

    def test_native_trunk_and_matching_pvid_leave_ingress_tag_ambiguous(self):
        for flags, expected_egress in ((['PVID', 'Egress Untagged'], 'untagged'), (['PVID'], 10)):
            with self.subTest(flags=flags):
                data = bridge_snapshot()
                router_neighbors(data)
                captured(data, 'bridge_vlans')[1]['vlans'] = [{'vlan': 10, 'flags': flags}, {'vlan': 20}]
                captured(data, 'bridge_fdb')[1]['state'] = ''
                bridge = simulate_hairpin(data)['after']['hairpin']['bridge_path']
                self.assertEqual('Uncertain', bridge['state'])
                self.assertIsNone(bridge['framing']['backend']['ingress'])
                self.assertEqual(expected_egress, bridge['framing']['backend']['egress'])
                self.assertIn('PVID', bridge['framing']['backend']['basis'])

    def test_static_external_or_offloaded_fdb_does_not_supply_trunk_ingress_tag(self):
        for state, flags in (('static', []), ('', ['extern_learn']), ('', ['offload']), ('', ['sticky'])):
            with self.subTest(state=state, flags=flags):
                data = bridge_snapshot()
                router_neighbors(data)
                captured(data, 'bridge_vlans')[1]['vlans'] = [{'vlan': 10}]
                captured(data, 'bridge_fdb')[1].update(state=state, flags=flags)
                bridge = simulate_hairpin(data)['after']['hairpin']['bridge_path']
                self.assertEqual('Uncertain', bridge['state'])
                self.assertIsNone(bridge['framing']['backend']['ingress'])
                self.assertIn('No usable dynamic FDB', bridge['framing']['backend']['basis'])

    def test_learned_tag_with_untagged_egress_leaves_asymmetric_delivery_uncertain(self):
        data = bridge_snapshot()
        router_neighbors(data)
        captured(data, 'bridge_vlans')[1]['vlans'] = [
            {'vlan': 10, 'flags': ['Egress Untagged']},
            {'vlan': 20, 'flags': ['PVID', 'Egress Untagged']},
        ]
        captured(data, 'bridge_fdb')[1]['state'] = ''
        path = simulate_hairpin(data, backend_routing=backend(DIRECT))['after']['hairpin']
        bridge = path['bridge_path']
        framing = bridge['framing']['backend']
        self.assertEqual((10, 'untagged'), (framing['ingress'], framing['egress']))
        self.assertIn('different tags', bridge['reason'])
        self.assertEqual('Uncertain', bridge['state'])
        self.assertEqual('Uncertain', path['reply']['state'])
        explicit = simulate_hairpin(data, layer2={'backend_tag': 10})['after']['hairpin']['bridge_path']
        self.assertEqual('Blocked on bridge', explicit['state'])

    def test_neighbor_collection_is_optional_and_keeps_arp_and_ndp_separate(self):
        runner = Runner()
        for family, address, command in (
            (4, CLIENT, Command.NETWORK_NEIGHBORS4), (6, 'fe80::8', Command.NETWORK_NEIGHBORS6),
        ):
            self.assertEqual(('ip', ('-j', f'-{family}', 'neigh', 'show')), CATALOG[command])
            entry = {'dst': address, 'dev': 'lan0', 'lladdr': CLIENT_MAC, 'state': ['reachable']}
            runner.results[command] = Result('completed', json.dumps([entry]), 0)
        data = collect(runner)
        self.assertEqual(CLIENT, captured(data, 'neighbors4')[0]['dst'])
        self.assertEqual(['REACHABLE'], captured(data, 'neighbors6')[0]['state'])
        runner.results[Command.NETWORK_NEIGHBORS4] = Result('timeout')
        data = collect(runner)
        self.assertEqual('available', data['state'])
        self.assertEqual('unavailable', data['sources']['neighbors4']['state'])
        self.assertEqual('available', data['sources']['neighbors6']['state'])
