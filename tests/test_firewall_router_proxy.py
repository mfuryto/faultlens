"""Kernel proxy ARP/NDP settings, topology and observed neighbor evidence."""
import json
import unittest
from unittest.mock import patch

from faultlens.commands import CATALOG, Command, CommandRunner, Result
from faultlens.firewall_simulation import flow_detail, simulate
from faultlens.ports import collect
from tests.test_firewall_backend_neighbors import CLIENT_MAC, ROUTER_MAC, neighbor, router_link
from tests.test_firewall_backend_routing import DIRECT, backend
from tests.test_firewall_forwarding_simulation import forwarded, permit, translate
from tests.test_firewall_hairpin import CLIENT, CLIENT_PORT, lan, simulate_hairpin, snapshot
from tests.test_firewall_policy_routing import policies
from tests.port_fixtures import Runner


def evidence(data, family=4, entries=(), **links):
    data['sources']['proxy_settings'] = {'state': 'available', 'data': {f'ipv{family}': links}}
    data['sources'][f'proxy{family}'] = {'state': 'available', 'data': {'rows': list(entries)}}
    return data


def routed_client():
    data = snapshot()
    lan(data, 'lan1', '10.43.0.1', 24)
    data['sources']['routes4']['data']['rows'].append({'dst': '10.43.0.0/24', 'dev': 'lan1'})
    return data, '10.43.0.8'


class RouterProxyTests(unittest.TestCase):
    def test_same_interface_ordinary_arp_or_explicit_entry_requires_pvlan(self):
        data = evidence(snapshot(), entries=[{'dst': CLIENT, 'dev': 'lan0', 'proxy': None}],
                        all={'proxy_arp': 1, 'proxy_arp_pvlan': 0},
                        lan0={'forwarding': 1, 'proxy_arp_pvlan': 0})
        after = simulate_hairpin(data, backend_routing=backend(DIRECT))['after']
        self.assertEqual('Ineligible', after['hairpin']['router_proxy']['state'])
        self.assertIn('solicitation interface', after['hairpin']['router_proxy']['reason'])
        self.assertEqual('Direct to client', after['hairpin']['reply']['state'])

    def test_pvlan_can_change_direct_ip_inference_to_uncertain(self):
        data = evidence(snapshot(), all={'proxy_arp_pvlan': 1}, lan0={'forwarding': 1})
        row = simulate_hairpin(data, backend_routing=backend(DIRECT))
        path = row['after']['hairpin']
        self.assertEqual('Eligible', path['router_proxy']['state'])
        self.assertEqual('lan0', path['router_proxy']['client_route']['interface'])
        self.assertEqual('Uncertain', path['reply']['state'])
        self.assertEqual('Direct to client', path['reply']['backend_ip_path']['state'])
        self.assertIn('private-VLAN', flow_detail(row)['Proposed router proxy ARP'])

    def test_noarp_link_keeps_kernel_proxy_ineligible(self):
        data = evidence(snapshot(), all={'proxy_arp_pvlan': 1}, lan0={'forwarding': 1})
        link = next(row for row in data['sources']['addresses']['data']['rows'] if row['ifname'] == 'lan0')
        link['flags'] = ['UP', 'NOARP']
        proxy = simulate_hairpin(data)['after']['hairpin']['router_proxy']
        self.assertEqual('Ineligible', proxy['state'])
        self.assertIn('ARP disabled', proxy['reason'])

    def test_observed_client_or_router_binding_remains_separate_from_configuration(self):
        for mac, state, pvlan, eligibility in (
            (CLIENT_MAC, 'Direct to client', 1, 'Eligible'), (ROUTER_MAC, 'Via router', 0, 'Ineligible'),
        ):
            with self.subTest(mac=mac):
                data = evidence(snapshot(), all={'proxy_arp_pvlan': pvlan},
                                lan0={'forwarding': 1, 'proxy_arp_pvlan': pvlan})
                router_link(data)
                reply = backend(DIRECT, neighbors=[neighbor(mac=mac)], client_mac=CLIENT_MAC)
                path = simulate_hairpin(data, backend_routing=reply)['after']['hairpin']
                self.assertEqual(state, path['reply']['state'])
                self.assertEqual(eligibility, path['router_proxy']['state'])

    def test_explicit_arp_entry_can_work_across_interfaces_with_automatic_proxy_disabled(self):
        data, client = routed_client()
        evidence(data, entries=[{'dst': client, 'dev': 'lan0', 'proxy': None}],
                 all={'proxy_arp': 0}, lan0={'forwarding': 1, 'proxy_arp': 0})
        path = simulate_hairpin(data, source=client, interface='lan1')['after']['hairpin']
        self.assertEqual('Eligible', path['router_proxy']['state'])
        self.assertEqual('lan1', path['router_proxy']['client_route']['interface'])
        self.assertIn('explicit proxy ARP', path['router_proxy']['reason'])

    def test_automatic_cross_interface_arp_uses_medium_ids_and_forwarding(self):
        for ingress_medium, egress_medium, forwarding, expected in (
            (0, None, 1, 'Eligible'), (10, 20, 1, 'Eligible'), (10, 10, 1, 'Ineligible'),
            (10, None, 1, 'Uncertain'), (None, -1, 1, 'Uncertain'), (0, 20, 0, 'Ineligible'),
        ):
            with self.subTest(ingress_medium=ingress_medium, egress_medium=egress_medium, forwarding=forwarding):
                data, client = routed_client()
                evidence(data, all={'proxy_arp': 1},
                         lan0={'forwarding': forwarding, 'medium_id': ingress_medium},
                         lan1={'medium_id': egress_medium})
                proxy = simulate_hairpin(data, source=client, interface='lan1')['after']['hairpin']['router_proxy']
                self.assertEqual(expected, proxy['state'])

    def test_unresolved_arp_solicitation_route_reports_gap(self):
        data = evidence(snapshot(), all={'proxy_arp_pvlan': 1}, lan0={'forwarding': 1})
        policies(data, {'priority': 10, 'dst': CLIENT, 'ipproto': 'udp', 'table': 100})
        proxy = simulate_hairpin(data)['after']['hairpin']['router_proxy']
        self.assertEqual('Uncertain', proxy['state'])
        self.assertIn('IP protocol', proxy['client_route']['reason'])

    def test_unresolved_backend_route_keeps_proxy_eligibility_separate(self):
        data = evidence(snapshot(), all={'proxy_arp_pvlan': 1}, lan0={'forwarding': 1})
        routing = backend({'dst': CLIENT, 'nexthops': [{'dev': 'eth0'}, {'dev': 'eth1'}]})
        path = simulate_hairpin(data, backend_routing=routing)['after']['hairpin']
        self.assertEqual('Eligible', path['router_proxy']['state'])
        self.assertEqual('Uncertain', path['reply']['state'])

    def test_ndp_requires_enabled_forwarding_ipv6_and_proxy_entry_on_backend_link(self):
        for entry_iface, forwarding, disabled, expected in (
            ('lan6', 1, 0, 'Eligible'), ('other6', 1, 0, 'Ineligible'),
            ('lan6', 0, 0, 'Ineligible'), ('lan6', 1, 1, 'Ineligible'),
            (None, 1, 0, 'Uncertain'),
        ):
            with self.subTest(entry_iface=entry_iface, forwarding=forwarding, disabled=disabled):
                public, target, client = '2001:db8:2::1', '2001:db8:1::20', '2001:db8:1::8'
                data = snapshot()
                data['sources']['routes6'] = {'state': 'available', 'data': {
                    'rows': [{'dst': '2001:db8:1::/64', 'dev': 'lan6'}],
                }}
                lan(data, 'lan6', '2001:db8:1::1', 64)
                evidence(data, 6, [{'dst': client, 'dev': entry_iface, 'proxy': None}],
                         all={'proxy_ndp': 1}, lan6={'forwarding': forwarding, 'disable_ipv6': disabled})
                flow = forwarded(destination=public, source=client, source_port=CLIENT_PORT,
                                 interface='lan6', return_path='same-router')
                result = simulate(data, {'flows': [flow], 'edits': [translate(address=target), permit()]})
                proxy = result['results'][0]['after']['hairpin']['router_proxy']
                self.assertEqual('NDP', proxy['protocol'])
                self.assertEqual(expected, proxy['state'])

    def test_ports_captures_proxy_commands_and_keeps_optional_coverage_separate(self):
        runner = Runner()
        runner.results[Command.NETWORK_PROXY4] = Result('completed', json.dumps([
            {'dst': CLIENT, 'dev': 'lan0', 'proxy': None},
        ]), 0)
        runner.results[Command.NETWORK_PROXY6] = Result('timeout')
        requests = []

        def settings(interfaces):
            requests.extend(interfaces)
            return Result('completed', json.dumps({'ipv4': {'all': {'proxy_arp': 1}}}), 0)

        runner.read_proxy_settings = settings
        data = collect(runner)
        self.assertTrue(requests)
        self.assertEqual('available', data['state'])
        self.assertEqual(CLIENT, data['sources']['proxy4']['data']['rows'][0]['dst'])
        self.assertEqual('unavailable', data['sources']['proxy6']['state'])
        self.assertEqual(1, data['sources']['proxy_settings']['data']['ipv4']['all']['proxy_arp'])
        self.assertEqual(('ip', ('-j', '-4', 'neigh', 'show', 'proxy')), CATALOG[Command.NETWORK_PROXY4])
        self.assertEqual(('ip', ('-j', '-6', 'neigh', 'show', 'proxy')), CATALOG[Command.NETWORK_PROXY6])

    def test_reader_only_reads_bounded_proxy_sysctl_paths(self):
        with patch('faultlens.linux.LinuxSources.read', return_value='1\n') as read:
            settings = json.loads(CommandRunner().read_proxy_settings(['eth0.100']).stdout)
            with self.assertRaises(ValueError):
                CommandRunner().read_proxy_settings(['../unsafe'])
        self.assertEqual(1, settings['ipv4']['eth0.100']['proxy_arp_pvlan'])
        self.assertEqual(1, settings['ipv6']['eth0.100']['proxy_ndp'])
        self.assertTrue(all(call.args[0].startswith('/proc/sys/net/') and call.args[1] == 32
                            for call in read.call_args_list))
