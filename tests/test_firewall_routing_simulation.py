"""Regression coverage for offline routing of firewall simulation flows."""
import io
import unittest

from faultlens.firewall_simulation import flow_detail, match, render, simulate
from tests.test_firewall_forwarding_simulation import SERVER, forwarded, permit, rule, translate
from tests.test_firewall_return_simulation import ESTABLISHED, EXIT_IP, SOURCE, context, source_nat
from tests.test_firewall_simulation import edit, flow, verdict


def route_snapshot(data, *rows, family=4):
    data['sources'][f'routes{family}'] = {'state': 'available', 'data': {'rows': list(rows)}}
    return data


def ssh(data, *edits, **options):
    case = {'interface': 'wan0', 'source_port': 50000, 'return_path': 'same-router', **options}
    return simulate(data, {'flows': [forwarded(**case)], 'edits': [translate(), *edits]})


class RoutingSimulationTests(unittest.TestCase):
    def test_dnat_uses_longest_prefix_then_metric_for_forward_and_masquerade(self):
        data = route_snapshot(context(), {'dst': 'default', 'dev': 'wan0'},
                              {'dst': '10.42.0.0/24', 'dev': 'lan0', 'metric': 99, 'table': 254},
                              {'dst': '10.42.0.0/24', 'dev': 'lan1', 'metric': 100},
                              {'dst': '10.42.0.0/16', 'dev': 'lan2', 'metric': 1})
        result = ssh(data, permit(egress_interface='lan0'), source_nat('masquerade'))
        row = result['results'][0]
        after = row['after']
        self.assertEqual('Allowed', after['verdict'])
        self.assertEqual(SERVER, after['route']['destination'])
        self.assertEqual('10.42.0.0/24', after['route']['prefix'])
        self.assertEqual(EXIT_IP, after['postrouting']['source'])
        self.assertEqual(EXIT_IP, after['return']['wire_arrival']['destination'])
        self.assertEqual(SOURCE, after['return_route']['destination'])
        self.assertEqual('wan0', after['return_route']['interface'])
        self.assertNotIn('asymmetry', after['return_route'])
        self.assertIn('dev lan0', flow_detail(row)['Proposed outbound route'])

    def test_reply_uses_independent_egress_for_established_filter_and_shows_asymmetry(self):
        reverse = rule('forward', 99, [ESTABLISHED, match({'meta': {'key': 'oifname'}}, 'wan1'), {'accept': None}])
        data = route_snapshot(context(reverse, forwarding_reply=False),
                              {'dst': '10.42.0.0/24', 'dev': 'lan0'},
                              {'dst': 'default', 'dev': 'wan0'},
                              {'dst': '198.51.100.0/24', 'dev': 'wan1', 'gateway': '192.0.2.254'})
        result = ssh(data, permit(), source_nat(to={'address': EXIT_IP}))
        after = result['results'][0]['after']
        self.assertEqual('Allowed', after['return']['verdict'])
        self.assertEqual('Possible', after['return_route']['asymmetry'])
        output = io.StringIO()
        render(result, output)
        self.assertIn('Possible asymmetry', ' '.join(output.getvalue().split()))
        self.assertIn('via 192.0.2.254', output.getvalue())
        without_assumption = ssh(data, permit(), return_path='unknown')['results'][0]['after']
        self.assertEqual('Unknown', without_assumption['return']['verdict'])
        self.assertEqual('Possible', without_assumption['return_route']['asymmetry'])

    def test_proposed_dnat_can_change_outbound_route_without_changing_client_route(self):
        dnat = rule('prerouting', 13, [{'dnat': {'family': 'ip', 'addr': SERVER, 'port': 22}}])
        data = route_snapshot(context(dnat), {'dst': '10.42.0.0/24', 'dev': 'lan0'},
                              {'dst': '10.44.0.0/24', 'dev': 'lan1'},
                              {'dst': '198.51.100.0/24', 'dev': 'wan0'})
        replacement = {**translate('10.44.0.20'), 'op': 'replace', 'handle': 13}
        flow_case = forwarded(interface='wan0', source_port=50000, return_path='same-router')
        result = simulate(data, {'flows': [flow_case], 'edits': [replacement, permit()]})
        row = result['results'][0]
        self.assertEqual(('lan0', 'lan1'), tuple(row[stage]['route']['interface'] for stage in ('before', 'after')))
        self.assertEqual(row['before']['return_route']['interface'], row['after']['return_route']['interface'])
        self.assertEqual(row['before']['return_route']['destination'], row['after']['return_route']['destination'])

    def test_ambiguous_return_route_does_not_assume_reversed_interface(self):
        data = route_snapshot(context(rule('forward', 99, [ESTABLISHED, match({'meta': {'key': 'oifname'}}, 'wan0'),
                                                           {'accept': None}]), forwarding_reply=False),
                              {'dst': '10.42.0.0/24', 'dev': 'lan0'},
                              {'dst': 'default', 'nexthops': [{'dev': 'wan0'}, {'dev': 'wan1'}]})
        reply = ssh(data, permit())['results'][0]['after']
        self.assertEqual('Allowed', reply['verdict'])
        self.assertEqual('Unknown', reply['return']['verdict'])
        self.assertEqual('Unknown', reply['return_route']['state'])

    def test_distinguishes_route_rejection_and_unavailable_or_policy_based_route(self):
        for rows, state, reason in (
            ([{'dst': '10.42.0.0/24', 'type': 'blackhole'}], 'Blocked', 'blackhole'),
            ([{'dst': '10.42.0.0/24', 'dev': 'lan0', 'table': 100}], 'Unknown', 'policy table'),
            ([{'dst': '10.42.0.0/24', 'dev': 'lan0'},
              {'dst': '10.42.0.0/24', 'dev': 'lan1'}], 'Unknown', 'Equal-ranked'),
            ([], 'Unknown', 'No matching'),
        ):
            with self.subTest(rows=rows):
                data = route_snapshot(context(), *rows)
                after = ssh(data, permit(egress_interface='lan0'))['results'][0]['after']
                self.assertEqual(state, after['route']['state'])
                self.assertIn(reason, after['route']['reason'])
                self.assertEqual(state, after['verdict'])
        data['sources']['routes4'] = {'state': 'unavailable'}
        after = ssh(data, permit(egress_interface='lan0'), egress_interface='lan0')['results'][0]['after']
        self.assertEqual('Allowed', after['verdict'])
        self.assertIn('unavailable', after['route']['reason'])
        self.assertEqual('Unknown', after['return_route']['state'])

    def test_ipv6_dns_routes_both_directions_and_honors_reply_route_rejection(self):
        data = route_snapshot(context(), {'dst': '2001:db8:1::/64', 'dev': 'lan6'},
                              {'dst': '2001:db8:2::/64', 'type': 'prohibit'}, family=6)
        scenario = forwarded('DNS', port=53, protocol='udp', source='2001:db8:2::7',
                             destination='2001:db8:1::53', source_port=53000, return_path='same-router')
        result = simulate(data, {'flows': [scenario], 'edits': [permit(53, 'udp', egress_interface='lan6')]})
        after = result['results'][0]['after']
        self.assertEqual('lan6', after['route']['interface'])
        self.assertEqual('Allowed', after['verdict'])
        self.assertEqual('Blocked', after['return']['verdict'])
        self.assertIn('prohibit', after['return']['reason'])

    def test_local_ssh_reports_reply_candidate_without_modeling_output_filter(self):
        data = route_snapshot(context(), {'dst': 'default', 'dev': 'wan1'})
        result = simulate(data, {'flows': [flow(interface='wan0')], 'edits': [edit(rule=verdict('accept'))]})
        row = result['results'][0]
        self.assertEqual('Allowed', row['after']['verdict'])
        self.assertIn('Possible asymmetry', flow_detail(row)['Local reply route'])
        self.assertNotIn('return', row['after'])

    def test_throw_uses_ipv4_fallback_table_and_ipv6_requires_policy_for_it(self):
        data = route_snapshot(context(),
                              {'dst': '10.42.0.0/24', 'type': 'throw'},
                              {'dst': 'default', 'dev': 'wan0'},
                              {'dst': '10.42.0.0/16', 'table': 253, 'dev': 'lan0'})
        after = ssh(data, permit(egress_interface='lan0'))['results'][0]['after']
        self.assertEqual('Allowed', after['verdict'])
        self.assertEqual('default', after['route']['table'])
        route_snapshot(data, {'dst': 'default', 'table': 253, 'dev': 'lan6'}, family=6)
        scenario = flow(source='2001:db8::7', destination='2001:db8::1')
        row = simulate(data, {'flows': [scenario], 'edits': [edit(rule=verdict('accept'))]})['results'][0]
        self.assertEqual('Unknown', row['local_reply_route']['state'])
        self.assertIn('policy table', row['local_reply_route']['reason'])
