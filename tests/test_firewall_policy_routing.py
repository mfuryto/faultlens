"""Regression coverage for ip rule capture and per-packet policy routing."""
import json
import unittest

from faultlens.commands import CATALOG, Command, Result
from faultlens.firewall_simulation import flow_detail, simulate
from faultlens.ports import collect
from tests.test_firewall_forwarding_simulation import SERVER, forwarded, permit, rule, translate
from tests.test_firewall_return_simulation import context, source_nat
from tests.test_firewall_routing_simulation import route_snapshot
from tests.test_firewall_simulation import edit, flow, simulation_runner, verdict


def policies(data, *rules, family=4):
    data['sources'][f'rules{family}'] = {'state': 'available', 'data': {'rows': [
        *rules, {'priority': 32766, 'src': 'all', 'table': 'main'},
    ]}}
    return data


def ssh(data, *edits, **options):
    case = {'interface': 'wan0', 'source_port': 50000, 'return_path': 'same-router', **options}
    return simulate(data, {'flows': [forwarded(**case)],
                           'edits': [translate(), *edits]})['results'][0]


class FirewallPolicyRoutingTests(unittest.TestCase):
    def test_policy_uses_separate_nat_tuples_for_outbound_and_return(self):
        data = route_snapshot(context(), {'dst': 'default', 'dev': 'wan0'},
                              {'dst': '10.42.0.0/24', 'dev': 'lan0', 'table': 100},
                              {'dst': '198.51.100.0/24', 'dev': 'wan1', 'table': '101'})
        policies(data, {'priority': 50, 'table': 101, 'src': SERVER, 'dst': '198.51.100.0',
                        'dstlen': 24, 'iif': 'lan0', 'sport': 22, 'dport': 50000},
                 {'priority': 40, 'table': '100', 'src': '198.51.100.0', 'srclen': 24,
                  'dst': SERVER, 'iif': 'wan0', 'ipproto': 'tcp', 'dport': 22})
        result = ssh(data, permit(egress_interface='lan0'), source_nat('masquerade'))
        after = result['after']
        self.assertEqual('Allowed', after['verdict'])
        self.assertEqual('Allowed', after['return']['verdict'])
        self.assertEqual(('100', 40), (after['route']['table'], after['route']['rule_priority']))
        self.assertEqual(('101', 50), (after['return_route']['table'], after['return_route']['rule_priority']))
        self.assertEqual('Possible', after['return_route']['asymmetry'])
        self.assertIn('rule 50', flow_detail(result)['Proposed reply route (if it arrives)'])

    def test_changing_dnat_target_can_change_reply_policy(self):
        dnat = rule('prerouting', 13, [{'dnat': {'family': 'ip', 'addr': SERVER, 'port': 22}}])
        data = route_snapshot(context(dnat), {'dst': '10.42.0.0/24', 'dev': 'lan0'},
                              {'dst': 'default', 'dev': 'wan0'},
                              {'dst': 'default', 'dev': 'wan1', 'table': 101})
        policies(data, {'priority': 40, 'table': 101, 'src': SERVER})
        replacement = {**translate('10.42.0.21'), 'op': 'replace', 'handle': 13}
        case = forwarded(interface='wan0', source_port=50000, return_path='same-router')
        result = simulate(data, {'flows': [case], 'edits': [replacement, permit()]})['results'][0]
        self.assertEqual('101', result['before']['return_route']['table'])
        self.assertEqual('main', result['after']['return_route']['table'])

    def test_priority_continues_after_miss_throw_and_suppressed_default(self):
        data = route_snapshot(context(), {'dst': 'default', 'dev': 'wan0'},
                              {'dst': '10.42.0.0/24', 'type': 'throw', 'table': 100},
                              {'dst': '10.42.0.0/24', 'dev': 'lan0', 'table': 101})
        policies(data, {'priority': 40, 'table': 101},
                 {'priority': 20, 'table': 100},
                 {'priority': 10, 'table': 99},
                 {'priority': 30, 'table': 'main', 'suppress_prefixlen': 0})
        route = ssh(data, permit())['after']['route']
        self.assertEqual(('101', 40), (route['table'], route['rule_priority']))

    def test_uncertain_earlier_rule_cannot_fall_through_but_known_mismatch_can(self):
        data = route_snapshot(context(), {'dst': 'default', 'dev': 'wan0'},
                              {'dst': 'default', 'dev': 'lan0', 'table': 100})
        mark = {'priority': 20, 'table': 100, 'fwmark': '0x1', 'dst': SERVER}
        policies(data, mark, {'priority': 40, 'table': 'main'})
        row = ssh(data, permit(egress_interface='wan0'))['after']
        self.assertEqual('Unknown', row['route']['state'])
        self.assertIn('fwmark', row['route']['reason'])
        self.assertEqual('main', row['return_route']['table'])
        policies(data, {'priority': 20, 'table': 100, 'sport_start': 49000, 'sport_end': 51000})
        case = forwarded(interface='wan0')
        row = simulate(data, {'flows': [case], 'edits': [translate(), permit()]})['results'][0]['after']
        self.assertIn('source port', row['route']['reason'])

    def test_ipv6_local_reply_uses_loopback_selector_and_terminal_action(self):
        data = route_snapshot(context(), {'dst': 'default', 'dev': 'wan6'}, family=6)
        policies(data, {'priority': 30, 'src': '2001:db8::1', 'iif': 'lo', 'action': 'prohibit'}, family=6)
        request = flow(source='2001:db8::7', destination='2001:db8::1')
        row = simulate(data, {'flows': [request], 'edits': [edit(rule=verdict('accept'))]})['results'][0]
        self.assertEqual('Allowed', row['after']['verdict'])
        self.assertEqual('Blocked', row['local_reply_route']['state'])
        self.assertEqual(30, row['local_reply_route']['rule_priority'])

    def test_unknown_policy_action_and_unavailable_snapshot_are_visible(self):
        data = route_snapshot(context(), {'dst': 'default', 'dev': 'wan0'})
        policies(data, {'priority': 10, 'goto': 50})
        route = ssh(data, permit())['after']['route']
        self.assertEqual('Unknown', route['state'])
        self.assertIn('goto', route['reason'])
        data['sources']['rules4'] = {'state': 'unavailable'}
        route = ssh(data, permit())['after']['route']
        self.assertEqual('Unknown', route['state'])
        self.assertIn('snapshot is unavailable', route['reason'])

    def test_collector_reads_both_json_rule_dumps_and_rejects_invalid_priority(self):
        runner = simulation_runner()
        runner.results[Command.NETWORK_RULES4] = Result('completed', json.dumps([
            {'priority': 10, 'src': 'all', 'table': 'main'},
        ]), 0)
        runner.results[Command.NETWORK_RULES6] = Result('completed', '[{"priority":true}]', 0)
        report = collect(runner)
        for family, command in ((4, Command.NETWORK_RULES4), (6, Command.NETWORK_RULES6)):
            self.assertEqual(('ip', ('-j', f'-{family}', 'rule', 'show')), CATALOG[command])
            self.assertIn(command, runner.calls)
        self.assertEqual('unavailable', report['sources']['rules6']['state'])
        case = flow()
        row = simulate(report, {'flows': [case], 'edits': [edit(rule=verdict('accept'))]})['results'][0]
        self.assertEqual(10, row['local_reply_route']['rule_priority'])
