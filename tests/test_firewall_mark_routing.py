"""Packet and conntrack mark regressions for offline policy routing."""
from copy import deepcopy
import unittest

from faultlens.firewall_rules import iptables
from faultlens.firewall_simulation import flow_detail, match, simulate
from tests.test_firewall_forwarding_simulation import SERVER, chain, forwarded, permit, rule, translate
from tests.test_firewall_policy_routing import policies
from tests.test_firewall_return_simulation import ESTABLISHED, EXIT_IP, SOURCE, context, source_nat
from tests.test_firewall_routing_simulation import route_snapshot
from tests.test_firewall_simulation import edit, verdict

PACKET_MARK = {'meta': {'key': 'mark'}}
CT_MARK = {'ct': {'key': 'mark'}}


def assign(key, value):
    return {'mangle': {'key': key, 'value': value}}


def mark_context(*objects):
    data = route_snapshot(context(chain('marking', 'prerouting', 'filter', priority=-150), *objects),
                          {'dst': 'default', 'dev': 'wan0'},
                          {'dst': '10.42.0.0/24', 'dev': 'lan1'},
                          {'dst': '10.42.0.0/24', 'dev': 'lan0', 'table': 100},
                          {'dst': '198.51.100.0/24', 'dev': 'wan1', 'table': 100})
    return policies(data, {'priority': 100, 'fwmark': '0x20', 'fwmask': '0xf0', 'table': 100})


def ssh(data, *edits, **options):
    scenario = {'interface': 'wan0', 'source_port': 50000, 'return_path': 'same-router', **options}
    return simulate(data, {'flows': [forwarded(**scenario)],
                           'edits': [translate(), *edits]})['results'][0]


class MarkRoutingTests(unittest.TestCase):
    def test_save_restore_selects_masked_policy_in_both_directions(self):
        new_mark = rule('marking', 21, [match({'meta': {'key': 'iifname'}}, 'wan0'),
                                        assign(PACKET_MARK, 0x23), assign(CT_MARK, PACKET_MARK)])
        restore = rule('marking', 22, [ESTABLISHED, assign(PACKET_MARK, CT_MARK)])
        data = mark_context(new_mark, restore)
        original = deepcopy(data)
        row = ssh(data, permit(egress_interface='lan0'), source_nat('masquerade'))
        after = row['after']
        self.assertEqual('Allowed', after['verdict'])
        self.assertEqual('Allowed', after['return']['verdict'])
        self.assertEqual(EXIT_IP, after['postrouting']['source'])
        for key in ('route', 'return_route'):
            self.assertEqual((100, '100', 0x23, 0x23), tuple(after[key][field] for field in
                             ('rule_priority', 'table', 'packet_mark', 'conntrack_mark')))
        self.assertEqual('Possible', after['return_route']['asymmetry'])
        self.assertIn('conntrack mark 0x23', flow_detail(row)['Proposed reply route (if it arrives)'])
        self.assertEqual(original, data)

    def test_conntrack_mark_requires_explicit_restore_to_affect_return_route(self):
        data = mark_context(rule('marking', 21, [match({'meta': {'key': 'iifname'}}, 'wan0'),
                                                assign(PACKET_MARK, 0x20), assign(CT_MARK, PACKET_MARK)]))
        result = ssh(data, permit(), reply_mark=0)['after']
        self.assertEqual('100', result['route']['table'])
        self.assertEqual('main', result['return_route']['table'])
        self.assertEqual((0, 0x20), (result['return_route']['packet_mark'], result['return_route']['conntrack_mark']))
        result = ssh(data, permit())['after']
        self.assertEqual('Unknown', result['return_route']['state'])

    def test_nft_proposal_sets_zero_without_mutating_baseline(self):
        data = mark_context(rule('prerouting', 20, [{'dnat': {'family': 'ip', 'addr': SERVER, 'port': 22}}]))
        original = deepcopy(data)
        marking = {**edit(rule=verdict('set_mark', 2222, mark=0)), 'chain': 'marking'}
        row = ssh(data, permit(), marking, mark='0x23')
        self.assertEqual('100', row['before']['route']['table'])
        self.assertEqual('main', row['after']['route']['table'])
        self.assertEqual(0, row['after']['route']['packet_mark'])
        self.assertEqual(original, data)

    def test_unresolved_rule_leaves_mark_unknown_but_later_literal_overwrites(self):
        dynamic = rule('marking', 21, [assign(PACKET_MARK, {'map': {'key': 'selector', 'data': '@marks'}})])
        unknown = ssh(mark_context(dynamic), permit(), mark=0)['after']['route']
        self.assertEqual('Unknown', unknown['state'])
        self.assertIn('fwmark', unknown['reason'])
        self.assertIn('unresolved value', unknown['mark_reason'])
        overwrite = rule('marking', 22, [assign(PACKET_MARK, 0x20)])
        resolved = ssh(mark_context(dynamic, overwrite), permit(), mark=0)['after']['route']
        self.assertEqual('100', resolved['table'])

    def test_proposal_can_save_packet_mark_for_existing_reply_restore(self):
        data = mark_context(rule('marking', 22, [ESTABLISHED, assign(PACKET_MARK, CT_MARK)]),
                            rule('prerouting', 23, [{'dnat': {'family': 'ip', 'addr': SERVER, 'port': 22}}]),
                            rule('forward', 24, [{'accept': None}]))
        save = {**edit(rule=verdict('set_ct_mark', 2222, mark='packet')), 'chain': 'marking'}
        row = ssh(data, permit(), save, mark=0x20, reply_mark=0)
        self.assertEqual('main', row['before']['return_route']['table'])
        self.assertEqual('100', row['after']['return_route']['table'])
        self.assertEqual(0x20, row['after']['return_route']['conntrack_mark'])

    def test_independent_legacy_marking_leaves_fwmark_lookup_uncertain(self):
        data = mark_context(rule('marking', 21, [assign(PACKET_MARK, 0x20)]))
        sources = data['sources']
        sources['iptables4_backend']['data']['original'] = 'iptables v1.8 (legacy)'
        sources['iptables4'] = {'state': 'available', 'data': iptables(
            '*mangle\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -j MARK --set-xmark 0x0/0xffffffff\nCOMMIT\n',
            'ip')}
        route = ssh(data, permit(), mark=0x20)['after']['route']
        self.assertEqual('Unknown', route['state'])
        self.assertIn('legacy marking', route['mark_reason'])

    def test_route_priority_observes_mark_before_dnat_and_after_reverse_snat(self):
        mark_out = rule('marking', 21, [
            match({'payload': {'protocol': 'tcp', 'field': 'dport'}}, 2222),
            assign(PACKET_MARK, {'|': [PACKET_MARK, 0x20]})])
        late_chain = chain('late', 'prerouting', 'filter', priority=0)
        mark_reply = rule('late', 22, [
            match({'payload': {'protocol': 'ip', 'field': 'daddr'}}, SOURCE),
            assign(PACKET_MARK, 0x20)])
        data = mark_context(mark_out, late_chain, mark_reply)
        row = ssh(data, permit(), source_nat(to={'address': EXIT_IP}), mark=3, reply_mark=0)
        self.assertEqual(SERVER, row['after']['route']['destination'])
        self.assertEqual(0x23, row['after']['route']['packet_mark'])
        self.assertEqual(0x20, row['after']['return_route']['packet_mark'])
        self.assertEqual('100', row['after']['return_route']['table'])

    def test_unspecified_match_and_equal_priority_stay_uncertain(self):
        marked = rule('marking', 21, [match({'meta': {'key': 'iifname'}}, 'wan0'), assign(PACKET_MARK, 0x20)])
        row = ssh(mark_context(marked), permit(), interface='wan0', mark=0)['after']
        self.assertEqual('100', row['route']['table'])
        case = forwarded(mark=0)
        row = simulate(mark_context(marked), {'flows': [case], 'edits': [translate(), permit()]})['results'][0]['after']
        self.assertEqual('Unknown', row['route']['state'])
        self.assertIn('may match', row['route']['mark_reason'])
        row = ssh(mark_context(marked, chain('tie', 'prerouting', 'filter', priority=-150)), permit())['after']
        self.assertEqual('Unknown', row['verdict'])
        self.assertIn('ordering', row['route']['mark_reason'])

    def test_prerouting_drop_still_prevents_forwarding(self):
        data = mark_context(rule('marking', 21, [assign(PACKET_MARK, 0x20), {'drop': None}]))
        row = ssh(data, permit())['after']
        self.assertEqual('Blocked', row['verdict'])
        self.assertEqual('Not evaluated', row['return']['verdict'])
        self.assertNotIn('table', row['route'])

    def test_mark_write_in_forward_does_not_change_the_route_already_chosen(self):
        data = mark_context(rule('forward', 21, [assign(CT_MARK, 0x20)]))
        row = ssh(data, permit(), mark=0)['after']
        self.assertEqual('main', row['route']['table'])
        self.assertEqual(0, row['route']['conntrack_mark'])
        self.assertEqual('Allowed', row['verdict'])
        self.assertEqual(0x20, row['after_forward']['conntrack_mark'])
        self.assertEqual('Allowed', row['return']['verdict'])

    def test_ipv6_uses_explicit_marks_and_does_not_reuse_packet_mark(self):
        data = route_snapshot(context(), {'dst': 'default', 'dev': 'lan6'},
                              {'dst': 'default', 'dev': 'marked6', 'table': 100}, family=6)
        policies(data, {'priority': 9, 'fwmark': 7, 'table': 100}, family=6)
        scenario = forwarded('DNS', port=53, protocol='udp', source='2001:db8:2::7',
                             destination='2001:db8:1::53', source_port=53000, return_path='same-router',
                             mark=7, reply_mark=0)
        proposal = {'flows': [scenario], 'edits': [permit(53, 'udp')]}
        row = simulate(data, proposal)['results'][0]['after']
        self.assertEqual('marked6', row['route']['interface'])
        self.assertEqual('lan6', row['return_route']['interface'])
        with self.assertRaises(ValueError):
            simulate(data, {**proposal, 'flows': [{**scenario, 'mark': 2**32}]})
