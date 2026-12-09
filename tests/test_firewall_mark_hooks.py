"""Regressions for marking after route lookup and for local OUTPUT rerouting."""
import unittest

from faultlens.firewall_simulation import flow_detail, match, simulate
from tests.test_firewall_forwarding_simulation import chain, permit, rule
from tests.test_firewall_mark_routing import CT_MARK, PACKET_MARK, assign, mark_context, ssh
from tests.test_firewall_return_simulation import ESTABLISHED, EXIT_IP, SOURCE, source_nat
from tests.test_firewall_simulation import edit, flow, verdict


def local(data, *edits, **options):
    scenario = {'interface': 'wan0', 'source_port': 50000, 'reply_mark': 0, **options}
    return simulate(data, {'flows': [flow(**scenario)],
                           'edits': [edit(rule=verdict('accept')), *edits]})['results'][0]


class MarkHookTests(unittest.TestCase):
    def test_forward_save_changes_reply_lookup_without_rerouting_request(self):
        data = mark_context(
            chain('early_forward', 'forward', 'filter', priority=-300),
            rule('marking', 21, [ESTABLISHED, assign(PACKET_MARK, CT_MARK)]),
            rule('early_forward', 22, [match({'meta': {'key': 'oifname'}}, 'lan1'),
                                       assign(PACKET_MARK, 0x23), assign(CT_MARK, PACKET_MARK)]))
        row = ssh(data, permit(), mark=0, reply_mark=0)
        after = row['after']
        self.assertEqual('main', after['route']['table'])
        self.assertEqual(0, after['route']['packet_mark'])
        self.assertEqual(0x23, after['after_forward']['packet_mark'])
        self.assertEqual('100', after['return_route']['table'])
        self.assertEqual('Possible', after['return_route']['asymmetry'])
        self.assertIn('conntrack mark 0x23', flow_detail(row)['Proposed request marks after FORWARD'])

    def test_postrouting_save_after_snat_changes_reply_table(self):
        data = mark_context(
            chain('late', 'postrouting', 'filter', priority=120),
            rule('marking', 21, [ESTABLISHED, assign(PACKET_MARK, CT_MARK)]),
            rule('late', 22, [match({'payload': {'protocol': 'ip', 'field': 'saddr'}}, EXIT_IP),
                              assign(CT_MARK, 0x20)]))
        after = ssh(data, permit(), source_nat(to={'address': EXIT_IP}), mark=0, reply_mark=0)['after']
        self.assertEqual('main', after['route']['table'])
        self.assertEqual(0x20, after['after_postrouting']['conntrack_mark'])
        self.assertEqual('100', after['return_route']['table'])

    def test_reply_postrouting_mark_does_not_change_reply_egress(self):
        data = mark_context(chain('late', 'postrouting', 'filter', priority=120),
                            rule('late', 21, [ESTABLISHED, assign(PACKET_MARK, 0x20)]))
        after = ssh(data, permit(), mark=0, reply_mark=0)['after']
        self.assertEqual('wan0', after['return_route']['interface'])
        self.assertEqual(0, after['return_route']['packet_mark'])
        self.assertEqual(0x20, after['return']['after_postrouting']['packet_mark'])
        self.assertEqual(SOURCE, after['return']['wire_departure']['destination'])

    def test_proposed_forward_and_postrouting_edits_share_marks(self):
        data = mark_context(chain('save', 'postrouting', 'filter', priority=0),
                            rule('marking', 21, [ESTABLISHED, assign(PACKET_MARK, CT_MARK)]))
        set_packet = {**edit(rule=verdict('set_mark', 22, mark=0x20)), 'chain': 'forward'}
        save = {**edit(rule=verdict('set_ct_mark', 22, mark='packet')), 'chain': 'save'}
        after = ssh(data, set_packet, permit(), save, mark=0, reply_mark=0)['after']
        self.assertEqual('main', after['route']['table'])
        self.assertEqual(0, after['after_forward']['conntrack_mark'])
        self.assertEqual(0x20, after['before_source_translation']['conntrack_mark'])
        self.assertEqual('100', after['return_route']['table'])

    def test_only_output_route_chain_relooks_up_when_packet_mark_changes(self):
        for kind, interface in (('filter', 'wan0'), ('route', 'wan1')):
            with self.subTest(kind=kind):
                data = mark_context(chain('output_marks', 'output', kind, priority=-150))
                change = {**edit(rule=verdict('set_mark', 50000, mark='0x20')), 'chain': 'output_marks'}
                row = local(data, change)
                before, after = (row[key]['local_reply'] for key in ('before', 'after'))
                self.assertEqual('wan0', before['route']['interface'])
                self.assertEqual('wan0', after['initial_route']['interface'])
                self.assertEqual(interface, after['route']['interface'])
                self.assertEqual(0x20, after['after_output']['packet_mark'])
                self.assertEqual(kind == 'route', bool(after.get('reroutes')))
                self.assertIn('packet mark 0x20', flow_detail(row)['Proposed local reply marks after OUTPUT'])

    def test_output_restores_local_input_conntrack_mark_and_postrouting_sees_new_egress(self):
        data = mark_context(
            chain('output_marks', 'output', 'route', priority=-150),
            chain('post_marks', 'postrouting', 'filter', priority=0),
            rule('input', 21, [assign(CT_MARK, 0x20)]),
            rule('output_marks', 22, [ESTABLISHED, assign(PACKET_MARK, CT_MARK)]),
            rule('post_marks', 23, [match({'meta': {'key': 'oifname'}}, 'wan1'), assign(CT_MARK, 7)]))
        result = local(data)['after']['local_reply']
        self.assertEqual('100', result['route']['table'])
        self.assertEqual(0x20, result['after_output']['conntrack_mark'])
        self.assertEqual(7, result['before_source_translation']['conntrack_mark'])

    def test_route_chain_saving_only_conntrack_does_not_reroute(self):
        data = mark_context(chain('output_marks', 'output', 'route', priority=-150),
                            rule('output_marks', 21, [assign(CT_MARK, 0x20)]))
        result = local(data)['after']['local_reply']
        self.assertEqual('main', result['route']['table'])
        self.assertNotIn('reroutes', result)
        self.assertEqual(0x20, result['after_output']['conntrack_mark'])

    def test_output_route_chain_compares_mark_on_its_own_entry(self):
        data = mark_context(
            chain('first_route', 'output', 'route', priority=-150),
            chain('later_filter', 'output', 'filter', priority=-140),
            chain('last_route', 'output', 'route', priority=-130),
            rule('first_route', 21, [assign(PACKET_MARK, 0x20)]),
            rule('later_filter', 22, [assign(PACKET_MARK, 0)]),
            rule('last_route', 23, [assign(PACKET_MARK, 0)]))
        result = local(data)['after']['local_reply']
        self.assertEqual(['first_route'], [step['chain'] for step in result['reroutes']])
        self.assertEqual('wan1', result['route']['interface'])
        self.assertEqual(0, result['after_output']['packet_mark'])

    def test_unknown_output_mark_and_ambiguous_order_remain_uncertain(self):
        output = chain('output_marks', 'output', 'route', priority=-150)
        dynamic = rule('output_marks', 21, [assign(PACKET_MARK, {'map': {'key': 'selector', 'data': '@marks'}})])
        result = local(mark_context(output, dynamic))['after']['local_reply']
        self.assertEqual('Unknown', result['route']['state'])
        self.assertIn('unresolved packet mark', result['route']['reason'])
        restore = rule('output_marks', 21, [assign(PACKET_MARK, CT_MARK)])
        result = local(mark_context(output, restore))['after']['local_reply']
        self.assertEqual('Unknown', result['route']['state'])
        self.assertIsNone(result['after_output']['conntrack_mark'])
        tied = chain('tie', 'output', 'filter', priority=-150)
        result = local(mark_context(output, tied))['after']['local_reply']
        self.assertEqual('Unknown', result['verdict'])
        self.assertIn('ordering', result['reason'])
