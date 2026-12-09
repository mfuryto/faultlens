"""Regression coverage for locally initiated flows through OUTPUT and back to INPUT."""
from copy import deepcopy
import io
import json
from pathlib import Path
import tempfile
import unittest

from faultlens.cli import main
from faultlens.commands import Command, Result
from faultlens.firewall_simulation import flow_detail, match, simulate, table
from tests.test_firewall_forwarding_simulation import chain, rule
from tests.test_firewall_mark_routing import CT_MARK, PACKET_MARK, assign
from tests.test_firewall_policy_routing import policies
from tests.test_firewall_return_simulation import ESTABLISHED, context
from tests.test_firewall_routing_simulation import route_snapshot
from tests.test_firewall_simulation import edit, flow, simulation_runner, verdict

LOCAL = '192.0.2.1'
PEER = '203.0.113.8'
PUBLIC = '198.51.100.9'
PORT = 50000


def snapshot(*objects, output_type='route'):
    data = route_snapshot(context(chain('output', 'output', output_type, priority=-150), *objects),
                          {'dst': 'default', 'dev': 'wan0'},
                          {'dst': 'default', 'dev': 'wan1', 'table': 100},
                          {'dst': LOCAL, 'type': 'local', 'dev': 'lo', 'table': 'local'})
    return policies(data, {'priority': 0, 'table': 'local'},
                    {'priority': 10, 'fwmark': '0x20', 'fwmask': '0xf0', 'table': 100})


def action(hook, name, port, **options):
    return {**edit(rule=verdict(name, port, **options)), 'chain': hook}


def outbound(data, *edits, **options):
    case = {'path': 'output', 'source': LOCAL, 'destination': PEER, 'source_port': PORT,
            'mark': 0, 'reply_mark': 0, 'interface': 'wan1', 'return_path': 'same-router', **options}
    result = simulate(data, {'flows': [flow(**case)], 'edits': list(edits)})
    return result, result['results'][0]


class LocalOutputTests(unittest.TestCase):
    def test_ports_cli_reads_local_output_proposal_and_emits_reply(self):
        runner = simulation_runner()
        runner.results[Command.NETWORK_ROUTES4] = Result('completed', json.dumps([
            {'dst': 'default', 'dev': 'wan0'},
            {'dst': LOCAL, 'type': 'local', 'dev': 'lo', 'table': 'local'},
        ]), 0)
        case = flow(path='output', source=LOCAL, destination=PEER, source_port=PORT,
                    mark=0, reply_mark=0, return_path='same-router')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'output.json'
            path.write_text(json.dumps({'flows': [case], 'edits': [action('input', 'accept', PORT)]}))
            output = io.StringIO()
            self.assertEqual(0, main(['ports', '--simulate', str(path), '--json'], runner=runner, stdout=output))
        after = json.loads(output.getvalue())['results'][0]['after']
        self.assertEqual('Allowed', after['verdict'])
        self.assertEqual('Allowed', after['return']['verdict'])
        self.assertIsNone(after['initial_route']['conntrack_mark'])

    def test_route_mark_reroutes_then_snat_and_reply_restore_tuple_and_mark(self):
        data = snapshot(
            chain('restore', 'prerouting', 'filter', priority=-150),
            chain('save', 'postrouting', 'filter', priority=120),
            rule('save', 73, [match({'payload': {'protocol': 'ip', 'field': 'saddr'}}, PUBLIC),
                              assign(CT_MARK, PACKET_MARK)]),
            rule('restore', 74, [ESTABLISHED, assign(PACKET_MARK, CT_MARK)]),
            rule('input', 75, [ESTABLISHED, match(PACKET_MARK, 0x23),
                               match({'payload': {'protocol': 'tcp', 'field': 'dport'}}, PORT),
                               {'accept': None}]))
        original = deepcopy(data)
        result, row = outbound(data, action('output', 'set_mark', 22, mark=0x23),
                               action('postrouting', 'snat', 22, egress_interface='wan1',
                                      to={'address': PUBLIC, 'port': 46000}))
        after = row['after']
        self.assertEqual('wan0', after['initial_route']['interface'])
        self.assertEqual('wan1', after['route']['interface'])
        self.assertEqual('100', after['route']['table'])
        self.assertEqual((PUBLIC, 46000), (after['wire_departure']['source'], after['wire_departure']['source_port']))
        reply = after['return']
        self.assertEqual('Allowed', reply['verdict'])
        self.assertTrue(reply['conditional'])
        self.assertEqual((PUBLIC, 46000), (reply['wire_arrival']['destination'], reply['wire_arrival']['port']))
        self.assertEqual((LOCAL, PORT), (reply['input_tuple']['destination'], reply['input_tuple']['port']))
        self.assertEqual(0x23, reply['route']['packet_mark'])
        self.assertEqual('local', reply['route']['route_type'])
        self.assertIn(PUBLIC, flow_detail(row)['Proposed request leaving'])
        self.assertIn(LOCAL, flow_detail(row)['Proposed reply at INPUT'])
        self.assertEqual('Reply model', table(result)[1][-1])
        self.assertEqual(original, data)
        self.assertFalse(result['proposal_applied'])

    def test_output_filter_mark_changes_input_verdict_without_rerouting(self):
        data = snapshot(
            chain('restore', 'prerouting', 'filter', priority=-150),
            rule('restore', 74, [ESTABLISHED, assign(PACKET_MARK, CT_MARK)]),
            rule('output', 75, [assign(PACKET_MARK, 0x20)]),
            rule('input', 76, [ESTABLISHED, match(PACKET_MARK, 0x20), {'accept': None}]),
            output_type='filter')
        _, row = outbound(data, action('output', 'set_ct_mark', 22, mark='packet'), mark=0)
        after = row['after']
        self.assertEqual('wan0', after['route']['interface'])
        self.assertEqual(0, after['route']['packet_mark'])
        self.assertNotIn('reroutes', after)
        self.assertEqual(0x20, after['after_output']['packet_mark'])
        self.assertEqual(0x20, after['return']['route']['packet_mark'])
        self.assertEqual('Blocked', row['before']['return']['verdict'])
        self.assertEqual('Allowed', after['return']['verdict'])

    def test_mark_can_reject_reply_before_input_even_when_input_would_accept(self):
        data = snapshot(chain('restore', 'prerouting', 'filter', priority=-150),
                        rule('restore', 74, [ESTABLISHED, assign(PACKET_MARK, CT_MARK)]))
        policies(data, {'priority': 10, 'fwmark': 0x20, 'dst': LOCAL, 'action': 'prohibit'},
                 {'priority': 20, 'table': 'local'})
        _, row = outbound(data, action('output', 'set_ct_mark', 22, mark=0x20),
                          action('input', 'accept', PORT))
        reply = row['after']['return']
        self.assertEqual('Blocked', reply['verdict'])
        self.assertEqual(10, reply['route']['rule_priority'])
        self.assertNotIn('input_tuple', reply)

    def test_ambiguous_output_mark_does_not_claim_packet_departure(self):
        data = snapshot(rule('output', 73, [assign(PACKET_MARK, {'map': {'key': 'selector', 'data': '@marks'}})]))
        _, row = outbound(data, action('input', 'accept', PORT))
        after = row['after']
        self.assertEqual('Unknown', after['verdict'])
        self.assertEqual('Unknown', after['route']['state'])
        self.assertIn('unresolved packet mark', after['route']['reason'])
        self.assertNotIn('wire_departure', after)
        self.assertEqual('Not evaluated', after['return']['verdict'])

    def test_rejected_initial_route_cannot_be_rescued_by_output(self):
        data = snapshot()
        policies(data, {'priority': 10, 'fwmark': 1, 'action': 'prohibit'})
        _, row = outbound(data, action('output', 'set_mark', 22, mark=0), mark=1)
        after = row['after']
        self.assertEqual('Blocked', after['verdict'])
        self.assertEqual('Blocked', after['initial_route']['state'])
        self.assertNotIn('after_output', after)

    def test_input_mark_assignment_happens_after_local_delivery_lookup(self):
        data = snapshot(rule('input', 73, [ESTABLISHED, assign(PACKET_MARK, 0x20), {'accept': None}]))
        policies(data, {'priority': 10, 'fwmark': 0x20, 'dst': LOCAL, 'action': 'prohibit'},
                 {'priority': 20, 'table': 'local'})
        _, row = outbound(data, action('output', 'accept', 22))
        reply = row['after']['return']
        self.assertEqual('Allowed', reply['verdict'])
        self.assertEqual(0, reply['route']['packet_mark'])
        self.assertEqual(0x20, reply['after_input']['packet_mark'])

    def test_no_reply_assumption_and_no_reply_ingress_are_distinct(self):
        data = snapshot()
        policies(data, {'priority': 10, 'dst': LOCAL, 'iif': 'wan0', 'action': 'prohibit'},
                 {'priority': 20, 'table': 'local'})
        accept = action('input', 'accept', PORT)
        _, row = outbound(data, accept, return_path='unknown')
        self.assertNotIn('route', row['after']['return'])
        self.assertIn('conntrack', row['after']['return']['reason'])
        # Omit the input interface. The egress on wan0 is not evidence of reply ingress.
        case = flow(path='output', source=LOCAL, destination=PEER, source_port=PORT,
                    mark=0, reply_mark=0, return_path='same-router')
        reply = simulate(data, {'flows': [case], 'edits': [accept]})['results'][0]['after']['return']
        self.assertEqual('Unknown', reply['verdict'])
        self.assertIn('ingress interface', reply['route']['reason'])
        self.assertNotIn('input_tuple', reply)

    def test_output_and_postrouting_blocks_prevent_reply(self):
        for edit_hook in ('output', 'postrouting'):
            with self.subTest(hook=edit_hook):
                data = snapshot(chain('post_filter', 'postrouting', 'filter', priority=0))
                if edit_hook == 'output':
                    block = action('output', 'drop', 22)
                else:
                    data = snapshot(chain('post_filter', 'postrouting', 'filter', priority=0),
                                    rule('post_filter', 70, [match(PACKET_MARK, 0x20), {'drop': None}]),
                                    output_type='filter')
                    block = action('output', 'set_mark', 22, mark=0x20)
                _, row = outbound(data, block)
                self.assertEqual('Blocked', row['after']['verdict'])
                self.assertEqual('Not evaluated', row['after']['return']['verdict'])

    def test_ipv6_udp_reply_uses_local_route_and_original_port(self):
        local6, peer6 = '2001:db8::1', '2001:db8::8'
        data = route_snapshot(snapshot(), {'dst': 'default', 'dev': 'wan6'},
                              {'dst': local6, 'type': 'local', 'dev': 'lo', 'table': 255}, family=6)
        policies(data, {'priority': 0, 'table': 'local'}, family=6)
        permit = edit(rule=verdict('accept', PORT, 'udp'))
        _, row = outbound(data, permit, source=local6, destination=peer6, port=53, protocol='udp')
        reply = row['after']['return']
        self.assertEqual('Allowed', reply['verdict'])
        self.assertEqual('local', reply['route']['table'])
        self.assertEqual((53, PORT), (reply['input_tuple']['source_port'], reply['input_tuple']['port']))

    def test_reply_without_confirmed_local_route_does_not_reach_input(self):
        data = snapshot()
        policies(data)
        _, row = outbound(data, action('input', 'accept', PORT))
        reply = row['after']['return']
        self.assertEqual('Unknown', reply['verdict'])
        self.assertIn('does not establish delivery to INPUT', reply['reason'])
        self.assertNotIn('input_tuple', reply)
