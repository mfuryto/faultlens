"""Regressions for read-only nftables proposals and explicit TCP/UDP flows."""
from copy import deepcopy
import io
import json
from pathlib import Path
import tempfile
import unittest

from faultlens.cli import main
from faultlens.commands import Command, Result
from faultlens.firewall_simulation import simulate
from faultlens.ports import collect
from tests.test_input_policy import match, rule, runner


def simulation_runner(expressions=(), **options):
    fixture = runner(expressions, **options)
    snapshot = json.loads(fixture.results[Command.NFT_RULESET].stdout)
    for item in snapshot['nftables']:
        if 'chain' in item and item['chain'].get('hook'):
            item['chain'].setdefault('type', 'filter')
    fixture.results[Command.NFT_RULESET] = Result('completed', json.dumps(snapshot), 0)
    return fixture


def flow(name='SSH', *, port=22, protocol='tcp', source='198.51.100.8', destination='192.0.2.1', **options):
    return {'name': name, 'destination': destination, 'protocol': protocol, 'port': port,
            **({'source': source} if source else {}), **options}


def edit(op='insert', *, family='inet', **options):
    return {'op': op, 'family': family, 'table': 'example', 'chain': 'input', **options}


def verdict(action, port=22, protocol='tcp', **options):
    return {'protocol': protocol, 'port': port, 'verdict': action, **options}


def states(output):
    return [(row['before']['verdict'], row['after']['verdict']) for row in output['results']]


def ct_state(value):
    return {'match': {'left': {'ct': {'key': 'state'}}, 'op': 'in', 'right': value}}


def filter_chain(name, **options):
    return {'chain': {'family': 'inet', 'table': 'example', 'name': name, 'type': 'filter', **options}}


def compare_filter_states(fixture, *, flows=None, edits=()):
    return simulate(collect(fixture), {'flows': flows or [flow()], 'edits': list(edits),
                                       'compare_filter_states': True})['results'][0]['filter_states']


class FilterStateTests(unittest.TestCase):
    def test_stateful_walk_resumes_after_jump_and_later_base_can_block(self):
        fixture = simulation_runner([[{'jump': {'target': 'sessions'}}], [match('dport', 22), {'accept': None}]],
            extra=[filter_chain('sessions'), rule('sessions', [ct_state(6), {'accept': None}]),
                   rule('sessions', [ct_state({'set': ['invalid', 'untracked']}), {'drop': None}]),
                   filter_chain('early', hook='input', prio=-300, policy='accept'),
                   filter_chain('guard', hook='input', prio=50, policy='accept'),
                   rule('guard', [ct_state('new'), {'reject': None}])])
        comparisons = compare_filter_states(fixture)
        self.assertEqual({'new': 'Blocked', 'established': 'Allowed', 'related': 'Allowed',
                          'invalid': 'Blocked', 'untracked': 'Blocked'},
                         {state: view['current']['verdict'] for state, view in comparisons.items()})
        self.assertEqual([('early', 'enter'), ('early', 'policy'), ('input', 'enter'), ('input', 'jump'),
                          ('sessions', 'implicit return'), ('input', 'accept'), ('guard', 'enter'), ('guard', 'reject')],
                         [(step['chain'], step['action']) for step in comparisons['new']['current']['steps']])
        self.assertEqual('sessions', comparisons['invalid']['current']['steps'][-1]['chain'])
        self.assertEqual(2, comparisons['new']['current']['steps'][5]['handle'])

    def test_goto_returns_to_last_jump_or_uses_base_policy(self):
        for action, expected in [('jump', 'Allowed'), ('goto', 'Blocked')]:
            with self.subTest(action=action):
                fixture = simulation_runner([[{action: {'target': 'delegate'}}], [{'accept': None}]],
                    extra=[filter_chain('delegate'), rule('delegate', [{'goto': {'target': 'finish'}}]),
                           filter_chain('finish'), rule('finish', [{'return': None}])])
                result = compare_filter_states(fixture)['new']['current']
                self.assertEqual(expected, result['verdict'])
                self.assertEqual(['enter', action, 'goto', 'return', 'accept' if action == 'jump' else 'policy'],
                                 [step['action'] for step in result['steps']])

    def test_state_specific_proposal_changes_only_selected_verdict(self):
        result = compare_filter_states(simulation_runner(policy='accept'),
                                      edits=[edit(rule=verdict('drop', states=['established']))])
        self.assertEqual(['established'], [state for state, view in result.items()
                                          if view['current']['verdict'] != view['proposed']['verdict']])
        self.assertEqual('Blocked', result['established']['proposed']['verdict'])
        self.assertIsNone(result['established']['proposed']['steps'][-1]['handle'])
        for invalid in ([], ['unknown'], ['new', 'new'], [['new']], 'new'):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, 'conntrack states'):
                compare_filter_states(simulation_runner(), edits=[edit(rule=verdict('drop', states=invalid))])

    def test_uncertain_rule_stops_walk_and_unreached_dynamic_rule_has_no_effect(self):
        fixture = simulation_runner([[ct_state('established'), {'accept': None}],
                                     [{'limit': {'rate': 10}}, {'accept': None}], [{'drop': None}]])
        comparisons = compare_filter_states(fixture)
        self.assertEqual('Allowed', comparisons['established']['current']['verdict'])
        unresolved = comparisons['new']['current']
        self.assertEqual('Unknown', unresolved['verdict'])
        self.assertIn('limit', unresolved['reason'])
        self.assertEqual(2, unresolved['steps'][-1]['handle'])

    def test_missing_inputs_and_policy_order_are_uncertain(self):
        fixture = simulation_runner([[match('sport', 40000), match('dport', 22), {'accept': None}]], policy='drop')
        self.assertIn('source address or port', compare_filter_states(fixture)['new']['current']['reason'])
        self.assertEqual('Blocked', compare_filter_states(fixture, flows=[flow(port=80)])['new']['current']['verdict'])
        tied = simulation_runner([[{'accept': None}]], extra=[filter_chain('tied', hook='input', prio=0, policy='drop')])
        result = compare_filter_states(tied)['established']['current']
        self.assertEqual('Unknown', result['verdict'])
        self.assertIn('share priority', result['reason'])

    def test_uses_the_tuple_at_forward_or_output_even_without_a_known_route(self):
        for hook in ('forward', 'output'):
            with self.subTest(hook=hook):
                fixture = simulation_runner(extra=[filter_chain(hook, hook=hook, prio=0, policy='drop'),
                    rule(hook, [match('dport', 8443), ct_state('related'), {'accept': None}])])
                comparisons = compare_filter_states(fixture, flows=[flow(path=hook, port=8443)])
                self.assertEqual('Allowed', comparisons['related']['current']['verdict'])
                self.assertEqual('Blocked', comparisons['new']['current']['verdict'])

    def test_unavailable_snapshot_and_cyclic_chain_stay_unknown(self):
        unavailable = simulation_runner()
        unavailable.results[Command.NFT_RULESET] = Result('missing')
        self.assertIn('snapshot unavailable', compare_filter_states(unavailable)['new']['current']['reason'])
        cyclic = simulation_runner([[{'jump': {'target': 'cycle'}}]], extra=[filter_chain('cycle'),
                                      rule('cycle', [{'goto': {'target': 'cycle'}}])])
        self.assertIn('cyclic', compare_filter_states(cyclic)['new']['current']['reason'])

    def test_filter_only_cli_reports_state_verdicts_and_chain_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'filter.json'
            path.write_text(json.dumps({'flows': [flow()], 'edits': [], 'compare_filter_states': True}))
            fixture = simulation_runner([[ct_state('established'), {'accept': None}]])
            output = io.StringIO()
            self.assertEqual(0, main(['ports', '--simulate', str(path)], runner=fixture, stdout=output))
            self.assertIn('new blocked, established allowed', output.getvalue())
            self.assertIn('example/input #1 accept', output.getvalue())


class SimulationTests(unittest.TestCase):
    def test_ordered_insert_blocks_ssh_only_and_retains_original(self):
        data = collect(simulation_runner([[{'accept': None}]]))
        original = deepcopy(data)
        proposal = {'flows': [flow(), flow('Web', port=443)],
                    'edits': [edit(before=1, rule=verdict('drop'))]}
        result = simulate(data, proposal)
        self.assertEqual([('Allowed','Blocked'),('Allowed','Allowed')],states(result))
        self.assertEqual('Newly blocked by nftables INPUT',result['results'][0]['impact'])
        self.assertEqual(original,data)
        self.assertIs(False,result['proposal_applied'])
        self.assertEqual('Unknown',result['external_access'])

    def test_replace_delete_and_append_follow_chain_order(self):
        data = collect(simulation_runner([[match('dport',22),{'drop':None}]], policy='accept'))
        for changes, expected in (([edit(rule=verdict('accept'))],'Blocked'),
                                  ([edit('replace',handle=1,rule=verdict('accept'))],'Allowed'),
                                  ([edit('delete',handle=1)],'Allowed')):
            with self.subTest(changes=changes):
                result=simulate(data,{'flows':[flow()],'edits':changes})
                self.assertEqual([('Blocked',expected)],states(result))

    def test_source_cidr_interface_udp_and_missing_attributes(self):
        data=collect(simulation_runner())
        proposal={'flows':[flow('DNS',port=53,protocol='udp',interface='net0'),
                           flow('Other source',port=53,protocol='udp',interface='net0',source='203.0.113.7'),
                           flow('Unspecified ingress',port=53,protocol='udp',source=None),
                           flow('IPv6',port=53,protocol='udp',destination='2001:db8::1',source='2001:db8:1::1')],
                  'edits':[edit(rule=verdict('accept',53,'udp',source='198.51.100.0/24',interface='net0'))]}
        self.assertEqual([('Blocked','Allowed'),('Blocked','Blocked'),('Blocked','Unknown'),('Blocked','Blocked')],
                         states(simulate(data,proposal)))

    def test_source_port_is_part_of_exact_flow_and_cache_identity(self):
        data=collect(simulation_runner())
        proposal={'flows':[flow('One',source_port=45000),flow('Two',source_port=45001),flow('Unspecified')],
                  'edits':[edit(rule=verdict('accept',source_port=45000))]}
        self.assertEqual([('Blocked','Allowed'),('Blocked','Blocked'),('Blocked','Unknown')],
                         states(simulate(data,proposal)))

    def test_unsupported_conditions_and_missing_nftables_stay_unknown(self):
        data=collect(simulation_runner([[{'queue':None}]],policy='accept'))
        proposal={'flows':[flow()],'edits':[edit(rule=verdict('accept'))]}
        self.assertEqual([('Unknown','Unknown')],states(simulate(data,proposal)))
        data['sources']['nftables']['state']='unavailable'
        self.assertEqual([('Unknown','Unknown')],states(simulate(data,proposal)))

    def test_unsupported_snapshot_type_and_legacy_compatibility_are_explicit(self):
        extra=[{'chain':{'family':'inet','table':'example','name':'nat_input','type':'nat','hook':'input',
                         'prio':100,'policy':'accept'}}]
        fixture=simulation_runner(extra=extra)
        snapshot=json.loads(fixture.results[Command.NFT_RULESET].stdout)
        snapshot['nftables'][-1]['chain']['type']='nat'
        fixture.results[Command.NFT_RULESET]=Result('completed',json.dumps(snapshot),0)
        data=collect(fixture)
        result=simulate(data,{'flows':[flow()],'edits':[edit(rule=verdict('accept'))]})
        self.assertEqual([('Unknown','Unknown')], states(result))
        self.assertIn('unsupported type',result['results'][0]['after']['reason'])
        self.assertEqual('Compatibility view',result['results'][0]['legacy_input']['verdict'])

    def test_rejects_unsupported_proposals_and_unresolved_handles(self):
        data=collect(simulation_runner([[{'accept':None}]]))
        for change in (edit('delete',handle=2),edit('replace',handle=True,rule=verdict('accept')),
                       edit(rule=verdict('redirect')),edit(rule=verdict('accept',source='198.51.100.1/24')),
                       {**edit(rule=verdict('drop')), 'command':'nft'}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                simulate(data,{'flows':[flow()],'edits':[change]})

    def test_cli_uses_only_the_existing_read_commands(self):
        fixture=simulation_runner([[{'accept':None}]])
        baseline=simulation_runner([[{'accept':None}]])
        collect(baseline)
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'proposal.json'
            proposal={'flows':[flow()],'edits':[edit(before=1,rule=verdict('drop'))]}
            path.write_text(json.dumps(proposal))
            output=io.StringIO()
            self.assertEqual(0,main(['ports','--simulate',str(path),'--json'],runner=fixture,stdout=output))
            self.assertEqual([('Allowed','Blocked')],states(json.loads(output.getvalue())))
            self.assertEqual(baseline.calls,fixture.calls)
            self.assertEqual(proposal,json.loads(path.read_text()))
