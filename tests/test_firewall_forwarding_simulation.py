"""Regression tests for modeled DNAT and the post-translation FORWARD tuple."""
from copy import deepcopy
import unittest

from faultlens.firewall_simulation import flow_detail, simulate
from faultlens.ports import collect
from tests.test_firewall_simulation import edit, flow, simulation_runner, states, verdict
from tests.test_input_policy import match

GATEWAY = '192.0.2.1'
SERVER = '10.42.0.20'


def chain(name, hook, kind, policy='accept', priority=0, family='inet'):
    return {'chain': {'family': family, 'table': 'example', 'name': name, 'type': kind,
                      'hook': hook, 'prio': priority, 'policy': policy}}


def rule(chain_name, handle, expressions):
    return {'rule': {'family': 'inet', 'table': 'example', 'chain': chain_name,
                     'handle': handle, 'expr': expressions}}


def forwarded(name='SSH', *, port=2222, **kwargs):
    return flow(name,port=port,path='forward',**kwargs)


def translate(address=SERVER, target_port=22, **kwargs):
    return {**edit(rule=verdict('dnat',2222,to={'address':address,'port':target_port},**kwargs)),
            'chain':'prerouting'}


def permit(port=22, protocol='tcp', **kwargs):
    return {**edit(rule=verdict('accept',port,protocol,**kwargs)),'chain':'forward'}


def snapshot(*rules,nat_policy='accept'):
    data = collect(simulation_runner(extra=(chain('prerouting','prerouting','nat',nat_policy,-100),
                                            chain('forward','forward','filter','drop'),*rules)))
    for family in (4, 6):
        del data['sources'][f'rules{family}']
    return data


class ForwardingSimulationTests(unittest.TestCase):
    def test_dnat_runs_before_forward_and_does_not_open_unrelated_service(self):
        data=snapshot()
        original=deepcopy(data)
        proposal={'flows':[forwarded(),forwarded('HTTPS',port=443,destination=SERVER)],
                  'edits':[translate(),permit(destination=SERVER)]}
        result=simulate(data,proposal)
        self.assertEqual([('Unknown','Allowed'),('Blocked','Blocked')],states(result))
        ssh=result['results'][0]
        self.assertEqual({'state':'DNAT','destination':SERVER,'port':22},ssh['after']['translation'])
        self.assertEqual(GATEWAY,ssh['before']['translation']['destination'])
        self.assertIn('conflicts',ssh['before']['reason'])
        self.assertEqual('Destination changed; verdict uncertain',ssh['impact'])
        self.assertEqual('Unchanged',result['results'][1]['after']['translation']['state'])
        self.assertEqual(original,data)
        self.assertIs(False,result['proposal_applied'])
        self.assertIn(SERVER,flow_detail(ssh)['Proposed PREROUTING'])

    def test_forward_drop_matches_translated_port_and_assumed_or_routed_egress(self):
        dnat=rule('prerouting',3,[match('dport',2222),{'dnat':{'family':'ip','addr':SERVER,'port':22}}])
        data=snapshot(dnat)
        proposal={'flows':[forwarded('Known egress',egress_interface='lan0'),
                           forwarded('Other egress',egress_interface='lan1'),forwarded('Route-derived egress')],
                  'edits':[permit(2222),permit(22,egress_interface='lan0')]}
        result=simulate(data,proposal)
        self.assertEqual([('Blocked','Allowed'),('Blocked','Blocked'),('Blocked','Blocked')],states(result))
        self.assertEqual('Conflict',result['results'][0]['after']['route']['state'])
        self.assertEqual('Candidate',result['results'][2]['after']['route']['state'])
        self.assertTrue(all(row['after']['translation']['port']==22 for row in result['results']))

    def test_forward_ct_dnat_can_allow_only_translated_connections(self):
        dnat=rule('prerouting',3,[match('dport',2222),{'dnat':{'family':'ip','addr':SERVER,'port':22}}])
        ct={'match':{'left':{'ct':{'key':'status'}},'op':'in','right':'dnat'}}
        data=snapshot(dnat,rule('forward',4,[ct,match('dport',22),{'accept':None}]))
        proposal={'flows':[forwarded(),forwarded('Direct',port=22,destination=SERVER)],
                  'edits':[{**edit('delete',handle=3),'chain':'prerouting'}]}
        result=simulate(data,proposal)
        self.assertEqual([('Allowed','Unknown'),('Blocked','Blocked')],states(result))
        self.assertEqual('Unchanged',result['results'][0]['after']['translation']['state'])

    def test_changed_dnat_target_is_visible_with_same_forward_verdict(self):
        dnat=rule('prerouting',3,[match('dport',2222),{'dnat':{'family':'ip','addr':SERVER,'port':22}}])
        data=snapshot(dnat,rule('forward',4,[match('dport',22),{'accept':None}]))
        proposal={'flows':[forwarded()],
                  'edits':[{**translate(address='10.42.0.21'),'op':'replace','handle':3}]}
        result=simulate(data,proposal)
        self.assertEqual([('Allowed','Allowed')],states(result))
        self.assertEqual('Destination changed; same modeled verdict',result['results'][0]['impact'])

    def test_unresolved_dnat_map_and_missing_source_stay_unknown(self):
        dynamic=rule('prerouting',3,[match('dport',2222),
                     {'dnat':{'addr':{'map':{'key':'selector','data':'@targets'}}}}])
        proposal={'flows':[forwarded(source=None)],'edits':[permit()]}
        result=simulate(snapshot(dynamic),proposal)
        self.assertEqual([('Unknown','Unknown')],states(result))
        self.assertIn('Unsupported',result['results'][0]['after']['reason'])
        proposal['edits'].append(translate(source='198.51.100.0/24'))
        result=simulate(snapshot(),proposal)
        self.assertEqual('Unknown',result['results'][0]['after']['translation']['state'])
        self.assertEqual([{'destination':SERVER,'port':22}],result['results'][0]['after']['translation']['candidates'])

    def test_multiple_prerouting_chains_and_local_dnat_target_are_unknown(self):
        result=simulate(snapshot(chain('another','prerouting','nat','accept',-90)),
                        {'flows':[forwarded()],'edits':[translate(),permit()]})
        self.assertIn('Multiple PREROUTING',result['results'][0]['after']['reason'])
        result=simulate(snapshot(),{'flows':[forwarded()],'edits':[translate(address=GATEWAY),permit()]})
        self.assertEqual('Unknown',result['results'][0]['after']['verdict'])
        self.assertIn('conflicts',result['results'][0]['after']['reason'])

    def test_ipv6_and_udp_are_separate_and_prerouting_drop_stops_before_forward(self):
        data=snapshot()
        proposal={'flows':[forwarded('IPv6 DNS',port=5353,protocol='udp',source='2001:db8::ab',
                                     destination='2001:db8::20'),
                           forwarded('IPv4 DNS',port=5353,protocol='udp',destination='198.51.100.5')],
                  'edits':[{**edit(rule=verdict('dnat',5353,'udp',to={'address':'2001:db8:1::53','port':53})),
                            'chain':'prerouting'},permit(53,'udp')]}
        result=simulate(data,proposal)
        self.assertEqual([('Blocked','Allowed'),('Blocked','Blocked')],states(result))
        self.assertEqual('Unchanged',result['results'][1]['after']['translation']['state'])
        result=simulate(snapshot(nat_policy='drop'),{'flows':[forwarded()],'edits':[permit()]})
        self.assertEqual('Blocked before FORWARD',result['results'][0]['after']['translation']['state'])

    def test_first_matching_dnat_wins_across_a_jump_and_a_later_rule(self):
        regular={'chain':{'family':'inet','table':'example','name':'published'}}
        jump=rule('prerouting',3,[match('dport',2222),{'jump':{'target':'published'}}])
        first=rule('published',4,[{'dnat':{'family':'ip','addr':SERVER,'port':22}}])
        later=rule('prerouting',5,[match('dport',2222),{'dnat':{'family':'ip','addr':'10.42.0.21','port':80}}])
        report=snapshot(regular,jump,first,later)
        result=simulate(report,{'flows':[forwarded()],'edits':[permit(destination=SERVER)]})
        self.assertEqual([('Blocked','Allowed')],states(result))
        self.assertEqual(22,result['results'][0]['after']['translation']['port'])

    def test_rejects_dnat_in_filter_and_egress_match_in_prerouting(self):
        for change in (edit(rule=verdict('dnat',to={'address':SERVER})),
                       translate(egress_interface='lan0')):
            with self.subTest(change=change),self.assertRaises(ValueError):
                simulate(snapshot(),{'flows':[forwarded()],'edits':[change]})
