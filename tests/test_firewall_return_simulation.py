"""Regression tests for first-packet source NAT and conditional tracked replies."""
from copy import deepcopy
import unittest

from faultlens.firewall_simulation import flow_detail, simulate, table
from tests.test_firewall_forwarding_simulation import SERVER, chain, forwarded, permit, rule, snapshot, translate
from tests.test_firewall_simulation import edit, verdict
from tests.test_input_policy import match

SOURCE = '198.51.100.8'
EXIT_IP = '10.42.0.1'
ESTABLISHED = {'match': {'left': {'ct': {'key':'state'}}, 'op':'in', 'right':'established'}}


def source_nat(kind='snat',to=None,**conditions):
    target={'to':to} if to is not None else {}
    return {**edit(rule=verdict(kind,22,**target,**conditions)),'chain':'postrouting'}


def context(*rules, forwarding_reply=True, **options):
    established = [rule('forward',400,[ESTABLISHED,{'accept':None}])] if forwarding_reply else []
    data = snapshot(chain('postrouting','postrouting','nat',**options),*established,*rules)
    data['sources']['addresses']['data']['rows'].append(
        {'ifname':'lan0','addr_info':[{'local':EXIT_IP,'scope':'global'}]})
    return data


def simulate_ssh(data, nat=None, **options):
    scenario={'interface':'wan0','egress_interface':'lan0','source_port':50000,'return_path':'same-router',**options}
    edits=[translate(),permit(egress_interface='lan0')]
    if nat:
        edits.append(nat)
    return simulate(data,{'flows':[forwarded(**scenario)],'edits':edits})


class ReturnSimulationTests(unittest.TestCase):
    def test_double_nat_restores_correct_addresses_and_ports_in_each_reply_stage(self):
        data=context()
        original=deepcopy(data)
        result=simulate_ssh(data,source_nat(to={'address':EXIT_IP,'port':45000}))
        row=result['results'][0]
        after=row['after']
        self.assertEqual('Allowed',after['verdict'])
        self.assertEqual({'state':'SNAT','source':EXIT_IP,'port':45000},after['postrouting'])
        reply=after['return']
        self.assertTrue(reply['conditional'])
        self.assertEqual('Allowed',reply['verdict'])
        self.assertEqual({'source':SERVER,'source_port':22,'destination':EXIT_IP,'port':45000},reply['wire_arrival'])
        self.assertEqual({'source':SERVER,'source_port':22,'destination':SOURCE,'port':50000},reply['forward_tuple'])
        self.assertEqual({'source':'192.0.2.1','source_port':2222,'destination':SOURCE,'port':50000},reply['wire_departure'])
        self.assertIn('Conditional',flow_detail(row)['Proposed reply'])
        self.assertEqual('Reply model',table(result)[1][-1])
        self.assertIn('→ Allowed',table(result)[2][0].cells[-1])
        self.assertEqual(original,data)
        self.assertFalse(result['proposal_applied'])

    def test_reply_can_be_blocked_even_with_allowed_request(self):
        data=context(forwarding_reply=False)
        row=simulate_ssh(data,source_nat(to={'address':EXIT_IP}))['results'][0]
        self.assertEqual('Allowed',row['after']['verdict'])
        self.assertEqual('Blocked',row['after']['return']['verdict'])
        self.assertIsNone(row['after']['return']['wire_departure'])

    def test_masquerade_requires_a_unique_usable_address_on_assumed_egress(self):
        data=context()
        proposal=source_nat('masquerade')
        row=simulate_ssh(data,proposal)['results'][0]
        self.assertEqual({'state':'MASQUERADE','source':EXIT_IP,'port':None},row['after']['postrouting'])
        self.assertEqual('Allowed',row['after']['return']['verdict'])
        self.assertIsNone(row['after']['return']['wire_arrival']['port'])
        iface=data['sources']['addresses']['data']['rows'][-1]
        iface['addr_info'].append({'local':'10.42.0.2','scope':'global','flags':['deprecated']})
        self.assertEqual('Allowed',simulate_ssh(data,proposal)['results'][0]['after']['verdict'])
        iface['addr_info'][-1]['flags']=[]
        after=simulate_ssh(data,proposal)['results'][0]['after']
        self.assertEqual('Unknown',after['postrouting']['state'])
        self.assertIn('one usable egress address',after['postrouting']['reason'])
        self.assertEqual('Not evaluated',after['return']['verdict'])

    def test_absent_return_assumption_or_client_port_remains_unknown(self):
        nat=source_nat(to={'address':EXIT_IP})
        proposal={'flows':[forwarded(return_path='same-router',egress_interface='lan0')],
                  'edits':[translate(),permit(),nat]}
        responses=[simulate_ssh(context(),nat,return_path='unknown'),simulate(context(),proposal)]
        for result in responses:
            response=result['results'][0]['after']['return']
            self.assertEqual('Unknown',response['verdict'])
            self.assertEqual(EXIT_IP,response['wire_arrival']['destination'])
            self.assertNotIn('wire_departure',response)

    def test_postrouting_uses_translated_destination_and_drop_prevents_reply(self):
        data=context(rule('postrouting',33,[match('daddr',SERVER,'ip'),match('dport',22),{'drop':None}]))
        result=simulate_ssh(data,source_nat(to={'address':EXIT_IP}))
        after=result['results'][0]['after']
        self.assertEqual('Allowed',after['forward_verdict']['verdict'])
        self.assertEqual('Blocked',after['verdict'])
        self.assertEqual('Blocked',after['postrouting']['state'])
        self.assertEqual('Not evaluated',after['return']['verdict'])

    def test_ipv6_udp_snat_and_reply_without_dnat(self):
        data=context()
        data['sources']['addresses']['data']['rows'][-1]['addr_info'].append({'local':'2001:db8:1::1','scope':'global'})
        nat={**edit(rule=verdict('snat',53,'udp',to={'address':'2001:db8:1::1','port':18453})), 'chain':'postrouting'}
        proposal={'flows':[forwarded('DNS',port=53,protocol='udp',source='2001:db8::7',
                                     destination='2001:db8:1::53',source_port=43000,
                                     egress_interface='lan0',return_path='same-router')],
                  'edits':[permit(53,'udp'),nat]}
        after=simulate(data,proposal)['results'][0]['after']
        self.assertEqual('Unchanged',after['translation']['state'])
        self.assertEqual('SNAT',after['postrouting']['state'])
        self.assertEqual('Allowed',after['return']['verdict'])
        self.assertEqual('2001:db8::7',after['return']['forward_tuple']['destination'])
        self.assertEqual('2001:db8:1::53',after['return']['wire_departure']['source'])

    def test_pool_and_multiple_postrouting_chains_remain_unknown(self):
        pool=rule('postrouting',31,[{'snat':{'addr':{'range':[EXIT_IP,'10.42.0.3']}}}])
        other=chain('other','postrouting','nat',priority=120)
        for rules in ((pool,),(other,)):
            with self.subTest(rules=rules):
                after=simulate_ssh(context(*rules))['results'][0]['after']
                self.assertEqual('Unknown',after['postrouting']['state'])
                self.assertEqual('Not evaluated',after['return']['verdict'])

    def test_no_source_nat_reply_destination_is_client_and_route_is_still_assumed(self):
        reply=simulate_ssh(context())['results'][0]['after']['return']
        self.assertEqual(SOURCE,reply['wire_arrival']['destination'])
        self.assertEqual(50000,reply['wire_arrival']['port'])
        self.assertTrue(reply['conditional'])
