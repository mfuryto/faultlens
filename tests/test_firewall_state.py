"""Synthetic firewall state, qualified attribution and bounded source failures."""
import io
import json
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from faultlens.commands import CATALOG,Command,CommandRunner,Result
from faultlens.firewall_state import collect
from faultlens import firewall_rules,firewall_history,_firewall_log
from faultlens.firewall_presentation import view,render,table,source_detail
from faultlens.cli import main
from tests.firewall_state_fixtures import Runner,START,nft_snapshot,jail_status,log_reply


def report(runner=None,**options):return collect(runner or Runner(),window='period',since_us=START,until_us=START+86400000000,**options)


class FirewallStateTests(unittest.TestCase):
    def test_independent_sources_keep_actual_rules_policies_sets_bans_settings_and_logs(self):
        data=report();self.assertEqual('available',data['state'])
        self.assertEqual('Unknown',data['packet_verdict']);self.assertEqual('Unknown',data['human_initiator'])
        self.assertEqual('drop',data['sources']['nftables']['data']['chains'][0]['policy'])
        self.assertEqual(1,len(data['correspondences']));item=data['correspondences'][0]
        self.assertEqual({'nftables','iptables4'},{ref['source'] for ref in item['matches']})
        self.assertIn('Unverified',item['enforcement']);self.assertEqual(3,len(data['records']))
        detail=table('firewall_jails',data)[2][0].detail
        self.assertIn('maxretry 3',detail['Current trigger settings']);self.assertIn('600 seconds',detail['Current trigger settings'])
        self.assertIn('overlaps native',source_detail('iptables4_backend',data['sources']['iptables4_backend'])['Backend'])

    def test_a_name_alone_never_establishes_ownership_or_enforcement(self):
        runner=Runner();raw=json.loads(nft_snapshot());raw['nftables'][-1]['rule']['expr']=[{'log':{'prefix':'f2b-sshd BLOCK'}},{'accept':None}]
        runner.results[Command.NFT_RULESET]=Result('completed',json.dumps(raw),0)
        runner.results[Command.IPTABLES_SAVE]=Result('completed','*filter\n:f2b-sshd - [0:0]\nCOMMIT\n',0)
        data=report(runner);self.assertEqual([],data['correspondences'][0]['matches'])
        self.assertEqual('Unknown',data['correspondences'][0]['human_initiator'])
        self.assertIn('No supported correspondence',data['correspondences'][0]['assessment'])

    def test_large_shared_sets_keep_original_rules_and_bound_the_correspondence_preview(self):
        raw=json.loads(nft_snapshot(64))
        raw['nftables'][2]['set']['elem']=[prefix+'.'+str(i) for prefix in ('192.0.2','198.51.100','203.0.113') for i in range(1,255)][:512]
        runner=Runner();runner.results[Command.NFT_RULESET]=Result('completed',json.dumps(raw),0)
        data=report(runner)
        self.assertEqual(64,len(data['sources']['nftables']['data']['rules']))
        self.assertEqual(8,len(data['correspondences'][0]['matches']))
        self.assertTrue(data['correspondences'][0]['match_preview_limit_reached'])
        self.assertEqual(512,len(data['sources']['nftables']['data']['sets'][0]['networks']))

    def test_missing_malformed_empty_and_inaccessible_are_distinct(self):
        runner=Runner();runner.results[Command.NFT_RULESET]=Result('completed','bad',0)
        runner.results[Command.IPTABLES_SAVE]=Result('timeout');runner.results[Command.UFW_STATUS]=Result('missing')
        data=report(runner);self.assertEqual('partial',data['state'])
        self.assertEqual('unsupported_or_over_limit_output',data['sources']['nftables']['reason'])
        self.assertEqual('command_unsuccessful',data['sources']['iptables4']['reason'])
        self.assertEqual('available',data['sources']['iptables6']['state'])
        runner.results={command:Result('missing') for command in Command};runner.log_result=Result('completed','',1);runner.journal_result=Result('timeout')
        data=report(runner);self.assertEqual('unavailable',data['state']);self.assertIn('could be assessed',view(data)['Answer'])
        runner.results[Command.NFT_RULESET]=Result('completed','{"nftables":[]}',0)
        self.assertEqual('available',report(runner)['sources']['nftables']['state'])
        self.assertIn('ban count could not be assessed',view(report(runner))['Answer'])

    def test_ipv6_negated_and_prefix_matches_preserve_qualified_semantics(self):
        runner=Runner();runner.jail_result=Result('completed',jail_status(addresses='2001:db8::7 198.51.100.9'),0)
        runner.results[Command.IP6TABLES_SAVE]=Result('completed','*filter\n:INPUT DROP [0:0]\n-A INPUT -s 2001:db8::/64 -j DROP\nCOMMIT\n',0)
        data=report(runner)
        self.assertEqual('ip6',data['sources']['iptables6']['data']['rules'][0]['family'])
        self.assertEqual('iptables6',data['correspondences'][0]['matches'][0]['source'])
        self.assertEqual('nftables',data['correspondences'][1]['matches'][0]['source'])
        parsed=firewall_rules.iptables('*filter\n:INPUT DROP [0:0]\n-A INPUT ! -s 192.0.2.7 -j DROP\nCOMMIT\n','ip')
        self.assertEqual([],parsed['rules'][0]['source_networks'])

    def test_unsupported_objects_expressions_and_malformed_snapshots_never_become_packet_verdicts(self):
        raw=json.loads(nft_snapshot());raw['nftables'].append({'map':{'name':'synthetic_map'}})
        parsed=firewall_rules.nft(json.dumps(raw));self.assertEqual(1,len(parsed['unsupported_objects']))
        for raw in ('{}','{"nftables":{}}','{"nftables":[],"nftables":[]}','{"nftables":[{"rule":{"family":"ip"}}]}'):
            with self.assertRaises((ValueError,KeyError,TypeError)):firewall_rules.nft(raw)
        with self.assertRaises(ValueError):firewall_rules.iptables('*filter\n:INPUT DROP [0:0]\n','ip')
        with self.assertRaises(ValueError):firewall_rules.fail2ban_status(jail_status('other'),'sshd')

    def test_file_history_is_unfiltered_context_with_unverified_time_and_boot(self):
        value=firewall_history.log_tail(log_reply().stdout);record=value['records'][0]
        self.assertIsNone(record['reference']['realtime_us']);self.assertIsNone(record['reference']['boot_id'])
        self.assertIn('unfiltered',value['scope']);self.assertEqual('2026-01-01 00:00:01,123',record['reported_local_time'])
        self.assertEqual('Unknown',record['observation']['human_initiator'])
        raw=json.loads(log_reply().stdout);raw['path']='/tmp/arbitrary'
        with self.assertRaises(ValueError):firewall_history.log_tail(json.dumps(raw))

    def test_action_errors_are_reported_without_inventing_an_address_or_current_cause(self):
        value=firewall_history.observation({'message':"Synthetic Failed to execute ban jail 'sshd' action 'example-action' info 'synthetic': command failed"})
        self.assertEqual('sshd',value['jail']);self.assertIsNone(value['address'])
        self.assertIn('association with a particular current ban',value['meaning'])
        found=firewall_history.observation({'message':'Synthetic [sshd] Found 192.0.2.7'})
        self.assertIn('not another distinct authentication failure',found['meaning'])

    def test_file_reader_rejects_nonregular_writable_untrusted_and_hardlinked_files(self):
        for changes in ({'st_uid':1000},{'st_mode':stat.S_IFIFO|0o640},{'st_mode':stat.S_IFREG|0o660},{'st_nlink':2}):
            opened=[];closed=[]
            def opening(*args,**kwargs):opened.append(args);return len(opened)
            def metadata(fd):
                values=dict(st_uid=0,st_mode=(stat.S_IFREG|0o640) if fd==4 else (stat.S_IFDIR|0o775),st_nlink=1,st_size=10,st_mtime_ns=1)
                if fd==4:values.update(changes)
                return SimpleNamespace(**values)
            with patch('faultlens._firewall_log.os.open',side_effect=opening),patch('faultlens._firewall_log.os.fstat',side_effect=metadata),patch('faultlens._firewall_log.os.read') as reading,patch('faultlens._firewall_log.os.close',side_effect=closed.append):
                with self.assertRaises(ValueError):_firewall_log.read()
                reading.assert_not_called();self.assertEqual([4,3,2,1],closed)
        raw=json.loads(log_reply().stdout);raw['content']='tampered'
        with self.assertRaises(ValueError):firewall_history.log_tail(json.dumps(raw))

    def test_time_jail_ban_and_capture_bounds_are_explicit(self):
        with patch('faultlens.firewall_state.MAX_SECONDS',0):
            runner=Runner();data=report(runner);self.assertEqual([],runner.calls)
            self.assertTrue(all(value['command_state']=='time_limit' for value in data['sources'].values()))
        runner=Runner();runner.results[Command.FAIL2BAN_STATUS]=Result('completed','Jail list: one, two\n',0)
        with patch('faultlens.firewall_state.MAX_JAILS',1):self.assertTrue(report(runner)['jail_limit_reached'])
        with patch('faultlens.firewall_state.MAX_BANS',0):self.assertTrue(report()['ban_preview_limit_reached'])
        with self.assertRaises(ValueError):firewall_rules.nft('x'*131073)

    def test_commands_only_inspect_fixed_tools_and_literal_jails(self):
        for command in (Command.NFT_RULESET,Command.IPTABLES_SAVE,Command.IP6TABLES_SAVE,Command.UFW_STATUS,Command.FAIL2BAN_STATUS):
            self.assertFalse(set(CATALOG[command][1])&{'add','delete','flush','reset','ban','unban','enable','disable'})
        with patch('faultlens.commands.trusted_tool',return_value='/usr/bin/fail2ban-client'),patch('faultlens.commands._capture',return_value=Result('missing')) as capture:
            CommandRunner().read_fail2ban('sshd','status');CommandRunner().read_fail2ban('sshd','maxretry')
            self.assertEqual(['/usr/bin/fail2ban-client','status','sshd'],capture.call_args_list[0].args[0])
            self.assertEqual(['/usr/bin/fail2ban-client','get','sshd','maxretry'],capture.call_args_list[1].args[0])
        with patch('faultlens.commands.trusted_tool') as trusted:
            for jail,query in (('--all','status'),('sshd;id','status'),('sshd','banip'),('sshd','actionban')):
                with self.assertRaises(ValueError):CommandRunner().read_fail2ban(jail,query)
            trusted.assert_not_called()
        with patch('faultlens.commands._capture',return_value=Result('completed','{"reader_state":"file_missing"}',0)):
            self.assertEqual('file_missing',CommandRunner().read_fail2ban_log().state)

    def test_fixed_file_reader_uses_nofollow_nonblocking_regular_root_owned_single_link_file(self):
        opened=[];closed=[];content=b'Synthetic log tail\n'
        def opening(path,flags,**options):opened.append((path,flags,options));return len(opened)
        def metadata(fd):return SimpleNamespace(st_uid=0,st_mode=(stat.S_IFREG|0o640) if fd==4 else (stat.S_IFDIR|0o775),st_nlink=1,st_size=len(content),st_mtime_ns=1)
        with patch('faultlens._firewall_log.os.open',side_effect=opening),patch('faultlens._firewall_log.os.fstat',side_effect=metadata),patch('faultlens._firewall_log.os.lseek'),patch('faultlens._firewall_log.os.read',return_value=content),patch('faultlens._firewall_log.os.close',side_effect=closed.append):
            value=_firewall_log.read();self.assertEqual('/var/log/fail2ban.log',value['path'])
        self.assertEqual([4,3,2,1],closed)
        import os
        self.assertTrue(opened[-1][1]&os.O_NOFOLLOW);self.assertTrue(opened[-1][1]&os.O_NONBLOCK)

    def test_cli_original_evidence_and_readable_output_remain_literal(self):
        for flags in ([],['--details'],['--show-evidence'],['--json']):
            out=io.StringIO();main(['firewall','--since-us',str(START),'--until-us',str(START+86400000000),*flags],runner=Runner(),stdout=out)
            if flags==['--json']:self.assertEqual('firewall',json.loads(out.getvalue())['command'])
            else:self.assertIn('192.0.2.7',out.getvalue());self.assertIn('Unknown',out.getvalue())


class FirewalldContextTests(unittest.TestCase):
    def test_zone_bindings_default_and_raw_evidence_are_visible(self):
        runner = Runner()
        active = ('a{sa{sas}} 2 "public" 1 "interfaces" 2 "eth0" "br0.10" '
                  '"trusted" 1 "sources" 4 "192.0.2.0/24" "2001:db8::/64" '
                  '"02:00:00:00:00:01" "ipset:allowlist"\n')
        runner.results[Command.FIREWALLD_ACTIVE_ZONES] = Result('completed', active, 0)
        runner.results[Command.FIREWALLD_DEFAULT_ZONE] = Result('completed', 's "public"\n', 0)
        data = report(runner)
        snapshot = data['sources']['firewalld_active_zones']['data']
        self.assertEqual(active, snapshot['original'])
        self.assertEqual(['IPv4', 'IPv6', 'MAC', 'ipset'], [item['kind'] for item in snapshot['zones'][1]['sources']])
        self.assertEqual('Unknown', data['packet_verdict'])
        title, _, entries = table('firewall_firewalld', data)
        self.assertEqual('Firewalld runtime zones', title)
        self.assertEqual(('public', 'eth0, br0.10', 'None reported'), entries[0].cells)
        self.assertEqual('public', entries[-1].detail['Default zone'])
        self.assertIn('kernel rule', entries[-1].detail['Scope'])
        output = io.StringIO()
        render(data, output)
        self.assertIn('trusted | interfaces none reported | sources 192.0.2.0/24', output.getvalue())

    def test_empty_advertised_bindings_and_inaccessible_daemon_remain_distinct(self):
        runner = Runner()
        runner.results[Command.FIREWALLD_ACTIVE_ZONES] = Result('completed', 'a{sa{sas}} 0', 0)
        runner.results[Command.FIREWALLD_DEFAULT_ZONE] = Result('completed', '', 1, 'Access denied')
        data = report(runner)
        coverage = table('firewall_firewalld', data)[2][-1].detail
        self.assertIn('0 reported', coverage['Active zone status'])
        self.assertEqual('Unavailable', coverage['Default zone'])
        runner.results[Command.FIREWALLD_ACTIVE_ZONES] = Result('missing')
        data = report(runner)
        self.assertEqual('available', data['state'])
        self.assertIn('unavailable', table('firewall_firewalld', data)[2][-1].detail['Active zone status'])

    def test_invalid_or_over_limit_dbus_data_cannot_produce_a_partial_zone_snapshot(self):
        runner = Runner()
        for raw in (
            's "public"', 'a{sa{sas}} 65', 'a{sa{sas}} 1 public 1 interfaces 129',
            'a{sa{sas}} 1 public 1 interfaces 1', 'a{sa{sas}} 1 public 1 sources 1 invalid',
            'a{sa{sas}} 1 public 2 interfaces 1 eth0 interfaces 1 eth1',
            'a{sa{sas}} 1 public 1 interfaces 1 eth0 trailing',
        ):
            with self.subTest(raw=raw):
                runner.results[Command.FIREWALLD_ACTIVE_ZONES] = Result('completed', raw, 0)
                source = report(runner)['sources']['firewalld_active_zones']
                self.assertEqual('unsupported_or_over_limit_output', source['reason'])
                self.assertIsNone(source['data'])

    def test_commands_use_only_fixed_getters_without_activation_or_interactive_authorization(self):
        common = ('--system', '--auto-start=no', '--allow-interactive-authorization=no', 'call',
                  'org.fedoraproject.FirewallD1', '/org/fedoraproject/FirewallD1')
        for command, interface, method in (
            (Command.FIREWALLD_ACTIVE_ZONES, 'org.fedoraproject.FirewallD1.zone', 'getActiveZones'),
            (Command.FIREWALLD_DEFAULT_ZONE, 'org.fedoraproject.FirewallD1', 'getDefaultZone'),
        ):
            self.assertEqual(('busctl', (*common, interface, method)), CATALOG[command])


class FirewalldRuleTests(unittest.TestCase):
    def runner(self):
        runner = Runner()
        runner.results[Command.FIREWALLD_ACTIVE_ZONES] = Result('completed',
            'a{sa{sas}} 1 public 1 interfaces 1 eth0', 0)
        runner.results[Command.FIREWALLD_DEFAULT_ZONE] = Result('completed', 's public', 0)
        runner.results[Command.FIREWALLD_POLICIES] = Result('completed', 'as 2 fromLan dormant', 0)
        runner.results[Command.FIREWALLD_ACTIVE_POLICIES] = Result('completed',
            'a{sa{sas}} 1 fromLan 2 ingress_zones 1 internal egress_zones 1 HOST', 0)
        return runner

    def test_runtime_policy_and_rich_rules_show_direction_match_and_unresolved_effect(self):
        runner = self.runner()
        supported = 'rule family="ipv4" priority="-10" source address="192.0.2.0/24" port port="22" protocol="tcp" accept'
        unsupported = 'rule service name="ssh" log limit value="3/m" drop'
        zone_rule = 'rule family="ipv6" source NOT address="2001:db8::/64" reject type="icmp6-adm-prohibited"'
        settings = ('a{sv} 6 ingress_zones as 1 internal egress_zones as 1 HOST '
                    'priority i -5 target s DROP ports a(ss) 1 8443 tcp '
                    'rich_rules as 2 ' + ' '.join(json.dumps(value) for value in (supported, unsupported)))
        runner.read_firewalld_settings = lambda kind, name: (
            Result('completed', settings, 0) if (kind, name) == ('policy', 'fromLan') else
            Result('completed', 'as 1 ' + json.dumps(zone_rule), 0) if kind == 'zone' else Result('timeout'))
        data = report(runner)
        policies = table('firewall_firewalld_policies', data)[2]
        self.assertEqual(('fromLan', 'internal', 'HOST', 'DROP'), policies[1].cells)
        self.assertEqual(-5, policies[1].detail['Priority'])
        self.assertIn('destination port 8443', policies[1].detail['Reported rules'][0])
        self.assertEqual('Not in active snapshot', policies[0].detail['Activity'])
        rule_entries = table('firewall_firewalld_rich', data)[2]
        rich = {row.detail.get('Original rule'): row for row in rule_entries}
        self.assertIn('TCP destination port 22', rich[supported].detail['Assessment'])
        self.assertIn('outside 2001:db8::/64', rich[zone_rule].detail['Assessment'])
        self.assertIn('Unresolved', rich[unsupported].cells)
        output = io.StringIO()
        render(data, output)
        self.assertIn('internal -> HOST', output.getvalue())
        self.assertIn('Unresolved', output.getvalue())
        self.assertEqual('Unknown', data['packet_verdict'])

    def test_partial_policy_coverage_and_invalid_dbus_property_types(self):
        runner = self.runner()
        runner.results[Command.FIREWALLD_ACTIVE_POLICIES] = Result('timeout')
        runner.read_firewalld_settings = lambda *_: Result('completed', 'a{sv} 1 ports s wrong', 0)
        data = report(runner)
        self.assertEqual('available', data['state'])
        self.assertEqual('unsupported_or_over_limit_output', data['sources']['firewalld_policy:fromLan']['reason'])
        policy = table('firewall_firewalld_policies', data)[2][1]
        self.assertEqual('Activity unverified', policy.detail['Activity'])
        self.assertEqual('Unavailable', policy.detail['Target'])

    def test_detail_getters_are_bounded_to_validated_names_and_fixed_methods(self):
        with patch('faultlens.commands.trusted_tool', return_value='/usr/bin/busctl'), patch(
            'faultlens.commands._capture', return_value=Result('completed')
        ) as capture:
            runner = CommandRunner()
            runner.read_firewalld_settings('policy', 'fromLan')
            runner.read_firewalld_settings('zone', 'public')
            with self.assertRaises(ValueError):
                runner.read_firewalld_settings('zone', '--reload')
        argv = [call.args[0] for call in capture.call_args_list]
        self.assertEqual([['getPolicySettings', 's', 'fromLan'], ['getRichRules', 's', 'public']],
                         [args[-3:] for args in argv])
        self.assertTrue(all('--auto-start=no' in args and '--allow-interactive-authorization=no' in args for args in argv))

    def test_policy_limit_prioritizes_active_items(self):
        runner = self.runner()
        runner.results[Command.FIREWALLD_POLICIES] = Result('completed',
            'as 11 ' + ' '.join([f'a{i}' for i in range(10)] + ['fromLan']), 0)
        calls = []
        def read(kind, name):
            calls.append((kind, name))
            return Result('timeout')
        runner.read_firewalld_settings = read
        data = report(runner)
        self.assertTrue(data['firewalld_details_capped'])
        self.assertEqual(('policy', 'fromLan'), calls[0])
        self.assertEqual(8, sum(kind == 'policy' for kind, _ in calls))


class FirewalldServiceDefinitionTests(unittest.TestCase):
    def collect_with_definitions(self, definitions, *, rich=(), policy_services=('ssh',)):
        runner = FirewalldRuleTests().runner()
        reads = []
        def read(kind, name):
            reads.append((kind, name))
            if kind == 'policy' and name == 'fromLan':
                return Result('completed', f'a{{sv}} 1 services as {len(policy_services)} ' +
                              ' '.join(policy_services), 0)
            if kind == 'zone':
                return Result('completed', f'as {len(rich)} ' + ' '.join(json.dumps(value) for value in rich), 0)
            if kind == 'service' and name in definitions:
                return Result('completed', definitions[name], 0)
            return Result('timeout')
        runner.read_firewalld_settings = read
        return report(runner), reads

    def test_service_resolution_reuses_definition_across_policy_and_rich_rule(self):
        rule = 'rule family="ipv4" service name="ssh" accept'
        data, reads = self.collect_with_definitions({
            'ssh': ('a{sv} 4 ports a(ss) 1 22 tcp includes as 1 extra '
                    'destination a{ss} 1 ipv4 192.0.2.0/24 protocols as 1 esp'),
            'extra': 'a{sv} 1 source_ports a(ss) 1 1000-1002 udp',
        }, rich=(rule,))
        self.assertEqual([('service', 'ssh'), ('service', 'extra')], [item for item in reads if item[0] == 'service'])
        policy = table('firewall_firewalld_policies', data)[2][1]
        service_details = ' '.join(policy.detail['Service definitions'])
        self.assertIn('TCP destination port 22', service_details)
        self.assertIn('UDP source port 1000-1002', service_details)
        self.assertIn('IP protocol esp', service_details)
        self.assertIn('ipv4 192.0.2.0/24', service_details)
        rich = next(entry for entry in table('firewall_firewalld_rich', data)[2]
                    if entry.detail.get('Original rule') == rule)
        self.assertEqual('Conditional action', rich.cells[1])
        self.assertEqual(policy.detail['Service definitions'], rich.detail['Service definitions'])
        output = io.StringIO()
        render(data, output)
        self.assertIn('TCP destination port 22', output.getvalue())
        self.assertEqual('Unknown', data['packet_verdict'])

    def test_missing_includes_cycles_and_helpers_leave_rule_scope_unresolved(self):
        rule = 'rule service name="ssh" accept'
        data, reads = self.collect_with_definitions({
            'ssh': 'a{sv} 2 includes as 2 extra missing helpers as 1 ftp',
            'extra': 'a{sv} 1 includes as 1 ssh',
        }, rich=(rule,))
        self.assertEqual([('service', 'ssh'), ('service', 'extra'), ('service', 'missing')],
                         [item for item in reads if item[0] == 'service'])
        rich = next(entry for entry in table('firewall_firewalld_rich', data)[2]
                    if entry.detail.get('Original rule') == rule)
        self.assertEqual('Service scope unresolved', rich.cells[1])
        details = ' '.join(rich.detail['Service definitions'])
        self.assertIn('cyclic service include', details)
        self.assertIn('helpers are configured', details)
        self.assertIn('missing: runtime service definition unavailable', details)

    def test_conflicting_service_destination_and_rich_rule_are_uncertain(self):
        rule = 'rule family="ipv4" destination address="192.0.2.5" service name="ssh" accept'
        data, _ = self.collect_with_definitions({
            'ssh': 'a{sv} 1 destination a{ss} 1 ipv4 192.0.2.0/24',
        }, rich=(rule,))
        entry = next(entry for entry in table('firewall_firewalld_rich', data)[2]
                     if entry.detail.get('Original rule') == rule)
        self.assertEqual('Service scope unresolved', entry.cells[1])
        self.assertIn('both the rich rule and service define a destination', str(entry.detail))

    def test_service_reads_use_fixed_getter_and_global_cap(self):
        names = tuple(f'svc{i}' for i in range(20))
        data, reads = self.collect_with_definitions({}, policy_services=names)
        self.assertEqual(16, sum(kind == 'service' for kind, _ in reads))
        self.assertTrue(data['firewalld_services_capped'])
        with patch('faultlens.commands.trusted_tool', return_value='/usr/bin/busctl'), patch(
            'faultlens.commands._capture', return_value=Result('completed')
        ) as capture:
            runner = CommandRunner()
            runner.read_firewalld_settings('service', 'ssh')
            with self.assertRaises(ValueError):
                runner.read_firewalld_settings('service', '--reload')
        argv = capture.call_args.args[0]
        self.assertEqual(['org.fedoraproject.FirewallD1', 'getServiceSettings2', 's', 'ssh'], argv[-4:])
        self.assertIn('--auto-start=no', argv)
