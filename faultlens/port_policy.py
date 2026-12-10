"""Bounded INPUT-chain assessment, separate from external or whole-path reachability."""
import ipaddress
import shlex
from itertools import groupby
from .firewall_marks import mark_expression, mark_target, mark_value, run_mark_chains
from .firewall_rules import network
from .port_rules import port_values

SCOPE='New tracked TCP SYN / new UDP flow in collected IP/inet INPUT chains; other hooks, NAT, routing and external paths are separate.'
CONNECTION_STATES = {'new': 8, 'established': 2, 'related': 4, 'invalid': 1, 'untracked': 64}


def connection_state(value, state, *, bitmask=False):
    if isinstance(value,dict) and set(value)=={'set'}:
        value=value['set']
        if not isinstance(value,list):return None
    elif isinstance(value,list):return None
    values=value if isinstance(value,list) else [value]
    if any(type(v) not in {str,int} for v in values):return None
    states=[CONNECTION_STATES.get(v,int(v) if isinstance(v,str) and v.isdecimal() and len(v)<=3 else v) for v in values]
    selected=CONNECTION_STATES.get(state)
    if selected is None or any(type(v) is not int or v<0 or v&~79 for v in states):return None
    if bitmask:
        return any(v&selected for v in states)
    if selected in states:return True
    if any(v&selected for v in states):return None
    return False


def protocol_test(value,actual,family=False):
    if isinstance(value,dict) and set(value)=={'set'}:
        values=value['set']
        if not isinstance(values,list):return None
    elif isinstance(value,list):return None
    else:values=[value]
    names={'ipv4':2,'ipv6':10,'arp':3,'bridge':7,'inet':1,'netdev':5,'unspec':0} if family else {
        'tcp':6,'udp':17,'icmp':1,'icmpv6':58,'ipv6-icmp':58,'igmp':2,'gre':47,'esp':50,'ah':51,'sctp':132,'dccp':33,'udplite':136}
    numbers=[]
    for v in values:
        if type(v) not in {str,int}:return None
        n=names.get(v,int(v) if isinstance(v,str) and v.isdecimal() and len(v)<=3 else v)
        if type(n) is not int or not 0<=n<=255:return None
        numbers.append(n)
    return actual in numbers


def nat_target(kind, value, family, current_address, current_port):
    """Normalize one literal first-packet DNAT target."""
    if kind in ('masquerade', 'redirect') and value is None:
        value={}
    if (not isinstance(value,dict) or not value.keys() <= {'addr','port','family','flags'}
            or kind in ('dnat', 'snat') and not value.keys() & {'addr','port'}
            or kind in ('masquerade', 'redirect') and 'addr' in value or value.get('flags')
            or value.get('family','ip' if family==4 else 'ip6') != ('ip' if family==4 else 'ip6')):
        return None
    target=value.get('addr',current_address)
    target_port=value.get('port',current_port if kind in ('dnat', 'redirect') else None)
    if (not isinstance(target,str) or '%' in target or
            (target_port is not None and (type(target_port) is not int or not 1<=target_port<=65535))):
        return None
    try:
        endpoint=ipaddress.ip_address(target)
    except ValueError:
        return None
    return (kind,str(endpoint),target_port) if endpoint.version==family else None


def trace_filter_chains(chains, rules, bases, match, visit):
    """Trace an exact walk, stopping before anything that could change the walk."""
    steps = []

    def record(key, action, rule=None, index=None, **context):
        step = dict(family=key[0], table=key[1], chain=key[2], action=action, **context)
        if rule is not None:
            step.update(handle=rule['handle'], rule_index=index)
        if len(steps) < 32:
            steps.append(step)
        else:
            steps[-1] = {'action': 'trace truncated'}

    def walk(key, active):
        if key not in chains or key in active or len(active) >= 24:
            return 'unknown', 'A chain target is missing, cyclic or too deeply nested.'
        for index, rule in rules.get(key, ()):
            if not visit():
                return 'unknown', 'Rule evaluation budget reached.'
            expressions = (next(iter(item.items())) for item in rule['original']['expr'])
            for (action, value), predicates in groupby(expressions, key=lambda item: ('match', None) if item[0] == 'match' else item):
                if action == 'match':
                    conditions = [body for _, body in predicates]
                    matches, causes = match({**rule, 'matches': conditions})
                    if matches is False:
                        break
                    if matches is None:
                        reason = ('A source address or port is required.' if 'source' in causes else
                                  'A matching interface must be supplied.' if 'interface' in causes else
                                  'A rule condition cannot be resolved from the supplied packet and snapshot.')
                        record(key, 'uncertain match', rule, index)
                        return 'unknown', reason
                elif action in {'accept', 'drop', 'reject', 'return', 'continue'}:
                    record(key, action, rule, index)
                    if action == 'continue':
                        break
                    return action, ''
                elif action in {'jump', 'goto'}:
                    record(key, action, rule, index, target=value['target'])
                    target = (*key[:2], value['target'])
                    if target in chains and chains[target]['hook'] is not None:
                        return 'unknown', 'A chain rule targets another base chain.'
                    outcome, reason = walk(target, active | {key})
                    if action == 'jump' and outcome == 'return':
                        break
                    return outcome, reason
                elif action not in {'counter', 'log', 'comment'}:
                    record(key, 'unsupported expression', rule, index, expression=action)
                    return 'unknown', f'The walk depends on nftables {action} evaluation.'
        if active:
            record(key, 'implicit return')
        return 'return', ''

    def result(state, reason):
        return {'state': state, 'reason': reason, 'steps': steps}

    if any(type(chains[key]['priority']) is not int for key in bases):
        return result('unresolved', 'A base chain priority could not be interpreted.')
    priority = lambda key: chains[key]['priority']
    for level, group in groupby(sorted(bases, key=priority), key=priority):
        keys = list(group)
        if len(keys) != 1:
            return result('unresolved', f'Base chains share priority {level}; their order is unknown.')
        key = keys[0]
        record(key, 'enter', priority=level)
        if chains[key]['original'].get('type') != 'filter':
            return result('unresolved', 'A NAT or route base chain can affect the packet at this hook.')
        if chains[key]['hook'] == 'output' and level <= -200:
            return result('unresolved', 'An OUTPUT chain can run before conntrack has classified the packet.')
        outcome, reason = walk(key, set())
        if outcome == 'return':
            outcome = chains[key]['policy']
            record(key, 'policy', policy=outcome)
        if outcome in ('drop', 'reject'):
            return result('blocked', 'A base chain or a rule it called blocked the packet.')
        if outcome != 'accept':
            return result('unresolved', reason or 'A base chain policy is unknown.')
    return result('allowed', 'All reached filter base chains accepted the packet.')


class InputPolicy:
    """Three-valued matches keep unresolved branches; no unknown becomes an allow."""
    def __init__(self,sources,*,max_contexts=128):
        self.sources=sources;self.cache={};self.remaining=32768;self.contexts=0;self.snapshots={}
        self.max_contexts = max_contexts
        interfaces=((sources.get('addresses',{}).get('data') or {}).get('rows',[]))
        self.loopbacks=tuple(sorted({v['ifname'] for v in interfaces if 'LOOPBACK' in v.get('flags',[])}))
        self.ingress=tuple(sorted({v['ifname'] for v in interfaces if 'LOOPBACK' not in v.get('flags',[])}))
        self.interface_cache={}
        for name in ('nftables','iptables4','iptables6'):
            source=sources[name]
            if source['state']!='available':continue
            data=source['data'];chains={(c['family'],c['table'],c['name']):c for c in data['chains']};rules={key:[] for key in chains}
            for i,rule in enumerate(data['rules']):rules.setdefault((rule['family'],rule['table'],rule['chain']),[]).append((i,rule))
            self.snapshots[name]=(data,chains,rules)

    def has_mark_writes(self, bases, slot=None):
        snapshot = self.snapshots.get('nftables')
        if not snapshot:
            return False
        _, _, rules = snapshot
        pending, visited = list(bases), set()
        while pending:
            key = pending.pop()
            if key in visited:
                continue
            visited.add(key)
            for _, rule in rules.get(key, ()):
                for expression in rule['original']['expr']:
                    write = expression.get('mangle')
                    if isinstance(write, dict):
                        target = mark_target(write.get('key'))
                        if target is not None and (slot is None or target == slot):
                            return True
                pending.extend((*key[:2], link['target']) for link in rule['links'])
        return False

    def one(self,name,flow,*,source_address=None,source_port=None,hook='input',
            output_interface=None,translated=None,source_translated=None,masquerade_ip=None,redirect_ip=None,state='new',
            marks=(None, None), mark_bases=None, nat_only=False, trace_filters=False):
        cache_key=(name,*flow,source_address,source_port,hook,output_interface,translated,source_translated,masquerade_ip,redirect_ip,state,marks,mark_bases,nat_only,trace_filters)
        if cache_key in self.cache:return self.cache[cache_key]
        if self.contexts>=self.max_contexts or self.remaining<=0:return {'state':'unresolved','reason':'Report evaluation budget reached','outcomes':['unknown'],'references':[]}
        self.contexts+=1
        data,chains,rules=self.snapshots[name];family,protocol,port,destination,interface=flow
        if len(chains)!=len(data['chains']) or name!='nftables' and data['unsupported_objects']:
            return {'state':'unresolved','reason':'Ambiguous chains or unsupported iptables rows','outcomes':['unknown'],'references':[]}
        bases=[key for key,c in chains.items() if c['hook']==hook and c['family'] in {'inet','ip' if family==4 else 'ip6'}
               and (not nat_only or c['original'].get('type')=='nat')]
        if not bases:
            result={'state':'unfiltered','reason':f'No IP/inet {hook.upper()} base chain was reported in this view','outcomes':['accept'],'references':[]}
            self.cache[cache_key]=result;return result
        evaluating_nat = nat_only or hook in {'prerouting', 'postrouting'} and mark_bases is None
        if evaluating_nat and len(bases)>1:
            return {'state':'unresolved','reason':f'Multiple {hook.upper()} base chains require ordering and NAT state interpretation',
                    'outcomes':['unknown'],'references':[]}
        memo={};reasons=set();references=[];uncertainty=set();steps=0
        def interface_match(value,wildcard,candidates):
            if isinstance(value,dict) and set(value)=={'set'}:value=value['set']
            patterns=value if isinstance(value,list) else [value]
            if len(patterns)>128 or any(not isinstance(p,str) or len(p)>256 or p.startswith('@') or wildcard in p[:-1] for p in patterns):return None,'unresolved'
            if candidates is None:return None,'interface'
            cache=(candidates,tuple(patterns),wildcard)
            if cache not in self.interface_cache:
                matches=[any(name.startswith(p[:-1]) if p.endswith(wildcard) else name==p for p in patterns) for name in candidates]
                self.interface_cache[cache]=True if matches and all(matches) else False if not any(matches) else None
            return self.interface_cache[cache],'interface'
        def address_match(value,source,rule):
            unknown=False
            if isinstance(value,str) and value.startswith('@'):
                sets=[s for s in data['sets'] if (s['family'],s['table'],s['name'])==(rule['family'],rule['table'],value[1:])]
                if not sets:return None,'unresolved'
                values=[n for s in sets for n in s['networks']];unknown=any(s['unsupported_elements'] for s in sets)
            else:
                if isinstance(value,list):return None,'unresolved'
                if isinstance(value,dict) and set(value)=={'set'}:
                    value=value['set']
                    if not isinstance(value,list):return None,'unresolved'
                values=value if isinstance(value,list) else [value]
                parsed=[network(v) for v in values];unknown=any(n is None for n in parsed);values=[n for n in parsed if n]
            nets=[ipaddress.ip_network(v) for v in values if ipaddress.ip_network(v).version==family]
            if source:
                if unknown:return None,'unresolved'
                if not nets:return False,None
                if source_address is not None:
                    return any(ipaddress.ip_address(source_address) in n for n in nets),None
                if any(n.prefixlen==0 for n in nets):return True,None
                return None,'source'
            if destination is None:return None,'unresolved'
            if any(ipaddress.ip_address(destination) in n for n in nets):return True,None
            return (None,'unresolved') if unknown else (False,None)
        def match(rule, current_marks=marks):
            values=[];causes=set()
            def add(value,cause='unresolved'):
                values.append(value)
                if value is None:causes.add(cause)
            for predicate in rule['matches']:
                negated=False
                if isinstance(predicate,str):
                    negated=predicate.startswith('! ');flag,_,value=predicate.removeprefix('! ').partition(' ')
                    if flag in {'-m','--comment','--reject-with'}:
                        if flag=='-m' and value in {'tcp','udp'}:add(protocol==value)
                        if flag=='-m' and value not in {'tcp','udp','conntrack','state','comment','multiport'}:add(None)
                        continue
                    if flag in {'-p','--protocol'}:result=value in {protocol,{'tcp':'6','udp':'17'}[protocol],'all','0'};cause=None
                    elif flag in {'--dport','--dports'}:
                        ranges=port_values(value);result=any(a<=port<=b for a,b in ranges) if ranges is not None and port is not None else None;cause='unresolved'
                    elif flag in {'--sport','--sports'}:
                        ranges=port_values(value)
                        result=any(a<=source_port<=b for a,b in ranges) if ranges is not None and source_port is not None else None
                        cause='source' if ranges is not None else 'unresolved'
                    elif flag in {'-s','--source','-d','--destination'}:result,cause=address_match(value,flag in {'-s','--source'},rule)
                    elif flag in {'-i','-o'}:
                        result,cause=interface_match(value,'+',interface if flag=='-i' else output_interface)
                    elif flag in {'--ctstate','--state'}:
                        states=set(value.upper().split(','));result=state.upper() in states if states<={'NEW','ESTABLISHED','RELATED','INVALID','UNTRACKED'} else None;cause='unresolved'
                    else:result=None;cause='unresolved'
                else:
                    left=predicate.get('left',{});op=predicate.get('op');value=predicate.get('right');result=None;cause='unresolved'
                    if not isinstance(left,dict):add(None);continue
                    payload=left.get('payload',{});meta=left.get('meta',{});ct=left.get('ct',{})
                    if op=='in' and isinstance(ct,dict):
                        if ct.get('key')=='status' and value in ('dnat',32,'snat',16):
                            add(translated if value in ('dnat',32) else source_translated)
                            continue
                        if ct.get('key')=='state':
                            add(connection_state(value,state,bitmask=True))
                            continue
                    if op not in ('==','!='):add(None);continue
                    negated=op=='!='
                    if mark_expression(left):
                        left_value = mark_value(left, current_marks)
                        right_value = mark_value(value, current_marks)
                        add(None if None in (left_value, right_value) else
                            (left_value != right_value if negated else left_value == right_value))
                        continue
                    if isinstance(payload,dict) and payload.get('protocol') in ('icmp','icmpv6','icmp6','igmp','sctp','dccp','udplite'):return False,set()
                    if isinstance(payload,dict) and isinstance(payload.get('protocol'),str) and payload['protocol'] in {'ip','ip6','tcp','udp'}:
                        spec=payload['protocol'];field=payload.get('field')
                        if spec in {'ip','ip6'} and family!=({'ip':4,'ip6':6}[spec]):return False,set()
                        if spec in {'tcp','udp'} and spec!=protocol:return False,set()
                        if field in ('saddr','daddr'):result,cause=address_match(value,field=='saddr',rule)
                        elif field=='dport':
                            ranges=port_values(value);result=any(a<=port<=b for a,b in ranges) if ranges is not None and port is not None else None
                        elif field=='sport':
                            ranges=port_values(value)
                            result=any(a<=source_port<=b for a,b in ranges) if ranges is not None and source_port is not None else None
                            cause='source' if ranges is not None else 'unresolved'
                        elif spec=='ip' and field=='protocol':result=protocol_test(value,{'tcp':6,'udp':17}[protocol])
                    elif isinstance(meta,dict) and meta.get('key')=='l4proto':
                        result=protocol_test(value,{'tcp':6,'udp':17}[protocol])
                    elif isinstance(meta,dict) and meta.get('key')=='nfproto':result=protocol_test(value,2 if family==4 else 10,family=True)
                    elif isinstance(meta,dict) and meta.get('key') in {'iifname','oifname'}:
                        result,cause=interface_match(value,'*',interface if meta['key']=='iifname' else output_interface)
                    elif isinstance(ct,dict) and ct.get('key')=='state':result=connection_state(value,state)
                add(not result if negated and result is not None else result,cause)
            if any(v is False for v in values):return False,set()
            return (None,causes) if any(v is None for v in values) else (True,set())
        if mark_bases is not None:
            def visit():
                nonlocal steps
                steps += 1
                self.remaining -= 1
                return steps <= 4096 and self.remaining >= 0
            values, status, note = run_mark_chains(chains, rules, mark_bases, marks, match, visit, hook)
            result = {'marks': values, 'mark_status': status, 'reason': note}
            self.cache[cache_key] = result
            return result
        if trace_filters:
            def visit():
                nonlocal steps
                steps += 1
                self.remaining -= 1
                return steps <= 4096 and self.remaining >= 0

            result = trace_filter_chains(chains, rules, bases, match, visit)
            self.cache[cache_key] = result
            return result
        def chain(key,active):
            nonlocal steps
            if key in memo:return memo[key]
            if key in active or len(active)>=24 or key not in chains:
                reasons.add('Missing, cyclic or too-deep chain path');return {'unknown'}
            outcome={'return'}
            for i,rule in reversed(rules.get(key,[])):
                steps+=1;self.remaining-=1
                if steps>4096 or self.remaining<0:reasons.add('Rule evaluation budget reached');return {'unknown'}
                matches,causes=match(rule)
                if matches is False:continue
                raw=rule['original'];opaque=False;conditional=False;actions=[]
                if isinstance(raw,dict):
                    for item in raw['expr']:
                        kind=next(iter(item))
                        if kind in {'accept','drop','reject','return','jump','goto'} or kind in {'dnat', 'redirect'} and hook in {'prerouting', 'output'} or kind in {'snat','masquerade'} and hook=='postrouting':
                            actions.append((kind,item[kind]))
                        elif kind in {'limit','quota'}:conditional=True;reasons.add('State-dependent nft predicate: '+kind)
                        elif kind not in {'match','counter','log','comment'}:opaque=True;reasons.add('Unsupported nft expression: '+kind)
                else:
                    tokens=shlex.split(raw);targets=[tokens[j+1] for j,v in enumerate(tokens[:-1]) if v in {'-j','--jump','-g','--goto'}]
                    actions=[(v,None) for v in rule['verdicts']]
                    actions+=[(v['type'],{'target':v['target']}) for v in rule['links']]
                    opaque=bool(targets and not actions and targets[0] not in {'LOG','NFLOG'})
                    conditional=bool(rule['unsupported'])
                    if opaque:reasons.add('Unsupported iptables target')
                if opaque or len(actions)>1:branch={'unknown'}
                elif not actions:continue
                else:
                    kind,body=actions[0]
                    if kind in {'drop','reject'}:branch={'drop'}
                    elif kind in {'accept','return'}:branch={kind}
                    elif kind in {'dnat','snat','masquerade','redirect'}:
                        address,port_argument=(destination,port) if kind=='dnat' else (
                            masquerade_ip if kind=='masquerade' else source_address,source_port)
                        if kind == 'redirect':
                            address, port_argument = redirect_ip, port
                        target=nat_target(kind,body,family,address,port_argument)
                        if target is None:
                            if kind == 'redirect' and redirect_ip is None:
                                reasons.add('REDIRECT requires a uniquely determined local ingress address.')
                            else:
                                reasons.add('Masquerade requires one usable egress address' if kind=='masquerade' and masquerade_ip is None
                                        else f'Unsupported dynamic, ranged or invalid {kind.upper()} target')
                        branch={target} if target is not None else {'unknown'}
                    else:
                        target=(key[0],key[1],body['target']);branch=chain(target,active|{key})
                        if kind=='jump' and 'return' in branch:branch=(branch-{'return'})|outcome
                if conditional:
                    matches=None;causes.add('unresolved')
                    if not isinstance(raw,dict):reasons.add('Unsupported iptables match options')
                if causes:uncertainty.update(causes)
                if len(references)>=16:references.pop(0)
                references.append({'source':name,'rule_index':i})
                outcome=branch if matches is True else branch|outcome
            memo[key]=outcome;return outcome
        results=[]
        for key in bases:
            values=chain(key,set());policy=str(chains[key]['policy']).lower()
            values=(values-{'return'})|({policy} if policy in {'accept','drop'} else {'unknown'}) if 'return' in values else values
            results.append(values)
        if evaluating_nat:
            result={'state':'evaluated','reason':'; '.join(sorted(reasons)),
                    'outcomes':sorted(results[0],key=str),'references':references}
            self.cache[cache_key]=result
            return result
        if any('unknown' in v for v in results):state='unresolved'
        elif any(v=={'drop'} for v in results):state='blocked'
        elif all(v=={'accept'} for v in results):state='allowed'
        else:state='source_dependent' if uncertainty=={'source'} else 'interface_dependent' if uncertainty=={'interface'} else 'conditional' if uncertainty and uncertainty<={'source','interface'} else 'unresolved'
        result={'state':state,'reason':{'allowed':f'All supported {hook.upper()} branches allow this packet',
            'blocked':f'A collected {hook.upper()} base chain blocks all supported branches',
            'source_dependent':'Source address determines conditional INPUT branches; inspect source rules/sets',
            'interface_dependent':'Incoming interface determines conditional INPUT branches; address assignment does not establish ingress',
            'conditional':'Source/interface predicates determine conditional INPUT branches; inspect their actual conditions',
            'unresolved':'; '.join(sorted(reasons)) or 'Conditions need an interface, address or unsupported match interpretation'}[state],
            'interpretation_notes':sorted(reasons),
            'outcomes':sorted(set().union(*results)),'references':references,'input_chains':[{'family':key[0],'table':key[1],'chain':key[2],'policy':chains[key]['policy']} for key in bases]}
        self.cache[cache_key]=result;return result

    def evaluate(self,row):
        backends=[]
        for name in ('nftables','iptables4' if row['family']==4 else 'iptables6'):
            if name not in self.snapshots:continue
            addresses=row['binding']['addresses']
            if row['binding']['kind']=='wildcard':addresses=[v for v in addresses if not ipaddress.ip_address(v['address']).is_loopback and not ipaddress.ip_address(v['address']).is_multicast]
            ingress=(self.loopbacks if row['binding']['kind']=='loopback' else self.ingress) or None
            flows=[(row['family'],row['protocol'],row['port'],v['address'],ingress) for v in addresses]
            if not flows or row['binding']['address_preview_capped']:
                destination=None if row['binding']['kind']=='wildcard' else row['local']['address'].split('%',1)[0]
                flows.append((row['family'],row['protocol'],row['port'],destination,ingress))
            try:values=[self.one(name,flow)|{'destination':flow[3],'candidate_ingress_interfaces':list(flow[4][:16]) if flow[4] else None,'ingress_preview_capped':bool(flow[4] and len(flow[4])>16)} for flow in flows]
            except (ValueError,KeyError,TypeError,IndexError,RecursionError):values=[{'state':'unresolved','reason':'Unsupported policy structure; no verdict inferred','references':[]}]
            states={v['state'] for v in values}
            state=next(iter(states)) if len(states)==1 else 'unresolved' if 'unresolved' in states else 'context_dependent'
            label={'allowed':'Allowed','blocked':'Blocked','source_dependent':'Source dependent','interface_dependent':'Interface dependent','conditional':'Source/interface dependent','context_dependent':'Address/interface dependent','unresolved':'Unresolved','unfiltered':'No INPUT chains'}[state]
            backends.append({'source':name,'state':state,'label':label,'scope':SCOPE,'flows':values[:8],'flow_preview_capped':len(values)>8})
        visible=backends
        legacy='iptables4' if row['family']==4 else 'iptables6'
        version=(self.sources[legacy+'_backend'].get('data') or {}).get('original','')
        if any(v['source']=='nftables' for v in backends) and '(nf_tables)' in version:visible=[v for v in backends if v['source']=='nftables']
        return {'scope':SCOPE,'backends':backends,'effective_sources':[backend['source'] for backend in visible],
            'summary':(visible[0]['label'] if len(visible)==1 else '; '.join(('nft' if v['source']=='nftables' else v['source'])+': '+v['label'] for v in visible)) or 'Unavailable',
            'coverage':'Only collected IP/inet INPUT policy is assessed. Unreadable/legacy views, ingress/prerouting/NAT, forwarding, return paths and Internet reachability are separate; overlapping nft compatibility views are not corroboration.'}
