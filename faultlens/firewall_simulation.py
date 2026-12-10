"""Compare in-memory nftables rule proposals for explicit hypothetical flows."""
import ipaddress
import json
import re

from .firewall_hairpin import hairpin_path, hairpin_return
from .firewall_marks import mark_number
from .firewall_rules import nft
from .firewall_routing import route_candidate
from .journal import bounded_structure, reject_constant, unique_object
from .linux import LinuxSources
from .port_policy import CONNECTION_STATES, InputPolicy

MAX_BYTES = 32768
MAX_EDITS = 24
MAX_FLOWS = 24
MAX_CONTEXTS = 512
DST_NAT_PRIORITY = -100
SRC_NAT_PRIORITY = 100
LABEL = re.compile(r'[A-Za-z0-9_. -]{1,64}')
INTERFACE = re.compile(r'[A-Za-z0-9_.:-]{1,15}')
SCOPE = 'New TCP or UDP flows at INPUT, forwarded flows, and locally initiated flows through OUTPUT and POSTROUTING, with optional tracked replies.'
FILTER_SCOPE = ('Assumed conntrack states for the supplied packet at the selected nftables hook. '
                'Use the addresses, ports and interfaces as seen at that hook. '
                'Actual sessions and the rest of the network path are unverified.')
LIMITS = [
    'The proposal exists only in memory. No firewall command applies it and no test packet is sent.',
    'INPUT cases supply the tuple at that hook. FORWARD cases supply the original tuple and use local route snapshots after address translation.',
    'A local route selects INPUT. Local OUTPUT delivery traverses modeled POSTROUTING and loopback ingress.',
    'Each NAT stage supports one IP/inet base chain and literal targets. Masquerade needs one usable captured address on the assumed egress interface.',
    'Replies require the same router and conntrack entry. A local route cannot establish that the remote reply reaches this router.',
    'Automatic source-port allocation is unknown. A translated port shown from a fixed rule is conditional on successful conntrack allocation.',
    'Marks are evaluated in supported PREROUTING, INPUT, FORWARD, OUTPUT and POSTROUTING chains. Initial packet marks are unspecified unless supplied.',
    'Modeled replies reuse a conntrack mark when the same conntrack entry is assumed. Only OUTPUT route chains can trigger modeled rerouting.',
    'Route candidates use captured policy rules. Unmodeled selectors, forwarding enablement, ingress filtering and remote paths remain unverified.',
    'Existing established sessions, application health and dynamic firewall state are outside the simulation.',
    'Legacy iptables is displayed separately when available. An nftables compatibility view is not a second policy.',
]


def shape(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() <= set(required) | set(optional):
        raise ValueError('Missing or unsupported simulation fields.')


def name(value, pattern=LABEL):
    if not isinstance(value, str) or not pattern.fullmatch(value) or not value.strip():
        raise ValueError('Invalid simulation name or interface.')
    return value


def integer(value, limit):
    if type(value) is not int or not 1 <= value <= limit:
        raise ValueError('Invalid simulation port or rule handle.')
    return value


def literal_mark(value):
    mark = mark_number(value)
    if mark is None:
        raise ValueError('Use an unsigned 32-bit mark in decimal or hexadecimal.')
    return mark


def address(value, network=False):
    if not isinstance(value, str) or not value or len(value) > 64 or '%' in value:
        raise ValueError('Use a numeric address or CIDR without an interface suffix.')
    return ipaddress.ip_network(value, strict=True) if network else ipaddress.ip_address(value)


def protocol(value):
    if value not in ('tcp', 'udp'):
        raise ValueError('Simulation protocol must be tcp or udp.')
    return value


def normalize_flow(value):
    shape(value, ('name', 'destination', 'protocol', 'port'),
          ('source', 'source_port', 'interface', 'path', 'egress_interface', 'return_path',
           'mark', 'reply_mark', 'backend_routing', 'layer2'))
    path = value.get('path','input')
    return_path = value.get('return_path','unknown')
    if (path not in ('input', 'forward', 'output') or return_path not in ('unknown', 'same-router')
            or path != 'forward' and 'egress_interface' in value
            or path == 'input' and 'return_path' in value):
        raise ValueError('Choose input, forward or output. Explicit egress is supported for forward flows only.')
    if path == 'output' and 'source' not in value:
        raise ValueError('A locally initiated flow requires a numeric local source address.')
    destination = address(value['destination'])
    source = address(value['source']) if 'source' in value else None
    if source is not None and source.version != destination.version:
        raise ValueError('Flow addresses must use the same IP family.')
    backend = {}
    if 'layer2' in value:
        from .network_context import ethernet_address

        layer2 = value['layer2']
        shape(layer2, (), ('client_mac', 'backend_mac', 'client_tag', 'backend_tag'))
        if path != 'forward' or source is None or not layer2:
            raise ValueError('Link-layer evidence requires a forwarded flow and a client IP.')
        macs = {key: ethernet_address(layer2[key]) for key in ('client_mac', 'backend_mac') if key in layer2}
        if any(mac is None for mac in macs.values()):
            raise ValueError('Link-layer evidence requires unicast MAC addresses when supplied.')
        tags = {key: layer2[key] for key in ('client_tag', 'backend_tag') if key in layer2}
        if any(tag != 'untagged' and (type(tag) is not int or not 1 <= tag <= 4094) for tag in tags.values()):
            raise ValueError('VLAN framing must be untagged or an integer VLAN ID between 1 and 4094.')
        backend['layer2'] = {**macs, **tags}
    if 'backend_routing' in value:
        if path != 'forward' or source is None:
            raise ValueError('Backend routing requires a forwarded flow with a numeric client address.')
        backend['backend_routing'] = normalize_backend_routing(value['backend_routing'], destination.version)
    return {'name': name(value['name']), 'destination': str(destination),
            'source': str(source) if source is not None else None,
            'source_port': integer(value['source_port'], 65535) if 'source_port' in value else None,
            'interface': name(value['interface'], INTERFACE) if 'interface' in value else None,
            'protocol': protocol(value['protocol']), 'port': integer(value['port'], 65535),
            'family': destination.version, 'path': path, 'return_path': return_path,
            'mark': literal_mark(value['mark']) if 'mark' in value else None,
            'reply_mark': literal_mark(value['reply_mark']) if 'reply_mark' in value else None,
            'egress_interface': name(value['egress_interface'], INTERFACE) if 'egress_interface' in value else None,
            **backend}


def normalize_backend_routing(value, family):
    from .network_context import ethernet_address, neighbors, routes, routing_rules

    shape(value, ('address', 'routes'), ('rules', 'mark', 'neighbors', 'client_mac'))
    backend = address(value['address'])
    if backend.version != family:
        raise ValueError('The backend route snapshot must use the same IP family as the flow.')
    try:
        snapshot = {'address': str(backend), 'routes': routes(json.dumps(value['routes']), family)}
        if 'rules' in value:
            snapshot['rules'] = routing_rules(json.dumps(value['rules']))
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
        raise ValueError('Backend routes and rules must contain bounded iproute2 JSON arrays.') from error
    if 'neighbors' in value:
        try:
            snapshot['neighbors'] = neighbors(json.dumps(value['neighbors']), family)
        except (ValueError, TypeError, KeyError, RecursionError) as error:
            raise ValueError('Backend neighbors must contain a bounded iproute2 JSON array.') from error
    if 'client_mac' in value:
        client_mac = ethernet_address(value['client_mac'])
        if client_mac is None:
            raise ValueError('Client MAC must be a unicast Ethernet address.')
        snapshot['client_mac'] = client_mac
    if 'mark' in value:
        snapshot['mark'] = literal_mark(value['mark'])
    return snapshot


def normalize_rule(value, family):
    shape(value, ('verdict', 'protocol', 'port'),
          ('source', 'destination', 'source_port', 'interface', 'egress_interface', 'to', 'mark', 'states'))
    verdict = value['verdict']
    marking = verdict in ('set_mark', 'set_ct_mark')
    if marking != ('mark' in value):
        raise ValueError('Only set_mark and set_ct_mark require a mark value.')
    if (verdict not in ('accept','drop','reject','dnat','snat','masquerade','redirect','set_mark','set_ct_mark')
            or verdict in ('dnat','snat') and 'to' not in value
            or 'to' in value and verdict not in ('dnat','snat','masquerade','redirect')):
        raise ValueError('Use a supported filter, NAT or mark action with the permitted fields.')
    transport = protocol(value['protocol'])
    expressions = []
    for key, field in (('source', 'saddr'), ('destination', 'daddr')):
        if key in value:
            network = address(value[key], network=True)
            payload = 'ip' if network.version == 4 else 'ip6'
            if family not in (payload, 'inet'):
                raise ValueError('Proposed address and chain IP families differ.')
            expressions.append(match({'payload': {'protocol': payload, 'field': field}}, str(network)))
    address_families = {item['match']['left']['payload']['protocol'] for item in expressions}
    if len(address_families) > 1:
        raise ValueError('Proposed addresses must use the same IP family.')
    if 'interface' in value:
        expressions.append(match({'meta': {'key': 'iifname'}}, name(value['interface'], INTERFACE)))
    if 'egress_interface' in value:
        expressions.append(match({'meta': {'key': 'oifname'}}, name(value['egress_interface'], INTERFACE)))
    if 'source_port' in value:
        expressions.append(match({'payload': {'protocol': transport, 'field': 'sport'}},
                                 integer(value['source_port'], 65535)))
    target = None
    if verdict in ('dnat','snat','masquerade','redirect'):
        translation = value.get('to',{})
        shape(translation, (), ('port',) if verdict in ('masquerade','redirect') else ('address','port'))
        if not translation and verdict in ('dnat','snat'):
            raise ValueError('DNAT and SNAT require a literal address or port.')
        target = {}
        if 'address' in translation:
            destination = address(translation['address'])
            payload = 'ip' if destination.version==4 else 'ip6'
            if family not in (payload,'inet') or address_families - {payload}:
                raise ValueError('NAT target and match IP families differ.')
            target['addr'] = str(destination)
            if family=='inet':
                target['family'] = payload
                expressions.append(match({'meta': {'key': 'nfproto'}}, 'ipv4' if payload=='ip' else 'ipv6'))
        if 'port' in translation:
            target['port'] = integer(translation['port'],65535)
    action = {verdict: target}
    if marking:
        references = {'packet': {'meta': {'key': 'mark'}}, 'conntrack': {'ct': {'key': 'mark'}}}
        mark = value['mark']
        operand = references[mark] if isinstance(mark, str) and mark in references else literal_mark(mark)
        key = 'meta' if verdict == 'set_mark' else 'ct'
        action = {'mangle': {'key': {key: {'key': 'mark'}}, 'value': operand}}
    expressions.append(match({'payload': {'protocol': transport, 'field': 'dport'}}, integer(value['port'], 65535)))
    if 'states' in value:
        states = value['states']
        if (verdict not in ('accept', 'drop', 'reject') or not isinstance(states, list)
                or not 1 <= len(states) <= len(CONNECTION_STATES)
                or any(not isinstance(state, str) or state not in CONNECTION_STATES for state in states)
                or len(set(states)) != len(states)):
            raise ValueError('Use distinct conntrack states on a filter verdict.')
        expressions.append({'match': {'op': 'in', 'left': {'ct': {'key': 'state'}}, 'right': {'set': states}}})
    expressions.append(action)
    return expressions


def match(left, right):
    return {'match': {'op': '==', 'left': left, 'right': right}}


def normalize_edit(value):
    shape(value, ('op', 'family', 'table', 'chain'), ('handle', 'before', 'rule'))
    op, family = value['op'], value['family']
    if op not in ('insert', 'replace', 'delete') or family not in ('ip', 'ip6', 'inet'):
        raise ValueError('Use insert, replace or delete on an IP or inet chain.')
    allowed = {'insert': {'before', 'rule'}, 'replace': {'handle', 'rule'}, 'delete': {'handle'}}
    required = {'insert': {'rule'}, 'replace': {'handle', 'rule'}, 'delete': {'handle'}}
    keys = value.keys() - {'op', 'family', 'table', 'chain'}
    if not required[op] <= keys <= allowed[op]:
        raise ValueError('Invalid rule or handle fields for this proposal operation.')
    return {'op': op, 'family': family, 'table': name(value['table']), 'chain': name(value['chain']),
            'handle': integer(value['handle'], 2**64-1) if 'handle' in value else None,
            'before': integer(value['before'], 2**64-1) if 'before' in value else None,
            'expr': normalize_rule(value['rule'], family) if op != 'delete' else None}


def read_proposal(path):
    try:
        raw = LinuxSources().read(path, MAX_BYTES)
    except (OSError, ValueError) as error:
        raise ValueError('Proposal must be a readable regular file of at most 32 KiB.') from error
    try:
        value = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
        bounded_structure(value)
    except (ValueError, RecursionError) as error:
        raise ValueError('Proposal must contain bounded JSON with unique fields.') from error
    return value


def edits_on_copy(source, edits):
    snapshot = source['data']
    rules = list(snapshot['rules'])
    for edit in edits:
        target = edit['family'], edit['table'], edit['chain']
        chains = [chain for chain in snapshot['chains'] if
                  (chain['family'], chain['table'], chain['name']) == target]
        if len(chains) != 1:
            raise ValueError('A proposal targets a missing or ambiguous nftables chain.')
        hook, chain_type = chains[0]['hook'], chains[0]['original'].get('type')
        allowed = {
            ('prerouting', 'nat'): {'dnat', 'redirect'}, ('output', 'nat'): {'dnat', 'redirect'},
            ('postrouting', 'nat'): {'snat', 'masquerade'},
            ('prerouting', 'filter'): {'mangle'}, ('postrouting', 'filter'): {'mangle'},
            ('output', 'filter'): {'mangle', 'accept', 'drop', 'reject'},
            ('output', 'route'): {'mangle', 'accept', 'drop', 'reject'},
            ('input', 'filter'): {'accept', 'drop', 'reject', 'mangle'},
            ('forward', 'filter'): {'accept', 'drop', 'reject', 'mangle'},
        }
        if (hook, chain_type) not in allowed:
            raise ValueError('The proposal targets a chain outside the simulation.')
        if edit['expr'] is not None:
            action = next(iter(edit['expr'][-1]))
            if action not in allowed[hook, chain_type]:
                raise ValueError('The action is unsupported in the selected hook and chain type.')
            if hook not in {'forward', 'postrouting', 'output'} and any(
                    item.get('match', {}).get('left', {}).get('meta', {}).get('key') == 'oifname'
                    for item in edit['expr']):
                raise ValueError('An egress match requires FORWARD, POSTROUTING or OUTPUT.')
        indices = [index for index, rule in enumerate(rules)
                   if (rule['family'], rule['table'], rule['chain']) == target]
        handle = edit['before'] if edit['op'] == 'insert' else edit['handle']
        if handle is not None:
            matches = [index for index in indices
                       if type(rules[index]['handle']) is int and rules[index]['handle'] == handle]
            if len(matches) != 1:
                raise ValueError('A proposal handle is absent or ambiguous in its chain.')
            position = matches[0]
        else:
            position = indices[-1]+1 if indices else len(rules)
        if edit['op'] == 'delete':
            rules.pop(position)
        else:
            raw = {'family': target[0], 'table': target[1], 'chain': target[2],
                   'expr': edit['expr'], 'handle': edit['handle']}
            rule = nft(json.dumps({'nftables': [{'rule': raw}]}))['rules'][0]
            if edit['op'] == 'insert':
                rules.insert(position, rule)
            else:
                rules[position] = rule
    return {**source, 'data': {**snapshot, 'rules': rules}}


def conservative_nft(source, family, hook='input', *, established_input=False):
    """Detect snapshot constructs that the shared INPUT evaluator excludes."""
    if source['state'] != 'available':
        return 'nftables snapshot unavailable.'
    data = source['data']
    if data['unsupported_objects']:
        return 'Snapshot contains unsupported nftables objects.'
    families = {'inet', 'ip' if family == 4 else 'ip6'}
    types = {'filter'}
    if hook in ('prerouting', 'postrouting', 'output') or hook == 'input' and established_input:
        types.add('nat')
    if hook == 'output':
        types.add('route')
    for chain in data['chains']:
        if chain['family'] not in families or chain['hook'] != hook:
            continue
        kind = chain['original'].get('type')
        if not isinstance(kind, str) or kind not in types:
            return f'A captured {hook.upper()} base chain has an unsupported type.'
        priority = chain.get('priority')
        if kind == 'nat' and (type(priority) is not int or priority <= -200):
            return f'{hook.upper()} NAT priority relative to connection tracking is unresolved.'
    for item in data['original']['nftables']:
        table = item.get('table')
        if table and table['family'] in families and table.get('flags'):
            return 'An nftables table has flags outside the simulated model.'
    # The evaluator assumes any repeated named-set observations contribute elements.
    # Timed or dynamic sets can change between capture and evaluation.
    identities = set()
    for item in data['sets']:
        if item['family'] not in families:
            continue
        identity = item['family'], item['table'], item['name']
        raw = item['original']
        flags=raw.get('flags',[])
        if (identity in identities or not isinstance(flags,list)
                or any(flag not in ('interval','constant') for flag in flags) or 'timeout' in raw):
            return 'Captured sets contain dynamic or ambiguous membership.'
        identities.add(identity)
    return None


def verdict(engine, backend, flow, gap=None, *, translated=None, source_translated=None, state='new'):
    if gap or backend not in engine.snapshots:
        return {'verdict': 'Unknown', 'reason': gap or 'Policy source unavailable.'}
    context = (flow['family'], flow['protocol'], flow['port'], flow['destination'],
               (flow['interface'],) if flow['interface'] else None)
    try:
        output = (flow['egress_interface'],) if flow['egress_interface'] else None
        answer = engine.one(backend, context, source_address=flow['source'], source_port=flow['source_port'],
                            hook=flow['path'], output_interface=output, translated=translated,
                            source_translated=source_translated,state=state,
                            marks=flow.get('marks', (None, None)))
    except (ValueError, KeyError, TypeError, IndexError, RecursionError):
        return {'verdict': 'Unknown', 'reason': 'Unsupported policy structure.'}
    states = {'allowed': 'Allowed', 'blocked': 'Blocked', 'unfiltered': f"No {flow['path'].upper()} chains"}
    return {'verdict': states.get(answer['state'], 'Unknown'), 'reason': answer['reason'],
            'possible_outcomes': answer['outcomes']}


def redirect_target(sources, flow, hook):
    family = flow['family']
    if hook == 'output':
        return '127.0.0.1' if family == 4 else '::1'
    if hook != 'prerouting' or flow['interface'] is None:
        return None
    captured = sources.get('addresses', {})
    if captured.get('state') != 'available':
        return None
    original = ipaddress.ip_address(flow['destination'])
    if family == 6 and (original.is_multicast or original.is_unspecified or original.ipv4_mapped):
        return None
    candidates = set()
    for row in captured['data']['rows']:
        if row['ifname'] != flow['interface']:
            continue
        for item in row.get('addr_info', ()):
            endpoint = ipaddress.ip_address(item['local'])
            if endpoint.version != family:
                continue
            if family == 6:
                flags = set(item.get('flags', ()))
                tentative = 'tentative' in flags or item.get('tentative')
                optimistic = 'optimistic' in flags or item.get('optimistic') is True
                if (endpoint.ipv4_mapped or tentative and not optimistic
                        or original.is_link_local and not endpoint.is_link_local
                        or original.is_site_local and not endpoint.is_site_local
                        or original.is_loopback and not endpoint.is_loopback):
                    continue
            candidates.add(str(endpoint))
    # Route/address dumps are not evidence of kernel address-list ordering.
    if len(candidates) == 1:
        target = ipaddress.ip_address(next(iter(candidates)))
        if not target.is_multicast and not target.is_unspecified:
            return str(target)
    return None


def nat_stage(engine, source, flow, hook, *, translated=None, masquerade_ip=None):
    gap = conservative_nft(source,flow['family'],hook)
    if gap:
        return {'state':'Unknown','reason':gap}
    context = (flow['family'],flow['protocol'],flow['port'],flow['destination'],
               (flow['interface'],) if flow['interface'] else None)
    egress = (flow['egress_interface'],) if flow['egress_interface'] else None
    try:
        result = engine.one('nftables',context,hook=hook,output_interface=egress,translated=translated,
                            masquerade_ip=masquerade_ip,redirect_ip=redirect_target(engine.sources, flow, hook),source_address=flow['source'],source_port=flow['source_port'],
                            marks=flow.get('marks', (None, None)),nat_only=True)
    except (ValueError, KeyError, TypeError, IndexError, RecursionError):
        return {'state':'Unknown','reason':f'Unsupported {hook.upper()} policy structure.'}
    outcomes = result['outcomes']
    if outcomes==['drop']:
        return {'state':'Blocked','reason':f'{hook.upper()} blocks this packet.'}
    key,port_key=('destination','port') if hook in ('prerouting', 'output') else ('source','source_port')
    if len(outcomes)!=1 or outcomes==['unknown']:
        candidates = [{key:item[1],'port':item[2]} for item in outcomes if isinstance(item,tuple)]
        return {'state':'Unknown','reason':result['reason'] or f'Multiple possible {hook.upper()} outcomes.',
                'candidates':candidates}
    action = outcomes[0]
    if isinstance(action,tuple):
        return {'state':action[0].upper(),key:action[1],'port':action[2]}
    return {'state':'Unchanged',key:flow[key],'port':flow[port_key]}


def chain_key(chain):
    return chain['family'], chain['table'], chain['name']


def hook_chains(source, family, hook):
    families = {'inet', 'ip' if family == 4 else 'ip6'}
    return [chain for chain in (source.get('data') or {}).get('chains', ())
            if chain['family'] in families and chain['hook'] == hook]


def ordered_filters(source, family, hook, boundary=None, *, established_input=False):
    gap = conservative_nft(source, family, hook, established_input=established_input)
    if gap:
        return [], gap
    chains = [chain for chain in hook_chains(source, family, hook) if chain['original'].get('type') != 'nat']
    priorities = [chain['priority'] for chain in chains]
    if (any(type(priority) is not int or priority == boundary or
            (hook in ('prerouting', 'output') and priority <= -200) for priority in priorities)
            or len(set(priorities)) != len(priorities)):
        return [], f'{hook.upper()} ordering relative to conntrack, NAT or another filter is uncertain.'
    return sorted(chains, key=lambda chain: chain['priority']), None


def mark_stages(source, family, hook='prerouting'):
    boundary = DST_NAT_PRIORITY if hook == 'prerouting' else SRC_NAT_PRIORITY
    ordered, gap = ordered_filters(source, family, hook, boundary)
    before = tuple(chain_key(chain) for chain in ordered if chain['priority'] < boundary)
    after = tuple(chain_key(chain) for chain in ordered if chain['priority'] > boundary)
    return before, after, gap


def mark_stage(engine, flow, marks, bases, *, hook='prerouting', state='new', translated=False,
               source_translated=False):
    if not bases:
        return marks, 'Evaluated', ''
    ingress = () if hook in ('output', 'postrouting') else (
        (flow['interface'],) if flow['interface'] else None)
    context = (flow['family'], flow['protocol'], flow['port'], flow['destination'], ingress)
    try:
        egress = flow['egress_interface']
        result = engine.one('nftables', context, hook=hook, mark_bases=bases, marks=marks,
                            output_interface=(egress,) if egress else None,
                            source_address=flow['source'], source_port=flow['source_port'],
                            state=state, translated=translated, source_translated=source_translated)
        return result.get('marks', (None, None)), result.get('mark_status', 'Unknown'), result['reason']
    except (ValueError, KeyError, TypeError, IndexError, RecursionError):
        return (None, None), 'Unknown', f'{hook.upper()} marking could not be evaluated.'


def filter_with_marks(engine, source, packet, hook, *, state='new', translated=False, source_translated=False):
    marks = packet['marks']
    family = packet['family']
    gap = conservative_nft(source, family, hook)
    bases = hook_chains(source, family, hook)
    if gap or not engine.has_mark_writes(tuple(map(chain_key, bases))):
        return verdict(engine, 'nftables', packet, gap, translated=translated,
                       source_translated=source_translated, state=state), marks, None
    chains, gap = ordered_filters(source, family, hook)
    if gap:
        values, status, note = (None, None), 'Unknown', gap
    else:
        values, status, note = mark_stage(engine, packet, marks, tuple(map(chain_key, chains)), hook=hook,
                                          state=state, translated=translated, source_translated=source_translated)
    decision = {'verdict': 'Allowed' if status == 'Evaluated' else status,
                'reason': note or f'Ordered {hook.upper()} filters allow this packet.'}
    return decision, values, mark_view({}, values, note)


def postroute_filters(engine, packet, marks, bases, *, state='new', translated=False, source_translated=False):
    values, status, note = mark_stage(engine, packet, marks, bases, hook='postrouting', state=state,
                                      translated=translated, source_translated=source_translated)
    return values, status, mark_view({}, values, note)


def legacy_marking(engine, family):
    backend = f'iptables{family}'
    source = engine.sources.get(backend + '_backend', {})
    version = (source.get('data') or {}).get('original', '')
    snapshot = engine.snapshots.get(backend)
    return ('(legacy)' in version and snapshot is not None and
            any(re.search(r'(?:^|\s)(?:-j|--jump) (?:MARK|CONNMARK|HMARK)(?:\s|$)',
                          rule['original']) for rule in snapshot[0]['rules']))


def mark_view(route, marks, note=''):
    packet_mark, conntrack_mark = marks
    return {**route, 'packet_mark': packet_mark, 'conntrack_mark': conntrack_mark, 'mark_reason': note}


def client_route(sources, flow, *, source, source_port, ingress, marks=(None, None), note=''):
    reverse = {**flow, 'source': source, 'source_port': source_port, 'interface': ingress,
               'destination': flow['source'], 'port': flow['source_port'], 'mark': marks[0]}
    route = mark_view(route_candidate(sources, reverse), marks, note)
    if route['state'] == 'Candidate':
        ingress = flow['interface']
        if ingress and route['interface'] != ingress:
            route['reason'] += f' Possible asymmetry: reply egress differs from request ingress {ingress}.'
            route['asymmetry'] = 'Possible'
        elif not ingress:
            route['reason'] += ' Request ingress is unspecified, so interface symmetry is unknown.'
    return route


def reply(engine, source, flow, request, destination_nat, source_nat, local_addresses, route, mark_status):
    arrival={'source':request['destination'],'source_port':request['port'],
             'destination':request['postrouting']['source'],'port':request['postrouting']['port']}
    unknown={'verdict':'Unknown','wire_arrival':arrival}
    if flow['return_path']!='same-router':
        return {**unknown,'reason':'The reply route and conntrack association are unspecified.'}
    if flow['source'] is None or flow['source_port'] is None:
        return {**unknown,'reason':'A numeric original source address and port are required for the reply tuple.'}
    client=ipaddress.ip_address(flow['source'])
    if flow['source'] in local_addresses or client.is_loopback or client.is_multicast or client.is_unspecified:
        return {**unknown,'reason':'The restored reply destination conflicts with the assumed FORWARD path.'}
    if mark_status != 'Evaluated':
        return {**unknown, 'verdict': mark_status, 'reason': route['mark_reason']}
    if route['state'] in {'Blocked', 'Local'}:
        return {**unknown,'verdict':'Blocked' if route['state']=='Blocked' else 'Unknown',
                'reason':route['reason']}
    reverse = {**request,'source':request['destination'],'source_port':request['port'],
               'destination':flow['source'],'port':flow['source_port'],
               'interface':request['egress_interface'],
               'egress_interface':route.get('interface'),
               'marks':(route['packet_mark'], route['conntrack_mark'])}
    filtered, marks, forward_marks = filter_with_marks(
        engine, source, reverse, 'forward', state='established',
        translated=destination_nat, source_translated=source_nat)
    result = {**filtered, 'conditional': True, 'wire_arrival': arrival,
              'forward_tuple': {key: reverse[key] for key in ('source', 'source_port', 'destination', 'port')},
              'wire_departure': None}
    if forward_marks is not None:
        result['after_forward'] = forward_marks
    if filtered['verdict'] not in {'Allowed', 'No FORWARD chains'}:
        return result
    departed = {**reverse, 'source': flow['destination'], 'source_port': flow['port']}
    final, status, trace = established_postrouting(
        engine, source, reverse, departed, marks, translated=destination_nat, source_translated=source_nat)
    result.update(trace)
    if status != 'Evaluated':
        result.update(verdict=status, reason=final['mark_reason'])
        return result
    result['wire_departure'] = {key: departed[key] for key in ('source', 'source_port', 'destination', 'port')}
    return result


def established_postrouting(engine, source, arrival, departed, marks, *, translated=False, source_translated=False):
    before, after, gap = mark_stages(source, arrival['family'], 'postrouting')
    if gap:
        return mark_view({}, (None, None), gap), 'Unknown', {}
    trace = {}
    for packet, bases, label in ((arrival, before, 'before_source_translation'),
                                 (departed, after, 'after_postrouting')):
        if not bases:
            continue
        marks, status, view = postroute_filters(
            engine, packet, marks, bases, state='established', translated=translated,
            source_translated=source_translated)
        trace[label] = view
        if status != 'Evaluated':
            return view, status, trace
    return mark_view({}, marks), 'Evaluated', trace


def reply_marks(engine, source, flow, request, postrouting, destination_nat, *, ingress):
    conntrack = request['marks'][1] if flow['return_path'] == 'same-router' else None
    legacy = legacy_marking(engine, flow['family'])
    marks = (None, None) if legacy else (flow['reply_mark'], conntrack)
    family = flow['family']
    before, after, gap = mark_stages(source, family)
    if gap:
        return (None, None), 'Unknown', gap
    arrival = {**flow, 'source': request['destination'], 'source_port': request['port'],
               'destination': postrouting['source'], 'port': postrouting['port'],
               'interface': ingress}
    state = 'established' if flow['return_path'] == 'same-router' else None
    if state is None and (before or after):
        return (None, None), 'Unknown', 'Reply marking depends on the assumed conntrack association.'
    source_nat = postrouting['state'] != 'Unchanged'
    marks, status, note = mark_stage(engine, arrival, marks, before, state=state,
                                     translated=destination_nat, source_translated=source_nat)
    if status != 'Evaluated':
        return marks, status, note
    restored = {**arrival, 'destination': flow['source'], 'port': flow['source_port']}
    marks, status, later = mark_stage(engine, restored, marks, after, state=state,
                                      translated=destination_nat, source_translated=source_nat)
    if legacy and status == 'Evaluated':
        return (None, None), status, 'Independent legacy marking is outside the model.'
    return marks, status, ' '.join(filter(None, (note, later)))


def outbound_postrouting(engine, source, packet, marks, egress_addresses, *, translated=False):
    family = packet['family']
    legacy = legacy_marking(engine, family)
    before, after, gap = mark_stages(source, family, 'postrouting')
    result = {}
    if gap:
        return {'verdict': 'Unknown', 'reason': gap, 'after_postrouting': mark_view({}, (None, None), gap)}, (None, None)
    if before:
        marks, status, view = postroute_filters(engine, packet, marks, before, translated=translated)
        result['before_source_translation'] = view
        if status != 'Evaluated':
            return {**result, 'verdict': status, 'reason': view['mark_reason']}, marks
    if legacy:
        marks = (None, None)
    egress = egress_addresses.get((packet['egress_interface'], family), set())
    masquerade_ip = next(iter(egress)) if len(egress) == 1 else None
    post = nat_stage(engine, source, {**packet, 'marks': marks}, 'postrouting',
                     translated=translated, masquerade_ip=masquerade_ip)
    result['postrouting'] = post
    if post['state'] in {'Blocked', 'Unknown'}:
        return {**result, 'verdict': post['state'], 'reason': post['reason']}, marks
    if after:
        departure = {**packet, 'source': post['source'], 'source_port': post['port']}
        marks, status, view = postroute_filters(engine, departure, marks, after, translated=translated,
                                                source_translated=post['state'] != 'Unchanged')
        result['after_postrouting'] = view
        if status != 'Evaluated':
            return {**result, 'verdict': status, 'reason': view['mark_reason']}, marks
    return {**result, 'verdict': 'Allowed', 'reason': 'Modeled POSTROUTING allows the packet.'}, (
        (None, None) if legacy else marks)


def forward(engine, source, flow, local_addresses, egress_addresses, sources):
    family = flow['family']
    before, after, gap = mark_stages(source, family)
    legacy = legacy_marking(engine, family)
    marks = (None, None) if legacy else (flow['mark'], 0)
    status, note = 'Unknown', gap
    if gap:
        marks = (None, None)
    else:
        marks, status, note = mark_stage(engine, flow, marks, before)
    translation = (nat_stage(engine, source, {**flow, 'marks': (None, None) if legacy else marks}, 'prerouting')
                   if status == 'Evaluated' else {'state': status, 'reason': note})
    if translation['state'] in {'Blocked','Unknown'}:
        return_route = client_route(sources, flow, source=None, source_port=None, ingress=None)
        if translation['state']=='Blocked':
            translation['state']='Blocked before FORWARD'
        route = mark_view({'state': 'Unknown', 'destination': None,
                           'reason': 'The packet did not reach a resolved route lookup.'}, marks, note)
        return {'verdict':'Blocked' if translation['state']=='Blocked before FORWARD' else 'Unknown',
                'reason':translation['reason'],'translation':translation,
                'route':route, 'return_route':return_route,
                'return':{'verdict':'Not evaluated','reason':'A forwarded outbound packet was not established by the model.'}}
    destination,port = translation['destination'],translation['port']
    endpoint = ipaddress.ip_address(destination)
    request = {**flow, 'destination': destination, 'port': port}
    translated = (destination, port) != (flow['destination'], flow['port'])
    marks, status, later = mark_stage(engine, request, marks, after, translated=translated)
    note = ' '.join(filter(None, (note, later)))
    if legacy and status == 'Evaluated':
        marks = (None, None)
        note = 'Independent legacy marking is outside the model.'
    request.update(mark=marks[0], marks=marks)
    if status == 'Evaluated':
        route = route_candidate(sources, request)
    else:
        route = {'state': 'Unknown', 'destination': destination, 'reason': 'PREROUTING did not establish a route lookup.'}
    route = mark_view(route, marks, note)
    assumed = flow['egress_interface']
    if assumed and route.get('interface') and route['interface'] != assumed:
        route['reason'] += f' The explicit egress {assumed} overrides this candidate for firewall evaluation.'
        route['state'] = 'Conflict'
    elif assumed and route['state'] == 'Unknown':
        route['reason'] += f' Firewall evaluation uses the explicit egress {assumed}.'
    request['egress_interface'] = assumed or route.get('interface')
    return_route = client_route(sources, flow, source=destination, source_port=port,
                                ingress=request['egress_interface'])
    routing = {'route': route, 'return_route': return_route, 'translation': translation}
    if status != 'Evaluated':
        return {**routing, 'verdict': status, 'reason': note,
                'return': {'verdict': 'Not evaluated', 'reason': route['reason']}}
    if route.get('route_type') == 'local':
        if endpoint.is_loopback and flow['interface'] != 'lo':
            return {**routing, 'verdict': 'Unknown',
                    'reason': 'Loopback delivery from this ingress depends on host ingress settings.',
                    'return': {'verdict': 'Not evaluated', 'reason': 'Local delivery is uncertain.'}}
        served = serve_locally(engine, source, sources, flow, request, route,
                               translated=translated, loopback=False)
        return {**routing, **served, 'return_route': served['return'].get('route')}
    if translation['state'] == 'REDIRECT':
        return {**routing, 'verdict': 'Blocked' if route['state'] == 'Blocked' else 'Unknown',
                'reason': 'REDIRECT did not establish a local delivery route. ' + route['reason'],
                'return': {'verdict': 'Not evaluated', 'reason': 'Local delivery was not established.'}}
    if destination in local_addresses or endpoint.is_loopback or endpoint.is_multicast or endpoint.is_unspecified:
        return {'verdict':'Unknown','reason':'The resulting destination conflicts with the selected FORWARD path.',
                **routing,
                'return':{'verdict':'Not evaluated','reason':'The selected path conflicts with the destination.'}}
    if route['state'] in {'Blocked', 'Local'}:
        return {**routing,'verdict':'Blocked' if route['state']=='Blocked' else 'Unknown','reason':route['reason'],
                'return':{'verdict':'Not evaluated','reason':'Routing did not establish a forwarded request.'}}
    hairpin = hairpin_path(sources, flow, request, route) if translation['state'] == 'DNAT' else None
    if hairpin is not None:
        routing['hairpin'] = hairpin
    filtered, marks, forward_marks = filter_with_marks(engine, source, request, 'forward', translated=translated)
    result = {**filtered, **routing, 'forward_verdict': filtered,
              'return': {'verdict': 'Not evaluated', 'reason': 'An allowed outbound packet was not established by the model.'}}
    if forward_marks is not None:
        result['after_forward'] = forward_marks
    if filtered['verdict'] not in {'Allowed','No FORWARD chains'}:
        return result
    post, marks = outbound_postrouting(engine, source, request, marks, egress_addresses, translated=translated)
    result.update(post)
    if hairpin is not None:
        result['hairpin'] = hairpin_return(sources, flow, request, route,
                                           post.get('postrouting') if post['verdict'] == 'Allowed' else None,
                                           hairpin)
    if post['verdict'] != 'Allowed':
        return result
    result.update(filtered)
    backend_reply = result.get('hairpin', {}).get('reply', {})
    if backend_reply.get('state') in ('Direct to client', 'Blocked at backend', 'Local to backend'):
        result.pop('return_route', None)
        result['return'] = {
            'verdict': 'Blocked' if backend_reply['state'] == 'Blocked at backend' else 'Not evaluated',
            'reason': backend_reply['reason'],
            'conditional': backend_reply['standard_rules_assumed'],
        }
        return result
    request['marks'] = marks
    postrouting = post['postrouting']
    source_nat = postrouting['state']!='Unchanged'
    reverse_marks, mark_status, mark_note = reply_marks(
        engine, source, flow, request, postrouting, translated, ingress=request['egress_interface'])
    return_route = client_route(sources, flow, source=destination, source_port=port,
                                ingress=request['egress_interface'], marks=reverse_marks, note=mark_note)
    if mark_status == 'Blocked':
        return_route = mark_view({'state': 'Unknown', 'destination': flow['source'],
                                  'reason': 'The reply was blocked before route lookup.'}, reverse_marks, mark_note)
    result['return_route'] = return_route
    result['return'] = reply(engine,source,flow,{**request,'postrouting':postrouting},translated,
                             source_nat,local_addresses,return_route,mark_status)
    return result


def output_path(engine, source, packet, marks, lookup, *, state, translated, source_translated,
                allow_local=False, tracked=False, restore_destination=None):
    initial = lookup(packet, (marks[0], None) if state == 'new' else marks)
    result = {'initial_route': initial, 'route': initial}
    legacy = legacy_marking(engine, packet['family'])
    if initial['state'] == 'Blocked' or initial['state'] == 'Local' and not (
            allow_local and initial.get('route_type') == 'local'):
        return {**result, 'verdict': 'Blocked' if initial['state'] == 'Blocked' else 'Unknown',
                'reason': ('The selected route does not establish the modeled remote OUTPUT path. '
                           if initial['state'] == 'Local' else '') + initial['reason']}, marks
    nat_chains = [chain for chain in hook_chains(source, packet['family'], 'output')
                  if chain['original'].get('type') == 'nat']
    if tracked:
        nat_chains = []
    boundary = DST_NAT_PRIORITY if nat_chains or restore_destination is not None else None
    chains, gap = ordered_filters(source, packet['family'], 'output', boundary)
    if nat_chains and state != 'new':
        gap = 'OUTPUT NAT for an existing connection requires the original NAT association.'
    if gap or legacy:
        note = gap or 'Independent legacy marking is outside the model.'
        return {**result, 'verdict': 'Unknown', 'reason': note,
                'route': mark_view({'state': 'Unknown', 'destination': packet['destination'], 'reason': note},
                                   (None, None))}, (None, None)
    # All OUTPUT base chains see the hook's original output device; POSTROUTING
    # sees the selected device after any reroute.
    packet = {**packet, 'egress_interface': 'lo' if initial.get('route_type') == 'local' else initial.get('interface')}
    route = initial
    reroutes = []
    uncertain_reroute = False
    stages = chains
    if boundary is not None:
        stages = sorted([*chains, None], key=lambda chain: chain['priority'] if chain else DST_NAT_PRIORITY)
    for chain in stages:
        if chain is None:
            if restore_destination is not None:
                destination, port = restore_destination
                address_changed = destination != packet['destination']
                packet.update(destination=destination, port=port)
                result['after_reverse_snat'] = packet_tuple(packet)
                step = {'chain': 'conntrack', 'cause': 'reverse SNAT'}
            else:
                translation = nat_stage(engine, source, {**packet, 'marks': marks}, 'output', translated=translated)
                result['translation'] = translation
                if translation['state'] in ('Blocked', 'Unknown'):
                    if translation['state'] == 'Unknown':
                        result['route'] = mark_view({'state': 'Unknown', 'destination': None,
                                                     'reason': translation['reason']}, marks)
                    return {**result, 'verdict': translation['state'], 'reason': translation['reason']}, marks
                destination, port = translation['destination'], translation['port']
                address_changed = destination != packet['destination']
                translated = address_changed or port != packet['port']
                translation['route_lookup'] = address_changed
                packet.update(destination=destination, port=port)
                step = {'chain': nat_chains[0]['name'], 'cause': translation['state']}
            # The Linux OUTPUT NAT hook repeats IP routing on an address change.
            # A port-only translation can still be visible to a later route chain.
            if not address_changed:
                continue
            route = lookup(packet, marks)
            step['route'] = route
        else:
            base = (chain_key(chain),)
            entering = marks
            marks, status, note = mark_stage(engine, packet, marks, base, hook='output', state=state,
                                             translated=translated, source_translated=source_translated)
            result['after_output'] = mark_view({}, marks, note)
            if status != 'Evaluated':
                if status == 'Unknown':
                    result['route'] = {**mark_view({}, marks, note), 'state': 'Unknown',
                                       'destination': packet['destination'], 'reason': note}
                return {**result, 'verdict': status, 'reason': note}, marks
            if chain['original'].get('type') != 'route':
                continue
            previous, current = entering[0], marks[0]
            if previous is None or current is None:
                if not engine.has_mark_writes(base, slot=0):
                    continue
                route = mark_view({'state': 'Unknown', 'destination': packet['destination'],
                                   'reason': 'An OUTPUT route chain may have changed an unresolved packet mark.'},
                                  marks, note)
            elif previous != current:
                route = lookup(packet, marks)
            else:
                continue
            step = {'chain': chain['name'], 'route': route}
        uncertain_reroute |= route['state'] == 'Unknown'
        reroutes.append(step)
        result.update(route=route, reroutes=reroutes)
        if route['state'] == 'Blocked' or route['state'] == 'Local' and not (
                allow_local and route.get('route_type') == 'local'):
            return {**result, 'verdict': 'Blocked' if route['state'] == 'Blocked' else 'Unknown',
                    'reason': route['reason']}, marks
    if initial['state'] == 'Unknown' or uncertain_reroute:
        return {**result, 'verdict': 'Unknown',
                'reason': 'The initial route or the OUTPUT reroute could not be established.'}, marks
    return {**result, 'verdict': 'Allowed', 'reason': 'Modeled OUTPUT allows the packet.'}, marks


def local_reply(engine, source, sources, flow, input_result, conntrack):
    packet = {**flow, 'source': flow['destination'], 'source_port': flow['port'],
              'destination': flow['source'], 'port': flow['source_port'],
              'interface': None}
    legacy = legacy_marking(engine, flow['family'])
    marks = (None, None) if legacy else (flow['reply_mark'], conntrack)

    def lookup(current, values):
        return client_route(sources, flow, source=current['source'], source_port=current['source_port'],
                            ingress='lo', marks=values)

    if input_result['verdict'] not in ('Allowed', 'No INPUT chains') or packet['destination'] is None:
        initial = lookup(packet, marks)
        return {'initial_route': initial, 'route': initial, 'verdict': 'Not evaluated',
                'reason': 'An allowed local request and remote client address are required.'}
    result, marks = output_path(engine, source, packet, marks, lookup, state='established',
                                translated=None, source_translated=None)
    if result['verdict'] != 'Allowed':
        return result
    packet['egress_interface'] = result['route'].get('interface')
    final, status, trace = established_postrouting(engine, source, packet, packet, marks,
                                                   translated=None, source_translated=None)
    result.update(trace)
    if status != 'Evaluated':
        return {**result, 'verdict': status, 'reason': final['mark_reason']}
    return {**result, 'verdict': 'Allowed', 'reason': 'Modeled local OUTPUT and POSTROUTING allow the reply.'}


def input_reverse_dnat(engine, source, original, packet, postrouting):
    result = {'input_tuple': {key: packet[key] for key in ('source', 'source_port', 'destination', 'port')}}
    chains, gap = ordered_filters(source, packet['family'], 'input', SRC_NAT_PRIORITY, established_input=True)
    if gap:
        return {**result, 'verdict': 'Unknown', 'reason': gap}
    before = tuple(chain_key(chain) for chain in chains if chain['priority'] < SRC_NAT_PRIORITY)
    after = tuple(chain_key(chain) for chain in chains if chain['priority'] > SRC_NAT_PRIORITY)
    source_nat = postrouting['state'] != 'Unchanged'
    marks, status, note = mark_stage(engine, packet, packet['marks'], before, hook='input',
                                     state='established', translated=True, source_translated=source_nat)
    if status != 'Evaluated':
        return {**result, 'verdict': status, 'reason': note, 'after_input': mark_view({}, marks, note)}
    restored = {**packet, 'source': original['destination'], 'source_port': original['port']}
    result['after_reverse_dnat'] = {key: restored[key] for key in result['input_tuple']}
    marks, status, later = mark_stage(engine, restored, marks, after, hook='input',
                                      state='established', translated=True, source_translated=source_nat)
    if before or after:
        result['after_input'] = mark_view({}, marks, ' '.join(filter(None, (note, later))))
    if status != 'Evaluated':
        return {**result, 'verdict': status, 'reason': later}
    return {**result, 'verdict': 'Allowed' if chains else 'No INPUT chains',
            'reason': 'The tracked reply passes modeled INPUT and reverse DNAT restores the original peer.'}


def local_input_reply(engine, source, sources, flow, packet, postrouting, destination_nat):
    arrival = {'source': packet['destination'], 'source_port': packet['port'],
               'destination': postrouting['source'], 'port': postrouting['port']}
    result = {'verdict': 'Unknown', 'wire_arrival': arrival, 'conditional': True}
    if flow['return_path'] != 'same-router':
        return {**result, 'reason': 'The reply and its association with this conntrack entry are unspecified.'}
    if flow['source_port'] is None:
        return {**result, 'reason': 'A numeric original source port is required to model the tracked reply.'}
    marks, status, note = reply_marks(engine, source, flow, packet, postrouting, destination_nat,
                                      ingress=flow['interface'])
    if status != 'Evaluated':
        return {**result, 'verdict': status, 'reason': note,
                'after_prerouting': mark_view({}, marks, note)}
    restored = {**flow, **arrival, 'destination': flow['source'], 'port': flow['source_port'],
                'path': 'input', 'mark': marks[0], 'marks': marks, 'egress_interface': None}
    route = mark_view(route_candidate(sources, restored), marks, note)
    result['route'] = route
    if route['state'] == 'Blocked':
        return {**result, 'verdict': 'Blocked', 'reason': route['reason']}
    if route.get('route_type') != 'local':
        return {**result, 'reason': 'The captured route does not establish delivery to INPUT. ' + route['reason']}
    if destination_nat:
        return {**result, **input_reverse_dnat(engine, source, flow, restored, postrouting)}
    decision, _, after_input = filter_with_marks(
        engine, source, restored, 'input', state='established',
        translated=False, source_translated=postrouting['state'] != 'Unchanged')
    result.update(decision, input_tuple={key: restored[key] for key in arrival})
    if after_input is not None:
        result['after_input'] = after_input
    return result


def packet_tuple(packet):
    return {key: packet[key] for key in ('source', 'source_port', 'destination', 'port')}


def loopback_input(engine, source, sources, packet, *, state, translated, source_translated=False):
    before, after, gap = mark_stages(source, packet['family'])
    if gap:
        return packet, None, 'Unknown', gap
    packet = {**packet, 'interface': 'lo', 'egress_interface': None, 'path': 'input'}
    # The connection already has a NAT binding. Loopback ingress sees the
    # translated tuple and does not start a second first-packet NAT lookup.
    marks, status, note = mark_stage(engine, packet, packet['marks'], before + after, state=state,
                                     translated=translated, source_translated=source_translated)
    packet.update(mark=marks[0], marks=marks)
    route = mark_view(route_candidate(sources, packet), marks, note)
    if status == 'Evaluated' and route.get('route_type') != 'local':
        status = 'Blocked' if route['state'] == 'Blocked' else 'Unknown'
        note = 'Loopback ingress did not establish local delivery. ' + route['reason']
    return packet, route, status, note


def service_reply(engine, source, sources, flow, service, marks, *, translated, loopback,
                  source_translated=False):
    if flow['return_path'] != 'same-router' or flow['source'] is None or flow['source_port'] is None:
        return {'verdict': 'Unknown', 'reason': 'A reply on this conntrack entry and the original client endpoint are required.'}
    packet = {**flow, 'path': 'output', 'interface': None,
              'source': service['destination'], 'source_port': service['port'],
              'destination': service['source'], 'port': service['source_port']}
    restore = (flow['source'], flow['source_port']) if source_translated else None
    initial_marks = (flow['reply_mark'], marks[1])

    def lookup(current, values):
        if not loopback:
            return client_route(sources, flow, source=current['source'], source_port=current['source_port'],
                                ingress='lo', marks=values)
        return mark_view(route_candidate(sources, {**current, 'interface': 'lo', 'mark': values[0]}), values)

    result, reply_marks_at_output = output_path(engine, source, packet, initial_marks, lookup,
                                                state='established', translated=translated,
                                                source_translated=source_translated, allow_local=loopback,
                                                tracked=True, restore_destination=restore)
    result['conditional'] = True
    result['service_reply'] = packet_tuple(packet)
    if result['verdict'] != 'Allowed':
        return result
    local_route = result['route'].get('route_type') == 'local'
    if loopback and not local_route:
        return {**result, 'verdict': 'Unknown', 'reason': 'The local client reply was not routed to loopback.'}
    if restore is not None:
        packet.update(destination=restore[0], port=restore[1])
    packet['egress_interface'] = 'lo' if local_route else result['route'].get('interface')
    departed = {**packet, 'source': flow['destination'], 'source_port': flow['port']} if translated else packet
    final, status, trace = established_postrouting(engine, source, packet, departed, reply_marks_at_output,
                                                   translated=translated, source_translated=source_translated)
    result.update(trace)
    if status != 'Evaluated':
        return {**result, 'verdict': status, 'reason': final['mark_reason']}
    if translated:
        result['after_reverse_dnat'] = packet_tuple(departed)
    if not loopback:
        result['wire_departure'] = packet_tuple(departed)
        result['reason'] = 'Modeled local OUTPUT and POSTROUTING allow the reply.'
        return result
    departed = {**departed, 'marks': (final['packet_mark'], final['conntrack_mark'])}
    response, route, status, note = loopback_input(engine, source, sources, departed,
                                                   state='established', translated=translated,
                                                   source_translated=source_translated)
    if route is not None:
        result['delivery_route'] = route
    if status != 'Evaluated':
        return {**result, 'verdict': status, 'reason': note}
    decision, _, view = filter_with_marks(engine, source, response, 'input', state='established',
                                           translated=translated, source_translated=source_translated)
    result.update(decision, input_tuple=packet_tuple(response))
    if view is not None:
        result['after_input'] = view
    return result


def serve_locally(engine, source, sources, flow, packet, route, *, translated, loopback,
                  source_translated=False):
    if loopback:
        packet, route, status, note = loopback_input(engine, source, sources, packet,
                                                       state='new', translated=translated,
                                                       source_translated=source_translated)
        if status != 'Evaluated':
            delivery = {'verdict': status, 'reason': note}
            if route is not None:
                delivery['route'] = route
            return {**delivery, 'local_delivery': delivery,
                    'return': {'verdict': 'Not evaluated', 'reason': 'Loopback delivery was not established.'}}
    packet = {**packet, 'path': 'input', 'egress_interface': None}
    decision, marks, view = filter_with_marks(engine, source, packet, 'input', translated=translated,
                                              source_translated=source_translated)
    delivery = {**decision, 'route': route, 'input_tuple': packet_tuple(packet)}
    if view is not None:
        delivery['after_input'] = view
    reply = (service_reply(engine, source, sources, flow, packet, marks, translated=translated, loopback=loopback,
                           source_translated=source_translated)
             if decision['verdict'] in ('Allowed', 'No INPUT chains') else
             {'verdict': 'Not evaluated', 'reason': 'INPUT did not allow delivery to the local service.'})
    return {**decision, 'local_delivery': delivery, 'return': reply}


def local_output(engine, source, sources, flow, egress_addresses, local_addresses):
    marks = (None, None) if legacy_marking(engine, flow['family']) else (flow['mark'], 0)
    packet = {**flow, 'interface': None}

    def lookup(current, values):
        return mark_view(route_candidate(sources, {**current, 'interface': 'lo', 'mark': values[0]}), values)

    result, marks = output_path(engine, source, packet, marks, lookup, state='new',
                                translated=False, source_translated=False, allow_local=True)
    result['return'] = {'verdict': 'Not evaluated',
                        'reason': 'The model did not establish that the request left this host.'}
    if result['verdict'] != 'Allowed':
        return result
    result['output_verdict'] = result['verdict']
    local_route = result['route'].get('route_type') == 'local'
    packet = {**packet, 'egress_interface': 'lo' if local_route else result['route'].get('interface'), 'marks': marks}
    translation = result.get('translation')
    if translation:
        packet.update(destination=translation['destination'], port=translation['port'])
        endpoint = ipaddress.ip_address(packet['destination'])
        if not local_route and (translation['state'] == 'REDIRECT' or endpoint.is_loopback
                                or packet['destination'] in local_addresses):
            return {**result, 'verdict': 'Unknown', 'reason': 'The translated target did not establish a local route.'}
    destination_nat = (packet['destination'], packet['port']) != (flow['destination'], flow['port'])
    post, marks = outbound_postrouting(engine, source, packet, marks, egress_addresses, translated=destination_nat)
    result.update(post)
    if post['verdict'] != 'Allowed':
        return result
    if local_route:
        snat = post['postrouting']
        source_nat = (packet['source'], packet['source_port']) != (snat['source'], snat['port'])
        packet.update(source=snat['source'], source_port=snat['port'], marks=marks)
        return {**result, **serve_locally(engine, source, sources, flow, packet, result['route'],
                                          translated=destination_nat, loopback=True, source_translated=source_nat)}
    packet['marks'] = marks
    result['wire_departure'] = {'source': post['postrouting']['source'], 'source_port': post['postrouting']['port'],
                                'destination': packet['destination'], 'port': packet['port']}
    result['return'] = local_input_reply(engine, source, sources, flow, packet, post['postrouting'], destination_nat)
    return result


def filter_state_walk(engine, source, flow, state):
    hook = flow['path']
    gap = conservative_nft(source, flow['family'], hook, established_input=True)
    if gap:
        return {'verdict': 'Unknown', 'reason': gap, 'steps': []}
    ingress = (flow['interface'],) if flow['interface'] and hook != 'output' else None
    egress = (flow['egress_interface'],) if flow['egress_interface'] else None
    packet = (flow['family'], flow['protocol'], flow['port'], flow['destination'], ingress)
    try:
        answer = engine.one('nftables', packet, source_address=flow['source'], source_port=flow['source_port'],
                            hook=hook, output_interface=egress, marks=(flow['mark'], None), state=state,
                            trace_filters=True)
    except (ValueError, KeyError, TypeError, IndexError, RecursionError):
        return {'verdict': 'Unknown', 'reason': 'Unsupported policy structure.', 'steps': []}
    labels = {'allowed': 'Allowed', 'blocked': 'Blocked', 'unfiltered': f'No {hook.upper()} chains'}
    return {'verdict': labels.get(answer['state'], 'Unknown'), 'reason': answer['reason'],
            'steps': answer.get('steps', [])}


def simulate(report, proposal):
    shape(proposal, ('flows', 'edits'), ('compare_filter_states',))
    flows, edits = proposal['flows'], proposal['edits']
    compare_states = proposal.get('compare_filter_states', False)
    if type(compare_states) is not bool:
        raise ValueError('compare_filter_states must be true or false.')
    if not isinstance(flows, list) or not 1 <= len(flows) <= MAX_FLOWS:
        raise ValueError('A proposal requires one to 24 flows.')
    if not isinstance(edits, list) or len(edits) > MAX_EDITS or not (edits or compare_states):
        raise ValueError('Use one to 24 rule edits, or enable filter state comparison to inspect the current rules.')
    flows = [normalize_flow(flow) for flow in flows]
    edits = [normalize_edit(edit) for edit in edits]
    sources = report['sources']
    baseline = sources['nftables']
    proposed = edits_on_copy(baseline, edits) if edits and baseline['state'] == 'available' else baseline
    results = []
    result = {'command': 'ports simulation', 'scope': SCOPE if edits else FILTER_SCOPE,
              'snapshot_time': report.get('collected_at'), 'proposal_applied': False, 'external_access': 'Unknown',
              'edits': edits, 'results': results, 'limitations': list(LIMITS) if edits else []}
    state_comparisons = []
    if compare_states:
        if edits:
            result['limitations'].append(FILTER_SCOPE)
        context_limit = MAX_FLOWS * len(CONNECTION_STATES)
        current_filters = InputPolicy(sources, max_contexts=context_limit)
        proposed_filters = InputPolicy({**sources, 'nftables': proposed}, max_contexts=context_limit)
        for flow in flows:
            comparisons = {}
            for state in CONNECTION_STATES:
                current = filter_state_walk(current_filters, baseline, flow, state)
                suggested = filter_state_walk(proposed_filters, proposed, flow, state) if edits else current
                comparisons[state] = {'current': current, 'proposed': suggested}
            state_comparisons.append(comparisons)
        if not edits:
            results.extend({'flow': flow, 'filter_states': states} for flow, states in zip(flows, state_comparisons))
            return result
    original_engine = InputPolicy(sources, max_contexts=MAX_CONTEXTS)
    proposed_engine = InputPolicy({**sources, 'nftables': proposed}, max_contexts=MAX_CONTEXTS)
    local_addresses,egress_addresses=set(),{}
    for row in (sources['addresses'].get('data') or {}).get('rows',()):
        for item in row.get('addr_info',()):
            endpoint=ipaddress.ip_address(item['local'])
            local_addresses.add(str(endpoint))
            states=set(item.get('flags',()))
            if (item.get('scope')=='global' and not endpoint.is_unspecified and not endpoint.is_multicast
                    and not endpoint.is_loopback and not endpoint.is_link_local
                    and not {'tentative','dadfailed','deprecated'} & states
                    and not any(item.get(flag) for flag in ('tentative','dadfailed','deprecated'))):
                egress_addresses.setdefault((row['ifname'],endpoint.version),set()).add(str(endpoint))
    for index, flow in enumerate(flows):
        hook=flow['path'].upper()
        if flow['path']=='forward':
            before=forward(original_engine,baseline,flow,local_addresses,egress_addresses,sources)
            after=forward(proposed_engine,proposed,flow,local_addresses,egress_addresses,sources)
        elif flow['path'] == 'output':
            before = local_output(original_engine, baseline, sources, flow, egress_addresses, local_addresses)
            after = local_output(proposed_engine, proposed, sources, flow, egress_addresses, local_addresses)
        else:
            initial_mark = None if legacy_marking(original_engine, flow['family']) else flow['mark']
            packet = {**flow, 'marks': (initial_mark, None)}
            before, old_marks, _ = filter_with_marks(original_engine, baseline, packet, 'input',
                                                     translated=None, source_translated=None)
            after, new_marks, _ = filter_with_marks(proposed_engine, proposed, packet, 'input',
                                                     translated=None, source_translated=None)
            before = {**before, 'local_reply': local_reply(original_engine, baseline, sources, flow, before, old_marks[1])}
            after = {**after, 'local_reply': local_reply(proposed_engine, proposed, sources, flow, after, new_marks[1])}
        legacy = 'iptables'+str(flow['family'])
        backend = (sources[legacy+'_backend'].get('data') or {}).get('original', '')
        independent = (verdict(original_engine, legacy, flow) if '(legacy)' in backend and flow['path']=='input' else
                       {'verdict': 'Compatibility view' if '(nf_tables)' in backend else 'Unknown',
                        'reason': 'The iptables view overlaps nftables.' if '(nf_tables)' in backend else
                                  'Independent legacy NAT/FORWARD is outside this model.' if flow['path']=='forward' else
                                  'Independent legacy OUTPUT and reply hooks are outside this model.' if hook=='OUTPUT' else
                                  'An independent legacy INPUT backend was not identified.'})
        old_target,new_target=(item.get('translation',{}) for item in (before,after))
        destination_changed = ('destination' in old_target and 'destination' in new_target and
                               (old_target['destination'],old_target['port'])!=(new_target['destination'],new_target['port']))
        if (after.get('local_delivery', {}).get('input_tuple')
                and not before.get('local_delivery', {}).get('input_tuple')
                and after['verdict'] != 'Unknown'):
            impact = 'Proposal selects local INPUT'
        elif before['verdict'] == 'Unknown' or after['verdict'] == 'Unknown':
            impact = 'Destination changed; verdict uncertain' if destination_changed else 'Uncertain'
        elif before['verdict'] in {'Allowed', f'No {hook} chains'} and after['verdict'] == 'Blocked':
            impact = 'Newly blocked by modeled routing' if after.get('route', {}).get('state') == 'Blocked' else (
                'Newly blocked by nftables INPUT' if hook=='INPUT' else f'Newly blocked on modeled {hook} path')
        elif before['verdict'] == 'Blocked' and after['verdict'] in {'Allowed', f'No {hook} chains'}:
            impact = 'Avoids modeled route rejection' if before.get('route', {}).get('state') == 'Blocked' else (
                'Newly allowed by nftables INPUT' if hook=='INPUT' else f'Newly allowed on modeled {hook} path')
        elif destination_changed:
            impact = 'Destination changed; same modeled verdict'
        elif (before.get('hairpin', {}).get('reply', {}).get('state') !=
              after.get('hairpin', {}).get('reply', {}).get('state') and before.get('hairpin') and after.get('hairpin')):
            impact = 'Hairpin return path changed'
        elif before.get('postrouting')!=after.get('postrouting'):
            impact = 'Source translation changed'
        elif before.get('return',{}).get('verdict')!=after.get('return',{}).get('verdict'):
            impact = 'Modeled reply verdict changed'
        elif before.get('local_reply', {}).get('verdict') != after.get('local_reply', {}).get('verdict'):
            impact = 'Modeled local reply verdict changed'
        elif any(before.get('return', {}).get(key) != after.get('return', {}).get(key)
                 for key in ('after_forward', 'before_source_translation', 'after_postrouting')):
            impact = 'Reply marks changed after route lookup'
        elif any(before.get(key) != after.get(key) for key in ('route', 'return_route', 'local_reply', 'after_forward', 'before_source_translation', 'after_postrouting')):
            impact = 'Modeled route or mark changed'
        elif after.get('route', {}).get('state') == 'Blocked':
            impact = 'Same modeled route rejection'
        else:
            impact = f'Same nftables {hook} verdict'
        results.append({'flow': flow, 'before': before, 'after': after, 'impact': impact,
                        'legacy_input': independent,
                        **({'filter_states': state_comparisons[index]} if compare_states else {}),
                        **({'local_reply_route': after['local_reply']['route']} if hook=='INPUT' else {})})
    return result


def route_detail(route):
    path = [route['state']]
    if route['destination']:
        path.append(route['destination'])
    if 'rule_priority' in route:
        path.append(f"rule {route['rule_priority']}")
    if route.get('prefix'):
        path.append(f"{route['table']} {route['prefix']}")
    elif 'table' in route:
        path.append(f"table {route['table']}")
    if route.get('interface'):
        path.append(f"dev {route['interface']}")
    if route.get('gateway'):
        path.append(f"via {route['gateway']}")
    path.append(route['reason'])
    if 'packet_mark' in route:
        path.append(mark_detail(route))
    return ' · '.join(path)


def mark_detail(view):
    values = ['packet mark', 'conntrack mark']
    for index, key in enumerate(('packet_mark', 'conntrack_mark')):
        value = view[key]
        values[index] += ' unknown' if value is None else f' {value:#x}'
    if view.get('mark_reason'):
        values.append(view['mark_reason'])
    return ' · '.join(values)


def add_mark_trace(detail, label, result):
    for key, heading in (('after_forward', 'after FORWARD'), ('after_output', 'after OUTPUT'),
                         ('before_source_translation', 'in POSTROUTING before NAT'),
                         ('after_postrouting', 'after POSTROUTING'), ('after_prerouting', 'after PREROUTING'),
                         ('after_input', 'after INPUT')):
        if key in result:
            detail[f'{label} marks {heading}'] = mark_detail(result[key])


def packet_detail(packet):
    return (f"[{packet['source']}]:{packet['source_port'] or '?'} → "
            f"[{packet['destination']}]:{packet['port'] or '?'}")


def add_hairpin_detail(detail, label, path):
    detail[f'{label} hairpin topology'] = path['topology'] + ' · ' + path['reason']
    detail[f'{label} hairpin SNAT'] = path['snat_requirement']
    if bridge := path.get('bridge_path'):
        fields = [bridge['state']]
        if bridge.get('bridge'):
            fields.append(bridge['bridge'])
        for side in ('client', 'backend'):
            if port := bridge.get(f'{side}_port'):
                vlan = bridge.get(f'{side}_vlan')
                fields.append(f'{side} {port}' + (f' VLAN {vlan}' if vlan is not None else ''))
        detail[f'{label} direct bridge path'] = ' · '.join([*fields, bridge['reason']])
        for side, framing in bridge.get('framing', {}).items():
            if framing is None:
                detail[f'{label} bridge {side} VLAN framing'] = 'VLAN membership or PVID unresolved'
                continue
            ingress = framing['ingress']
            egress = framing['egress']
            input_tag = f'tagged VLAN {ingress}' if type(ingress) is int else ingress or 'unknown'
            output_tag = f'tagged VLAN {egress}' if type(egress) is int else egress
            detail[f'{label} bridge {side} VLAN framing'] = (
                f"PVID {framing['pvid'] or 'none'} · ingress {input_tag} · "
                f"egress {output_tag} · {framing['basis']}")
        for side in ('client', 'backend'):
            if evidence := bridge.get(f'{side}_identity'):
                fields = [f"{evidence['ip']} dev {evidence['interface']}"]
                if 'mac' in evidence:
                    fields.extend((evidence['mac'], evidence['source']))
                detail[f"{label} bridge {side} {bridge['neighbor_protocol']}"] = ' · '.join(
                    [*fields, evidence['reason']])
    response = path['reply']
    detail[f'{label} hairpin return'] = response['state'] + ' · ' + response['reason']
    if packet := response.get('backend_tuple'):
        detail[f'{label} backend reply lookup tuple'] = packet_detail(packet)
    if route := response.get('backend_route'):
        detail[f'{label} backend return route'] = route_detail(route)
    if ip_path := response.get('backend_ip_path'):
        detail[f'{label} backend IP next hop'] = ip_path['state'] + ' · ' + ip_path['reason']
    if neighbor := response.get('backend_neighbor'):
        fields = [neighbor['address'], 'dev ' + neighbor['interface']]
        if neighbor.get('mac'):
            fields.append(neighbor['mac'])
        if neighbor.get('states'):
            fields.append(', '.join(neighbor['states']))
        fields.append(neighbor['reason'])
        detail[f"{label} backend {neighbor['protocol']}"] = ' · '.join(fields)
    if packet := response.get('bypass_tuple'):
        heading = 'direct reply tuple' if response['state'] == 'Direct to client' else 'possible direct reply'
        detail[f'{label} {heading}'] = packet_detail(packet)
    if proxy := path.get('router_proxy'):
        link = f"{proxy['target']} dev {proxy['interface'] or '?'}"
        detail[f"{label} router proxy {proxy['protocol']}"] = f"{proxy['state']} · {link} · {proxy['reason']}"
        if route := proxy.get('client_route'):
            detail[f'{label} router ARP solicitation route'] = f"from {proxy['solicitation_source']} · " + route_detail(route)
        facts = []
        for key in ('forwarding', 'proxy_arp', 'proxy_arp_pvlan', 'proxy_ndp', 'ipv6_disabled', 'explicit_entry'):
            if key in proxy:
                facts.append(f"{key}={'unknown' if proxy[key] is None else int(proxy[key])}")
        for key in ('ingress_medium', 'egress_medium'):
            if key in proxy:
                facts.append(f"{key}={proxy[key] if proxy[key] is not None else 'unknown'}")
        if facts:
            detail[f'{label} router proxy settings'] = ' · '.join(facts)


def add_reroutes(detail, label, result):
    for index, step in enumerate(result.get('reroutes', ()), 1):
        cause = f", {step['cause']}" if 'cause' in step else ''
        detail[f"{label} OUTPUT reroute {index} ({step['chain']}{cause})"] = route_detail(step['route'])


def add_local_delivery_detail(detail, label, result):
    if delivery := result.get('local_delivery'):
        detail[f'{label} local delivery'] = delivery['verdict'] + ' · ' + delivery['reason']
        if packet := delivery.get('input_tuple'):
            detail[f'{label} request at local INPUT'] = packet_detail(packet)
        if route := delivery.get('route'):
            detail[f'{label} route to local INPUT'] = route_detail(route)
        add_mark_trace(detail, f'{label} local service', delivery)
    response = result['return']
    if 'service_reply' not in response:
        return
    detail[f'{label} reply from local service'] = packet_detail(response['service_reply'])
    if packet := response.get('after_reverse_snat'):
        detail[f'{label} reply route before OUTPUT'] = route_detail(response['initial_route'])
        detail[f'{label} reply after reverse SNAT in OUTPUT'] = packet_detail(packet)
        add_reroutes(detail, f'{label} reply', response)
    if route := response.get('route'):
        detail[f'{label} local service reply route'] = route_detail(route)
    if packet := response.get('after_reverse_dnat'):
        detail[f'{label} reply after reverse DNAT in POSTROUTING'] = packet_detail(packet)


def add_local_output_detail(detail, label, result):
    detail[f'{label} route before OUTPUT'] = route_detail(result['initial_route'])
    if translation := result.get('translation'):
        description = translation['state']
        if 'destination' in translation:
            description += f" · [{translation['destination']}]:{translation['port']}"
        if translation['state'] in ('DNAT', 'REDIRECT') and not translation['route_lookup']:
            description += ' · IP route retained at translation'
        elif translation.get('reason'):
            description += ' · ' + translation['reason']
        rule = 'REDIRECT' if translation['state'] == 'REDIRECT' else 'DNAT'
        detail[f'{label} OUTPUT {rule}'] = description
    detail[f'{label} outbound route'] = route_detail(result['route'])
    add_reroutes(detail, label, result)
    add_mark_trace(detail, f'{label} request', result)
    if result.get('output_verdict') and result['output_verdict'] != result['verdict']:
        detail[f'{label} OUTPUT before POSTROUTING'] = result['output_verdict']
    if post := result.get('postrouting'):
        description = post['state']
        if post['state'] in ('SNAT', 'MASQUERADE'):
            description += f" · source [{post['source']}]:{post['port'] or '?'}"
        detail[f'{label} POSTROUTING'] = description
    if packet := result.get('wire_departure'):
        detail[f'{label} request leaving'] = packet_detail(packet)
    add_local_delivery_detail(detail, label, result)
    reply = result['return']
    prefix = 'Conditional · ' if reply.get('conditional') else ''
    detail[f'{label} reply'] = prefix + reply['verdict'] + ' · ' + reply['reason']
    if route := reply.get('delivery_route') or (reply.get('route') if 'service_reply' not in reply else None):
        detail[f'{label} reply route to INPUT'] = route_detail(route)
    for key, heading in (('wire_arrival', 'reply arriving'), ('input_tuple', 'reply at INPUT'),
                         ('after_reverse_dnat', 'reply after reverse DNAT in INPUT')):
        if (packet := reply.get(key)) and (key != 'after_reverse_dnat' or 'service_reply' not in reply):
            detail[f'{label} {heading}'] = packet_detail(packet)
    add_mark_trace(detail, f'{label} reply', reply)


def filter_step(step):
    action = step['action']
    if action == 'trace truncated':
        return '... more steps'
    chain = f"{step['family']} {step['table']}/{step['chain']}"
    if step.get('handle') is not None:
        chain += f" #{step['handle']}"
    elif step.get('rule_index') is not None:
        chain += f" (snapshot rule {step['rule_index'] + 1})"
    if action == 'enter':
        return f"{chain} (priority {step['priority']})"
    argument = step.get('target') or step.get('policy') or step.get('expression')
    return f'{chain} {action}' + (f' {argument}' if argument else '')


def filter_state_summary(states):
    outcomes = []
    for state, comparison in states.items():
        before, after = (comparison[key]['verdict'] for key in ('current', 'proposed'))
        outcomes.append(f'{state} {before.lower()}' + (f' -> {after.lower()}' if before != after else ''))
    return ', '.join(outcomes)


def filter_state_detail(row):
    states, flow = row['filter_states'], row['flow']
    source = f"[{flow['source']}]:{flow['source_port'] or '?'}" if flow['source'] else 'Unspecified'
    detail = {f"{flow['path'].upper()} by conntrack state": filter_state_summary(states),
              'Packet at hook': f"{source} -> [{flow['destination']}]:{flow['port']} / {flow['protocol'].upper()}",
              'State comparison scope': FILTER_SCOPE}
    for state, comparison in states.items():
        current, proposed = (comparison[key] for key in ('current', 'proposed'))
        views = [('Current', current), ('Proposed', proposed)] if current != proposed else [('', current)]
        for label, view in views:
            heading = f'{label} {state}'.strip()
            detail[heading] = f"{view['verdict']}. {view['reason']}"
            if view['steps']:
                detail[heading + ' chain path'] = ' -> '.join(filter_step(step) for step in view['steps'])
    return detail


def flow_detail(row):
    flow = row['flow']
    hook=flow['path'].upper()
    current_path = 'local delivery' if row['before'].get('local_delivery') else f'{hook} path'
    proposed_path = 'local delivery' if row['after'].get('local_delivery') else f'{hook} path'
    detail = {'Source': f"[{flow['source']}]:{flow['source_port'] or '?'}" if flow['source'] else 'Unspecified',
            'Destination': f"[{flow['destination']}]:{flow['port']} / {flow['protocol'].upper()}",
            'Reply ingress interface' if hook=='OUTPUT' else 'Ingress interface': flow['interface'] or 'Unspecified',
            f'Current {current_path}': row['before']['verdict']+' · '+row['before']['reason'],
            f'Proposed {proposed_path}': row['after']['verdict']+' · '+row['after']['reason'],
            'Effect on this flow': row['impact'],
            'Independent legacy policy': row['legacy_input']['verdict']+' · '+row['legacy_input']['reason']}
    if 'filter_states' in row:
        detail.update(filter_state_detail(row))
    if flow['path']=='input':
        before, after = (row[key]['local_reply'] for key in ('before', 'after'))
        if (before['route'] == after['route'] and
                not any(view.keys() & {'after_output', 'before_source_translation', 'after_postrouting'}
                        for view in (before, after))):
            detail['Local reply route'] = route_detail(after['route'])
        else:
            for label, result in (('Current', before), ('Proposed', after)):
                detail[f'{label} local reply'] = result['verdict'] + ' · ' + result['reason']
                detail[f'{label} local reply route'] = route_detail(result['route'])
                if result.get('reroutes'):
                    detail[f'{label} route before OUTPUT'] = route_detail(result['initial_route'])
                    add_reroutes(detail, label, result)
                add_mark_trace(detail, f'{label} local reply', result)
    elif flow['path']=='output':
        for key, label in (('before', 'Current'), ('after', 'Proposed')):
            add_local_output_detail(detail, label, row[key])
    else:
        detail['Assumed egress interface']=flow['egress_interface'] or 'Unspecified'
        for key,label in (('before','Current'),('after','Proposed')):
            if path := row[key].get('hairpin'):
                add_hairpin_detail(detail, label, path)
            data=row[key]['translation']
            detail[label+' PREROUTING']=(f"{data['state']} · [{data['destination']}]:{data['port']}"
                                         if 'destination' in data else data['state'])
            for field, heading in (('route', 'outbound route'), ('return_route', 'reply route (if it arrives)')):
                if field == 'return_route' and row[key].get('local_delivery'):
                    continue
                if route := row[key].get(field):
                    detail[f'{label} {heading}'] = route_detail(route)
            if postrouting:=row[key].get('postrouting'):
                source,port=postrouting.get('source'),postrouting.get('port')
                detail[label+' POSTROUTING']=(f"{postrouting['state']} · [{source}]:{port or '?'}"
                                               if source is not None else postrouting['state'])
                detail[label+' FORWARD']=row[key]['forward_verdict']['verdict']
            add_mark_trace(detail, f'{label} request', row[key])
            add_local_delivery_detail(detail, label, row[key])
            response=row[key]['return']
            add_mark_trace(detail, f'{label} reply', response)
            prefix='Conditional · ' if response.get('conditional') else ''
            detail[label+' reply']=prefix+response['verdict']+' · '+response['reason']
            for stage,heading in (('wire_arrival','reply arriving'),('forward_tuple','reply FORWARD tuple'),
                                  ('wire_departure','reply leaving')):
                if packet:=response.get(stage):
                    detail[f'{label} {heading}']=packet_detail(packet)
    return detail


def render(result, out):
    from .presentation import line

    if result.get('edits') == []:
        print('FaultLens · Firewall filter states', file=out)
        for row in result['results']:
            line(out, row['flow']['name'])
            for label, value in filter_state_detail(row).items():
                line(out, label+' | '+value, '  ')
        return
    print('FaultLens · Firewall simulation', file=out)
    line(out, result['scope'])
    for row in result['results']:
        line(out, row['flow']['name'])
        for label, value in flow_detail(row).items():
            line(out, label+' | '+value, '  ')
    for limit in result['limitations']:
        line(out, limit)


def table(result):
    from .workspace import Entry

    if result.get('edits') == []:
        columns = ('Flow', 'Hook', *(state.title() for state in CONNECTION_STATES))
        rows = []
        for row in result['results']:
            flow, states = row['flow'], row['filter_states']
            cells = (flow['name'], flow['path'].upper(), *(view['current']['verdict'] for view in states.values()))
            rows.append(Entry(cells, row, filter_state_detail(row)))
        return 'Firewall filter states', columns, rows

    show_replies=any(row['flow']['path'] in ('forward', 'output') for row in result['results'])
    show_states = any('filter_states' in row for row in result['results'])
    columns=('Flow','Current verdict','Proposed verdict','Effect')
    rows=[]
    for row in result['results']:
        cells=(row['flow']['name'],row['before']['verdict'],row['after']['verdict'],row['impact'])
        if show_replies:
            replies=[row[stage].get('return',{}).get('verdict') for stage in ('before','after')]
            reply_summary = ' → '.join(replies) if all(replies) else ''
            hairpin_reply = row['after'].get('hairpin', {}).get('reply', {})
            hairpin_state = hairpin_reply.get('state')
            hint = {'Possible direct reply': 'Direct reply possible', 'Uncertain': 'Return path uncertain',
                    'Direct to client': 'Direct to client', 'Via router': 'Via router',
                    'Blocked at backend': 'Backend route blocked', 'Local to backend': 'Local to backend'}.get(
                        hairpin_state)
            if hint:
                if hairpin_reply.get('standard_rules_assumed'):
                    hint += ' (assumed rules)'
                elif hairpin_state in ('Direct to client', 'Via router') and (
                        hairpin_reply.get('backend_neighbor', {}).get('state') == 'Unavailable'):
                    hint += ' (IP route)'
                reply_summary = reply_summary + ' · ' + hint if reply_summary else hint
            cells+=(reply_summary,)
        if show_states:
            states = row['filter_states']
            changes = sum(view['current']['verdict'] != view['proposed']['verdict'] for view in states.values())
            uncertain = sum(any(side['verdict'] == 'Unknown' for side in view.values()) for view in states.values())
            cells += (f'{changes} changed · {uncertain} uncertain',)
        rows.append(Entry(cells,row,flow_detail(row)))
    coverage=('Scope and limits','','','Open')
    if show_replies:
        columns+=('Reply model',)
        coverage+=('',)
    if show_states:
        columns += ('Conntrack states',)
        coverage += ('',)
    rows.append(Entry(coverage,result,{'Scope':result['scope'],'Evidence limits':result['limitations']}))
    return 'Firewall simulation',columns,rows
